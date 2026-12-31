// Package server wraps the policy into the HTTP endpoint nginx calls.
//
// nginx needs one auth_request subrequest:
//
//	200 → let it through
//	401 → ask for human verification
//	403 → refuse
//
// Responses carry X-Blink-Verdict / X-Blink-Rule / X-Blink-Policy so decisions
// can be traced in access.log.
package server

import (
	"github.com/tianjinhan/blink-gate/internal/honeypot"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

// Config holds the server's dependencies.
type Config struct {
	// Policy is the policy in force. A reload replaces it while requests are
	// being served, which is why this is a store and not a pointer.
	Policy *policy.Store
	Log    *checklog.Logger
	// TrustedProxies lists the peers whose X-Real-IP and X-Forwarded-For are
	// believed. Anything outside the list is judged by its own address: a
	// visitor cannot claim to be someone else by sending a header.
	TrustedProxies []netip.Prefix
	// Metrics is optional; without it /metrics is not served.
	Metrics *metrics.Registry
	// Verbose also prints each decision to stderr, for local debugging.
	Verbose bool
	// Challenge, when non-nil, serves the built-in challenge page on
	// /challenge and /challenge/verify, and accepts its pass cookies on checks.
	Challenge *challenge.Handler
	// AnyPath treats every path except the reserved ones (/healthz, /metrics)
	// as a check, not just /check. Traefik and Envoy both append the original
	// path to whatever address they are given, so the gate has to answer on
	// paths it did not choose.
	AnyPath bool
	// Honeypot, when non-nil, records visits to the trap prefix (from clients
	// without a valid pass cookie) into a bounded TTL reputation table and feeds
	// the flag into match.honeypot policy rules.
	Honeypot *honeypot.Tracker
	// OnResult is an optional observer called after every Evaluate with the
	// active policy and decision (used by local admin rule counters).
	OnResult func(p *policy.Policy, v policy.Verdict, enforced bool)
}

// Handler returns a handler serving /check, /healthz and optionally /metrics.
// With AnyPath set, any other path is a check too.
func Handler(c Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	if c.Metrics != nil {
		mux.Handle("/metrics", c.Metrics.Handler())
	}
	if c.Challenge != nil {
		mux.Handle("/challenge", c.Challenge)
		mux.Handle("/challenge/", c.Challenge)
	}
	// "/" is the catch-all: it covers the exact /check as well as
	// /check/<path> and, in any-path mode, every other path. The two exact
	// registrations above still take precedence.
	if c.Honeypot != nil {
		mux.Handle(c.Honeypot.Prefix(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ServeHoneypotTrap(c, w, r)
		}))
		if c.Honeypot.Robots() {
			mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				_, _ = io.WriteString(w, "User-agent: *\nDisallow: "+c.Honeypot.Prefix()+"\nAllow: /\n")
			})
		}
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !c.AnyPath && r.URL.Path != "/check" {
			http.NotFound(w, r)
			return
		}
		handleCheck(c, w, r)
	})
	return mux
}

// CheckResult is the shared outcome of policy evaluation used by both the
// nginx auth_request endpoint (/check) and the built-in reverse proxy mode.
type CheckResult struct {
	NoPolicy   bool
	Policy     *policy.Policy
	Verdict    policy.Verdict
	Status     int
	Enforced   bool
	PassMethod string
	Client     netip.Addr
	Peer       netip.Addr
	UA         string
	Path       string
	Host       string
	Method     string
}

// Evaluate runs the policy against r and records the usual metrics and
// decision-log entry, without writing an HTTP response. Callers decide how a
// status (200 / 401 / 403, or proxy deny_status) is rendered on the wire.
func Evaluate(c Config, r *http.Request) CheckResult {
	start := time.Now()

	p := c.Policy.Get()
	if p == nil {
		return CheckResult{NoPolicy: true, Status: http.StatusInternalServerError}
	}

	client, peer := clientIP(r, c.TrustedProxies)
	// Only a trusted peer's headers are believed: a visitor can write any of them.
	forwarded := isTrusted(peer, c.TrustedProxies)
	queryValues, _ := url.ParseQuery(rawQueryOf(r, forwarded, c.AnyPath))
	req := policy.Request{
		IP:      client,
		UA:      headerOr(r, "X-Original-UA", r.UserAgent()),
		Path:    pathOf(r, forwarded, c.AnyPath),
		Host:    hostOf(r, forwarded),
		Method:  methodOf(r, forwarded),
		Headers: r.Header,
		Query:   queryValues,
	}
	var passMethod string
	if c.Challenge != nil {
		if method, ok := c.Challenge.VerifyCookie(r, client, req.UA); ok {
			passMethod = method
			req.Passed = append(req.Passed, "challenge")
		}
		if c.Challenge.CSSProbeEnabled() {
			req.CSSLoad = c.Challenge.VerifyCSSCookie(r, client, req.UA)
		}
	}

	now := time.Now()
	if c.Honeypot != nil {
		if passMethod == "" {
			if c.Honeypot.IsTrapPath(req.Path) && c.Honeypot.Record(client, now) {
				req.Events = append(req.Events, "honeypot")
				if c.Metrics != nil {
					c.Metrics.ObserveHoneypot()
				}
			}
			req.Honeypot = c.Honeypot.Flagged(client, now)
		} else {
			// Valid pass cookie: never flag or penalise on honeypot signals.
			req.Honeypot = false
		}
	}

	v := p.DecideAt(req, now)

	// The verdict is always computed; enforcement is a second decision, taken
	// per visitor so a ratio rollout does not flip one reader on and off.
	enforced := p.Mode == policy.ModeEnforce && p.Samples(client)
	status := http.StatusOK
	if enforced {
		status = statusOf(v.Action)
	}

	res := CheckResult{
		Policy: p, Verdict: v, Status: status, Enforced: enforced,
		PassMethod: passMethod, Client: client, Peer: peer,
		UA: req.UA, Path: req.Path, Host: req.Host, Method: req.Method,
	}

	if c.Metrics != nil {
		c.Metrics.Observe(string(v.Action), v.Rule, enforced, time.Since(start))
		if passMethod != "" {
			c.Metrics.ObserveChallengeCookie(passMethod)
		}
	}

	if c.Log != nil {
		entry := checklog.Entry{
			Mode:      string(p.Mode),
			Host:      req.Host,
			IP:        client.String(),
			Peer:      peer.String(),
			UA:        req.UA,
			Path:      req.Path,
			Verdict:   string(v.Action),
			Enforced:  enforced,
			Rule:      v.Rule,
			Note:      v.Note,
			Policy:    p.ShortHash(),
			LatencyUS: time.Since(start).Microseconds(),
		}
		entry.HTTPMethod = req.Method
		entry.CSSLoad = req.CSSLoad
		entry.Honeypot = req.Honeypot
		if v.Scored {
			score := v.Score
			entry.Score = &score
		}
		if len(v.Simulated) > 0 {
			names := make([]string, 0, len(v.Simulated))
			for _, sm := range v.Simulated {
				names = append(names, sm.Rule)
			}
			entry.Simulated = names
		}
		if v.BehaviorScore != nil {
			bs := *v.BehaviorScore
			entry.BehaviorScore = &bs
		}
		if passMethod != "" {
			entry.Method = passMethod
		}
		if err := c.Log.Log(entry); err != nil {
			// A dropped entry is already counted by the logger; do not print one
			// line per request, that would be the same flood by another route.
			if err != checklog.ErrQueueFull {
				log.Printf("writing decision log: %v", err)
			}
		}
	}

	if c.OnResult != nil {
		c.OnResult(p, v, enforced)
	}

	if c.Verbose {
		log.Printf("%s %-9s enforced=%-5t mode=%s rule=%s peer=%s ua=%q path=%q",
			client, v.Action, enforced, p.Mode, v.Rule, peer, cut(req.UA, 60), req.Path)
	}
	return res
}

func handleCheck(c Config, w http.ResponseWriter, r *http.Request) {
	res := Evaluate(c, r)
	if res.NoPolicy {
		http.Error(w, "no policy loaded", http.StatusInternalServerError)
		return
	}
	p, v, passMethod := res.Policy, res.Verdict, res.PassMethod

	w.Header().Set("X-Blink-Mode", string(p.Mode))
	w.Header().Set("X-Blink-Verdict", string(v.Action))
	w.Header().Set("X-Blink-Enforced", boolString(res.Enforced))
	w.Header().Set("X-Blink-Rule", v.Rule)
	if v.Scored {
		w.Header().Set("X-Blink-Score", strconv.Itoa(v.Score))
	}
	if len(v.Simulated) > 0 {
		names := make([]string, 0, len(v.Simulated))
		for _, sm := range v.Simulated {
			names = append(names, sm.Rule)
		}
		w.Header().Set("X-Blink-Simulated", strings.Join(names, ","))
	}
	if v.BehaviorScore != nil {
		w.Header().Set("X-Blink-Behavior-Score", strconv.FormatFloat(*v.BehaviorScore, 'f', -1, 64))
	}
	if passMethod != "" {
		w.Header().Set("X-Blink-Pass", passMethod)
	}
	if h := p.ShortHash(); h != "" {
		w.Header().Set("X-Blink-Policy", h)
	}
	// Hand the challenge difficulty hint to nginx via auth_request_set. Only
	// emitted on an enforced 401 challenge so /check status semantics and
	// non-challenged requests are unchanged.
	if hint := ChallengeHintFor(c, res); hint != "" {
		w.Header().Set("X-Blink-Challenge-Hint", hint)
	}
	w.WriteHeader(res.Status)
}

// ChallengeHintFor returns the signed X-Blink-Challenge-Hint token for an
// enforced 401 challenge verdict that carries a `challenge:` spec, or "".
func ChallengeHintFor(c Config, res CheckResult) string {
	v := res.Verdict
	if res.Status != http.StatusUnauthorized || v.Action != policy.ActionChallenge || v.Challenge == nil || c.Challenge == nil {
		return ""
	}
	hint, err := c.Challenge.SignHint(res.Client, res.UA, v.Challenge.Method, v.Challenge.Bits)
	if err != nil {
		return ""
	}
	return hint
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func statusOf(a policy.Action) int {
	switch a {
	case policy.ActionAllow:
		return http.StatusOK
	case policy.ActionChallenge:
		return http.StatusUnauthorized
	case policy.ActionDeny:
		return http.StatusForbidden
	default:
		return http.StatusUnauthorized
	}
}

// clientIP returns the address to judge and the address that actually opened the
// connection. Forwarded headers are read only when the peer is trusted, so a
// spoofed X-Real-IP from the internet cannot borrow an allowlisted address.
//
// X-Real-IP wins because nginx sets it to $remote_addr, a single value. When it
// is absent, X-Forwarded-For is walked from the right, skipping trusted
// proxies — the left-most entries are whatever the visitor chose to send.
func clientIP(r *http.Request, trusted []netip.Prefix) (client, peer netip.Addr) {
	peer = addrOf(r.RemoteAddr)
	if !peer.IsValid() {
		return peer, peer
	}
	if !isTrusted(peer, trusted) {
		return peer, peer
	}

	if a, ok := parseAddr(r.Header.Get("X-Real-IP")); ok {
		return a, peer
	}
	if a, ok := forwardedClient(r.Header.Get("X-Forwarded-For"), trusted); ok {
		return a, peer
	}
	return peer, peer
}

func forwardedClient(header string, trusted []netip.Prefix) (netip.Addr, bool) {
	parts := strings.Split(header, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseAddr(parts[i])
		if !ok {
			continue
		}
		if isTrusted(addr, trusted) {
			continue
		}
		return addr, true
	}
	return netip.Addr{}, false
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func addrOf(hostPort string) netip.Addr {
	if a, ok := parseAddr(hostPort); ok {
		return a
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return netip.Addr{}
	}
	if a, ok := parseAddr(host); ok {
		return a
	}
	return netip.Addr{}
}

func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Count(s, ":") == 1 {
		// "1.2.3.4:5678" — strip the port, but leave bare IPv6 alone.
		if a, err := netip.ParseAddrPort(s); err == nil {
			return a.Addr().Unmap(), true
		}
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// hostOf is the site the visitor asked for, so records from several vhosts can
// be told apart. X-Forwarded-Host (what Traefik sends) is read only from a
// trusted peer; a direct visitor can write that header themselves.
func hostOf(r *http.Request, trustedPeer bool) string {
	if h := strings.TrimSpace(r.Header.Get("X-Original-Host")); h != "" {
		return h
	}
	if trustedPeer {
		if h := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); h != "" {
			return h
		}
	}
	return r.Host
}

// pathOf recovers the page the visitor asked for, without the query string.
//
// Three sources, in order: nginx's X-Original-URI, Traefik's X-Forwarded-Uri
// (trusted peers only), and the request URL itself. In any-path mode a leading
// "/check" that Envoy's path_prefix (or a proxy pointed at /check) added is
// stripped back off, so path rules see the page and not the gate's own route.
func pathOf(r *http.Request, trustedPeer, anyPath bool) string {
	uri := requestURIOf(r, trustedPeer, anyPath)
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/"
	}
	return uri
}

// rawQueryOf returns the query string from the exact same URI source pathOf
// uses, so path rules and query rules never disagree on which URL they saw.
func rawQueryOf(r *http.Request, trustedPeer, anyPath bool) string {
	uri := requestURIOf(r, trustedPeer, anyPath)
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[i+1:]
	}
	return ""
}

func requestURIOf(r *http.Request, trustedPeer, anyPath bool) string {
	uri := r.Header.Get("X-Original-URI")
	if uri == "" && trustedPeer {
		uri = r.Header.Get("X-Forwarded-Uri")
	}
	if uri == "" {
		uri = r.URL.RequestURI()
		if anyPath {
			if rest, ok := strings.CutPrefix(r.URL.Path, "/check"); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
				if rest == "" {
					rest = "/"
				}
				if r.URL.RawQuery != "" {
					rest += "?" + r.URL.RawQuery
				}
				uri = rest
			}
		}
	}
	return uri
}

// methodOf finds the visitor's original HTTP method. nginx auth_request
// subrequests use GET by default, so nginx passes X-Original-Method (which
// `proxy_set_header` overwrites even if the client sent a spoofed one).
func methodOf(r *http.Request, trustedPeer bool) string {
	if m := strings.TrimSpace(r.Header.Get("X-Original-Method")); m != "" {
		return strings.ToUpper(m)
	}
	if trustedPeer {
		if m := strings.TrimSpace(r.Header.Get("X-Forwarded-Method")); m != "" {
			return strings.ToUpper(m)
		}
	}
	return strings.ToUpper(r.Method)
}

func headerOr(r *http.Request, key, fallback string) string {
	if v := strings.TrimSpace(r.Header.Get(key)); v != "" {
		return v
	}
	return fallback
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ClientIP resolves the visitor's address using the same trusted-proxy rule
// /check uses, so cookie binding on challenge pages matches decision requests.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	client, _ := clientIP(r, trusted)
	return client
}

// ServeHoneypotTrap serves a fixed, tiny, non-recursive decoy page for a honeypot
// path. It runs the normal Evaluate pipeline first (so the visit is recorded in
// the reputation table, metrics and decision log) and never calls the upstream.
// The response contains no links, no scripts and no external resources.
func ServeHoneypotTrap(c Config, w http.ResponseWriter, r *http.Request) {
	_ = Evaluate(c, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Document index</title></head><body><h1>Document index</h1><p>This directory listing is temporarily unavailable.</p></body></html>`)
}
