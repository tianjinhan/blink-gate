// Package proxy implements the built-in reverse-proxy mode (-proxy-upstream):
// one blink-gate process evaluates policy on the real visitor request, serves
// the challenge page directly on 401 without nginx auth_request, and forwards
// allowed traffic (including WebSockets) to one fixed upstream URL.
package proxy

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/server"
)

// Config configures the proxy handler. Gate.Policy and Gate.Challenge must be
// set; Gate.Metrics and Gate.Log receive the exact same observations as /check.
type Config struct {
	Gate             server.Config
	Upstream         string
	DenyStatus       int // 0 -> 403; must be 200 or 403
	PreserveReferrer bool
}

// Handler serves proxy mode.
type Handler struct {
	cfg        Config
	target     *url.URL
	denyStatus int
	gate       http.Handler
	rp         *httputil.ReverseProxy
	transport  *http.Transport
}

// ParseUpstream validates a fixed upstream URL. Only http/https without
// embedded credentials, query or fragment, and with no path prefix (or "/"),
// are accepted. The upstream is fixed at startup — never derived from the
// visitor's Host or a query parameter — which rules out open-proxy and SSRF use.
func ParseUpstream(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("proxy: -proxy-upstream URL is empty")
	}
	if len(s) > 512 || strings.ContainsAny(s, "\r\n\t ") {
		return nil, fmt.Errorf("proxy: -proxy-upstream URL is invalid")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("proxy: parsing -proxy-upstream: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("proxy: -proxy-upstream scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("proxy: -proxy-upstream must name an upstream host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("proxy: -proxy-upstream must not embed username/password credentials")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("proxy: -proxy-upstream must not carry a path prefix (got %q); point it at the server root", u.Path)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("proxy: -proxy-upstream must not include a query string or fragment")
	}
	return u, nil
}

// UpstreamLabel returns scheme://host for safe logging.
func UpstreamLabel(raw string) string {
	u, err := ParseUpstream(raw)
	if err != nil {
		return "(invalid)"
	}
	return u.Scheme + "://" + u.Host
}

// New builds a proxy handler.
func New(cfg Config) (*Handler, error) {
	target, err := ParseUpstream(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	if cfg.Gate.Policy == nil || cfg.Gate.Challenge == nil {
		return nil, fmt.Errorf("proxy: policy store and challenge handler are required")
	}
	denyStatus := cfg.DenyStatus
	if denyStatus == 0 {
		denyStatus = http.StatusForbidden
	}
	if denyStatus != http.StatusOK && denyStatus != http.StatusForbidden {
		return nil, fmt.Errorf("proxy: -deny-status must be 200 or 403, got %d", denyStatus)
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 64
	tr.IdleConnTimeout = 90 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second

	h := &Handler{
		cfg:        cfg,
		target:     target,
		denyStatus: denyStatus,
		gate:       server.Handler(cfg.Gate),
		transport:  tr,
	}

	rp := &httputil.ReverseProxy{
		Transport: tr,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			if target.Path != "" && target.Path != "/" {
				// ParseUpstream rejects non-root paths; keep the invariant explicit.
				req.URL.Path = singleJoiningSlash(target.Path, req.URL.Path)
			}
			req.URL.RawPath = ""
			if _, ok := req.Header["User-Agent"]; !ok {
				req.Header.Set("User-Agent", "")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("blink-gate proxy: upstream %s unreachable: %v", h.UpstreamAddr(), err)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Bad Gateway\n", http.StatusBadGateway)
		},
	}
	h.rp = rp
	return h, nil
}

// CloseIdleConnections releases idle upstream keep-alives (used on shutdown/tests).
func (h *Handler) CloseIdleConnections() {
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// UpstreamAddr returns the scheme://host upstream label.
func (h *Handler) UpstreamAddr() string {
	return h.target.Scheme + "://" + h.target.Host
}

// DenyStatus reports the effective deny status code.
func (h *Handler) DenyStatus() int { return h.denyStatus }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Reserved gate endpoints never go upstream. /challenge is also reachable
	// directly for browser retries, refreshes and form POSTs.
	switch {
	case r.URL.Path == "/challenge" || strings.HasPrefix(r.URL.Path, "/challenge/"):
		h.gate.ServeHTTP(w, r)
		return
	case r.URL.Path == "/healthz" || r.URL.Path == "/metrics" || r.URL.Path == "/check":
		h.gate.ServeHTTP(w, r)
		return
	}
	if h.cfg.Gate.Honeypot != nil {
		if h.cfg.Gate.Honeypot.IsTrapPath(r.URL.Path) || (h.cfg.Gate.Honeypot.Robots() && r.URL.Path == "/robots.txt") {
			h.gate.ServeHTTP(w, r)
			return
		}
	}

	// Strip nginx auth_request headers that visitors on a direct connection
	// could otherwise forge to masquerade as /robots.txt or GET.
	evalReq := r.Clone(r.Context())
	stripSpoofedHeaders(evalReq.Header)
	res := server.Evaluate(h.cfg.Gate, evalReq)
	if res.NoPolicy {
		http.Error(w, "no policy loaded", http.StatusInternalServerError)
		return
	}

	switch res.Status {
	case http.StatusOK:
		// Allowed (or shadow/unenforced): forward to the fixed upstream.
		out := r.Clone(r.Context())
		stripSpoofedHeaders(out.Header)
		out.Header.Del("X-Real-IP")
		// Prevent client-supplied X-Forwarded-Proto spoofing before ReverseProxy
		// sets the trusted value.
		out.Header.Del("X-Forwarded-Proto")
		out.Header.Del("X-Forwarded-Host")
		out.Header.Set("X-Real-IP", res.Client.String())
		out.Header.Set("X-Forwarded-Proto", h.externalProto(r))
		out.Header.Set("X-Forwarded-Host", r.Host)
		// Only top-level document navigations consume the stored referrer:
		// browsers fetch /favicon.ico right after passing, which must not eat
		// the attribution meant for the article page itself.
		if h.cfg.PreserveReferrer && h.cfg.Gate.Challenge != nil && r.Header.Get("Referer") == "" && isDocumentNav(r) {
			if ref, ok := h.cfg.Gate.Challenge.OriginalReferrer(r, res.Client, time.Now()); ok {
				out.Header.Set("Referer", ref)
				h.cfg.Gate.Challenge.ClearReferrer(w, r)
			}
		}
		// Do not let an untrusted visitor seed a fake X-Forwarded-For chain:
		// ReverseProxy appends the direct peer IP, so keep only trusted chains.
		if !isTrustedPeer(remoteAddr(r.RemoteAddr), h.cfg.Gate.TrustedProxies) {
			out.Header.Del("X-Forwarded-For")
		}
		// ReverseProxy appends the peer IP to X-Forwarded-For itself and strips
		// hop-by-hop headers (Connection, Upgrade handled via its upgrade path).
		h.rp.ServeHTTP(w, out)
		return
	case http.StatusUnauthorized:
		// Render the challenge inline at the visitor's original URL (the same
		// effect as nginx `error_page 401 = /challenge?next=...`), with a signed
		// difficulty hint when the matched rule or tier supplied one.
		next := localNext(r)
		vals := url.Values{"next": {next}}
		if hint := server.ChallengeHintFor(h.cfg.Gate, res); hint != "" {
			vals.Set("hint", hint)
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/challenge"
		r2.URL.RawPath = ""
		r2.URL.RawQuery = vals.Encode()
		stripSpoofedHeaders(r2.Header)
		h.gate.ServeHTTP(w, r2)
		return
	default:
		// Deny: -deny-status 403 (default) or 200. Never touches /check.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Del("Content-Length")
		w.WriteHeader(h.denyStatus)
		if r.Method != http.MethodHead {
			if h.denyStatus == http.StatusOK {
				_, _ = io.WriteString(w, "Request denied by site policy.\n")
			} else {
				_, _ = io.WriteString(w, "Forbidden\n")
			}
		}
	}
}

func (h *Handler) externalProto(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	// Believe X-Forwarded-Proto only when the direct peer is trusted.
	peer := remoteAddr(r.RemoteAddr)
	if peer.IsValid() && isTrustedPeer(peer, h.cfg.Gate.TrustedProxies) {
		if p := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); p == "https" || p == "http" {
			return p
		}
	}
	return "http"
}

func isDocumentNav(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document":
		return true
	case "":
		return r.Method == http.MethodGet && r.URL.Path != "/favicon.ico"
	default:
		return false
	}
}

func stripSpoofedHeaders(h http.Header) {
	for _, k := range []string{
		"X-Original-UA", "X-Original-URI", "X-Original-Host", "X-Original-Method",
		"X-Forwarded-Uri", "X-Forwarded-Method",
	} {
		h.Del(k)
	}
}

func localNext(r *http.Request) string {
	p := r.URL.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		p = "/"
	}
	if r.URL.RawQuery != "" {
		p += "?" + r.URL.RawQuery
	}
	if strings.HasPrefix(p, "/challenge") {
		return "/"
	}
	return p
}

func remoteAddr(s string) netip.Addr {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func isTrustedPeer(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
