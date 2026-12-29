// Package server wraps the policy into the HTTP endpoint nginx calls.
//
// nginx needs one auth_request subrequest:
//
//	200 → let it through
//	401 → ask for human verification
//	403 → refuse
//
// Responses carry X-Blink-Verdict / X-Blink-Rule so decisions can be traced in
// access.log.
package server

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

// Config holds the server's dependencies.
type Config struct {
	Policy *policy.Policy
	Log    *checklog.Logger
	// Verbose also prints each decision to stderr, for local debugging.
	Verbose bool
}

// Handler returns a handler serving /check and /healthz.
func Handler(c Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		handleCheck(c, w, r)
	})
	return mux
}

func handleCheck(c Config, w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	req := policy.Request{
		IP:   clientIP(r),
		UA:   headerOr(r, "X-Original-UA", r.UserAgent()),
		Path: pathOf(r),
	}

	v := c.Policy.Decide(req)

	// Work out the status the verdict implies, then let the mode decide whether
	// to actually return it.
	status := statusOf(v.Action)
	effective := v.Action
	if c.Policy.Mode == policy.ModeShadow {
		// shadow: always a 200, but tell nginx honestly what we would have done.
		status = http.StatusOK
	}

	w.Header().Set("X-Blink-Mode", string(c.Policy.Mode))
	w.Header().Set("X-Blink-Verdict", string(v.Action))
	w.Header().Set("X-Blink-Rule", v.Rule)
	w.WriteHeader(status)

	if c.Log != nil {
		entry := checklog.Entry{
			Mode:      string(c.Policy.Mode),
			IP:        req.IP.String(),
			UA:        req.UA,
			Path:      req.Path,
			Verdict:   string(v.Action),
			Rule:      v.Rule,
			Note:      v.Note,
			LatencyUS: time.Since(start).Microseconds(),
		}
		if err := c.Log.Log(entry); err != nil {
			log.Printf("writing decision log: %v", err)
		}
	}

	if c.Verbose {
		log.Printf("%s %-9s mode=%s rule=%s ua=%q path=%q ip=%s",
			req.IP, effective, c.Policy.Mode, v.Rule, cut(req.UA, 60), req.Path, req.IP)
	}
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

// clientIP tries X-Real-IP, then the first entry of X-Forwarded-For, then the
// connection address.
func clientIP(r *http.Request) netip.Addr {
	if s := strings.TrimSpace(r.Header.Get("X-Real-IP")); s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Unmap()
		}
	}
	if s := r.Header.Get("X-Forwarded-For"); s != "" {
		first := strings.TrimSpace(strings.Split(s, ",")[0])
		if a, err := netip.ParseAddr(first); err == nil {
			return a.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

// pathOf prefers the original URI nginx passed in, without the query string.
func pathOf(r *http.Request) string {
	p := r.Header.Get("X-Original-URI")
	if p == "" {
		p = r.URL.RequestURI()
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		p = "/"
	}
	return p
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
