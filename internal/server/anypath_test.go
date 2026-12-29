package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

// yamlAnyPath proves the gate sees the page path, not its own route: the rule
// only fires for /novel/, and a second rule names the UA.
const yamlAnyPath = `version: 1
default: allow
mode: enforce
rules:
  - name: long-form
    match:
      path: ["^/novel/"]
    action: deny
    note: long-form content
  - name: gptbot
    match:
      ua: ["GPTBot"]
    action: challenge
`

func anyPathFixture(t *testing.T, anyPath bool, trusted []netip.Prefix) *fixture {
	t.Helper()
	p, err := policy.Parse([]byte(yamlAnyPath))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	dir := t.TempDir()
	path := dir + "/decisions.jsonl"
	lg, err := checklog.Open(path)
	if err != nil {
		t.Fatalf("Open log: %v", err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	reg := metrics.New()
	return &fixture{
		h:    Handler(Config{Policy: policy.NewStore(p), Log: lg, TrustedProxies: trusted, Metrics: reg, AnyPath: anyPath}),
		p:    p,
		lg:   lg,
		reg:  reg,
		path: path,
	}
}

func send(h http.Handler, target, remote string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = remote
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Traefik calls the address it was configured with (/check) and carries the
// page in X-Forwarded-Uri, X-Forwarded-Host, X-Forwarded-For and the original
// User-Agent.
func TestTraefikForwardAuthShape(t *testing.T) {
	f := anyPathFixture(t, true, loopback())
	w := send(f.h, "/check", "127.0.0.1:5000", map[string]string{
		"X-Forwarded-Uri":  "/novel/1?page=2",
		"X-Forwarded-Host": "tianjinhan.com",
		"X-Forwarded-For":  "20.1.2.3",
		"User-Agent":       "Mozilla/5.0 (compatible; Googlebot/2.1)",
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("Traefik /novel/1 got %d, want 403 (rule long-form)", w.Code)
	}
	if got := w.Header().Get("X-Blink-Rule"); got != "long-form" {
		t.Fatalf("Traefik rule is %q, want long-form", got)
	}

	e := f.entries(t)[0]
	if e.Path != "/novel/1" {
		t.Errorf("logged path is %q, want /novel/1 (query stripped, prefix absent)", e.Path)
	}
	if e.Host != "tianjinhan.com" {
		t.Errorf("logged host is %q", e.Host)
	}
	if e.IP != "20.1.2.3" {
		t.Errorf("logged ip is %q, want the X-Forwarded-For client", e.IP)
	}
	if !contains(e.UA, "Googlebot") {
		t.Errorf("logged UA is %q, want the client User-Agent", e.UA)
	}
}

// Envoy with path_prefix /check: the request path is /check<original>. Default
// ext_authz forwards only Host, Method, Path, Content-Length, Authorization and
// whatever allowed_headers adds; there is no X-Forwarded-* at all.
func TestEnvoyPathPrefixShape(t *testing.T) {
	f := anyPathFixture(t, true, loopback())
	w := send(f.h, "/check/novel/2?a=b", "127.0.0.1:5000", map[string]string{
		"User-Agent": "GPTBot/1.1",
	})
	if w.Code != http.StatusForbidden {
		// /novel/ matches long-form, which sits above gptbot.
		t.Fatalf("Envoy path_prefix request got %d, want 403", w.Code)
	}
	if got := w.Header().Get("X-Blink-Rule"); got != "long-form" {
		t.Fatalf("Envoy rule is %q, want long-form (prefix must be stripped)", got)
	}
	e := f.entries(t)[0]
	if e.Path != "/novel/2" {
		t.Errorf("logged path is %q, want /novel/2", e.Path)
	}

	// A non-/novel page still reaches the UA rule, so the prefix is gone in
	// the general case too, not just for the deny.
	w = send(f.h, "/check/about", "127.0.0.1:5000", map[string]string{"User-Agent": "GPTBot/1.1"})
	if got := w.Header().Get("X-Blink-Rule"); got != "gptbot" {
		t.Fatalf("Envoy /check/about rule is %q, want gptbot", got)
	}
}

// Envoy with no path_prefix/path_override sends the original path unchanged,
// which only works in any-path mode.
func TestEnvoyPlainPathShape(t *testing.T) {
	f := anyPathFixture(t, true, loopback())
	w := send(f.h, "/novel/3", "127.0.0.1:5000", map[string]string{"User-Agent": "GPTBot/1.1"})
	if got := w.Header().Get("X-Blink-Rule"); got != "long-form" {
		t.Fatalf("plain /novel/3 rule is %q, want long-form", got)
	}
}

// Without any-path, nothing but the exact /check is answered: a 404 is not a
// verdict, it is nginx handing a 404 to the visitor.
func TestDefaultModeRejectsForeignPaths(t *testing.T) {
	f := anyPathFixture(t, false, loopback())
	for _, target := range []string{"/novel/1", "/check/novel/1", "/", "/anything"} {
		w := send(f.h, target, "127.0.0.1:5000", nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s without any-path got %d, want 404", target, w.Code)
		}
	}
	if w := send(f.h, "/check", "127.0.0.1:5000", nil); w.Code != http.StatusOK {
		t.Errorf("exact /check got %d, want 200", w.Code)
	}
}

// A visitor can send X-Forwarded-* to nginx and have them copied to the gate.
// Only a trusted peer's values may be believed; otherwise the request path
// would be whatever the visitor typed.
func TestForwardedHeadersOnlyFromTrustedPeers(t *testing.T) {
	f := anyPathFixture(t, true, nil) // trusts no peer
	w := send(f.h, "/about", "203.0.113.7:5000", map[string]string{
		"X-Forwarded-Uri":  "/novel/1",
		"X-Forwarded-Host": "evil.example",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("untrusted X-Forwarded-Uri changed the verdict: %d %q", w.Code, w.Header().Get("X-Blink-Rule"))
	}
	e := f.entries(t)[0]
	if e.Path != "/about" {
		t.Errorf("untrusted X-Forwarded-Uri was believed: path %q", e.Path)
	}
	if e.Host == "evil.example" {
		t.Errorf("untrusted X-Forwarded-Host was believed: host %q", e.Host)
	}
	if e.IP != "203.0.113.7" {
		t.Errorf("judged by %q, want the connecting address", e.IP)
	}
}

// nginx's X-Original-URI is the most specific statement of the page, so it wins
// over both X-Forwarded-Uri and the request path.
func TestOriginalURITakesPrecedence(t *testing.T) {
	f := anyPathFixture(t, true, loopback())
	w := send(f.h, "/check", "127.0.0.1:5000", map[string]string{
		"X-Original-URI":  "/novel/9",
		"X-Forwarded-Uri": "/about",
	})
	if got := w.Header().Get("X-Blink-Rule"); got != "long-form" {
		t.Fatalf("rule is %q, want long-form from X-Original-URI", got)
	}
}

// Reserved paths stay reserved in any-path mode: a scrape of /metrics must not
// be answered with a verdict, and /healthz must stay a liveness check.
func TestReservedPathsStayReserved(t *testing.T) {
	f := anyPathFixture(t, true, loopback())
	if w := send(f.h, "/healthz", "127.0.0.1:5000", nil); w.Code != http.StatusOK || w.Header().Get("X-Blink-Verdict") != "" {
		t.Errorf("/healthz became a verdict: %d %q", w.Code, w.Header().Get("X-Blink-Verdict"))
	}
	if w := send(f.h, "/metrics", "127.0.0.1:5000", nil); w.Code != http.StatusOK || w.Header().Get("X-Blink-Verdict") != "" {
		t.Errorf("/metrics became a verdict: %d %q", w.Code, w.Header().Get("X-Blink-Verdict"))
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
