package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

const yamlEnforce = `version: 1
default: challenge
mode: enforce
rules:
  - name: ai-training-crawlers
    match:
      ua: ["GPTBot", "CCBot"]
    action: deny
    note: training crawlers
  - name: search-engines
    match:
      ua: ["Googlebot"]
    action: allow
`

const yamlShadow = `version: 1
default: challenge
mode: shadow
rules:
  - name: ai-training-crawlers
    match:
      ua: ["GPTBot"]
    action: deny
`

const yamlRatioZero = `version: 1
default: challenge
mode: enforce
enforce_ratio: 0
rules:
  - name: ai-training-crawlers
    match:
      ua: ["GPTBot"]
    action: deny
`

// yamlSpoof lets an allowlisted address in, so a forged X-Real-IP has something
// worth stealing.
const yamlSpoof = `version: 1
default: challenge
mode: enforce
rules:
  - name: owner
    match:
      ip: ["203.0.113.10"]
    action: allow
  - name: ai-training-crawlers
    match:
      ua: ["GPTBot"]
    action: deny
`

type fixture struct {
	h     http.Handler
	p     *policy.Policy
	store *policy.Store
	lg    *checklog.Logger
	reg   *metrics.Registry
	path  string
}

func loopback() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
}

func newFixture(t *testing.T, yaml string, trusted []netip.Prefix) *fixture {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	lg, err := checklog.Open(path)
	if err != nil {
		t.Fatalf("Open log: %v", err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	store := policy.NewStore(p)
	reg := metrics.New()
	reg.SetPolicy(len(p.Rules), string(p.Mode))
	return &fixture{
		h:     Handler(Config{Policy: store, Log: lg, TrustedProxies: trusted, Metrics: reg}),
		p:     p,
		store: store,
		lg:    lg,
		reg:   reg,
		path:  path,
	}
}

// do mimics nginx's auth_request subrequest: hit /check, pass the real address,
// path and UA as headers. nginx calls the gate from the same host, so the peer
// is loopback.
func (f *fixture) do(ua, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Real-IP", "20.1.2.3")
	r.Header.Set("X-Original-URI", path)
	r.Header.Set("X-Original-Host", "tianjinhan.com")
	if ua != "" {
		r.Header.Set("X-Original-UA", ua)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func (f *fixture) entries(t *testing.T) []checklog.Entry {
	t.Helper()
	if err := f.lg.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatalf("reading log: %v", err)
	}
	var out []checklog.Entry
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var e checklog.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("log line is not valid JSON: %v (%q)", err, line)
		}
		out = append(out, e)
	}
	return out
}

func TestEnforceMode(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())

	cases := []struct {
		ua     string
		status int
		rule   string
	}{
		{"GPTBot/1.1", http.StatusForbidden, "ai-training-crawlers"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", http.StatusOK, "search-engines"},
		{"Mozilla/5.0", http.StatusUnauthorized, "default"},
	}
	for _, c := range cases {
		w := f.do(c.ua, "/")
		if w.Code != c.status {
			t.Fatalf("ua=%q got %d, want %d", c.ua, w.Code, c.status)
		}
		if got := w.Header().Get("X-Blink-Rule"); got != c.rule {
			t.Fatalf("ua=%q rule is %q, want %q", c.ua, got, c.rule)
		}
		if got := w.Header().Get("X-Blink-Mode"); got != "enforce" {
			t.Fatalf("mode header is %q", got)
		}
	}
}

func TestShadowModeAlwaysPassesButReportsVerdict(t *testing.T) {
	f := newFixture(t, yamlShadow, loopback())
	w := f.do("GPTBot/1.1", "/")
	if w.Code != http.StatusOK {
		t.Fatalf("shadow mode should pass with 200, got %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Verdict"); got != "deny" {
		t.Fatalf("shadow mode should still report deny, got %q", got)
	}
}

func TestHealthz(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("healthz failed: %d %q", w.Code, w.Body.String())
	}
}

func TestDecisionLogIsJSONL(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	f.do("GPTBot/1.1", "/novel/1")

	entries := f.entries(t)
	if len(entries) != 1 {
		t.Fatalf("want 1 log line, got %d", len(entries))
	}
	e := entries[0]
	if e.Verdict != "deny" || e.Rule != "ai-training-crawlers" || e.IP != "20.1.2.3" {
		t.Fatalf("unexpected log entry: %+v", e)
	}
	if e.Path != "/novel/1" || e.PathLen != len("/novel/1") {
		t.Fatalf("unexpected path: %q / %d", e.Path, e.PathLen)
	}
	if e.Mode != "enforce" {
		t.Fatalf("unexpected mode: %q", e.Mode)
	}
	if e.Host != "tianjinhan.com" {
		t.Fatalf("unexpected host: %q", e.Host)
	}
	if e.Peer != "127.0.0.1" {
		t.Fatalf("unexpected peer: %q", e.Peer)
	}
	if e.Policy != f.p.ShortHash() || e.Policy == "" {
		t.Fatalf("log should carry the policy hash %q, got %q", f.p.ShortHash(), e.Policy)
	}
}

func TestPolicyHeaderNamesThePolicy(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	w := f.do("Mozilla/5.0", "/")
	if got := w.Header().Get("X-Blink-Policy"); got != f.p.ShortHash() {
		t.Fatalf("X-Blink-Policy is %q, want %q", got, f.p.ShortHash())
	}
}

func TestQueryStringIsStrippedFromPath(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	f.do("Mozilla/5.0", "/novel/1?utm=abc")

	entries := f.entries(t)
	if entries[0].Path != "/novel/1" {
		t.Fatalf("query string should be stripped, got %q", entries[0].Path)
	}
}

// A peer outside the trusted list must not be able to borrow an allowlisted
// address, or the owner rule is a backdoor for anyone who can reach the port.
func TestForgedForwardedHeadersFromUntrustedPeer(t *testing.T) {
	f := newFixture(t, yamlSpoof, loopback())

	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	r.Header.Set("X-Real-IP", "203.0.113.10")
	r.Header.Set("X-Forwarded-For", "203.0.113.10")
	r.Header.Set("X-Original-UA", "GPTBot/1.1")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("forged X-Real-IP was believed: got %d, want 403", w.Code)
	}
	if got := w.Header().Get("X-Blink-Rule"); got != "ai-training-crawlers" {
		t.Fatalf("rule is %q, want ai-training-crawlers", got)
	}
	e := f.entries(t)[0]
	if e.IP != "198.51.100.7" || e.Peer != "198.51.100.7" {
		t.Fatalf("log should record the real peer as the client, got ip=%q peer=%q", e.IP, e.Peer)
	}
}

// With no X-Real-IP, X-Forwarded-For is walked from the right: the left-most
// value is whatever the visitor typed into the header.
func TestForwardedChainWalksFromTheRight(t *testing.T) {
	f := newFixture(t, yamlSpoof, loopback())

	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.10, 198.51.100.7")
	r.Header.Set("X-Original-UA", "Mozilla/5.0")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)

	if got := w.Header().Get("X-Blink-Rule"); got == "owner" {
		t.Fatalf("left-most X-Forwarded-For entry was believed and matched owner")
	}
	e := f.entries(t)[0]
	if e.IP != "198.51.100.7" {
		t.Fatalf("client should be the right-most untrusted hop, got %q", e.IP)
	}
}

func TestXRealIPWinsOverForwardedFor(t *testing.T) {
	f := newFixture(t, yamlSpoof, loopback())

	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Real-IP", "203.0.113.10")
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Original-UA", "Mozilla/5.0")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("X-Real-IP from a trusted peer should be used, got %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Rule"); got != "owner" {
		t.Fatalf("rule is %q, want owner", got)
	}
}

func TestTrustNoneIgnoresHeadersEvenFromLoopback(t *testing.T) {
	f := newFixture(t, yamlSpoof, nil)

	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Real-IP", "203.0.113.10")
	r.Header.Set("X-Original-UA", "Mozilla/5.0")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)

	if got := w.Header().Get("X-Blink-Rule"); got == "owner" {
		t.Fatalf("-trusted-proxies none should ignore X-Real-IP, but owner matched")
	}
}

// A long User-Agent must not be copied into the log byte for byte: the request
// stays fully judged, only the record is shortened.
func TestLongUserAgentIsTruncatedInLogOnly(t *testing.T) {
	f := newFixture(t, yamlSpoof, loopback())

	long := strings.Repeat("Mozilla/5.0 ", 400) + "GPTBot" // 4803 bytes, the rule still matches on the tail
	w := f.do(long, "/")
	if w.Code != http.StatusForbidden {
		t.Fatalf("deny should still apply to a long UA, got %d", w.Code)
	}

	e := f.entries(t)[0]
	if e.UALen != len(long) {
		t.Fatalf("ua_len is %d, want %d", e.UALen, len(long))
	}
	if len(e.UA) != checklog.MaxUA {
		t.Fatalf("ua should be cut to %d bytes, got %d", checklog.MaxUA, len(e.UA))
	}
}

func TestEnforceRatioZeroIsADryRun(t *testing.T) {
	f := newFixture(t, yamlRatioZero, loopback())
	w := f.do("GPTBot/1.1", "/")
	if w.Code != http.StatusOK {
		t.Fatalf("ratio 0 should not enforce, got %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Verdict"); got != "deny" {
		t.Fatalf("the verdict is still computed, want deny, got %q", got)
	}
	if got := w.Header().Get("X-Blink-Enforced"); got != "false" {
		t.Fatalf("X-Blink-Enforced is %q, want false", got)
	}
	e := f.entries(t)[0]
	if e.Verdict != "deny" || e.Enforced {
		t.Fatalf("log should keep verdict deny with enforced false, got %+v", e)
	}
}

func TestEnforceIsReportedInHeaderAndLog(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	w := f.do("GPTBot/1.1", "/")
	if got := w.Header().Get("X-Blink-Enforced"); got != "true" {
		t.Fatalf("X-Blink-Enforced is %q, want true", got)
	}
	if e := f.entries(t)[0]; !e.Enforced {
		t.Fatalf("log should record enforced true, got %+v", e)
	}
}

func TestReloadSwapsThePolicyInFlight(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	if w := f.do("Mozilla/5.0", "/novel/1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("before reload: got %d, want 401", w.Code)
	}

	next, err := policy.Parse([]byte(yamlShadow))
	if err != nil {
		t.Fatal(err)
	}
	f.store.Set(next)

	w := f.do("Mozilla/5.0", "/novel/1")
	if w.Code != http.StatusOK {
		t.Fatalf("after reload: shadow should pass with 200, got %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Mode"); got != "shadow" {
		t.Fatalf("after reload mode header is %q", got)
	}
	if got := w.Header().Get("X-Blink-Policy"); got != next.ShortHash() {
		t.Fatalf("after reload policy header is %q, want %q", got, next.ShortHash())
	}
}

func TestMetricsEndpoint(t *testing.T) {
	f := newFixture(t, yamlEnforce, loopback())
	f.do("GPTBot/1.1", "/")
	f.do("Mozilla/5.0", "/")

	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		`blink_decisions_total{enforced="true",rule="ai-training-crawlers",verdict="deny"} 1`,
		`blink_decision_duration_seconds_count 2`,
		`blink_policy_rules 2`,
		`blink_policy_mode{mode="enforce"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output is missing %q:\n%s", want, body)
		}
	}
}

// The point of `verified` is that the claim and the network are checked
// separately: a Googlebot User-Agent from Google's own ranges is let in, the
// same User-Agent from anywhere else is refused.
func TestVerifiedThroughTheHandler(t *testing.T) {
	set, err := verify.Parse([]byte(`{
  "generated": "2026-12-29",
  "providers": {"googlebot": {"source": "x", "fetched": "2026-12-29", "prefixes": ["66.249.64.0/19"]}}
}`))
	if err != nil {
		t.Fatal(err)
	}

	p, err := policy.ParseWith([]byte(`version: 1
default: challenge
mode: enforce
rules:
  - name: googlebot-real
    match:
      ua: ["Googlebot"]
      verified: ["googlebot"]
    action: allow
  - name: googlebot-fake
    match:
      ua: ["Googlebot"]
    action: deny
`), set)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	lg, err := checklog.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(Config{Policy: policy.NewStore(p), Log: lg, TrustedProxies: loopback()})

	get := func(clientIP string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/check", nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Real-IP", clientIP)
		req.Header.Set("X-Original-UA", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
		req.Header.Set("X-Original-URI", "/novel/1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	real := get("66.249.66.1")
	if real.Code != http.StatusOK || real.Header().Get("X-Blink-Rule") != "googlebot-real" {
		t.Fatalf("a real Googlebot got %d from %q", real.Code, real.Header().Get("X-Blink-Rule"))
	}
	fake := get("20.171.1.2")
	if fake.Code != http.StatusForbidden || fake.Header().Get("X-Blink-Rule") != "googlebot-fake" {
		t.Fatalf("a claimed Googlebot got %d from %q", fake.Code, fake.Header().Get("X-Blink-Rule"))
	}

	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; lines != 2 {
		t.Fatalf("want 2 log lines, got %d", lines)
	}
}
