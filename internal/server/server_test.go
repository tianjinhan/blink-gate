package server

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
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

func newHandler(t *testing.T, yaml string, logPath string) http.Handler {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	lg, err := checklog.Open(logPath)
	if err != nil {
		t.Fatalf("Open log: %v", err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	return Handler(Config{Policy: p, Log: lg})
}

// do mimics nginx's auth_request subrequest: hit /check, pass the real path in X-Original-URI.
func do(h http.Handler, ua string, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.Header.Set("X-Real-IP", "20.1.2.3")
	r.Header.Set("X-Original-URI", path)
	if ua != "" {
		r.Header.Set("X-Original-UA", ua)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestEnforceMode(t *testing.T) {
	h := newHandler(t, yamlEnforce, "-")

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
		w := do(h, c.ua, "/")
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
	h := newHandler(t, yamlShadow, "-")
	w := do(h, "GPTBot/1.1", "/")
	if w.Code != http.StatusOK {
		t.Fatalf("shadow mode should pass with 200, got %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Verdict"); got != "deny" {
		t.Fatalf("shadow mode should still report deny, got %q", got)
	}
}

func TestHealthz(t *testing.T) {
	h := newHandler(t, yamlEnforce, "-")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("healthz failed: %d %q", w.Code, w.Body.String())
	}
}

func TestDecisionLogIsJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	h := newHandler(t, yamlEnforce, path)
	do(h, "GPTBot/1.1", "/novel/1")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 log line, got %d", len(lines))
	}
	var e checklog.Entry
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("log line is not valid JSON: %v", err)
	}
	if e.Verdict != "deny" || e.Rule != "ai-training-crawlers" || e.IP != "20.1.2.3" {
		t.Fatalf("unexpected log entry: %+v", e)
	}
	if e.Path != "/novel/1" {
		t.Fatalf("unexpected path: %q", e.Path)
	}
	if e.Mode != "enforce" {
		t.Fatalf("unexpected mode: %q", e.Mode)
	}
}

func TestQueryStringIsStrippedFromPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	h := newHandler(t, yamlEnforce, path)
	do(h, "Mozilla/5.0", "/novel/1?utm=abc")

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	var e checklog.Entry
	if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Path != "/novel/1" {
		t.Fatalf("query string should be stripped, got %q", e.Path)
	}
}
