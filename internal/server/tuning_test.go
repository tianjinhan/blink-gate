package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestCheckHeadersAndLogForSimulationAndBehavior(t *testing.T) {
	p, err := policy.Parse([]byte(`version: 1
default: allow
mode: enforce
behavior:
  penalties: {deny: 15, challenge: 0, honeypot: 0, rate_limit: 0, challenge_fail: 0}
  thresholds: {deny: 25}
rules:
  - name: shadow-rule
    action: challenge
    simulation: true
    match: {path: ["^/sim"]}
  - name: deny-bad
    action: deny
    match: {path: ["^/bad"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	logPath := t.TempDir() + "/decisions.jsonl"
	lg, err := checklog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Policy: policy.NewStore(p), Log: lg, TrustedProxies: nil, AnyPath: true}
	h := Handler(cfg)

	// Request to /sim matches shadow-rule in simulation and default allow verdict.
	req := httptest.NewRequest("GET", "/sim", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("shadow simulation should not block request: status %d", w.Code)
	}
	if got := w.Header().Get("X-Blink-Simulated"); got != "shadow-rule" {
		t.Fatalf("X-Blink-Simulated want shadow-rule, got %q", got)
	}
	if w.Header().Get("X-Blink-Behavior-Score") == "" {
		t.Fatal("expected X-Blink-Behavior-Score header when behavior enabled")
	}

	// Two /bad requests: deny 15 each -> second request crosses behavior deny 25 -> rule behavior-deny? First already action deny;
	// after decayed score >= 25 action is already deny from rule deny-bad (never downgraded).
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest("GET", "/bad", nil)
		r.RemoteAddr = "203.0.113.9:2222"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("/bad expected 403 deny, got %d", rr.Code)
		}
	}

	// /v1/status is not an admin route on the public listener; it is handled as a normal policy request (default allow).
	r := httptest.NewRequest("GET", "/v1/status", nil)
	r.RemoteAddr = "203.0.113.50:2222"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if strings.Contains(rr.Body.String(), "policy_hash") {
		t.Fatal("admin status endpoint must not be exposed on public listener")
	}

	_ = lg.Close()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	foundSimLog := false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e checklog.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("log line not valid JSON: %v (%s)", err, line)
		}
		if len(e.Simulated) == 1 && e.Simulated[0] == "shadow-rule" {
			foundSimLog = true
		}
	}
	if !foundSimLog {
		t.Fatalf("decision log missing simulated field: %s", string(data))
	}
}
