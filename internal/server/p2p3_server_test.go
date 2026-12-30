package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestServerMethodQueryHeaderCSSScoreAndPrivacy(t *testing.T) {
	y := `version: 1
default: allow
mode: enforce
thresholds:
  challenge: 10
rules:
  - name: deny-post-preview
    match:
      method: ["POST"]
      path: ["^/api/"]
      headers: { X-Client: ["^partner$"] }
      query: { preview: ["^1$"] }
      css_load: true
    action: deny
  - name: bot-ua-weight
    match: { ua: ["curl"] }
    weight: 15
`
	p, err := policy.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(p)

	logPath := t.TempDir() + "/decisions.jsonl"
	lg, err := checklog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()

	kr, err := challenge.ParseKeys([]byte(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := challenge.New(challenge.Config{Keys: kr, CSSProbe: true})
	if err != nil {
		t.Fatal(err)
	}

	h := Handler(Config{Policy: store, Log: lg, Challenge: ch})

	cssRec := httptest.NewRecorder()
	cssReq := httptest.NewRequest("GET", "/challenge/css-probe.css", nil)
	cssReq.RemoteAddr = "203.0.113.10:1234"
	h.ServeHTTP(cssRec, cssReq)
	cssCookie := cssRec.Result().Cookies()[0]

	req := httptest.NewRequest("POST", "http://example.test/check", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("X-Original-Method", "POST")
	req.Header.Set("X-Original-URI", "/api/v1?preview=1&token=supersecrettoken")
	req.Header.Set("X-Client", "partner")
	req.Header.Set("X-Original-UA", "Mozilla/5.0")
	req.AddCookie(cssCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 || rec.Header().Get("X-Blink-Rule") != "deny-post-preview" {
		t.Fatalf("expected deny-post-preview 403, got %d rule=%s", rec.Code, rec.Header().Get("X-Blink-Rule"))
	}

	// Metarefresh pass cookie: /check recognizes it and sets X-Blink-Pass.
	pMeta, _ := policy.Parse([]byte("version: 1\nmode: enforce\ndefault: challenge\nrules:\n  - name: pass\n    match: { verified: [\"challenge\"] }\n    action: allow\n"))
	_ = pMeta

	req2 := httptest.NewRequest("GET", "http://example.test/check", nil)
	req2.RemoteAddr = "203.0.113.11:1234"
	req2.Header.Set("X-Original-Method", "POST")
	req2.Header.Set("X-Original-URI", "/api/v1?preview=1")
	req2.Header.Set("X-Client", "partner")
	req2.Header.Set("X-Original-UA", "Mozilla/5.0")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("without css cookie should allow (0 score < 10), got %d", rec2.Code)
	}

	req3 := httptest.NewRequest("GET", "http://example.test/check", nil)
	req3.RemoteAddr = "203.0.113.12:1234"
	req3.Header.Set("X-Original-Method", "GET")
	req3.Header.Set("X-Original-URI", "/")
	req3.Header.Set("User-Agent", "curl/8.0")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Header().Get("X-Blink-Verdict") != "challenge" || rec3.Header().Get("X-Blink-Score") != "15" {
		t.Fatalf("scored verdict headers: %+v", rec3.Header())
	}

	if err := lg.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 log entries, got %d", len(lines))
	}
	var first checklog.Entry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.HTTPMethod != "POST" || !first.CSSLoad {
		t.Fatalf("logged HTTPMethod/CSSLoad wrong: %+v", first)
	}
	var third checklog.Entry
	if err := json.Unmarshal([]byte(lines[2]), &third); err != nil {
		t.Fatal(err)
	}
	if third.Score == nil || *third.Score != 15 {
		t.Fatalf("logged score wrong: %+v", third.Score)
	}
	for i, line := range lines {
		if strings.Contains(line, "supersecrettoken") || strings.Contains(line, "preview=1") || strings.Contains(line, "partner") {
			t.Fatalf("log line %d leaked query/header values: %s", i, line)
		}
	}
}
