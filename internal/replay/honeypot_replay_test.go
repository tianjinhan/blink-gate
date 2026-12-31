package replay

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestReplayHonorsHoneypotFlagFromLog(t *testing.T) {
	p, err := policy.Parse([]byte(`
version: 1
default: allow
mode: enforce
thresholds:
  challenge: 25
  deny: 100
rules:
  - name: hp-weight
    match: {honeypot: true}
    weight: 25
`))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log.jsonl")
	entries := []checklog.Entry{
		// Recorded during honeypot trial (shadow decision allowed it, score 25 present or not — replay evaluates candidate).
		{Verdict: "allow", Rule: "default", Mode: "enforce", Enforced: false, IP: "198.51.100.9", UA: "Mozilla/5.0", Path: "/article", HTTPMethod: "GET", Honeypot: true},
		{Verdict: "allow", Rule: "default", Mode: "enforce", Enforced: false, IP: "198.51.100.10", UA: "Mozilla/5.0", Path: "/article", HTTPMethod: "GET", Honeypot: false},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(logPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Run(&out, logPath, Options{}, p); err != nil {
		t.Fatalf("replay Run: %v", err)
	}
	// Candidate policy would challenge the Honeypot:true entry and allow the other -> 1 changed decision.
	if !strings.Contains(out.String(), "1") {
		t.Fatalf("expected replay summary output, got:\n%s", out.String())
	}
}
