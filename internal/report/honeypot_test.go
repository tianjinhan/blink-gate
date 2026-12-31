package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

func TestReportHoneypotSection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "decisions.jsonl")
	var buf bytes.Buffer
	entries := []checklog.Entry{
		{Verdict: "challenge", Rule: "score-challenge", IP: "203.0.113.10", Path: "/trap/x", Mode: "enforce", Honeypot: true},
		{Verdict: "allow", Rule: "default", IP: "203.0.113.20", Path: "/normal", Mode: "enforce", Honeypot: false},
	}
	for _, e := range entries {
		b, _ := json.Marshal(e)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Run(&out, logPath, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "honeypot") || !strings.Contains(out.String(), "flagged requests") {
		t.Fatalf("expected honeypot section in report, got:\n%s", out.String())
	}

	// Logs without honeypot flags do not print the section.
	buf.Reset()
	for _, e := range entries[1:] {
		b, _ := json.Marshal(e)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	os.WriteFile(logPath, buf.Bytes(), 0o644)
	out.Reset()
	if err := Run(&out, logPath, Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "honeypot") {
		t.Fatalf("unexpected honeypot section when no honeypot hits:\n%s", out.String())
	}
}
