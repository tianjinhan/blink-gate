package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

func TestChallengeFunnelDoesNotPolluteDecisionsAndExplain(t *testing.T) {
	entries := []checklog.Entry{
		{Mode: "challenge", Stage: "issued", Method: "pow", IP: "203.0.113.5", Time: "2026-12-30T10:00:01Z"},
		{Mode: "challenge", Stage: "failed", Method: "pow", IP: "203.0.113.5", Time: "2026-12-30T10:00:02Z"},
		{Mode: "challenge", Stage: "verified", Method: "pow", IP: "203.0.113.5", Time: "2026-12-30T10:00:03Z"},
		{Mode: "enforce", Verdict: "allow", Enforced: true, Rule: "passed-humans", Method: "pow", IP: "203.0.113.5", Path: "/post/1", UA: "Mozilla/5.0", Time: "2026-12-30T10:00:04Z"},
		{Mode: "enforce", Verdict: "challenge", Enforced: true, Rule: "default", IP: "203.0.113.5", Path: "/other", UA: "curl", Time: "2026-12-30T10:00:05Z"},
		{Mode: "enforce", Verdict: "challenge", Enforced: true, Rule: "default", IP: "198.51.100.9", Path: "/robots.txt", UA: "curl", Time: "2026-12-30T10:01:00Z"},
	}
	var buf bytes.Buffer
	for _, e := range entries {
		b, _ := json.Marshal(e)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	// Write to a real file via os.WriteFile.
	path := t.TempDir() + "/decisions.jsonl"
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Run(&out, path, Options{}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "3 records") {
		t.Fatalf("challenge stage events leaked into total decision count:\n%s", got)
	}
	if !strings.Contains(got, "challenge\n") || !strings.Contains(got, "tickets issued") {
		t.Fatalf("challenge funnel section missing:\n%s", got)
	}

	out.Reset()
	if err := Run(&out, path, Options{ExplainIP: "203.0.113.5"}); err != nil {
		t.Fatal(err)
	}
	got = out.String()
	if !strings.Contains(got, "timeline for 203.0.113.5") || !strings.Contains(got, "verified") || !strings.Contains(got, "1 challenge pass(es) (1 via pow, 0 via quiz)") {
		t.Fatalf("unexpected explain output:\n%s", got)
	}
	if strings.Contains(got, "198.51.100.9") {
		t.Fatalf("explain leaked another IP's rows:\n%s", got)
	}
}
