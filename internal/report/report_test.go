package report

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

func writeLog(t *testing.T, entries []checklog.Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	lg, err := checklog.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, e := range entries {
		if err := lg.Log(e); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func TestReportNamesTheProblems(t *testing.T) {
	path := writeLog(t, []checklog.Entry{
		{Mode: "shadow", IP: "20.1.2.3", Peer: "127.0.0.1", UA: "GPTBot/1.2", Path: "/novel/1", Verdict: "deny", Rule: "ai-training-crawlers"},
		{Mode: "shadow", IP: "20.1.2.3", Peer: "127.0.0.1", UA: "GPTBot/1.2", Path: "/robots.txt", Verdict: "deny", Rule: "ai-training-crawlers"},
		{Mode: "shadow", IP: "198.51.100.7", Peer: "127.0.0.1", UA: "Mozilla/5.0", Path: "/novel/1", Verdict: "challenge", Rule: "heavy-content"},
		{Mode: "shadow", IP: "203.0.113.9", Peer: "127.0.0.1", UA: "Mozilla/5.0", Path: "/", Verdict: "allow", Rule: "default"},
		{Mode: "shadow", IP: "203.0.113.9", Peer: "127.0.0.1", UA: "", Path: "/", Verdict: "allow", Rule: "default"},
		{Mode: "shadow", IP: "198.51.100.7", Peer: "198.51.100.7", UA: "Mozilla/5.0", Path: "/", Verdict: "allow", Rule: "default"},
	})

	var b strings.Builder
	if err := Run(&b, path, Options{Top: 5}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := b.String()

	wants := []string{
		"6 records",
		"ai-training-crawlers",
		"heavy-content",
		"GPTBot/1.2",
		"robots.txt, sitemaps, feeds or /.well-known/ were not allowed",
		"ip vs peer",
		"with an empty User-Agent",
		"shadow-only",
		"20.1.2.3",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("report is missing %q:\n%s", want, out)
		}
	}
}

func TestReportOnAnEmptyLog(t *testing.T) {
	path := writeLog(t, nil)
	var b strings.Builder
	if err := Run(&b, path, Options{}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(b.String(), "no decisions yet") {
		t.Fatalf("unexpected output: %q", b.String())
	}
}

func TestReportCountsEnforcedDecisions(t *testing.T) {
	path := writeLog(t, []checklog.Entry{
		{Mode: "enforce", IP: "20.1.2.3", Peer: "127.0.0.1", UA: "GPTBot/1.2", Path: "/novel/1", Verdict: "deny", Enforced: true, Rule: "ai"},
		{Mode: "enforce", IP: "198.51.100.7", Peer: "127.0.0.1", UA: "Mozilla/5.0", Path: "/novel/1", Verdict: "deny", Enforced: false, Rule: "ai"},
	})
	var b strings.Builder
	if err := Run(&b, path, Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "1 enforced") {
		t.Fatalf("want 1 enforced in the header:\n%s", out)
	}
	if !strings.Contains(out, "outside enforce_ratio") {
		t.Fatalf("want the sampled-out note:\n%s", out)
	}
	if strings.Contains(out, "shadow-only") {
		t.Fatalf("an enforcing log should not be called shadow-only:\n%s", out)
	}
}
