package replay

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestSummarizeAndRun(t *testing.T) {
	p, err := policy.Parse([]byte(`version: 1
default: challenge
mode: shadow
rules:
  - name: deny-gptbot
    match: { ua: ["GPTBot"] }
    action: deny
  - name: allow-verified-visitor
    match: { verified: ["challenge"] }
    action: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	// Log produced by a policy where GPTBot was allow, ordinary UA allow, cookie pass deny.
	logData := strings.Join([]string{
		`{"ts":"2026-12-30T10:00:00+08:00","mode":"enforce","ip":"203.0.113.1","ua":"GPTBot/1.0","path":"/a","host":"example.com","verdict":"allow","enforced":true,"rule":"old-gptbot","policy":"oldhash","latency_us":10}`,
		`{"ts":"2026-12-30T10:00:01+08:00","mode":"enforce","ip":"203.0.113.2","ua":"Mozilla/5.0","path":"/b","host":"example.com","verdict":"allow","enforced":true,"rule":"old-default","policy":"oldhash","latency_us":10}`,
		`{"ts":"2026-12-30T10:00:02+08:00","mode":"enforce","ip":"203.0.113.3","ua":"Mozilla/5.0","path":"/c","host":"example.com","verdict":"challenge","enforced":true,"rule":"old-chal","method":"pow","policy":"oldhash","latency_us":10}`,
		// challenge lifecycle event (must not be replayed as a /check decision)
		`{"ts":"2026-12-30T10:00:03+08:00","mode":"enforce","ip":"203.0.113.3","ua":"Mozilla/5.0","path":"/challenge/verify","stage":"verified","method":"pow"}`,
		`{broken json`,
		``,
	}, "\n")

	s, err := Summarize(strings.NewReader(logData), Options{Top: 10}, p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Replayed != 3 || s.ChallengeEvents != 1 || s.Skipped != 1 {
		t.Fatalf("counts wrong: replayed=%d ch=%d skipped=%d", s.Replayed, s.ChallengeEvents, s.Skipped)
	}
	// Row 1: GPTBot allow -> deny (newly restricted).
	// Row 2: Mozilla allow -> default challenge (newly restricted).
	// Row 3: challenge with pass cookie -> candidate allow-verified-visitor allow (now allowed).
	if s.Changed != 3 || s.NewlyRestricted != 2 || s.NowAllowed != 1 {
		t.Fatalf("unexpected change counts: %+v", s)
	}

	path := filepath.Join(t.TempDir(), "log.jsonl")
	if err := os.WriteFile(path, []byte(logData), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Force -explain-like output path with enforce candidate to verify Run writes tables.
	pEnforce, err := policy.Parse([]byte("version: 1\ndefault: challenge\nmode: enforce\nrules:\n  - name: deny-gptbot\n    match: { ua: [\"GPTBot\"] }\n    action: deny\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(&out, path, Options{Top: 5}, pEnforce); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"decisions replayed", "3", "challenge events skipped: 1", "verdict changed", "notes:", "default=challenge"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}
}
