package replay

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestReplayUsesHTTPMethodCSSLoadAndTimestamps(t *testing.T) {
	p, err := policy.Parse([]byte("version: 1\ndefault: allow\nrules:\n  - name: block-post\n    match: { method: [\"POST\"] }\n    action: deny\n"))
	if err != nil {
		t.Fatal(err)
	}
	logData := `{"ts":"2026-12-31T01:00:00Z","mode":"enforce","ip":"203.0.113.1","ua":"x","path":"/a","verdict":"allow","rule":"default","policy":"abc"}
{"ts":"2026-12-31T01:00:01Z","mode":"enforce","ip":"203.0.113.1","http_method":"POST","ua":"x","path":"/a","verdict":"allow","rule":"default","policy":"abc"}
{"ts":"2026-12-31T01:00:02Z","mode":"enforce","ip":"203.0.113.2","http_method":"GET","method":"metarefresh","css_load":true,"ua":"x","path":"/a","verdict":"allow","rule":"passed","policy":"abc"}
`
	s, err := Summarize(strings.NewReader(logData), Options{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Replayed != 3 || s.MissingHTTPMethod != 1 {
		t.Fatalf("summary counters: %+v", s)
	}
	if s.Matrix["allow"]["deny"] != 1 {
		t.Fatalf("expected 1 allow->deny transition from http_method POST: %+v", s.Matrix)
	}

	pl, err := policy.Parse([]byte("version: 1\ndefault: allow\nlimits: {rate_per_min: 60, burst: 1}\nrules:\n"))
	if err != nil {
		t.Fatal(err)
	}
	logL := `{"ts":"2026-12-31T01:00:00Z","mode":"enforce","ip":"203.0.113.9","http_method":"GET","ua":"x","path":"/","verdict":"allow","rule":"default"}
{"ts":"2026-12-31T01:00:00Z","mode":"enforce","ip":"203.0.113.9","http_method":"GET","ua":"x","path":"/","verdict":"allow","rule":"default"}
{"ts":"2026-12-31T01:00:02Z","mode":"enforce","ip":"203.0.113.9","http_method":"GET","ua":"x","path":"/","verdict":"allow","rule":"default"}
`
	sl, err := Summarize(strings.NewReader(logL), Options{}, pl)
	if err != nil {
		t.Fatal(err)
	}
	if sl.Matrix["allow"]["challenge"] != 1 {
		t.Fatalf("expected limiter replay to flag the second same-second request: %+v", sl.Matrix)
	}

	yh, _ := policy.Parse([]byte("version: 1\nlimits: {rate_per_min: 5}\nrules:\n  - name: h\n    action: deny\n    match: { headers: {X-A: [b]} }\n"))
	// Run writes report directly to w; pass a valid empty reader via strings.NewReader.
	s2, err := Summarize(strings.NewReader(""), Options{}, yh)
	if err != nil || s2 == nil {
		t.Fatalf("Summarize: %v", err)
	}
	// Test Run via temp file to verify notes output.
	tmp := t.TempDir() + "/log.jsonl"
	_ = os.WriteFile(tmp, []byte(""), 0o600)
	var buf bytes.Buffer
	if err := Run(&buf, tmp, Options{}, yh); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"header and query values are deliberately not written", "limits buckets are simulated"} {
		if !strings.Contains(out, want) {
			t.Errorf("replay notes missing %q:\n%s", want, out)
		}
	}
}
