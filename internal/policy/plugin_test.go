package policy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

type fakePluginEval struct {
	fn func(name string, req policy.Request, config string) (string, error)
}

func (f fakePluginEval) EvaluatePlugin(name string, req policy.Request, config string) (string, error) {
	return f.fn(name, req, config)
}

func writePluginPolicy(t *testing.T, yamlText string, extraWasm map[string]string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "p.wasm")
	if err := os.WriteFile(wasmPath, []byte("\x00asm\x01\x00\x00\x00fake-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	for rel, body := range extraWasm {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(p, []byte(yamlText), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, p
}

func TestPluginPolicyValidation(t *testing.T) {
	cases := []struct {
		name    string
		plugins string
		rule    string
		wantErr string
	}{
		{
			name:    "valid plugin-only rule",
			plugins: "plugins:\n  - name: g1\n    wasm: p.wasm\n",
			rule:    "  - name: r1\n    plugin: g1\n    action: challenge\n",
		},
		{
			name:    "rule references undeclared plugin",
			plugins: "plugins:\n  - name: g1\n    wasm: p.wasm\n",
			rule:    "  - name: r1\n    plugin: other\n    action: deny\n",
			wantErr: "is not declared in the top-level plugins list",
		},
		{
			name:    "rule without match and without plugin rejected",
			plugins: "",
			rule:    "  - name: r1\n    action: deny\n",
			wantErr: "no match condition",
		},
		{
			name:    "duplicate plugin names",
			plugins: "plugins:\n  - name: g1\n    wasm: p.wasm\n  - name: g1\n    wasm: p.wasm\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "duplicate plugin name",
		},
		{
			name:    "path traversal refused",
			plugins: "plugins:\n  - name: g1\n    wasm: ../p.wasm\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "escapes the policy directory",
		},
		{
			name:    "absolute path refused",
			plugins: "plugins:\n  - name: g1\n    wasm: /tmp/p.wasm\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "must be a relative path",
		},
		{
			name:    "non-wasm extension refused",
			plugins: "plugins:\n  - name: g1\n    wasm: policy.yaml\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "must end in .wasm",
		},
		{
			name:    "invalid on_error refused",
			plugins: "plugins:\n  - name: g1\n    wasm: p.wasm\n    on_error: panic\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "invalid on_error",
		},
		{
			name:    "timeout out of range refused",
			plugins: "plugins:\n  - name: g1\n    wasm: p.wasm\n    timeout_ms: 5000\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "invalid timeout_ms",
		},
		{
			name:    "invalid plugin name refused",
			plugins: "plugins:\n  - name: 'bad name!'\n    wasm: p.wasm\n",
			rule:    "  - name: r1\n    match:\n      path: [\"^/\"]\n    action: deny\n",
			wantErr: "invalid name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yamlText := "version: 1\ndefault: allow\nmode: enforce\n" + tc.plugins + "rules:\n" + tc.rule
			_, pPath := writePluginPolicy(t, yamlText, nil)
			_, err := policy.LoadWith(pPath, verify.Default())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestPluginHashIncludesWasmBinaryAndMemoryParseRejected(t *testing.T) {
	yamlText := `version: 1
default: allow
mode: enforce
plugins:
  - name: g1
    wasm: p.wasm
rules:
  - name: r1
    plugin: g1
    action: challenge
`
	_, pPath := writePluginPolicy(t, yamlText, nil)
	p1, err := policy.LoadWith(pPath, verify.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !p1.UsesPlugins() || len(p1.PluginSpecs()) != 1 || p1.PluginSpecs()[0].OnError != "skip" || p1.PluginSpecs()[0].TimeoutMS != 100 {
		t.Fatalf("unexpected resolved plugin specs: %+v", p1.PluginSpecs())
	}
	// Rewrite binary bytes: hash must change even though YAML is identical.
	_ = os.WriteFile(filepath.Join(filepath.Dir(pPath), "p.wasm"), []byte("\x00asm\x01\x00\x00\x00different"), 0o644)
	p2, err := policy.LoadWith(pPath, verify.Default())
	if err != nil {
		t.Fatal(err)
	}
	if p1.Hash() == p2.Hash() {
		t.Fatal("policy hash did not change when wasm binary changed")
	}

	// policy.Parse (in-memory) must refuse plugins: rather than read arbitrary disk paths.
	if _, err := policy.Parse([]byte(yamlText)); err == nil || !strings.Contains(err.Error(), "plugins:") {
		t.Fatalf("expected Parse to refuse local plugins:, got %v", err)
	}
}

func TestPluginWeightAndFallbackSemantics(t *testing.T) {
	yamlText := `version: 1
default: allow
mode: enforce
thresholds:
  challenge: 10
plugins:
  - name: scorer
    wasm: p.wasm
    config: weight-cfg
rules:
  - name: plugin-weight
    plugin: scorer
    weight: 12
  - name: next-rule
    match:
      path: ["^/fallback"]
    action: challenge
`
	_, pPath := writePluginPolicy(t, yamlText, nil)
	p, err := policy.LoadWith(pPath, verify.Default())
	if err != nil {
		t.Fatal(err)
	}

	mode := "match"
	p.UsePluginEvaluator(fakePluginEval{fn: func(name string, req policy.Request, cfg string) (string, error) {
		if cfg != "weight-cfg" {
			return "skip", fmt.Errorf("unexpected config %q", cfg)
		}
		return mode, nil
	}})

	v := p.Decide(policy.Request{Path: "/x"})
	if v.Action != policy.ActionChallenge || v.Rule != "score-challenge" || v.Score != 12 {
		t.Fatalf("expected weight=12 to cross challenge=10, got %+v", v)
	}

	// Direct verdicts from plugins do not trigger on weight-only rules.
	mode = "deny"
	v = p.Decide(policy.Request{Path: "/x"})
	if v.Action != policy.ActionAllow {
		t.Fatalf("weight rule must ignore direct verdict deny, got %+v", v)
	}

	// Fallback/skip leaves request to subsequent rules.
	mode = "skip"
	v = p.Decide(policy.Request{Path: "/fallback"})
	if v.Rule != "next-rule" || v.Action != policy.ActionChallenge {
		t.Fatalf("skip should fall through to next-rule, got %+v", v)
	}
}

func TestPluginPackRulesReferenceBasePlugins(t *testing.T) {
	yamlText := `version: 1
default: allow
mode: enforce
plugins:
  - name: base-plugin
    wasm: p.wasm
rules:
  - name: base
    match:
      path: ["^/base"]
    action: allow
`
	dir, pPath := writePluginPolicy(t, yamlText, nil)
	packsDir := filepath.Join(dir, "packs")
	if err := os.MkdirAll(packsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packsDir, "10-pack.yaml"), []byte(`rules:
  - name: pack-rule
    plugin: base-plugin
    action: deny
`), 0o644); err != nil {
		t.Fatal(err)
	}

	p, err := policy.LoadWithPacks(pPath, packsDir, verify.Default())
	if err != nil {
		t.Fatalf("LoadWithPacks with plugin in pack: %v", err)
	}
	p.UsePluginEvaluator(fakePluginEval{fn: func(name string, req policy.Request, cfg string) (string, error) {
		return "match", nil
	}})
	v := p.Decide(policy.Request{Path: "/from-pack"})
	if v.Action != policy.ActionDeny || v.Rule != "pack-rule" {
		t.Fatalf("pack plugin rule not evaluated: %+v", v)
	}
}
