package wasm_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
	"github.com/tianjinhan/blink-gate/internal/wasm"
)

func fixture(name string) string {
	if d := os.Getenv("BLINK_WASM_FIXTURE_DIR"); d != "" {
		return filepath.Join(d, name)
	}
	return filepath.Join("testdata", name)
}

func newRealEngine(t *testing.T) *wasm.Engine {
	t.Helper()
	eng, err := wasm.New(context.Background(), []wasm.Spec{
		{Name: "c_guard", Path: fixture("c_query_guard.wasm")},
		{Name: "rs_check", Path: fixture("rust_browser_check.wasm")},
		{Name: "tg_hook", Path: fixture("tinygo_webhook_guard.wasm"), OnError: "deny"},
		{Name: "looper", Path: fixture("loop.wasm"), Timeout: 20 * time.Millisecond, OnError: "challenge"},
	})
	if err != nil {
		t.Fatalf("wasm.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	return eng
}

func TestRealPluginsAcrossLanguages(t *testing.T) {
	eng := newRealEngine(t)

	cases := []struct {
		name   string
		plugin string
		config string
		req    policy.Request
		want   string
	}{
		{
			name:   "C query guard challenges SQLi",
			plugin: "c_guard",
			req:    policy.Request{Path: "/search", Query: map[string][]string{"q": {"1 UNION SELECT user,pass"}}},
			want:   "challenge",
		},
		{
			name:   "C query guard denies traversal",
			plugin: "c_guard",
			req:    policy.Request{Path: "/files", Query: map[string][]string{"f": {"../../etc/passwd"}}},
			want:   "deny",
		},
		{
			name:   "C query guard skips benign",
			plugin: "c_guard",
			req:    policy.Request{Path: "/hello", Query: map[string][]string{"q": {"cute cats"}}},
			want:   "skip",
		},
		{
			name:   "C config matches UA",
			plugin: "c_guard",
			config: "weird-scanner",
			req:    policy.Request{Path: "/", UA: "Mozilla Weird-Scanner/2.0"},
			want:   "challenge",
		},
		{
			name:   "Rust headless UA denied",
			plugin: "rs_check",
			req:    policy.Request{Path: "/", UA: "Mozilla/5.0 Chrome/125.0 HeadlessChrome/125.0"},
			want:   "deny",
		},
		{
			name:   "Rust strict config challenges missing Accept-Language",
			plugin: "rs_check",
			config: "strict",
			req:    policy.Request{Path: "/", UA: "Mozilla/5.0 Chrome/125.0"},
			want:   "challenge",
		},
		{
			name:   "Rust strict config skips when Accept-Language present",
			plugin: "rs_check",
			config: "strict",
			req: policy.Request{
				Path:    "/",
				UA:      "Mozilla/5.0 Chrome/125.0",
				Headers: map[string][]string{"Accept-Language": {"zh-CN,zh;q=0.9"}},
			},
			want: "skip",
		},
		{
			name:   "TinyGo webhook token allow",
			plugin: "tg_hook",
			config: "s3cr3t-token",
			req: policy.Request{
				Path: "/webhook/github",
				Headers: map[string][]string{
					"X-Webhook-Token": {"s3cr3t-token"},
				},
			},
			want: "allow",
		},
		{
			name:   "TinyGo webhook wrong token challenge",
			plugin: "tg_hook",
			config: "s3cr3t-token",
			req: policy.Request{
				Path:    "/webhook/github",
				Headers: map[string][]string{"x-webhook-token": {"nope"}},
			},
			want: "challenge",
		},
		{
			name:   "TinyGo non-webhook path skips",
			plugin: "tg_hook",
			config: "s3cr3t-token",
			req:    policy.Request{Path: "/"},
			want:   "skip",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := eng.EvaluatePlugin(tc.plugin, tc.req, tc.config)
			if err != nil {
				t.Fatalf("EvaluatePlugin: %v", err)
			}
			if got != tc.want {
				t.Fatalf("verdict = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPolicyEndToEndWithRealWasm(t *testing.T) {
	dir := t.TempDir()
	for _, pair := range [][2]string{
		{fixture("c_query_guard.wasm"), "c.wasm"},
		{fixture("rust_browser_check.wasm"), "rs.wasm"},
		{fixture("tinygo_webhook_guard.wasm"), "tg.wasm"},
	} {
		b, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, pair[1]), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	policyYAML := `version: 1
default: allow
mode: enforce
plugins:
  - name: query-guard
    wasm: c.wasm
    on_error: skip
  - name: browser-check
    wasm: rs.wasm
    config: strict
  - name: webhook-guard
    wasm: tg.wasm
    config: my-hook-secret
rules:
  - name: webhook-allow
    plugin: webhook-guard
    match:
      path: ["^/webhook/"]
    action: deny
  - name: sqli-block
    plugin: query-guard
    action: deny
  - name: strict-browser
    plugin: browser-check
    action: challenge
`
	pPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pPath, []byte(policyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := policy.LoadWith(pPath, verify.Default())
	if err != nil {
		t.Fatalf("policy.LoadWith: %v", err)
	}
	specs := make([]wasm.Spec, 0, len(p.PluginSpecs()))
	for _, ps := range p.PluginSpecs() {
		specs = append(specs, wasm.Spec{
			Name: ps.Name, Path: ps.Path, OnError: ps.OnError,
			Timeout: time.Duration(ps.TimeoutMS) * time.Millisecond,
		})
	}
	eng, err := wasm.New(context.Background(), specs)
	if err != nil {
		t.Fatalf("wasm.New from policy specs: %v", err)
	}
	defer eng.Close(context.Background())
	p.UsePluginEvaluator(eng)
	defer p.ClosePlugins(context.Background())

	cases := []struct {
		name string
		req  policy.Request
		want policy.Action
		rule string
	}{
		{
			name: "plugin allow overrides rule action deny",
			req:  policy.Request{Path: "/webhook/push", Headers: map[string][]string{"X-Webhook-Token": {"my-hook-secret"}}},
			want: policy.ActionAllow, rule: "webhook-allow",
		},
		{
			name: "plugin challenge on bad webhook token",
			req:  policy.Request{Path: "/webhook/push", Headers: map[string][]string{"X-Webhook-Token": {"bad"}}},
			want: policy.ActionChallenge, rule: "webhook-allow",
		},
		{
			name: "rule with only plugin field direct challenge verdict",
			req:  policy.Request{Path: "/a", Query: map[string][]string{"x": {"union select 1"}}},
			want: policy.ActionChallenge, rule: "sqli-block",
		},
		{
			name: "rule with only plugin field direct deny verdict",
			req:  policy.Request{Path: "/a", Query: map[string][]string{"x": {"../../etc/passwd"}}},
			want: policy.ActionDeny, rule: "sqli-block",
		},
		{
			name: "plugin non-match falls through to default",
			req:  policy.Request{Path: "/a"},
			want: policy.ActionAllow, rule: "default",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := p.Decide(tc.req)
			if v.Action != tc.want || v.Rule != tc.rule {
				t.Fatalf("got action=%s rule=%s, want action=%s rule=%s", v.Action, v.Rule, tc.want, tc.rule)
			}
		})
	}
}

func TestTimeoutFallsBackAndRuntimeSurvives(t *testing.T) {
	eng := newRealEngine(t)
	req := policy.Request{Path: "/", UA: "Mozilla/5.0 Chrome/1"}

	start := time.Now()
	v, err := eng.EvaluatePlugin("looper", req, "")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from infinite-loop guest")
	}
	if v != "challenge" {
		t.Fatalf("on_error fallback = %q, want challenge", v)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}

	// The runtime must still execute healthy plugins immediately afterwards.
	for i := 0; i < 5; i++ {
		got, err := eng.EvaluatePlugin("rs_check", policy.Request{
			Path: "/", UA: "Mozilla/5.0 Chrome/125.0 HeadlessChrome/125.0",
		}, "")
		if err != nil || got != "deny" {
			t.Fatalf("healthy plugin after timeout failed: got=%q err=%v", got, err)
		}
	}
}

func TestNewRejectsBadABIAndGarbage(t *testing.T) {
	if _, err := wasm.New(context.Background(), []wasm.Spec{
		{Name: "bad", Path: fixture("bad_abi.wasm")},
	}); err == nil || !strings.Contains(err.Error(), "blink_abi_version") {
		t.Fatalf("expected ABI version rejection, got %v", err)
	}

	dir := t.TempDir()
	badPath := filepath.Join(dir, "garbage.wasm")
	_ = os.WriteFile(badPath, []byte("definitely not a wasm module"), 0o644)
	if _, err := wasm.New(context.Background(), []wasm.Spec{
		{Name: "garbage", Path: badPath},
	}); err == nil {
		t.Fatal("expected garbage wasm compile error")
	}
}

func TestConcurrentPluginEvaluations(t *testing.T) {
	eng, err := wasm.New(context.Background(), []wasm.Spec{
		{Name: "c_guard", Path: fixture("c_query_guard.wasm"), Timeout: 500 * time.Millisecond},
		{Name: "tg_hook", Path: fixture("tinygo_webhook_guard.wasm"), Timeout: 500 * time.Millisecond, OnError: "deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				// Mix concurrent instances of TinyGo (runs WASI _start each time),
				// Rust and C modules simultaneously.
				v, err := eng.EvaluatePlugin("tg_hook", policy.Request{
					Path: fmt.Sprintf("/webhook/%d-%d", g, i),
					Headers: map[string][]string{
						"X-Webhook-Token": {"tok"},
					},
				}, "tok")
				if err != nil || v != "allow" {
					errs <- fmt.Errorf("tg_hook: v=%q err=%v", v, err)
					return
				}
				v2, err2 := eng.EvaluatePlugin("c_guard", policy.Request{
					Path: "/ok", Query: map[string][]string{"q": {"hello"}},
				}, "")
				if err2 != nil || v2 != "skip" {
					errs <- fmt.Errorf("c_guard: v=%q err=%v", v2, err2)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func BenchmarkCPluginEvaluation(b *testing.B) {
	eng, err := wasm.New(context.Background(), []wasm.Spec{
		{Name: "c_guard", Path: fixture("c_query_guard.wasm")},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer eng.Close(context.Background())
	req := policy.Request{Path: "/search", Method: "GET", Query: map[string][]string{"q": {"cats"}}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.EvaluatePlugin("c_guard", req, ""); err != nil {
			b.Fatal(err)
		}
	}
}
