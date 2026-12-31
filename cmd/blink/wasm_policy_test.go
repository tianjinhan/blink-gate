package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

func TestLoadPolicyWiresWasmPlugins(t *testing.T) {
	dir := t.TempDir()
	b, err := os.ReadFile("../../internal/wasm/testdata/c_query_guard.wasm")
	if err != nil {
		t.Fatalf("reading plugin fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.wasm"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	pol := `version: 1
default: allow
mode: enforce
plugins:
  - name: guard
    wasm: guard.wasm
    on_error: challenge
rules:
  - name: plugin-block
    plugin: guard
    action: deny
`
	pPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pPath, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := loadPolicy(pPath, "", verify.Default(), nil, nil)
	if err != nil {
		t.Fatalf("loadPolicy with plugins: %v", err)
	}
	defer p.ClosePlugins(context.Background())

	v := p.Decide(policy.Request{Path: "/search", Query: map[string][]string{"q": {"../../etc/passwd"}}})
	if v.Action != policy.ActionDeny || v.Rule != "plugin-block" {
		t.Fatalf("expected plugin deny verdict, got %+v", v)
	}
	v2 := p.Decide(policy.Request{Path: "/", Query: map[string][]string{"q": {"nice"}}})
	if v2.Action != policy.ActionAllow {
		t.Fatalf("expected default allow on skip, got %+v", v2)
	}
}
