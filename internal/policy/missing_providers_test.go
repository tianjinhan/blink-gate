package policy

import (
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

func TestMissingRangeProviders(t *testing.T) {
	full := []byte(`{"generated":"2026-12-01","providers":{
		"gptbot":{"prefixes":["203.0.113.0/24"]},
		"claude-bot":{"prefixes":["198.51.100.0/24"]}
	}}`)
	set, err := verify.Parse(full)
	if err != nil {
		t.Fatal(err)
	}
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: r1
    match:
      verified: ["gptbot", "challenge", "baiduspider"]
    action: allow
`
	p, err := ParseWith([]byte(yamlPolicy), set)
	if err != nil {
		t.Fatal(err)
	}

	// challenge and baiduspider do not live in the range table: only gptbot missing counts.
	empty, err := verify.Parse([]byte(`{"providers":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.MissingRangeProviders(empty); len(got) != 1 || got[0] != "gptbot" {
		t.Fatalf("MissingRangeProviders(empty) = %v, want [gptbot]", got)
	}
	if got := p.MissingRangeProviders(set); len(got) != 0 {
		t.Fatalf("MissingRangeProviders(full) = %v, want none", got)
	}
	var nilPolicy *Policy
	if got := nilPolicy.MissingRangeProviders(set); got != nil {
		t.Fatalf("nil policy should have no missing providers")
	}
}
