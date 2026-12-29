package policy

import (
	"strings"
	"testing"
)

const yamlBase = `version: 1
default: allow
mode: shadow
rules:
  - name: ai
    match: { ua: ["GPTBot"] }
    action: deny
`

const yamlTweaked = `version: 1
default: allow
mode: shadow
rules:
  - name: ai
    match: { ua: ["GPTBot", "CCBot"] }
    action: deny
`

func TestHashTracksTheDocument(t *testing.T) {
	a, err := Parse([]byte(yamlBase))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(yamlBase))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(yamlTweaked))
	if err != nil {
		t.Fatal(err)
	}

	if a.Hash() != b.Hash() {
		t.Fatalf("same document produced two hashes: %q vs %q", a.Hash(), b.Hash())
	}
	if a.Hash() == c.Hash() {
		t.Fatalf("editing one rule should change the hash")
	}
	if len(a.Hash()) != 64 || strings.Trim(a.Hash(), "0123456789abcdef") != "" {
		t.Fatalf("hash should be 64 hex characters, got %q", a.Hash())
	}
	if a.ShortHash() != a.Hash()[:12] || len(a.ShortHash()) != 12 {
		t.Fatalf("ShortHash should be the first 12 characters, got %q", a.ShortHash())
	}
}
