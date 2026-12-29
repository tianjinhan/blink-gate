package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

const verifiedTable = `{
  "generated": "2026-12-29",
  "providers": {
    "googlebot": {"source": "x", "fetched": "2026-12-29", "prefixes": ["66.249.64.0/19"]}
  }
}`

const yamlVerified = `version: 1
default: challenge
mode: shadow
rules:
  - name: googlebot-real
    match:
      ua: ["Googlebot"]
      verified: ["googlebot"]
    action: allow
  - name: googlebot-fake
    match:
      ua: ["Googlebot"]
    action: deny
`

func verifiedPolicy(t *testing.T) *Policy {
	t.Helper()
	set, err := verify.Parse([]byte(verifiedTable))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseWith([]byte(yamlVerified), set)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifiedSeparatesTheClaimFromTheNetwork(t *testing.T) {
	p := verifiedPolicy(t)

	real := Request{IP: netip.MustParseAddr("66.249.66.1"), UA: "Mozilla/5.0 (compatible; Googlebot/2.1)", Path: "/novel/1"}
	if v := p.Decide(real); v.Rule != "googlebot-real" || v.Action != ActionAllow {
		t.Fatalf("a real Googlebot got %s from %q", v.Action, v.Rule)
	}

	fake := Request{IP: netip.MustParseAddr("20.171.1.2"), UA: "Mozilla/5.0 (compatible; Googlebot/2.1)", Path: "/novel/1"}
	if v := p.Decide(fake); v.Rule != "googlebot-fake" || v.Action != ActionDeny {
		t.Fatalf("a claimed Googlebot outside the ranges got %s from %q", v.Action, v.Rule)
	}

	// A browser is unaffected by either rule.
	browser := Request{IP: netip.MustParseAddr("203.0.113.5"), UA: "Mozilla/5.0", Path: "/novel/1"}
	if v := p.Decide(browser); v.Rule != "default" || v.Action != ActionChallenge {
		t.Fatalf("a browser got %s from %q", v.Action, v.Rule)
	}

	// No table means no verification: the allow rule can never match, and the
	// visitor falls to the deny rule. Fail closed, not open.
	p.UseVerifiers(nil)
	if v := p.Decide(real); v.Rule != "googlebot-fake" {
		t.Fatalf("with no range table the real Googlebot got %q", v.Rule)
	}
}

func TestVerifiedRejectsUnknownProvider(t *testing.T) {
	set, err := verify.Parse([]byte(verifiedTable))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseWith([]byte(`version: 1
rules:
  - name: typo
    match:
      verified: ["googelbot"]
    action: allow
`), set)
	if err == nil {
		t.Fatal("want an error for an unknown provider")
	}
	for _, want := range []string{"googelbot", "known providers"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
}

func TestVerifiedCountsAsACondition(t *testing.T) {
	// A rule with only `verified` is a complete condition, not an empty one.
	set, err := verify.Parse([]byte(verifiedTable))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWith([]byte(`version: 1
rules:
  - name: any-google
    match:
      verified: ["googlebot"]
    action: deny
`), set); err != nil {
		t.Fatalf("a verified-only rule should be valid, got %v", err)
	}
}
