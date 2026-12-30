package policy

import (
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

func TestMatchHostAndChallengeVerified(t *testing.T) {
	set, err := verify.Parse([]byte(verifiedTable))
	if err != nil {
		t.Fatal(err)
	}
	yaml := `version: 1
default: deny
mode: enforce
rules:
  - name: challenge-pass-for-host
    match:
      host: ["^docs\\.example\\.com$"]
      verified: ["challenge"]
    action: allow
  - name: api-default-allow
    match:
      host: ["^api\\.example\\.com$"]
    action: allow
`
	p, err := ParseWith([]byte(yaml), set)
	if err != nil {
		t.Fatalf("ParseWith: %v", err)
	}

	ip := netip.MustParseAddr("203.0.113.50")

	// No cookie pass → default deny even on matching host.
	if v := p.Decide(Request{IP: ip, Host: "docs.example.com:443", Path: "/guide"}); v.Action != ActionDeny {
		t.Fatalf("expected deny without pass, got %+v", v)
	}
	// Pass present but wrong host → default deny.
	if v := p.Decide(Request{IP: ip, Host: "blog.example.com", Path: "/", Passed: []string{"challenge"}}); v.Action != ActionDeny {
		t.Fatalf("expected deny on other host, got %+v", v)
	}
	// Right host (case-insensitive, port stripped) + challenge pass → allow.
	if v := p.Decide(Request{IP: ip, Host: "DOCS.Example.COM.:443", Path: "/guide", Passed: []string{"challenge"}}); v.Rule != "challenge-pass-for-host" || v.Action != ActionAllow {
		t.Fatalf("expected challenge pass rule to match, got %+v", v)
	}
	// Host rule without pass still allows on api.example.com.
	if v := p.Decide(Request{IP: ip, Host: "api.example.com", Path: "/v1"}); v.Rule != "api-default-allow" {
		t.Fatalf("expected api-default-allow, got %+v", v)
	}

	// Unknown verified provider names still fail fast at load time.
	bad := `version: 1
default: allow
rules:
  - name: bad-provider
    match:
      verified: ["chalenge"]
    action: allow
`
	if _, err := ParseWith([]byte(bad), set); err == nil {
		t.Fatal("misspelled provider should be rejected")
	}

	// verified: [challenge] alongside googlebot is OR semantics (consistent with providers).
	mixed := `version: 1
default: deny
mode: enforce
rules:
  - name: bot-or-pass
    match:
      verified: ["googlebot", "challenge"]
    action: allow
`
	pm, err := ParseWith([]byte(mixed), set)
	if err != nil {
		t.Fatal(err)
	}
	if v := pm.Decide(Request{IP: ip, UA: "Mozilla/5.0", Passed: []string{"challenge"}}); v.Action != ActionAllow {
		t.Fatalf("OR semantics broken for challenge pass: %+v", v)
	}
	if !pm.UsesVerifiedProvider("challenge") || pm.UsesVerifiedProvider("bingbot") {
		t.Fatal("UsesVerifiedProvider returned wrong result")
	}
}

func TestExampleBuiltinChallengePolicyParses(t *testing.T) {
	p, err := Load("../../examples/policy-builtin-challenge.yaml")
	if err != nil {
		t.Fatalf("example policy failed to load: %v", err)
	}
	if !p.UsesVerifiedProvider("challenge") {
		t.Fatal("example policy must reference verified: [challenge]")
	}
	// robots.txt stays allowed even for a GPTBot UA with no cookie.
	ip := netip.MustParseAddr("198.51.100.44")
	if v := p.Decide(Request{IP: ip, UA: "GPTBot/1.2", Path: "/robots.txt"}); v.Action != ActionAllow {
		t.Fatalf("robots.txt must stay readable: %+v", v)
	}
	// AI training bot denied even when it holds a challenge cookie (rule order matters).
	if v := p.Decide(Request{IP: ip, UA: "GPTBot/1.2", Path: "/novel/1", Passed: []string{"challenge"}}); v.Action != ActionDeny {
		t.Fatalf("deny above challenge-pass must win: %+v", v)
	}
}
