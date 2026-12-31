package examples_test

import (
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestHoneypotExamplePolicyAndLists(t *testing.T) {
	p, err := policy.Load("honeypot/policy.yaml")
	if err != nil {
		t.Fatalf("load honeypot/policy.yaml: %v", err)
	}
	if got := p.ListNames(); len(got) != 1 || got[0] != "tor-sample" {
		t.Fatalf("unexpected list names: %v", got)
	}
	// Documentation CIDR 192.0.2.10 matches ip_list and challenges.
	if v := p.Decide(policy.Request{IP: netip.MustParseAddr("192.0.2.10"), UA: "Mozilla/5.0", Path: "/"}); v.Action != policy.ActionChallenge {
		t.Fatalf("expected CIDR list challenge for 192.0.2.10, got %+v", v)
	}
	// Public IP outside lists with no honeypot flag is allowed.
	if v := p.Decide(policy.Request{IP: netip.MustParseAddr("8.8.8.8"), UA: "Mozilla/5.0", Path: "/"}); v.Action != policy.ActionAllow {
		t.Fatalf("expected clean visitor allow, got %+v", v)
	}
	// Honeypot-flagged visitor without pass cookie gets score-challenge (+25 >= threshold 25).
	v := p.Decide(policy.Request{IP: netip.MustParseAddr("8.8.8.8"), UA: "Mozilla/5.0", Path: "/", Honeypot: true})
	if v.Action != policy.ActionChallenge || v.Rule != "score-challenge" {
		t.Fatalf("expected score-challenge from honeypot weight, got %+v", v)
	}
	// Same visitor with pass cookie is exempt.
	if v := p.Decide(policy.Request{IP: netip.MustParseAddr("8.8.8.8"), UA: "Mozilla/5.0", Path: "/", Honeypot: true, Passed: []string{"challenge"}}); v.Action != policy.ActionAllow {
		t.Fatalf("pass-cookie holder penalised: %+v", v)
	}
}
