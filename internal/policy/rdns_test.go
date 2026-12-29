package policy

import (
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

type stubRDNS map[string]map[string]bool

func (s stubRDNS) Contains(provider string, addr netip.Addr) bool {
	return s[provider][addr.Unmap().String()]
}

const rdnsYAML = `version: 1
default: allow
rules:
  - name: baidu-real
    match:
      ua: ["Baiduspider"]
      verified: ["baiduspider"]
    action: allow
  - name: baidu-fake
    match:
      ua: ["Baiduspider"]
    action: deny
  - name: either-engine
    match:
      verified: ["googlebot", "yandexbot"]
    action: allow
`

func TestVerifiedAcceptsDNSProvidersAndUsesTheCache(t *testing.T) {
	set := mustSet(t)
	p, err := ParseWith([]byte(rdnsYAML), set)
	if err != nil {
		t.Fatalf("verified must accept reverse-DNS providers alongside range providers: %v", err)
	}
	p.UseRDNS(stubRDNS{
		"baiduspider": {"220.181.108.75": true},
		"yandexbot":   {"5.255.255.10": true},
	})

	if got := p.RDNSProviders(); len(got) != 2 || got[0] != "baiduspider" || got[1] != "yandexbot" {
		t.Fatalf("RDNSProviders() = %v", got)
	}

	baiduIP := netip.MustParseAddr("220.181.108.75")
	ua := "Mozilla/5.0 (compatible; Baiduspider/2.0)"
	if v := p.Decide(Request{IP: baiduIP, UA: ua, Path: "/"}); v.Rule != "baidu-real" {
		t.Fatalf("cached verified Baiduspider got rule %q, want baidu-real", v.Rule)
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("203.0.113.7"), UA: ua, Path: "/"}); v.Rule != "baidu-fake" {
		t.Fatalf("unverified Baiduspider got rule %q, want baidu-fake", v.Rule)
	}

	// OR inside verified: range-table hit passes without rDNS, rDNS hit passes
	// without the range table.
	if v := p.Decide(Request{IP: netip.MustParseAddr("66.249.66.1"), Path: "/"}); v.Rule != "either-engine" {
		t.Fatalf("range-table member of OR-list did not match: %q", v.Rule)
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("5.255.255.10"), Path: "/"}); v.Rule != "either-engine" {
		t.Fatalf("rDNS member of OR-list did not match: %q", v.Rule)
	}
}

func TestVerifiedWithoutRDNSFallsBackClosed(t *testing.T) {
	// A policy loaded without UseRDNS (for example by a bare library caller)
	// must not verify a DNS provider by accident: the rule cannot match.
	p, err := Parse([]byte(rdnsYAML))
	if err != nil {
		t.Fatal(err)
	}
	v := p.Decide(Request{IP: netip.MustParseAddr("220.181.108.75"), UA: "Baiduspider", Path: "/"})
	if v.Rule != "baidu-fake" {
		t.Fatalf("with no rDNS cache, rule %q matched; want fail-closed baidu-fake", v.Rule)
	}
}

func mustSet(t *testing.T) *verify.Set {
	t.Helper()
	s, err := verify.Parse([]byte(verifiedTable))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
