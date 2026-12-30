package policy

import (
	"net/netip"
	"testing"
)

const sample = `version: 1
default: challenge
mode: shadow
rules:
  - name: search-engines
    match:
      ua: ["Googlebot", "Bingbot"]
    action: allow
  - name: ai-training-crawlers
    match:
      ua: ["GPTBot", "CCBot", "Bytespider"]
    action: deny
    note: training crawlers
  - name: cloud-novel
    match:
      ip: ["20.0.0.0/8"]
      path: ["^/novel/"]
    action: challenge
  - name: owner
    match:
      ip: ["203.0.113.10"]
    action: allow
`

func mustLoad(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func ip(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func TestDecide(t *testing.T) {
	p := mustLoad(t, sample)

	cases := []struct {
		name   string
		req    Request
		action Action
		rule   string
	}{
		{
			name:   "Googlebot allowed",
			req:    Request{IP: ip("66.249.66.1"), UA: "Mozilla/5.0 (compatible; Googlebot/2.1)", Path: "/"},
			action: ActionAllow,
			rule:   "search-engines",
		},
		{
			name:   "GPTBot denied",
			req:    Request{IP: ip("20.171.1.2"), UA: "GPTBot/1.1", Path: "/novel/1"},
			action: ActionDeny,
			rule:   "ai-training-crawlers",
		},
		{
			name:   "lowercase ua still matches",
			req:    Request{IP: ip("8.8.8.8"), UA: "bytespider", Path: "/"},
			action: ActionDeny,
			rule:   "ai-training-crawlers",
		},
		{
			name:   "cloud ip on a novel page: ip and path both match",
			req:    Request{IP: ip("20.9.9.9"), UA: "curl/8.0", Path: "/novel/2"},
			action: ActionChallenge,
			rule:   "cloud-novel",
		},
		{
			name:   "cloud ip on the index: path does not match, falls to default",
			req:    Request{IP: ip("20.9.9.9"), UA: "curl/8.0", Path: "/index.html"},
			action: ActionChallenge,
			rule:   "default",
		},
		{
			name:   "owner allowed by a single-address rule",
			req:    Request{IP: ip("203.0.113.10"), UA: "Mozilla/5.0", Path: "/novel/1"},
			action: ActionAllow,
			rule:   "owner",
		},
		{
			name:   "unknown visitor falls to default",
			req:    Request{IP: ip("1.2.3.4"), UA: "Mozilla/5.0", Path: "/"},
			action: ActionChallenge,
			rule:   "default",
		},
		{
			name:   "unknown address never matches an ip rule",
			req:    Request{UA: "Mozilla/5.0", Path: "/novel/1"},
			action: ActionChallenge,
			rule:   "default",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := p.Decide(c.req)
			if got.Action != c.action || got.Rule != c.rule {
				t.Fatalf("got %s/%s, want %s/%s", got.Action, got.Rule, c.action, c.rule)
			}
		})
	}
}

func TestRuleOrderIsPriority(t *testing.T) {
	// When one request fits two rules, written order decides the outcome.
	s := `version: 1
default: deny
rules:
  - name: first
    match:
      ua: ["GPTBot"]
    action: allow
  - name: second
    match:
      ua: ["GPTBot"]
    action: deny
`
	p := mustLoad(t, s)
	got := p.Decide(Request{IP: ip("1.1.1.1"), UA: "GPTBot", Path: "/"})
	if got.Rule != "first" || got.Action != ActionAllow {
		t.Fatalf("first/allow should win, got %s/%s", got.Rule, got.Action)
	}
}

func TestDefaultsAndWarnings(t *testing.T) {
	p := mustLoad(t, `version: 1
rules:
  - name: r1
    match:
      ua: ["x"]
    action: deny
`)
	if p.Mode != ModeShadow {
		t.Fatalf("missing mode should fall back to shadow, got %s", p.Mode)
	}
	if p.Default != ActionChallenge {
		t.Fatalf("missing default should fall back to challenge, got %s", p.Default)
	}
	if len(p.Warnings()) != 2 {
		t.Fatalf("want 2 warnings, got %d: %v", len(p.Warnings()), p.Warnings())
	}
}

func TestASNMatching(t *testing.T) {
	p := mustLoad(t, `version: 1
default: allow
mode: enforce
rules:
  - name: aws-block
    match:
      asn: [16509]
    action: deny
  - name: mixed
    match:
      asn: [16509]
      ua: ["GPTBot"]
    action: challenge
`)
	if !p.UsesASN() || len(p.Warnings()) != 0 {
		t.Fatalf("expected UsesASN and no compile warnings, got %v %v", p.UsesASN(), p.Warnings())
	}

	// Without an ASN lookup, neither rule's asn condition can be satisfied, so
	// nothing is blocked on incomplete evidence.
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "Mozilla/5.0", Path: "/"}); v.Rule != "default" {
		t.Fatalf("without ASN lookup want default, got %s", v.Rule)
	}
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "GPTBot/1.2", Path: "/"}); v.Rule != "default" {
		t.Fatalf("mixed rule must not ignore its asn condition, got %s", v.Rule)
	}

	// Fixed lookup simulates 16509 (check -asn).
	p.UseASN(staticASN(16509))
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "Mozilla/5.0", Path: "/"}); v.Rule != "aws-block" {
		t.Fatalf("want aws-block, got %s", v.Rule)
	}
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "GPTBot/1.2", Path: "/"}); v.Rule != "aws-block" {
		t.Fatalf("aws-block comes first in policy order, got %s", v.Rule)
	}

	// Different ASN: neither rule matches.
	p.UseASN(staticASN(15169))
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "GPTBot/1.2", Path: "/"}); v.Rule != "default" {
		t.Fatalf("different ASN should fall through to default, got %s", v.Rule)
	}

	// Lookup returns 0 (IP not in database): never treated as a match.
	p.UseASN(staticASN(0))
	if v := p.Decide(Request{IP: ip("1.1.1.1"), UA: "GPTBot/1.2", Path: "/"}); v.Rule != "default" {
		t.Fatalf("unknown ASN (0) must not match, got %s", v.Rule)
	}

	// Invalid or unknown address never matches an ASN rule.
	p.UseASN(staticASN(16509))
	if v := p.Decide(Request{UA: "GPTBot/1.2", Path: "/"}); v.Rule != "default" {
		t.Fatalf("missing IP must not match an ASN rule, got %s", v.Rule)
	}
}

type staticASN int

func (s staticASN) Lookup(netip.Addr) int { return int(s) }

func TestParseErrors(t *testing.T) {
	bad := []struct {
		name string
		yaml string
	}{
		{"wrong version", "version: 2\ndefault: allow\n"},
		{"invalid default", "version: 1\ndefault: block\n"},
		{"invalid mode", "version: 1\nmode: aggressive\n"},
		{"rule without name", "version: 1\nrules:\n  - action: deny\n    match:\n      ua: [\"x\"]\n"},
		{"duplicate rule name", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      ua: [\"x\"]\n  - name: a\n    action: deny\n    match:\n      ua: [\"y\"]\n"},
		{"invalid action", "version: 1\nrules:\n  - name: a\n    action: drop\n    match:\n      ua: [\"x\"]\n"},
		{"no match condition", "version: 1\nrules:\n  - name: a\n    action: deny\n"},
		{"invalid ua regex", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      ua: [\"(\"]\n"},
		{"invalid ip", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      ip: [\"999.1.1.1\"]\n"},
		{"asn zero", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      asn: [0]\n"},
		{"asn negative", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      asn: [-5]\n"},
		{"asn too large", "version: 1\nrules:\n  - name: a\n    action: deny\n    match:\n      asn: [4294967296]\n"},
		{"unknown field (typo)", "version: 1\ndefualt: deny\n"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Parse([]byte(c.yaml)); err == nil {
				t.Fatalf("expected an error, got none")
			}
		})
	}
}
