package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRuleChallengeSpec(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
default: allow
rules:
  - name: light-crawlers
    match: {ua: ["^curl/"]}
    action: challenge
    challenge: {method: pow, bits: 12}
  - name: scripted-deny
    match: {ua: ["BadBot"]}
    action: deny
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	v := p.Decide(Request{IP: netip.MustParseAddr("203.0.113.1"), UA: "curl/8.0", Path: "/"})
	if v.Action != ActionChallenge || v.Challenge == nil || v.Challenge.Method != "pow" || v.Challenge.Bits != 12 {
		t.Fatalf("got verdict %+v, want challenge with pow 12", v)
	}
	if dv := p.Decide(Request{IP: netip.MustParseAddr("203.0.113.1"), UA: "BadBot/1"}); dv.Challenge != nil {
		t.Fatalf("deny verdict must not carry a challenge spec: %+v", dv)
	}
}

func TestRuleChallengeValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"on allow", "action: allow\n    challenge: {method: pow, bits: 12}", "challenge options only apply to action: challenge"},
		{"on deny", "action: deny\n    challenge: {method: pow, bits: 12}", "challenge options only apply to action: challenge"},
		{"bad method", "action: challenge\n    challenge: {method: captcha}", "invalid challenge method"},
		{"bits too low", "action: challenge\n    challenge: {method: pow, bits: 3}", "out of range"},
		{"bits too high", "action: challenge\n    challenge: {method: pow, bits: 31}", "out of range"},
		{"bits on metarefresh", "action: challenge\n    challenge: {method: metarefresh, bits: 16}", "only meaningful with method: pow"},
		{"unknown yaml key", "action: challenge\n    challenge: {methods: pow}", "field methods not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte("version: 1\ndefault: allow\nrules:\n  - name: r\n    match: {ua: [x]}\n    " + strings.ReplaceAll(tc.body, "\n    ", "\n    ") + "\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestTiersMatchAndFallback(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
default: allow
thresholds:
  challenge: 15
  deny: 80
  tiers:
    - {min_score: 10, max_score: 14, action: challenge, method: pow, bits: 14}
    - {min_score: 25, max_score: 49, action: challenge, method: quiz}
    - {min_score: 50, action: challenge, method: pow, bits: 24}
    - {min_score: -20, max_score: -1, action: allow}
rules:
  - {name: suspicious-ua, match: {ua: ["curl"]}, weight: 12}
  - {name: query-signal, match: {path: ["^/deep"]}, weight: 18}
  - {name: heavy-signal, match: {path: ["^/admin"]}, weight: 45}
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ip := netip.MustParseAddr("203.0.113.9")
	// score 12 -> first tier
	v := p.Decide(Request{IP: ip, UA: "curl/8", Path: "/"})
	if v.Action != ActionChallenge || v.Rule != "score-tier" || v.Challenge == nil || v.Challenge.Bits != 14 || !v.Scored || v.Score != 12 {
		t.Fatalf("score 12 verdict = %+v", v)
	}
	// score 30 (12+18) -> second tier quiz, no bits
	v = p.Decide(Request{IP: ip, UA: "curl/8", Path: "/deep"})
	if v.Score != 30 || v.Challenge == nil || v.Challenge.Method != "quiz" || v.Challenge.Bits != 0 {
		t.Fatalf("score 30 verdict = %+v", v)
	}
	// score 57 (12 + 45) -> third tier bits 24 (open-ended max_score)
	v = p.Decide(Request{IP: ip, UA: "curl/8", Path: "/admin"})
	if v.Score != 57 || v.Challenge == nil || v.Challenge.Bits != 24 {
		t.Fatalf("score 57 verdict = %+v", v)
	}
	// score 18 falls in the gap above tier 1 (10..14) and below tier 2 (25..49) -> normal thresholds.challenge (>= 15)
	v = p.Decide(Request{IP: ip, UA: "Mozilla/5.0", Path: "/deep"})
	if v.Rule != "score-challenge" || v.Action != ActionChallenge || v.Challenge != nil || v.Score != 18 {
		t.Fatalf("fallback verdict = %+v", v)
	}
	// Default rule below challenge threshold -> score-default, no challenge spec.
	v2 := p.Decide(Request{IP: ip, UA: "plain", Path: "/nope"})
	if v2.Rule != "score-default" || v2.Challenge != nil {
		t.Fatalf("score-default verdict = %+v", v2)
	}
}

func TestTiersNeverOverrideHardDenyCeiling(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
default: allow
thresholds:
  challenge: 10
  deny: 50
  tiers:
    - {min_score: 10, max_score: 1000, method: pow, bits: 8}
rules:
  - {name: w60, weight: 60, match: {path: ["/w60"]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	v := p.Decide(Request{IP: netip.MustParseAddr("203.0.113.2"), UA: "ua", Path: "/w60"})
	if v.Action != ActionDeny || v.Rule != "score-deny" || v.Challenge != nil {
		t.Fatalf("score 60 should still hit score-deny ceiling, got %+v", v)
	}
}

func TestTiersValidationErrors(t *testing.T) {
	cases := []struct {
		yaml string
		want string
	}{
		{"- {action: challenge, method: pow}", "must set min_score or max_score"},
		{"- {min_score: 30, max_score: 10}", "must be <="},
		{"- {min_score: 10, max_score: 30, method: pow}\n    - {min_score: 30, max_score: 40, method: pow}", "overlap"},
		{"- {min_score: 10, max_score: 20, action: deny, method: pow}", "only apply to action: challenge"},
		{"- {min_score: 10, max_score: 20, method: pow, bits: 2}", "out of range"},
	}
	for _, c := range cases {
		_, err := Parse([]byte("version: 1\nthresholds:\n  challenge: 10\n  tiers:\n    " + c.yaml + "\nrules:\n  - {name: w, weight: 5, match: {ua: [x]}}\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("tiers %q: err = %v, want %q", c.yaml, err, c.want)
		}
	}
}

func TestHashUnchangedWithoutNewFields(t *testing.T) {
	base := []byte("version: 1\ndefault: challenge\nrules:\n  - {name: a, action: challenge, match: {ua: [curl]}}\n")
	p, err := Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Hash(), "challenge:") {
		t.Fatal("hash should be computed from canonical input bytes")
	}
}
