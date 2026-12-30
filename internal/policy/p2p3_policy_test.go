package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/builtins"
)

func writePolicyFixture(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustLoadFile(t *testing.T, path string) *Policy {
	t.Helper()
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", path, err)
	}
	return p
}

func TestMatchMethodHeadersQueryCSSLoad(t *testing.T) {
	y := `version: 1
default: allow
rules:
  - name: post-with-token
    match:
      method: ["post", "PUT"]
      path: ["^/api/"]
      headers:
        X-Api-Client: ["^mobile$", "^partner$"]
      query:
        token: [".+"]
    action: deny

  - name: css-loaded-allowed
    match:
      css_load: true
      path: ["^/assets-gated"]
    action: allow

  - name: css-missing-deny
    match:
      css_load: false
      path: ["^/assets-gated"]
    action: challenge

  - name: empty-header-explicit
    match:
      path: ["^/empty-hdr$"]
      headers:
        X-Empty: ["^$"]
    action: deny
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.5")

	cases := []struct {
		name string
		req  Request
		want Action
	}{
		{"POST matches lower-case rule", Request{IP: ip, Path: "/api/v1", Method: "post", Headers: map[string][]string{"x-api-client": {"partner"}}, Query: map[string][]string{"token": {"abc"}}}, ActionDeny},
		{"PUT matches", Request{IP: ip, Path: "/api/v1", Method: "PUT", Headers: map[string][]string{"X-Api-Client": {"mobile"}}, Query: map[string][]string{"token": {"1"}}}, ActionDeny},
		{"GET does not match method", Request{IP: ip, Path: "/api/v1", Method: "GET", Headers: map[string][]string{"X-Api-Client": {"partner"}}, Query: map[string][]string{"token": {"abc"}}}, ActionAllow},
		{"unknown method never matches", Request{IP: ip, Path: "/api/v1", Method: "", Headers: map[string][]string{"X-Api-Client": {"partner"}}, Query: map[string][]string{"token": {"abc"}}}, ActionAllow},
		{"missing header never matches", Request{IP: ip, Path: "/api/v1", Method: "POST", Query: map[string][]string{"token": {"abc"}}}, ActionAllow},
		{"missing query param never matches", Request{IP: ip, Path: "/api/v1", Method: "POST", Headers: map[string][]string{"X-Api-Client": {"partner"}}, Query: nil}, ActionAllow},
		{"repeated query value one matches", Request{IP: ip, Path: "/api/v1", Method: "POST", Headers: map[string][]string{"X-Api-Client": {"partner"}}, Query: map[string][]string{"token": {"", "abc"}}}, ActionDeny},
		{"css_load true matches", Request{IP: ip, Path: "/assets-gated/a", CSSLoad: true}, ActionAllow},
		{"css_load false matches only when absent", Request{IP: ip, Path: "/assets-gated/a", CSSLoad: false}, ActionChallenge},
		{"absent header never matches ^$", Request{IP: ip, Path: "/empty-hdr", Headers: map[string][]string{}}, ActionAllow},
		{"present empty header matches ^$", Request{IP: ip, Path: "/empty-hdr", Headers: map[string][]string{"x-empty": {""}}}, ActionDeny},
	}
	for _, tc := range cases {
		if got := p.Decide(tc.req).Action; got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestMatchHeadersQueryValidation(t *testing.T) {
	bad := []string{
		`version: 1` + "\nrules:\n  - name: a\n    action: allow\n    match: { headers: {\"Bad Header\": [x]} }\n",
		`version: 1` + "\nrules:\n  - name: a\n    action: allow\n    match: { headers: {Referer: [], referer: [x]} }\n",
		`version: 1` + "\nrules:\n  - name: a\n    action: allow\n    match: { headers: {Referer: []} }\n",
		`version: 1` + "\nrules:\n  - name: a\n    action: allow\n    match: { query: {\"a&b\": [x]} }\n",
		`version: 1` + "\nrules:\n  - name: a\n    action: allow\n    match: { method: [\"BAD METHOD\"] }\n",
	}
	for i, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("bad case %d should have failed", i)
		}
	}
}

func TestImportBuiltinsAndLocal(t *testing.T) {
	dir := t.TempDir()
	writePolicyFixture(t, dir, "fragments/sub/inner.yaml", `
rules:
  - name: inner-bot
    match: { ua: ["InnerBot"] }
    action: deny
`)
	writePolicyFixture(t, dir, "fragments/outer.yaml", `
version: 1
rules:
  - name: outer-bot
    match: { path: ["^/private"] }
    action: challenge
  - import: sub/inner.yaml
`)
	policyPath := writePolicyFixture(t, dir, "policy.yaml", `
version: 1
default: allow
mode: enforce
rules:
  - import: builtin:keep-internet-working
  - import: builtin:ai-training-deny
  - import: fragments/outer.yaml
`)
	p := mustLoadFile(t, policyPath)
	if p.ImportsResolved() != 4 {
		t.Fatalf("imports resolved = %d, want 4", p.ImportsResolved())
	}
	if len(p.Rules) != 5 {
		t.Fatalf("merged rule count = %d, want 5", len(p.Rules))
	}

	ip := netip.MustParseAddr("203.0.113.1")
	if v := p.Decide(Request{IP: ip, Path: "/robots.txt", UA: "GPTBot"}); v.Action != ActionAllow || v.Rule != "bi-robots-and-sitemaps" {
		t.Errorf("robots: %+v", v)
	}
	if v := p.Decide(Request{IP: ip, Path: "/", UA: "Mozilla GPTBot/1.0"}); v.Action != ActionDeny {
		t.Errorf("GPTBot: %+v", v)
	}
	if v := p.Decide(Request{IP: ip, Path: "/private/1", UA: "Mozilla"}); v.Action != ActionChallenge {
		t.Errorf("outer: %+v", v)
	}
	if v := p.Decide(Request{IP: ip, Path: "/", UA: "InnerBot/2"}); v.Action != ActionDeny || v.Rule != "inner-bot" {
		t.Errorf("inner: %+v", v)
	}

	h1 := p.Hash()
	writePolicyFixture(t, dir, "fragments/sub/inner.yaml", `
rules:
  - name: inner-bot
    match: { ua: ["DifferentBot"] }
    action: deny
`)
	p2 := mustLoadFile(t, policyPath)
	if p2.Hash() == h1 {
		t.Errorf("editing imported fragment did not change policy hash")
	}
	simpleRaw := []byte("version: 1\ndefault: allow\nrules:\n  - name: x\n    match: {ua: [bot]}\n    action: deny\n")
	simpleP, err := Parse(simpleRaw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(simpleRaw)
	if simpleP.Hash() != hex.EncodeToString(sum[:]) {
		t.Errorf("non-import policy hash must stay sha256 of file bytes")
	}
}

func TestImportAntiTraversalAndSafety(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	secret := writePolicyFixture(t, outsideDir, "secret.yaml", "rules:\n  - name: stolen\n    match: {ua: [x]}\n    action: allow\n")

	cases := map[string]struct {
		body string
		want string
	}{
		"parent traversal":       {"rules:\n  - import: ../" + filepath.Base(outsideDir) + "/secret.yaml\n", "escapes the policy directory"},
		"deep parent traversal":  {"rules:\n  - import: sub/../../" + filepath.Base(outsideDir) + "/secret.yaml\n", "escapes the policy directory"},
		"absolute path":          {"rules:\n  - import: " + secret + "\n", "not an absolute path"},
		"non yaml extension":     {"rules:\n  - import: ../go.mod\n", "must end in .yaml or .yml"},
		"txt inside root":        {"rules:\n  - import: notes.txt\n", ".yaml or .yml"},
		"fragment with mode":     {"rules:\n  - import: badmode.yaml\n", "mode"},
		"fragment with default":  {"rules:\n  - import: baddefault.yaml\n", "default"},
		"import plus match":      {"rules:\n  - import: ok.yaml\n    match: {ua: [x]}\n", "cannot also set"},
		"unknown builtin":        {"rules:\n  - import: builtin:no-such-pack\n", "unknown builtin"},
		"builtin path traversal": {"rules:\n  - import: builtin:../../etc/hosts\n", "unknown builtin"},
		"unknown field typo":     {"rules:\n  - name: r\n    macth: {ua: [x]}\n    action: allow\n", "macth"},
		"oversize fragment":      {"rules:\n  - import: big.yaml\n", "larger than"},
	}
	writePolicyFixture(t, root, "badmode.yaml", "mode: enforce\nrules:\n  - name: x\n    match: {ua: [a]}\n    action: allow\n")
	writePolicyFixture(t, root, "baddefault.yaml", "default: allow\nrules:\n  - name: x\n    match: {ua: [a]}\n    action: allow\n")
	writePolicyFixture(t, root, "ok.yaml", "rules:\n  - name: ok\n    match: {ua: [a]}\n    action: allow\n")
	writePolicyFixture(t, root, "notes.txt", "hi")
	writePolicyFixture(t, root, "big.yaml", "#"+strings.Repeat("x", 1024*1024)+"\n")

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(root, "pol-"+strings.NewReplacer("/", "_", " ", "_").Replace(name)+".yaml")
			if err := os.WriteFile(p, []byte("version: 1\n"+tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}

	linkEsc := filepath.Join(root, "escape.yaml")
	if err := os.Symlink(secret, linkEsc); err != nil {
		t.Fatal(err)
	}
	pEsc := writePolicyFixture(t, root, "pol-symlink-esc.yaml", "version: 1\nrules:\n  - import: escape.yaml\n")
	if _, err := Load(pEsc); err == nil || !strings.Contains(err.Error(), "symlink outside") {
		t.Fatalf("symlink escape: err = %v", err)
	}

	linkOK := filepath.Join(root, "link-ok.yaml")
	if err := os.Symlink(filepath.Join(root, "ok.yaml"), linkOK); err != nil {
		t.Fatal(err)
	}
	pOK := writePolicyFixture(t, root, "pol-symlink-ok.yaml", "version: 1\nrules:\n  - import: link-ok.yaml\n")
	if _, err := Load(pOK); err != nil {
		t.Fatalf("safe symlink inside root should work: %v", err)
	}

	writePolicyFixture(t, root, "a.yaml", "rules:\n  - import: b.yaml\n")
	writePolicyFixture(t, root, "b.yaml", "rules:\n  - import: a.yaml\n")
	pc := writePolicyFixture(t, root, "pol-cycle.yaml", "version: 1\nrules:\n  - import: a.yaml\n")
	if _, err := Load(pc); err == nil || !strings.Contains(err.Error(), "import cycle") {
		t.Fatalf("cycle: err = %v", err)
	}

	for i := 0; i < maxImportDepth+3; i++ {
		writePolicyFixture(t, root, fmt.Sprintf("d%d.yaml", i), fmt.Sprintf("rules:\n  - import: d%d.yaml\n", i+1))
	}
	pd := writePolicyFixture(t, root, "pol-depth.yaml", "version: 1\nrules:\n  - import: d0.yaml\n")
	if _, err := Load(pd); err == nil || !strings.Contains(err.Error(), "maximum depth") {
		t.Fatalf("depth: err = %v", err)
	}

	if _, err := Parse([]byte("version: 1\nrules:\n  - import: ok.yaml\n")); err == nil || !strings.Contains(err.Error(), "base policy file") {
		t.Fatalf("in-memory local import must fail clearly, got %v", err)
	}
}

func TestImportConflictingRulesRefusedAndIdenticalDeduped(t *testing.T) {
	dir := t.TempDir()
	frag := "rules:\n  - name: shared\n    match: {ua: [x]}\n    action: deny\n"
	writePolicyFixture(t, dir, "f1.yaml", frag)
	writePolicyFixture(t, dir, "f2.yaml", frag)
	pSame := writePolicyFixture(t, dir, "same.yaml", "version: 1\nrules:\n  - import: f1.yaml\n  - import: f2.yaml\n")
	p := mustLoadFile(t, pSame)
	if len(p.Rules) != 1 {
		t.Fatalf("identical imported rule should dedupe, got %d rules", len(p.Rules))
	}

	writePolicyFixture(t, dir, "f3.yaml", "rules:\n  - name: shared\n    match: {ua: [y]}\n    action: allow\n")
	pDiff := writePolicyFixture(t, dir, "diff.yaml", "version: 1\nrules:\n  - import: f1.yaml\n  - import: f3.yaml\n")
	if _, err := Load(pDiff); err == nil || !strings.Contains(err.Error(), `"shared"`) {
		t.Fatalf("conflicting import must fail naming the rule, got %v", err)
	}
}

func TestLeakyBucketLimitsAndLoopSafety(t *testing.T) {
	y := `version: 1
default: allow
mode: enforce
limits:
  rate_per_min: 60
  burst: 2
  max_entries: 256
  exempt_paths: ["^/robots\\.txt$"]
rules:
  - name: passed-challenge
    match: { verified: ["challenge"] }
    action: allow
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	ip := netip.MustParseAddr("198.51.100.7")
	req := Request{IP: ip, Path: "/", UA: "curl/8"}

	if v := p.DecideAt(req, t0); v.Action != ActionAllow {
		t.Fatalf("req 1 = %+v", v)
	}
	if v := p.DecideAt(req, t0); v.Action != ActionAllow {
		t.Fatalf("req 2 = %+v", v)
	}
	v3 := p.DecideAt(req, t0)
	if v3.Action != ActionChallenge || v3.Rule != "rate-limit" {
		t.Fatalf("req 3 should be rate-limit challenge, got %+v", v3)
	}
	if v := p.DecideAt(req, t0.Add(time.Second)); v.Action != ActionAllow {
		t.Fatalf("after 1s refill = %+v", v)
	}
	for i := 0; i < 20; i++ {
		if v := p.DecideAt(Request{IP: ip, Path: "/robots.txt"}, t0); v.Action != ActionAllow {
			t.Fatalf("exempt path hit limiter: %+v", v)
		}
	}
	for i := 0; i < 50; i++ {
		vp := p.DecideAt(Request{IP: ip, Path: "/", Passed: []string{"challenge"}}, t0)
		if vp.Action == ActionChallenge && vp.Rule == "rate-limit" {
			t.Fatalf("passed visitor got rate-limit challenge loop: %+v", vp)
		}
	}
	for i := 0; i < 50; i++ {
		if v := p.DecideAt(Request{Path: "/"}, t0).Rule; v == "rate-limit" {
			t.Fatalf("unknown IP rate limited")
		}
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 3000; i++ {
				addr := netip.AddrFrom4([4]byte{byte(10 + g), byte(i >> 16), byte(i >> 8), byte(i)})
				p.DecideAt(Request{IP: addr, Path: "/"}, t0)
			}
		}(g)
	}
	wg.Wait()
	maxTotal := limitShardCount * max(8, 256/limitShardCount)
	if got := p.limiter.size(); got > maxTotal {
		t.Fatalf("limiter tracked %d buckets, exceeds cap %d", got, maxTotal)
	}
}

func TestLeakyBucketDenyAndIPPrefix(t *testing.T) {
	y := `version: 1
default: allow
limits:
  rate_per_min: 60
  burst: 1
  key: ip_prefix
  action: deny
rules:
  - name: already-denied
    match: { path: ["^/bad"] }
    action: deny
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	a := netip.MustParseAddr("203.0.113.10")
	b := netip.MustParseAddr("203.0.113.11")
	p.DecideAt(Request{IP: a, Path: "/"}, t0)
	v := p.DecideAt(Request{IP: b, Path: "/"}, t0)
	if v.Action != ActionDeny || v.Rule != "rate-limit" {
		t.Fatalf("same /24 should share bucket and hit deny action: %+v", v)
	}
	if vd := p.DecideAt(Request{IP: b, Path: "/bad"}, t0); vd.Action != ActionDeny {
		t.Fatalf("deny action: %+v", vd)
	}

	for _, s := range []string{
		"version: 1\nlimits: {rate_per_min: 0}\n",
		"version: 1\nlimits: {rate_per_min: 10, action: allow}\n",
		"version: 1\nlimits: {rate_per_min: 10, key: subnet}\n",
		"version: 1\nlimits: {rate_per_min: 10, ttl: bogus}\n",
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("expected limits validation error for %q", s)
		}
	}
}

func TestThresholdsAndWeightScoring(t *testing.T) {
	y := `version: 1
default: allow
mode: enforce
thresholds:
  challenge: 10
  deny: 20
rules:
  - name: infrastructure
    match: { path: ["^/robots\\.txt$"] }
    action: allow

  - name: bot-ua
    match: { ua: ["curl", "python"] }
    weight: 8

  - name: scanner-query
    match: { query: { debug: ["1"] } }
    weight: 15

  - name: css-probe-reward
    match: { css_load: true }
    weight: -5
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.44")

	v0 := p.Decide(Request{IP: ip, Path: "/"})
	if v0.Action != ActionAllow || !v0.Scored || v0.Score != 0 || v0.Rule != "score-default" {
		t.Fatalf("score 0: %+v", v0)
	}
	if v := p.Decide(Request{IP: ip, UA: "curl/8", Path: "/"}); v.Action != ActionAllow || v.Score != 8 {
		t.Fatalf("curl only score=8: %+v", v)
	}
	v23 := p.Decide(Request{IP: ip, UA: "curl/8", Path: "/", Query: map[string][]string{"debug": {"1"}}})
	if v23.Action != ActionDeny || v23.Score != 23 || v23.Rule != "score-deny" {
		t.Fatalf("score 23 should deny: %+v", v23)
	}
	v18 := p.Decide(Request{IP: ip, UA: "curl/8", Path: "/", Query: map[string][]string{"debug": {"1"}}, CSSLoad: true})
	if v18.Action != ActionChallenge || v18.Score != 18 || v18.Rule != "score-challenge" {
		t.Fatalf("score 18 should challenge: %+v", v18)
	}
	vg := p.Decide(Request{IP: ip, UA: "curl/8", Path: "/robots.txt", Query: map[string][]string{"debug": {"1"}}})
	if vg.Action != ActionAllow || vg.Rule != "infrastructure" {
		t.Fatalf("explicit action rule should take precedence: %+v", vg)
	}

	bad := []string{
		"version: 1\nrules:\n  - name: a\n    weight: 5\n    match: {ua: [x]}\n",
		"version: 1\nthresholds: {challenge: 5}\nrules:\n  - name: a\n    action: deny\n    weight: 5\n    match: {ua: [x]}\n",
		"version: 1\nthresholds: {challenge: 5}\nrules:\n  - name: a\n    match: {ua: [x]}\n",
		"version: 1\nthresholds: {challenge: 0}\nrules:\n",
		"version: 1\nthresholds: {challenge: 10, deny: 10}\nrules:\n",
	}
	for i, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("bad scoring config %d should fail", i)
		}
	}
}

func TestBuiltinsParseAndCatalogue(t *testing.T) {
	dir := t.TempDir()
	for _, name := range builtins.Names() {
		p := writePolicyFixture(t, dir, name+".yaml", "version: 1\ndefault: allow\nrules:\n  - import: builtin:"+name+"\n")
		bp, err := Load(p)
		if err != nil {
			t.Fatalf("builtin %s failed to load: %v", name, err)
		}
		if len(bp.Rules) == 0 {
			t.Fatalf("builtin %s produced 0 rules", name)
		}
	}
}
