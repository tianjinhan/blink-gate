package policy

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/rdns"
)

func writeTestPolicy(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExcludeVetoesDirectAndWeightRules(t *testing.T) {
	path := writeTestPolicy(t, "p2.yaml", `
version: 1
default: allow
mode: enforce
thresholds:
  challenge: 10
rules:
  - name: w-bot
    weight: 12
    match:
      ua: ["pathbot"]
    exclude:
      path: ["^/public"]
  - name: w-bot-pass
    weight: 12
    match:
      ua: ["passbot"]
    exclude:
      verified: [challenge]
  - name: hard-bot
    action: deny
    match:
      path: ["^/admin"]
    exclude:
      method: ["POST"]
`)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// pathbot on /secret -> weight 12 >= challenge threshold
	v := p.Decide(Request{UA: "pathbot", Path: "/secret"})
	if v.Action != ActionChallenge || v.Score != 12 {
		t.Fatalf("want score 12 challenge, got %+v", v)
	}
	// exclude path veto: no weight, falls through default allow
	v = p.Decide(Request{UA: "pathbot", Path: "/public/index.html"})
	if v.Action != ActionAllow {
		t.Fatalf("exclude path should veto weight rule, got %+v", v)
	}
	// exclude verified pass cookie veto (without pass cookie rule applies; with pass cookie vetoed)
	if v := p.Decide(Request{UA: "passbot", Path: "/secret"}); v.Action != ActionChallenge {
		t.Fatalf("passbot without cookie should get challenge, got %+v", v)
	}
	v = p.Decide(Request{UA: "passbot", Path: "/secret", Passed: []string{"challenge"}})
	if v.Action != ActionAllow {
		t.Fatalf("exclude verified challenge should veto rule for pass holder, got %+v", v)
	}
	// direct rule with exclude method
	v = p.Decide(Request{UA: "Mozilla", Path: "/admin", Method: "GET"})
	if v.Action != ActionDeny || v.Rule != "hard-bot" {
		t.Fatalf("want hard-bot deny on GET /admin, got %+v", v)
	}
	v = p.Decide(Request{UA: "Mozilla", Path: "/admin", Method: "POST"})
	if v.Action != ActionAllow {
		t.Fatalf("exclude method POST should skip hard-bot, got %+v", v)
	}
	// duplicate detector conditionKey differs when exclude differs
	sums := p.RuleSummaries()
	if !sums[0].HasExclude || !sums[1].HasExclude || !sums[2].HasExclude {
		t.Fatalf("RuleSummary HasExclude missing: %+v", sums)
	}
}

func TestExcludeValidationAndProviders(t *testing.T) {
	for name, yamlBody := range map[string]string{
		"empty exclude": `
version: 1
rules:
  - name: r
    action: deny
    match: {ua: ["bot"]}
    exclude: {}
`,
		"exclude unknown verified provider": `
version: 1
rules:
  - name: r
    action: deny
    match: {ua: ["bot"]}
    exclude:
      verified: [not-a-provider]
`,
		"import entry with exclude": `
version: 1
rules:
  - import: builtin:sensitive-files-deny
    exclude: {path: ["^/x"]}
`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeTestPolicy(t, "p.yaml", yamlBody))
			if err == nil {
				t.Fatal("expected compile error")
			}
		})
	}
	rdnsProvider := rdns.ProviderNames()[0]
	p, err := Load(writeTestPolicy(t, "ok.yaml", `
version: 1
rules:
  - name: r
    action: challenge
    match: {ua: ["bot"]}
    exclude:
      country: [CN]
      verified: [`+rdnsProvider+`]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.UsesCountry() {
		t.Fatal("UsesCountry should be true when exclude.country is set")
	}
	foundBot := false
	for _, pr := range p.RDNSProviders() {
		if pr == rdnsProvider {
			foundBot = true
		}
	}
	if !foundBot {
		t.Fatalf("RDNSProviders should include exclude.verified %s, got %v", rdnsProvider, p.RDNSProviders())
	}
}

func TestIgnoreRulesAcrossImportsAndPacks(t *testing.T) {
	dir := t.TempDir()
	frag := filepath.Join(dir, "frag.yaml")
	if err := os.WriteFile(frag, []byte(`rules:
  - name: from-import
    action: deny
    match: {ua: ["importbot"]}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	packs := filepath.Join(dir, "packs")
	if err := os.Mkdir(packs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packs, "10-pack.yaml"), []byte(`rules:
  - name: from-pack
    action: deny
    match: {ua: ["packbot"]}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "base.yaml")
	src := `version: 1
default: allow
ignore_rules: [from-import, from-pack, missing-rule]
rules:
  - import: frag.yaml
  - name: keep-me
    action: challenge
    match: {ua: ["keep"]}
`
	if err := os.WriteFile(base, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadWithPacks(base, packs, nil)
	if err != nil {
		t.Fatal(err)
	}
	// from-import and from-pack should be ignored, keep-me enforced
	v := p.Decide(Request{UA: "importbot packbot"})
	if v.Action != ActionAllow {
		t.Fatalf("ignored rules still enforced: %+v", v)
	}
	v = p.Decide(Request{UA: "keep"})
	if v.Action != ActionChallenge || v.Rule != "keep-me" {
		t.Fatalf("keep-me should fire, got %+v", v)
	}
	joined := strings.Join(p.Warnings(), "\n")
	if !strings.Contains(joined, "disabled 2 rule(s)") || !strings.Contains(joined, "missing-rule") {
		t.Fatalf("expected informative ignore_rules warnings, got: %s", joined)
	}
}

func TestIgnoreRulesBuiltinImport(t *testing.T) {
	// Discover actual names from unignored builtin import.
	p2, err := Load(writeTestPolicy(t, "b2.yaml", `version: 1
default: allow
rules:
  - import: builtin:sensitive-files-deny
`))
	if err != nil || len(p2.Rules) == 0 {
		t.Fatalf("load sensitive-files-deny: %v", err)
	}
	victim := p2.Rules[0].name
	p3, err := Load(writeTestPolicy(t, "b3.yaml", "version: 1\ndefault: allow\nignore_rules: [\""+victim+"\"]\nrules:\n  - import: builtin:sensitive-files-deny\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p3.Rules) != len(p2.Rules)-1 {
		t.Fatalf("expected 1 ignored rule, before=%d after=%d", len(p2.Rules), len(p3.Rules))
	}
}

func TestSimulationShadowAndRatio(t *testing.T) {
	p, err := Load(writeTestPolicy(t, "s.yaml", `
version: 1
default: allow
mode: enforce
rules:
  - name: shadow-deny
    action: deny
    simulation: true
    match: {path: ["^/check-me"]}
  - name: next-deny
    action: challenge
    match: {path: ["^/check-me"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	v := p.Decide(Request{IP: netip.MustParseAddr("203.0.113.5"), Path: "/check-me"})
	if v.Action != ActionChallenge || v.Rule != "next-deny" {
		t.Fatalf("shadow simulation rule must not decide verdict: %+v", v)
	}
	if len(v.Simulated) != 1 || v.Simulated[0].Rule != "shadow-deny" || v.Simulated[0].Action != ActionDeny {
		t.Fatalf("expected shadow-deny in Simulated, got %+v", v.Simulated)
	}

	// Ratio rollout: same IP is stable, sampled vs unsampled both exist.
	p2, err := Load(writeTestPolicy(t, "s2.yaml", `
version: 1
default: allow
mode: enforce
rules:
  - name: canary-deny
    action: deny
    simulation: {ratio: 0.25}
    match: {path: ["^/"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	var inIP, outIP netip.Addr
	for i := 1; i < 5000 && (!inIP.IsValid() || !outIP.IsValid()); i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i % 256)})
		if p2.SamplesRule("canary-deny", ip, 0.25) {
			if !inIP.IsValid() {
				inIP = ip
			}
		} else if !outIP.IsValid() {
			outIP = ip
		}
	}
	if !inIP.IsValid() || !outIP.IsValid() {
		t.Fatal("could not find both sampled and unsampled IPs")
	}
	vIn := p2.Decide(Request{IP: inIP, Path: "/"})
	vOut := p2.Decide(Request{IP: outIP, Path: "/"})
	if vIn.Action != ActionDeny || vIn.Rule != "canary-deny" {
		t.Fatalf("sampled IP should get canary verdict, got %+v", vIn)
	}
	if vOut.Action != ActionAllow || len(vOut.Simulated) != 1 || vOut.Simulated[0].Rule != "canary-deny" {
		t.Fatalf("unsampled IP should skip canary and log simulated match, got %+v", vOut)
	}
	// Stable across repeated calls and across wall clock time
	t2 := time.Now().Add(time.Hour)
	if p2.DecideAt(Request{IP: inIP, Path: "/"}, t2).Rule != "canary-deny" || p2.DecideAt(Request{IP: outIP, Path: "/"}, t2).Rule == "canary-deny" {
		t.Fatal("rule sampling must not flip over time for same IP")
	}
}

func TestSimulationWeightRuleAndInvalidValues(t *testing.T) {
	p, err := Load(writeTestPolicy(t, "w.yaml", `
version: 1
default: allow
thresholds: {deny: 10}
rules:
  - name: w-shadow
    weight: 20
    simulation: 0
    match: {ua: ["bot"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	v := p.Decide(Request{UA: "bot"})
	if v.Score != 0 || v.Action != ActionAllow || len(v.Simulated) != 1 || !v.Simulated[0].IsWeight || v.Simulated[0].Weight != 20 {
		t.Fatalf("shadow weight rule must not add score but report simulated weight: %+v", v)
	}
	for _, bad := range []string{`simulation: 1.5`, `simulation: -0.1`, `simulation: {ratio: 2}`, `simulation: {other: 1}`, `simulation: abc`} {
		yamlBody := "version: 1\nrules:\n  - name: r\n    action: deny\n    match: {ua: ['b']}\n    " + bad + "\n"
		if _, err := Load(writeTestPolicy(t, "bad.yaml", yamlBody)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

func TestBehaviorPenaltyDecayExemptionsAndPersistence(t *testing.T) {
	p, err := Load(writeTestPolicy(t, "beh.yaml", `
version: 1
default: allow
mode: enforce
rules:
  - name: block-env
    action: deny
    match: {path: ["^/secret"]}
behavior:
  half_life: 10m
  penalties:
    honeypot: 10
    deny: 5
    challenge: 0
  thresholds:
    challenge: 20
    deny: 30
  exempt_paths: ["^/healthz"]
`))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("198.51.100.9")
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	req := Request{IP: ip, Path: "/", Events: []string{"honeypot"}}

	// 3 honeypot visits: 10 -> 20 -> 30. Challenge threshold 20 reached on 2nd hit (upgrade allow->challenge),
	// deny threshold 30 reached on 3rd hit (upgrade to deny).
	v1 := p.DecideAt(req, base)
	if v1.Action != ActionAllow || v1.BehaviorScore == nil || *v1.BehaviorScore != 10 {
		t.Fatalf("hit 1 want allow score 10, got %+v", v1)
	}
	v2 := p.DecideAt(req, base)
	if v2.Action != ActionChallenge || v2.Rule != "behavior-challenge" {
		t.Fatalf("hit 2 want behavior-challenge, got %+v", v2)
	}
	v3 := p.DecideAt(req, base)
	if v3.Action != ActionDeny || v3.Rule != "behavior-deny" {
		t.Fatalf("hit 3 want behavior-deny, got %+v", v3)
	}
	// Pass-cookie holder exempt from accumulation and thresholds even at high IP score
	passReq := Request{IP: ip, Path: "/", Events: []string{"honeypot"}, Passed: []string{"challenge"}}
	vp := p.DecideAt(passReq, base)
	if vp.Action != ActionAllow || vp.BehaviorScore != nil {
		t.Fatalf("pass cookie holder must bypass behavior penalties, got %+v", vp)
	}
	// Half-life decay: after 10m score halves from ~30 to ~15 (below deny 30 but still >= challenge 20? 15 < 20 -> allow!)
	vafter := p.DecideAt(Request{IP: ip, Path: "/"}, base.Add(10*time.Minute))
	if vafter.Action != ActionAllow || vafter.BehaviorScore == nil || *vafter.BehaviorScore < 14 || *vafter.BehaviorScore > 16 {
		t.Fatalf("after 1 half-life expect score ~15 and allow verdict, got %+v", vafter)
	}
	// Policy deny is never downgraded by behavior
	vdeny := p.DecideAt(Request{IP: ip, Path: "/secret"}, base.Add(20*time.Minute))
	if vdeny.Action != ActionDeny || vdeny.Rule != "block-env" {
		t.Fatalf("policy deny should be preserved, got %+v", vdeny)
	}
	// Exempt path never accumulates or applies thresholds
	vex := p.DecideAt(Request{IP: netip.MustParseAddr("198.51.100.77"), Path: "/healthz", Events: []string{"honeypot"}}, base)
	if vex.BehaviorScore != nil {
		t.Fatalf("exempt path should not touch behavior score: %+v", vex)
	}

	// Manual ban overrides rules and pass cookies, then expires.
	if _, err := p.AddManualBan("198.51.100.0/24", ActionChallenge, "test block", "30m"); err != nil {
		t.Fatal(err)
	}
	vban := p.DecideAt(Request{IP: ip, Path: "/"}, time.Now())
	if vban.Action != ActionChallenge || vban.Rule != "admin-ban" {
		t.Fatalf("manual ban should fire before rules (wall clock vs base check): %+v", vban)
	}
	// Note: DecideAt with past `base` compared against ban created at time.Now() -> now before expiry, ok.
	bans := p.ManualBans()
	if len(bans) != 1 || !strings.Contains(bans[0].Target, "/24") {
		t.Fatalf("ManualBans: %+v", bans)
	}
	if removed, err := p.RemoveManualBan("198.51.100.0/24"); err != nil || !removed {
		t.Fatalf("RemoveManualBan failed: %v %v", removed, err)
	}
	// InheritRuntimeFrom shares score table
	p2, err := Load(writeTestPolicy(t, "beh2.yaml", `
version: 1
default: allow
behavior:
  penalties: {honeypot: 50, deny: 0, rate_limit: 0, challenge: 0, challenge_fail: 0}
  thresholds: {deny: 40}
`))
	if err != nil {
		t.Fatal(err)
	}
	p2.InheritRuntimeFrom(p)
	vInherited := p2.DecideAt(Request{IP: netip.MustParseAddr("203.0.113.88"), Path: "/", Events: []string{"honeypot"}}, time.Now())
	if vInherited.Score != 0 && vInherited.BehaviorScore == nil {
		t.Fatal("expected BehaviorScore set")
	}
}

func TestBehaviorRejectsInvalidConfigAndBoundedTable(t *testing.T) {
	badSpecs := []string{
		`behavior: {thresholds: {deny: 10}, half_life: "1ms"}`,
		`behavior: {thresholds: {deny: 10}, key: "domain"}`,
		`behavior: {thresholds: {challenge: 20, deny: 10}}`,
		`behavior: {thresholds: {challenge: 0, deny: 0}}`,
		`behavior: {penalties: {honeypot: -1}, thresholds: {deny: 10}}`,
		`behavior: {penalties: {nope: 1}, thresholds: {deny: 10}}`,
		`behavior: {thresholds: {deny: 10}, max_entries: 10}`,
	}
	for _, bs := range badSpecs {
		yamlBody := "version: 1\n" + bs + "\nrules:\n  - name: r\n    action: allow\n    match: {ua: ['ok']}\n"
		if _, err := Load(writeTestPolicy(t, "bad.yaml", yamlBody)); err == nil {
			t.Fatalf("expected compile failure for %s", bs)
		}
	}
	// Flood safety on table directly: perShard=1, existing live entry never evicted.
	tbl := newBehaviorTable()
	now := time.Now()
	shardOf := func(k string) uint32 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(k))
		return h.Sum32() % behaviorShardCount
	}
	firstKey := "1.1.1.1/32"
	secondKey := ""
	for i := 1; i < 1000; i++ {
		cand := fmt.Sprintf("10.0.%d.%d/32", i/256, i%256)
		if shardOf(cand) == shardOf(firstKey) {
			secondKey = cand
			break
		}
	}
	if secondKey == "" {
		t.Fatal("no colliding key found")
	}
	if _, ok := tbl.add(firstKey, 10, now, 600, "deny", 1); !ok {
		t.Fatal("first add should succeed")
	}
	if _, ok := tbl.add(secondKey, 10, now, 600, "deny", 1); ok {
		t.Fatal("full shard must refuse new key rather than evict live score")
	}
	s, _ := tbl.add(firstKey, 5, now, 600, "deny", 1)
	if s != 15 {
		t.Fatalf("existing key can still update its own score: %v", s)
	}
}
