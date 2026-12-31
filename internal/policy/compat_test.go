package policy

import (
	"net/netip"
	"path/filepath"
	"sort"
	"testing"
)

// v1HashGolden freezes the policy SHA-256 of representative policies across the
// whole v1 feature surface (v0.1 core through v0.10 lists/country/honeypot and
// WASM plugins). Policy hash stability is part of the v1 compatibility contract
// documented in docs/v1-compatibility.md: if a change makes one of these hashes
// change, CI fails loudly and forces an explicit compatibility review instead
// of silently invalidating operator dashboards, log correlation and rule diffs.
var v1HashGolden = map[string]string{
	"01-core-minimal.yaml":             "340e33193401328052a587edb94bce378cb72dab7ea067eb887c4410b325ad13",
	"02-defaults-omitted.yaml":         "2651277552726f3615e3399b43d5befc8bb637b07b8690a5a68a86ce38fb6709",
	"03-ratio-verified.yaml":           "e434d2b555fa5ccb611a3c0702384a8569b3d2c811b659f9db34ea1c97a4b7df",
	"04-import-main.yaml":              "cc453bf62bb433b7da884b602b222b9800ab353e757a1e5ffac406469de0c3c5",
	"05-thresholds-weights.yaml":       "a0e846198020b1f90b9763645dec8b5fabcf39c592b710b2053d88b69147bea2",
	"06-limits-bucket.yaml":            "5253bbd3c548e42dcad61aeea3f32b56bf07713ff0ad8dd06e87a7e66c248ac4",
	"07-headers-method-query-css.yaml": "318886bcf38ff94220f76e9d29d4f548a7eb2172faf2710ba40a9774dfa69e97",
	"08-tiers-challenge-specs.yaml":    "cf3b2101ba3f0e872234a04169087e53d5ceaba3417d6229aebf10e07bd66130",
	"09-lists-country-honeypot.yaml":   "912b96b3404a1f6f88eb2ef8d889aa2f15c48f40371242488050397f53c20819",
	"10-plugins-wasm.yaml":             "0d9ec3005e1e65c017ee32cceea0f1972667273e92cd4809ba17e18c7c5aec71",
}

func TestV1CompatibilityGoldenHashesAndDefaults(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "compat", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f))
	}
	sort.Strings(names)
	if len(names) != len(v1HashGolden) {
		t.Fatalf("compat fixture count changed (%d files, %d golden entries); add a golden entry and document any intentional change", len(names), len(v1HashGolden))
	}
	for _, name := range names {
		wantHash, ok := v1HashGolden[name]
		if !ok {
			t.Fatalf("fixture %s has no golden hash entry", name)
		}
		p, err := Load(filepath.Join("testdata", "compat", name))
		if err != nil {
			t.Fatalf("%s must keep loading across v1: %v", name, err)
		}
		if p.Version != 1 {
			t.Errorf("%s: Version = %d, want 1", name, p.Version)
		}
		if p.Hash() != wantHash {
			t.Errorf("%s: policy hash changed!\n got:  %s\n want: %s (v1 compatibility freeze — do not change canonical hashing without an explicit migration note)", name, p.Hash(), wantHash)
		}
		if len(p.ShortHash()) != 12 {
			t.Errorf("%s: ShortHash len = %d", name, len(p.ShortHash()))
		}
		if p.EnforceRatio <= 0 || p.EnforceRatio > 1 {
			t.Errorf("%s: EnforceRatio = %v", name, p.EnforceRatio)
		}
	}

	// Defaults omitted in historical files must never silently flip.
	p2, err := Load(filepath.Join("testdata", "compat", "02-defaults-omitted.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if p2.Default != ActionChallenge || p2.Mode != ModeShadow {
		t.Fatalf("omitted default/mode defaults changed: got default=%s mode=%s, contract says challenge/shadow", p2.Default, p2.Mode)
	}
}

func TestV1CompatibilityBehavioralSpotChecks(t *testing.T) {
	load := func(name string) *Policy {
		t.Helper()
		p, err := Load(filepath.Join("testdata", "compat", name))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	p1 := load("01-core-minimal.yaml")
	if v := p1.Decide(Request{UA: "Mozilla/5.0 GPTBot/1.0"}); v.Action != ActionDeny || v.Rule != "ai-training" {
		t.Fatalf("01 GPTBot verdict = %+v", v)
	}
	if v := p1.Decide(Request{IP: netip.MustParseAddr("192.168.4.2"), Path: "/"}); v.Action != ActionAllow || v.Rule != "private-net" {
		t.Fatalf("01 private IP verdict = %+v", v)
	}

	// import: expansion order and behaviour.
	p4 := load("04-import-main.yaml")
	if v := p4.Decide(Request{UA: "BadBot/2"}); v.Action != ActionDeny || v.Rule != "frag-bad-bot" {
		t.Fatalf("04 imported fragment deny verdict = %+v", v)
	}
	if v := p4.Decide(Request{Method: "POST", Path: "/login"}); v.Action != ActionChallenge || v.Rule != "fallback-challenge-heavy" {
		t.Fatalf("04 POST /login verdict = %+v", v)
	}
	// Pass-cookie holders matched by local-pass first (rule order preserved).
	if v := p4.Decide(Request{Passed: []string{"challenge"}, Method: "POST", Path: "/login"}); v.Action != ActionAllow || v.Rule != "local-pass" {
		t.Fatalf("04 pass-cookie verdict = %+v", v)
	}

	// thresholds scoring: hard pass rule beats weights, weights accumulate to challenge threshold.
	p5 := load("05-thresholds-weights.yaml")
	if v := p5.Decide(Request{UA: "curl/8", Path: "/api/export"}); v.Action != ActionChallenge || v.Score != 60 {
		t.Fatalf("05 score 60 verdict = %+v", v)
	}
	if v := p5.Decide(Request{Passed: []string{"challenge"}, UA: "curl/8", Path: "/api/export"}); v.Action != ActionAllow {
		t.Fatalf("05 pass-cookie hard rule should beat weights: %+v", v)
	}

	// v0.9 tiers + per-rule challenge spec.
	p8 := load("08-tiers-challenge-specs.yaml")
	if v := p8.Decide(Request{UA: "HeadlessChrome/130", Path: "/"}); v.Action != ActionChallenge || v.Challenge == nil || v.Challenge.Bits != 16 {
		t.Fatalf("08 hard rule challenge spec = %+v", v)
	}
	if v := p8.Decide(Request{Path: "/x"}); v.Rule != "score-tier" || v.Challenge == nil || v.Challenge.Method != "metarefresh" {
		t.Fatalf("08 score tier method verdict = %+v", v)
	}

	// lists: merged adjacent /25s collapse to /24 and match binary-searched prefixes.
	p9 := load("09-lists-country-honeypot.yaml")
	for _, ip := range []string{"192.0.2.7", "198.51.100.200"} {
		if v := p9.Decide(Request{IP: netip.MustParseAddr(ip)}); v.Rule != "list-hit" {
			t.Fatalf("09 list-hit expected for %s, got %+v", ip, v)
		}
	}
}

func TestV1HashCanonicalisationRules(t *testing.T) {
	a := "version: 1\ndefault: allow\nrules:\n  - name: r\n    match: {ua: [x]}\n    action: deny\n"
	b := "version: 1\ndefault: allow\nrules:\n- name: r\n  match:\n    ua:\n      - x\n  action: deny\n"
	pa, err := Parse([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := Parse([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if pa.Hash() == pb.Hash() {
		t.Fatal("plain (non-import) policy hash is documented to be over raw document bytes, so formatting changes change the hash")
	}
}
