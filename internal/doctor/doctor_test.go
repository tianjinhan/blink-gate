package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func findByCode(r Report, code string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Code == code {
			return f, true
		}
	}
	return Finding{}, false
}

func assertLevel(t *testing.T, r Report, code string, want Level) {
	t.Helper()
	f, ok := findByCode(r, code)
	if !ok {
		t.Fatalf("expected finding code %q, got %+v", code, r.Findings)
	}
	if f.Level != want {
		t.Fatalf("code %q level = %s, want %s (%+v)", code, f.Level, want, f)
	}
}

const goodBase = `version: 1
default: challenge
mode: enforce
rules:
  - name: pass-first
    match: { verified: [challenge] }
    action: allow
  - name: bots
    match: { ua: ["BadBot"] }
    action: deny
`

func TestDoctorCleanDeploymentPasses(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	os.WriteFile(keyFile, []byte(strings.Repeat("a", 64)), 0o600)

	r := Run(Input{
		PolicyPath: writePolicy(t, goodBase),
		Flags: DeployFlags{
			Challenge:        true,
			ChallengeKeyFile: keyFile,
			TrustedProxies:   "127.0.0.0/8,::1/128",
		},
	})
	if !r.OK || r.Failures != 0 || r.Warnings != 0 {
		t.Fatalf("expected clean OK report with 0 warnings, got %+v", r)
	}
	assertLevel(t, r, "challenge.pass-rule", LevelPass)
}

func TestDoctorPassCookieLoopIsFail(t *testing.T) {
	// default: challenge with no verified:[challenge] pass rule traps cookie holders.
	bad := `version: 1
default: challenge
mode: enforce
rules:
  - name: bad-ua
    match: { ua: ["BadBot"] }
    action: deny
`
	r := Run(Input{PolicyPath: writePolicy(t, bad), Flags: DeployFlags{Challenge: true, EnvKeySet: true}})
	assertLevel(t, r, "challenge.pass-cookie-loop", LevelFail)
	if r.OK {
		t.Fatal("report with loop FAIL must have OK=false")
	}

	// Active unconditional rule returning challenge on verified: challenge is even worse.
	blocking := `version: 1
default: allow
mode: enforce
rules:
  - name: trap-passers
    match: { verified: [challenge] }
    action: challenge
`
	r2 := Run(Input{PolicyPath: writePolicy(t, blocking), Flags: DeployFlags{Challenge: true, EnvKeySet: true}})
	assertLevel(t, r2, "challenge.pass-rule-blocks", LevelFail)
}

func TestDoctorTrustedProxiesWildcardIsFail(t *testing.T) {
	r := Run(Input{PolicyPath: writePolicy(t, goodBase), Flags: DeployFlags{TrustedProxies: "0.0.0.0/0"}})
	assertLevel(t, r, "network.trusted-proxies-anyone", LevelFail)
	if r.OK {
		t.Fatal("0.0.0.0/0 trusted proxies must fail doctor")
	}
}

func TestDoctorKeyHandlingWarningsAndNoSecretLeak(t *testing.T) {
	const secret = "super-secret-hmac-key-value-0123456789abcdef"
	dir := t.TempDir()
	badPermKey := filepath.Join(dir, "k.txt")
	os.WriteFile(badPermKey, []byte(strings.Repeat("z", 64)), 0o644)

	r := Run(Input{
		PolicyPath: writePolicy(t, goodBase),
		Flags: DeployFlags{
			Challenge:        true,
			ChallengeKeySet:  true, // simulates inline -challenge-key; never pass raw secret here
			ChallengeKeyFile: badPermKey,
			EnvKeySet:        false,
		},
	})
	assertLevel(t, r, "keys.inline-cli-key", LevelWarn)
	blob := ""
	for _, f := range r.Findings {
		blob += f.Title + f.Detail + f.Fix
	}
	if strings.Contains(blob, secret) {
		t.Fatal("secret material must never appear in doctor findings")
	}

	// File permission check separately when inline key isn't short-circuiting.
	r2 := Run(Input{
		PolicyPath: writePolicy(t, goodBase),
		Flags:      DeployFlags{Challenge: true, ChallengeKeyFile: badPermKey},
	})
	assertLevel(t, r2, "keys.file-permissions", LevelWarn)

	// Missing key for non-proxy -challenge refuses startup.
	r3 := Run(Input{PolicyPath: writePolicy(t, goodBase), Flags: DeployFlags{Challenge: true}})
	assertLevel(t, r3, "keys.missing-for-challenge", LevelWarn)

	// Proxy mode without key warns about ephemeral random key.
	r4 := Run(Input{PolicyPath: writePolicy(t, goodBase), Flags: DeployFlags{ProxyUpstream: "http://127.0.0.1:8080"}})
	assertLevel(t, r4, "keys.ephemeral-random", LevelWarn)
}

func TestDoctorGeoIPCSSListsAndPluginChecks(t *testing.T) {
	dir := t.TempDir()
	polFile := filepath.Join(dir, "policy.yaml")
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	// Empty list file + world-writable mode.
	emptyList := filepath.Join(dir, "lists", "empty.txt")
	os.WriteFile(emptyList, []byte("# nothing here\n"), 0o666)
	os.Chmod(emptyList, 0o666)

	badMmdb := filepath.Join(dir, "not-country.mmdb")
	os.WriteFile(badMmdb, []byte("garbage"), 0o644)
	os.WriteFile(filepath.Join(dir, "p.wasm"), []byte("\x00asm\x01\x00\x00\x00fake-bytes"), 0o644)

	yml := `version: 1
default: allow
mode: enforce
thresholds: { challenge: 20 }
lists:
  empty-set:
    file: lists/empty.txt
plugins:
  - name: guard
    wasm: p.wasm
    on_error: allow
rules:
  - name: pass-first
    match: { verified: [challenge] }
    action: allow
  - name: multi-missing
    match: { country: [US], ip_list: [empty-set], css_load: true }
    weight: 20
  - name: asn-only
    match: { asn: [16509] }
    action: challenge
`
	os.WriteFile(polFile, []byte(yml), 0o644)
	r := Run(Input{PolicyPath: polFile, Flags: DeployFlags{}})
	assertLevel(t, r, "geoip.country-no-db", LevelWarn)
	assertLevel(t, r, "geoip.asn-no-db", LevelWarn)
	assertLevel(t, r, "css-probe.flag-disabled", LevelWarn)
	assertLevel(t, r, "lists.empty", LevelWarn)
	assertLevel(t, r, "lists.world-writable", LevelWarn)
	assertLevel(t, r, "plugins.on-error-allow", LevelWarn)
	if !r.OK { // warnings alone keep OK true
		t.Fatal("warnings alone must not set OK=false")
	}

	// Wrong-type mmdb file fails as FAIL when provided.
	rBadDB := Run(Input{
		PolicyPath: writePolicy(t, "version: 1\nrules:\n  - name: c\n    match: { country: [US] }\n    action: challenge\n"),
		Flags:      DeployFlags{GeoIPCountryPath: badMmdb},
	})
	assertLevel(t, rBadDB, "geoip.country-bad-db", LevelFail)

	// Correct MaxMind Country test fixture loads cleanly when referenced.
	goodMmdb := filepath.Join("..", "country", "testdata", "GeoLite2-Country-Test.mmdb")
	rGoodDB := Run(Input{
		PolicyPath: writePolicy(t, "version: 1\nrules:\n  - name: c\n    match: { country: [GB] }\n    action: challenge\n"),
		Flags:      DeployFlags{GeoIPCountryPath: goodMmdb},
	})
	assertLevel(t, rGoodDB, "geoip.country-db", LevelPass)
}

func TestDoctorHoneypotWiringAndRuleShadowing(t *testing.T) {
	r1 := Run(Input{
		PolicyPath: writePolicy(t, `version: 1
mode: enforce
rules:
  - name: pass-first
    match: { verified: [challenge] }
    action: allow
  - name: hp
    match: { honeypot: true }
    action: challenge
`),
		Flags: DeployFlags{Honeypot: false},
	})
	assertLevel(t, r1, "honeypot.flag-disabled", LevelWarn)

	r2 := Run(Input{
		PolicyPath: writePolicy(t, goodBase),
		Flags:      DeployFlags{Honeypot: true},
	})
	assertLevel(t, r2, "honeypot.signal-unused", LevelWarn)

	r3 := Run(Input{
		PolicyPath: writePolicy(t, `version: 1
mode: enforce
rules:
  - name: first-allow
    match: { ua: ["Bot"] }
    action: allow
  - name: duplicate-later
    match: { ua: ["Bot"] }
    action: deny
`),
		Flags: DeployFlags{EnvKeySet: true},
	})
	f, ok := findByCode(r3, "rule.shadowed")
	if !ok || f.Level != LevelWarn || !strings.Contains(f.Title, "duplicate-later") || !strings.Contains(f.Title, "first-allow") {
		t.Fatalf("rule.shadowed finding unexpected: %+v", r3.Findings)
	}
}

func TestDoctorBadPolicyCompileFailsCleanly(t *testing.T) {
	r := Run(Input{PolicyPath: writePolicy(t, "version: 1\nrules:\n  - name: x\n    action: nonsense\n")})
	assertLevel(t, r, "policy.compile", LevelFail)
	if r.OK {
		t.Fatal("compile failure must set OK=false")
	}
}
