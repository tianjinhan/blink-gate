package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestReloadOnceRefusesBadCIDRListKeepsOldList(t *testing.T) {
	dir := t.TempDir()
	listPath := filepath.Join(dir, "lists", "blocked.txt")
	os.MkdirAll(filepath.Dir(listPath), 0o755)
	os.WriteFile(listPath, []byte("198.51.100.0/24\n"), 0o644)
	pPath := filepath.Join(dir, "policy.yaml")
	pYAML := `version: 1
default: allow
mode: enforce
lists:
  blocked: {file: lists/blocked.txt}
rules:
  - name: block-listed
    match: {ip_list: [blocked]}
    action: deny
`
	os.WriteFile(pPath, []byte(pYAML), 0o644)

	p, err := loadPolicy(pPath, "", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(p)
	reg := metrics.New()
	reg.SetPolicy(len(p.Rules), string(p.Mode))

	ipIn := netip.MustParseAddr("198.51.100.23")
	ipOut := netip.MustParseAddr("192.0.2.55")
	if store.Get().Decide(policy.Request{IP: ipIn}).Action != policy.ActionDeny {
		t.Fatal("initial list not loaded")
	}
	h1 := store.Get().Hash()

	// 1. Corrupt CIDR line on disk -> reload refused and OLD list stays active (not emptied).
	os.WriteFile(listPath, []byte("198.51.100.0/24\nthis-is-not-cidr\n"), 0o644)
	if reloadOnce(pPath, "", "", "", nil, nil, store, reg) {
		t.Fatal("reloadOnce should have failed on corrupt CIDR file")
	}
	cur := store.Get()
	if cur.Hash() != h1 {
		t.Fatal("store hash changed after refused reload")
	}
	if cur.Decide(policy.Request{IP: ipIn}).Action != policy.ActionDeny || cur.Decide(policy.Request{IP: ipOut}).Action != policy.ActionAllow {
		t.Fatal("old list membership lost after refused reload")
	}

	// 2. Path escape (../) in list file -> refused, old list kept.
	otherDir := t.TempDir()
	secretList := filepath.Join(otherDir, "secret.txt")
	os.WriteFile(secretList, []byte("10.0.0.0/8\n"), 0o644)
	relSecret, _ := filepath.Rel(dir, secretList)
	os.WriteFile(pPath, []byte(strings.ReplaceAll(pYAML, "lists/blocked.txt", relSecret)), 0o644)
	if reloadOnce(pPath, "", "", "", nil, nil, store, reg) {
		t.Fatal("reloadOnce should refuse ../ list path escape")
	}
	if store.Get().Hash() != h1 || store.Get().Decide(policy.Request{IP: ipIn}).Action != policy.ActionDeny {
		t.Fatal("old list lost after path escape refusal")
	}

	// 3. Restore YAML and write valid new list -> reload succeeds and list updates atomically.
	os.WriteFile(pPath, []byte(pYAML), 0o644)
	os.WriteFile(listPath, []byte("198.51.100.0/24\n192.0.2.0/24\n"), 0o644)
	if !reloadOnce(pPath, "", "", "", nil, nil, store, reg) {
		t.Fatal("reloadOnce should succeed after fixing list file")
	}
	if store.Get().Hash() == h1 {
		t.Fatal("policy hash unchanged after list network set changed")
	}
	if store.Get().Decide(policy.Request{IP: ipOut}).Action != policy.ActionDeny {
		t.Fatal("new list entry not active after successful reload")
	}
}

func TestCmdCheckCountryAndHoneypotSimulation(t *testing.T) {
	dir := t.TempDir()
	pPath := filepath.Join(dir, "policy.yaml")
	os.WriteFile(pPath, []byte(`
version: 1
default: allow
mode: enforce
rules:
  - name: cn-deny
    match: {country: [CN]}
    action: deny
`), 0o644)

	out, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-policy", pPath, "-country", "cn"})
	})
	if err != nil || !strings.Contains(out, "verdict=deny rule=cn-deny") {
		t.Fatalf("expected CN deny verdict, got %q (err=%v)", out, err)
	}
	out2, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-policy", pPath, "-country", "US"})
	})
	if err != nil || !strings.Contains(out2, "verdict=allow") {
		t.Fatalf("expected US allow verdict, got %q (err=%v)", out2, err)
	}
	if err := cmdCheck([]string{"-policy", pPath, "-country", "USA"}); err == nil {
		t.Fatal("expected invalid 3-letter -country to fail")
	}

	// Real GeoLite2-Country test fixture via -geoip-country: 2.125.160.216 -> GB.
	os.WriteFile(pPath, []byte(`
version: 1
default: allow
mode: enforce
rules:
  - name: gb-challenge
    match: {country: [GB]}
    action: challenge
`), 0o644)
	outGB, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-policy", pPath, "-geoip-country", "../../internal/country/testdata/GeoLite2-Country-Test.mmdb", "-ip", "2.125.160.216"})
	})
	if err != nil || !strings.Contains(outGB, "verdict=challenge rule=gb-challenge") {
		t.Fatalf("expected GB challenge via country DB, got %q (err=%v)", outGB, err)
	}

	// Honeypot simulation flag.
	os.WriteFile(pPath, []byte(`
version: 1
default: allow
mode: enforce
rules:
  - name: hp-challenge
    match: {honeypot: true}
    action: challenge
`), 0o644)
	out3, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-policy", pPath, "-honeypot"})
	})
	if err != nil || !strings.Contains(out3, "verdict=challenge rule=hp-challenge") {
		t.Fatalf("expected honeypot challenge verdict, got %q (err=%v)", out3, err)
	}
	out4, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-policy", pPath})
	})
	if err != nil || !strings.Contains(out4, "verdict=allow") {
		t.Fatalf("without -honeypot flag expected allow, got %q (err=%v)", out4, err)
	}
}
