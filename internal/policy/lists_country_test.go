package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFileT(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCIDRListsLoadMatchAndHash(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, dir, "lists/tor.txt", `
# comment line
198.51.100.0/24   # inline comment
198.51.100.128/25 # redundant subset, should merge
203.0.113.9       # bare IP -> /32
2001:db8:abcd::/48
`)
	pPath := writeFileT(t, dir, "policy.yaml", `
version: 1
default: allow
mode: enforce
lists:
  tor: {file: lists/tor.txt}
rules:
  - name: tor-list
    match: {ip_list: [tor]}
    action: challenge
`)
	p, err := Load(pPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := p.ListNames(); len(got) != 1 || got[0] != "tor" {
		t.Fatalf("ListNames = %v", got)
	}
	cases := map[string]bool{
		"198.51.100.0":     true,
		"198.51.100.127":   true,
		"198.51.100.255":   true,
		"198.51.101.0":     false, // just past end of /24
		"203.0.113.9":      true,
		"203.0.113.10":     false,
		"2001:db8:abcd::1": true,
		"2001:db8:abce::1": false,
	}
	for ipStr, want := range cases {
		v := p.Decide(Request{IP: netip.MustParseAddr(ipStr)})
		if (v.Rule == "tor-list") != want {
			t.Errorf("IP %s matched rule %q, want tor-list match=%v", ipStr, v.Rule, want)
		}
	}
	if len(p.Decide(Request{IP: netip.MustParseAddr("198.51.100.10")}).Rule) == 0 {
		t.Fatal("expected verdict")
	}

	// Removing a redundant subset keeps the canonical merged prefixes (and hash)
	// unchanged; adding a real new network changes the policy hash.
	h1 := p.Hash()
	writeFileT(t, dir, "lists/tor.txt", "198.51.100.0/24\n203.0.113.9\n2001:db8:abcd::/48\n")
	p2, err := Load(pPath)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Hash() != h1 {
		t.Fatal("semantically identical merged CIDR list should keep the same policy hash")
	}
	writeFileT(t, dir, "lists/tor.txt", "198.51.100.0/24\n203.0.113.9\n192.0.2.0/24\n2001:db8:abcd::/48\n")
	p3, err := Load(pPath)
	if err != nil {
		t.Fatal(err)
	}
	if p3.Hash() == h1 {
		t.Fatal("policy hash did not change when CIDR list network set changed")
	}
	// Policies without lists keep their historical hash regardless of the directory.
	pNoList := writeFileT(t, dir, "plain.yaml", "version: 1\ndefault: allow\nrules:\n  - name: a\n    match: {ip: ['10.0.0.0/8']}\n    action: allow\n")
	pa, err := Load(pNoList)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := Parse([]byte("version: 1\ndefault: allow\nrules:\n  - name: a\n    match: {ip: ['10.0.0.0/8']}\n    action: allow\n"))
	if pa.Hash() != pb.Hash() {
		t.Fatal("no-list policy hash changed")
	}
}

func TestCIDRListRejectsBadFilesAndPaths(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, dir, "good.txt", "10.0.0.0/8\n")
	writeFileT(t, dir, "bad.txt", "10.0.0.0/8\nnot-a-cidr\n")
	// Outside root (sibling dir).
	outside := filepath.Join(t.TempDir(), "outside.txt")
	os.WriteFile(outside, []byte("10.0.0.0/8\n"), 0o644)
	// Symlink escaping rootDir.
	os.Symlink(outside, filepath.Join(dir, "link-out.txt"))

	relOut, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"abs path":     outside,
		"escape rel":   relOut,
		"symlink out":  "link-out.txt",
		"bad line":     "bad.txt",
		"missing file": "missing.txt",
		"dir as file":  ".",
	}

	for label, fileRef := range cases {
		t.Run(label, func(t *testing.T) {
			pPath := writeFileT(t, dir, "p.yaml", fmt.Sprintf(`
version: 1
lists:
  x: {file: %q}
rules:
  - name: r
    match: {ip_list: [x]}
    action: deny
`, fileRef))
			if _, err := Load(pPath); err == nil {
				t.Fatalf("expected list file %q to be refused", fileRef)
			}
		})
	}

	// Oversized (>4 MiB) list is refused.
	big := strings.Repeat("# padding comment line to exceed four mebibytes of text\n", 100000)
	writeFileT(t, dir, "big.txt", big)
	pPath := writeFileT(t, dir, "big-pol.yaml", "version: 1\nlists:\n  big: {file: big.txt}\nrules:\n  - name: r\n    match: {ip_list: [big]}\n    action: deny\n")
	if _, err := Load(pPath); err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("expected 4 MiB limit error, got %v", err)
	}

	// Bad format and unknown list name and bad list name.
	for _, yml := range []string{
		"version: 1\nlists:\n  x: {file: good.txt, format: json}\nrules:\n  - name: r\n    match: {ip_list: [x]}\n    action: deny\n",
		"version: 1\nlists:\n  x: {file: good.txt}\nrules:\n  - name: r\n    match: {ip_list: [nope]}\n    action: deny\n",
		"version: 1\nlists:\n  'bad name': {file: good.txt}\nrules:\n  - name: r\n    match: {ip_list: ['bad name']}\n    action: deny\n",
	} {
		pth := writeFileT(t, dir, "bad-config.yaml", yml)
		if _, err := Load(pth); err == nil {
			t.Fatalf("expected error for config:\n%s", yml)
		}
	}

	// In-memory Parse cannot read local list files.
	if _, err := Parse([]byte("version: 1\nlists:\n  x: {file: good.txt}\nrules:\n  - name: r\n    match: {ip_list: [x]}\n    action: deny\n")); err == nil {
		t.Fatal("expected in-memory Parse with lists to be refused")
	}
}

func TestListsAvailableToPacksAndBinarySearchBoundaries(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 1; i <= 250; i += 2 { // many non-overlapping /24-ish gaps
		fmt.Fprintf(&sb, "10.%d.0.0/16\n", i)
	}
	writeFileT(t, dir, "nets.txt", sb.String())
	writeFileT(t, dir, "packs/list-pack.yaml", `
rules:
  - name: from-pack-list
    match: {ip_list: [corp]}
    action: challenge
`)
	pPath := writeFileT(t, dir, "policy.yaml", `
version: 1
default: allow
lists:
  corp: {file: nets.txt}
rules:
  - name: local-allow
    match: {ip: ['127.0.0.1']}
    action: allow
`)
	p, err := LoadWithPacks(pPath, filepath.Join(dir, "packs"), nil)
	if err != nil {
		t.Fatalf("LoadWithPacks: %v", err)
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("10.249.3.1")}); v.Rule != "from-pack-list" {
		t.Fatalf("expected last odd /16 to match from pack, got %q", v.Rule)
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("10.250.0.1")}); v.Rule != "default" {
		t.Fatalf("expected even gap /16 not to match, got %q", v.Rule)
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("11.0.0.1")}); v.Rule != "default" {
		t.Fatalf("expected out-of-range /16 not to match, got %q", v.Rule)
	}
}

func TestMatchCountryAndHoneypot(t *testing.T) {
	dir := t.TempDir()
	pPath := writeFileT(t, dir, "p.yaml", `
version: 1
default: allow
mode: enforce
thresholds:
  challenge: 20
  deny: 60
rules:
  - name: gb-only
    match: {country: [gb]}
    action: challenge
  - name: hp-penalty
    match: {honeypot: true}
    weight: 25
`)
	p, err := Load(pPath)
	if err != nil {
		t.Fatal(err)
	}
	p.UseCountry(StaticCountry("GB"))
	if !p.UsesCountry() || !p.UsesHoneypot() {
		t.Fatal("UsesCountry / UsesHoneypot should be true")
	}
	if v := p.Decide(Request{IP: netip.MustParseAddr("1.2.3.4")}); v.Action != ActionChallenge || v.Rule != "gb-only" {
		t.Fatalf("expected GB rule challenge, got %+v", v)
	}
	p.UseCountry(StaticCountry("US"))
	if v := p.Decide(Request{IP: netip.MustParseAddr("1.2.3.4")}); v.Rule != "score-default" {
		t.Fatalf("US should not match GB rule: %+v", v)
	}
	// Country lookup nil DB -> no match.
	p.UseCountry(nil)
	if v := p.Decide(Request{IP: netip.MustParseAddr("1.2.3.4")}); v.Rule == "gb-only" {
		t.Fatalf("nil country DB must never match: %+v", v)
	}

	// Honeypot weight (+25) crosses thresholds.challenge (20) into score-challenge,
	// but a visitor holding a valid pass cookie is exempt.
	v := p.Decide(Request{IP: netip.MustParseAddr("9.9.9.9"), Honeypot: true})
	if v.Action != ActionChallenge || v.Score != 25 {
		t.Fatalf("honeypot weight not applied: %+v", v)
	}
	v2 := p.Decide(Request{IP: netip.MustParseAddr("9.9.9.9"), Honeypot: true, Passed: []string{"challenge"}})
	if v2.Score != 0 || v2.Rule != "score-default" {
		t.Fatalf("pass cookie holder was penalised by honeypot rule: %+v", v2)
	}

	// Invalid country codes rejected at compile time.
	for _, bad := range []string{"USA", "*", "1A", ""} {
		pth := writeFileT(t, dir, "badc.yaml", fmt.Sprintf("version: 1\nrules:\n  - name: c\n    match: {country: [%q]}\n    action: allow\n", bad))
		if _, err := Load(pth); err == nil {
			t.Fatalf("expected invalid country %q to be refused", bad)
		}
	}
}

// StaticCountry is a test helper mapping a fixed code.
type StaticCountry string

func (s StaticCountry) Country(netip.Addr) string { return string(s) }
