package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func banTestPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Parse([]byte("version: 1\ndefault: allow\nmode: enforce\nrules: []\n"))
	if err != nil {
		t.Fatalf("parse minimal policy: %v", err)
	}
	return p
}

// An IPv4-mapped IPv6 prefix shorter than /96 has no IPv4 meaning. It used to
// return a zero-value prefix with a nil error, so the ban was accepted, listed
// as "invalid Prefix" and silently matched nothing.
func TestParseBanTargetMappedPrefixBits(t *testing.T) {
	bad := []string{
		"::ffff:0:0/64",
		"::ffff:0:0/95",
		"::ffff:0:0/0",
		"::ffff:1.2.3.4/80",
	}
	for _, s := range bad {
		if pfx, err := ParseBanTarget(s); err == nil {
			t.Fatalf("ParseBanTarget(%q) must fail, got %v", s, pfx)
		}
	}
	good := []struct {
		in   string
		want string
	}{
		{"::ffff:1.2.3.4", "1.2.3.4/32"},
		{"::ffff:1.2.3.4/128", "1.2.3.4/32"},
		{"::ffff:1.2.3.4/120", "1.2.3.0/24"},
		{"::ffff:0:0/96", "0.0.0.0/0"},
		{"10.0.0.7", "10.0.0.7/32"},
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"2001:db8::1", "2001:db8::1/128"},
	}
	for _, g := range good {
		pfx, err := ParseBanTarget(g.in)
		if err != nil {
			t.Fatalf("ParseBanTarget(%q): %v", g.in, err)
		}
		if got := pfx.String(); got != g.want {
			t.Fatalf("ParseBanTarget(%q) = %q, want %q", g.in, got, g.want)
		}
	}
	if _, err := ParseBanTarget("   "); err == nil {
		t.Fatal("blank target must be rejected")
	}
	if _, err := ParseBanTarget("nonsense"); err == nil {
		t.Fatal("non-address target must be rejected")
	}
}

func TestAddManualBanRejectsUnusableMappedPrefix(t *testing.T) {
	p := banTestPolicy(t)
	if _, err := p.AddManualBan("::ffff:0:0/64", ActionDeny, "probe", "30m"); err == nil {
		t.Fatal("a ban that can never match must be rejected, not stored")
	}
	if got := p.ManualBans(); len(got) != 0 {
		t.Fatalf("rejected ban must not be stored, got %+v", got)
	}
}

// Overlapping bans are resolved most-specific-first and deterministically:
// lookup used to return the first map-hit, so one IP flipped between challenge
// and deny at random across requests.
func TestManualBanOverlapPrefersMostSpecific(t *testing.T) {
	p := banTestPolicy(t)
	if _, err := p.AddManualBan("10.0.0.0/16", ActionChallenge, "wide", "1h"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AddManualBan("10.0.0.7", ActionDeny, "narrow", "1h"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 300; i++ {
		v := p.DecideAt(Request{IP: netip.MustParseAddr("10.0.0.7"), Path: "/"}, now)
		if v.Action != ActionDeny || v.Rule != "admin-ban" {
			t.Fatalf("iteration %d: narrow deny ban must win, got %+v", i, v)
		}
	}
	// The wider ban still covers the rest of the /16.
	vWide := p.DecideAt(Request{IP: netip.MustParseAddr("10.0.5.9"), Path: "/"}, now)
	if vWide.Action != ActionChallenge {
		t.Fatalf("wide ban must still cover 10.0.5.9, got %+v", vWide)
	}
	// Removing the narrow entry falls back to the wide one deterministically.
	if removed, err := p.RemoveManualBan("10.0.0.7"); err != nil || !removed {
		t.Fatalf("RemoveManualBan: %v %v", removed, err)
	}
	for i := 0; i < 50; i++ {
		v := p.DecideAt(Request{IP: netip.MustParseAddr("10.0.0.7"), Path: "/"}, now)
		if v.Action != ActionChallenge {
			t.Fatalf("iteration %d: expected fallback to the /16 ban, got %+v", i, v)
		}
	}
}

// Listing and lookup share the deterministic ordering and prune expired entries.
func TestManualBanListLookupAgree(t *testing.T) {
	p := banTestPolicy(t)
	if _, err := p.AddManualBan("198.51.100.0/24", ActionChallenge, "wide", "1h"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AddManualBan("198.51.100.23", ActionDeny, "narrow", "1h"); err != nil {
		t.Fatal(err)
	}
	bans := p.ManualBans()
	if len(bans) != 2 {
		t.Fatalf("ManualBans: %+v", bans)
	}
	if bans[0].Target > bans[1].Target {
		t.Fatalf("ManualBans must be sorted by target, got %+v", bans)
	}
	ip := netip.MustParseAddr("198.51.100.23")
	mb, ok := p.bans.lookup(ip, time.Now())
	if !ok || mb.Action != ActionDeny || !strings.Contains(mb.Target, "/32") {
		t.Fatalf("lookup must agree with list on specificity, got %+v ok=%v", mb, ok)
	}
	if mb.Remaining < 3500 || mb.Remaining > 3600 {
		t.Fatalf("lookup must recompute the remaining TTL, got %d", mb.Remaining)
	}
	// Expired entries are dropped on both paths.
	later := time.Now().Add(2 * time.Hour)
	if _, ok := p.bans.lookup(ip, later); ok {
		t.Fatal("expired ban must not match")
	}
	if got := p.bans.list(later); len(got) != 0 {
		t.Fatalf("expired bans must be pruned from the list, got %+v", got)
	}
}
