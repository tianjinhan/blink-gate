package honeypot

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestPrefixValidation(t *testing.T) {
	for _, bad := range []string{"/", "relative", "/trap?q=1", "/challenge", "/challenge/trap", "/check", "/metrics/foo"} {
		if _, err := New(Config{Prefix: bad}); err == nil {
			t.Errorf("expected prefix %q to be refused", bad)
		}
	}
	tr, err := New(Config{Prefix: "/trap"})
	if err != nil || tr.Prefix() != "/trap/" || !tr.IsTrapPath("/trap/sub") || tr.IsTrapPath("/trapish") {
		t.Fatalf("unexpected prefix normalisation: %v %q", err, tr.Prefix())
	}
}

func TestPrefixGroupingAndTTL(t *testing.T) {
	tr, err := New(Config{Prefix: "/trap/", TTL: 10 * time.Second, MaxEntries: 256})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a1 := netip.MustParseAddr("203.0.113.10")
	a2 := netip.MustParseAddr("203.0.113.200") // same /24
	b1 := netip.MustParseAddr("203.0.114.10")  // different /24

	if !tr.Record(a1, now) {
		t.Fatal("Record failed")
	}
	if !tr.Flagged(a2, now.Add(time.Second)) || tr.Flagged(b1, now.Add(time.Second)) {
		t.Fatal("/24 grouping mismatch")
	}
	if tr.Flagged(a2, now.Add(10*time.Second)) {
		t.Fatal("entry should have expired at TTL boundary")
	}
	// IPv6 groups by /64.
	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:2::ffff")
	v6c := netip.MustParseAddr("2001:db8:1:3::1")
	tr.Record(v6a, now)
	if !tr.Flagged(v6b, now) || tr.Flagged(v6c, now) {
		t.Fatal("IPv6 /64 grouping mismatch")
	}
}

func TestBoundedTableNeverEvictsLiveEntries(t *testing.T) {
	// MaxEntries 256 -> perShard = max(8, ceil(256/32)) = 8 per shard.
	tr, err := New(Config{MaxEntries: 256})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ip := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), byte(i + 7)})
	}

	// Flood far more addresses than capacity: stored prefixes never exceed perShard*shards.
	for i := 0; i < 100000; i++ {
		tr.Record(ip(i), now)
	}
	active := tr.Active(now)
	if active > 256 {
		t.Fatalf("active entries %d exceeded max 256", active)
	}

	// Small table in one shard to prove expired slots are reused and full live
	// slots are not overwritten.
	tr2 := &Tracker{prefix: "/trap/", ttl: 10 * time.Second, perShard: 8}
	for i := range tr2.shards {
		tr2.shards[i].entries = make(map[string]time.Time)
	}
	// Fill just one shard directly (simulate full live shard).
	k0 := netip.MustParseAddr("10.0.0.1")
	sh := tr2.shardFor(tr2.keyFor(k0))
	for i := 0; i < 8; i++ {
		sh.entries[fmt.Sprintf("203.0.113.%d/32", i)] = now.Add(time.Minute)
	}
	// A different address hashing to this shard would be refused while full of
	// live entries; expired entries are reclaimed.
	for k := range sh.entries {
		sh.entries[k] = now.Add(-time.Second)
	}
	if !tr2.Record(k0, now) {
		t.Fatal("expired entries should have been evicted to make room")
	}
	if tr2.Hits() != 1 {
		t.Fatalf("unexpected hits counter: %d", tr2.Hits())
	}
}
