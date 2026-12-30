package asn

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

const testDB = "testdata/GeoLite2-ASN-Test.mmdb"

func TestOpenAndLookup(t *testing.T) {
	db, err := Open(testDB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	cases := []struct {
		ip   string
		want int
	}{
		{"1.128.0.1", 1221},
		{"89.160.20.128", 29518},
		{"::ffff:1.128.0.1", 1221}, // IPv4-mapped IPv6 unwraps
		{"2001:0:180::1", 1221},
		{"1.1.1.1", 0},     // not in the fixture
		{"10.0.0.1", 0},    // private range not in the fixture
		{"2001:db8::1", 0}, // documentation range not in the fixture
	}
	for _, c := range cases {
		if got := db.Lookup(netip.MustParseAddr(c.ip)); got != c.want {
			t.Errorf("Lookup(%s) = %d, want %d", c.ip, got, c.want)
		}
	}
	if got := db.Lookup(netip.Addr{}); got != 0 {
		t.Errorf("invalid address returned %d, want 0", got)
	}
	var nilDB *DB
	if got := nilDB.Lookup(netip.MustParseAddr("1.128.0.1")); got != 0 {
		t.Errorf("nil DB returned %d, want 0", got)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
	bad := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := os.WriteFile(bad, []byte("this is not a maxmind database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bad); err == nil {
		t.Fatal("expected an error for invalid bytes")
	}
}

func TestStatic(t *testing.T) {
	if Static(16509).Lookup(netip.Addr{}) != 16509 {
		t.Fatal("Static lookup failed")
	}
	if Static(0).Lookup(netip.Addr{}) != 0 {
		t.Fatal("zero Static should answer 0")
	}
}
