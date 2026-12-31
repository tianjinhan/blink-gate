package country

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

const testDB = "testdata/GeoLite2-Country-Test.mmdb"

func TestOpenAndLookup(t *testing.T) {
	db, err := Open(testDB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	cases := []struct {
		ip   string
		want string
	}{
		{"2.125.160.216", "GB"},
		{"81.2.69.142", "GB"},
		{"67.43.156.0", "BT"},
		{"2001:218::1", "JP"},
		{"::ffff:2.125.160.216", "GB"}, // IPv4-mapped IPv6 unwraps
		{"1.1.1.1", ""},                // not in the fixture
		{"10.0.0.1", ""},               // private range not in the fixture
	}
	for _, c := range cases {
		if got := db.Country(netip.MustParseAddr(c.ip)); got != c.want {
			t.Errorf("Country(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
	if got := db.Country(netip.Addr{}); got != "" {
		t.Errorf("invalid address returned %q, want empty", got)
	}
	var nilDB *DB
	if got := nilDB.Country(netip.MustParseAddr("2.125.160.216")); got != "" {
		t.Errorf("nil DB returned %q, want empty", got)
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
	// An ASN database is the wrong type for match.country and must be refused.
	if _, err := Open("../asn/testdata/GeoLite2-ASN-Test.mmdb"); err == nil {
		t.Fatal("expected ASN database to be refused as country database")
	}
}

func TestStatic(t *testing.T) {
	if Static("gb").Country(netip.Addr{}) != "GB" {
		t.Fatal("Static should uppercase gb -> GB")
	}
	if Static("GBR").Country(netip.Addr{}) != "" || Static("").Country(netip.Addr{}) != "" {
		t.Fatal("non 2-letter Static codes must be unknown")
	}
}
