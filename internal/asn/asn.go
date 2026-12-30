// Package asn looks up autonomous system numbers in a MaxMind .mmdb file.
package asn

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// DB is a MaxMind ASN database read into memory. Keeping the bytes in memory
// instead of mmap-ing the file means replacing the file on disk during a reload
// can never fault a goroutine that is still reading an older snapshot.
type DB struct {
	reader *maxminddb.Reader
}

// Open reads and validates an ASN database (such as MaxMind's GeoLite2-ASN).
func Open(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading ASN database: %w", err)
	}
	r, err := maxminddb.FromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parsing ASN database %s: %w", path, err)
	}
	if !strings.Contains(strings.ToLower(r.Metadata.DatabaseType), "asn") {
		return nil, fmt.Errorf("%s: database type %q is not an ASN database (expected GeoLite2-ASN)", path, r.Metadata.DatabaseType)
	}
	return &DB{reader: r}, nil
}

// Lookup returns the ASN of addr, or 0 when the address is invalid, absent from
// the database, or the lookup fails. A caller matching `match.asn` treats 0 as
// "unknown" and never lets it match a rule.
func (d *DB) Lookup(addr netip.Addr) int {
	if d == nil || d.reader == nil || !addr.IsValid() {
		return 0
	}
	addr = addr.Unmap()
	var rec struct {
		ASN uint32 `maxminddb:"autonomous_system_number"`
	}
	if err := d.reader.Lookup(net.IP(addr.AsSlice()), &rec); err != nil {
		return 0
	}
	return int(rec.ASN)
}

// Static answers with one fixed ASN, used by `blink check -asn` to try a rule
// without opening a database file.
type Static int

// Lookup returns the fixed ASN (or 0 when s is negative or zero).
func (s Static) Lookup(netip.Addr) int {
	if s <= 0 {
		return 0
	}
	return int(s)
}
