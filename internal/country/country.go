// Package country looks up ISO 3166-1 alpha-2 country codes in a MaxMind .mmdb file.
package country

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// DB is a MaxMind country database read into memory. Keeping the bytes in memory
// instead of mmap-ing the file means replacing the file on disk during a reload
// can never fault a goroutine that is still reading an older snapshot.
type DB struct {
	reader *maxminddb.Reader
}

// Open reads and validates a country database (such as MaxMind's GeoLite2-Country).
func Open(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading country database: %w", err)
	}
	r, err := maxminddb.FromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("parsing country database %s: %w", path, err)
	}
	if !strings.Contains(strings.ToLower(r.Metadata.DatabaseType), "country") {
		return nil, fmt.Errorf("%s: database type %q is not a country database (expected GeoLite2-Country)", path, r.Metadata.DatabaseType)
	}
	return &DB{reader: r}, nil
}

// Country returns the uppercase ISO country code of addr (from country.iso_code),
// or "" when the address is invalid, absent from the database, or the lookup fails.
// A caller matching `match.country` treats "" as "unknown" and never lets it match.
func (d *DB) Country(addr netip.Addr) string {
	if d == nil || d.reader == nil || !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := d.reader.Lookup(net.IP(addr.AsSlice()), &rec); err != nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
}

// Static answers with one fixed country code, used by `blink check -country`
// to try a rule without opening a database file.
type Static string

// Country returns the fixed ISO code (or "" when s is not a 2-letter code).
func (s Static) Country(netip.Addr) string {
	v := strings.ToUpper(strings.TrimSpace(string(s)))
	if len(v) != 2 || v[0] < 'A' || v[0] > 'Z' || v[1] < 'A' || v[1] > 'Z' {
		return ""
	}
	return v
}
