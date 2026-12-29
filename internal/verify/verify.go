// Package verify answers one question: is this address inside the network of
// the crawler it says it is?
//
// The data is a snapshot of the official per-crawler range files, compiled into
// the binary, so a decision never waits on a network call. Refreshing it is a
// build-time step (`make verifiers`), not a runtime one.
package verify

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

//go:embed data/verifiers.json
var bundled []byte

// Provider is one crawler's official range file.
type Provider struct {
	Source   string   `json:"source"`
	Fetched  string   `json:"fetched"`
	Prefixes []string `json:"prefixes"`
}

type document struct {
	Generated string              `json:"generated"`
	Providers map[string]Provider `json:"providers"`
}

// Set is the range table for a set of providers. A nil *Set is valid and
// contains nothing, so a caller without data simply never verifies anything.
type Set struct {
	generated time.Time
	providers map[string][]netip.Prefix
}

// Default returns the table compiled into the binary.
func Default() *Set {
	s, err := Parse(bundled)
	if err != nil {
		// The data is generated and checked by a test; an error here means a
		// broken build, and an empty table is the safe read: no rule verifies.
		return &Set{providers: map[string][]netip.Prefix{}}
	}
	return s
}

// Load reads a range table from a file, for deployments that refresh the data
// on their own schedule.
func Load(path string) (*Set, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse reads a range table document.
func Parse(data []byte) (*Set, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing range table: %w", err)
	}
	s := &Set{providers: make(map[string][]netip.Prefix, len(doc.Providers))}
	if doc.Generated != "" {
		if t, err := time.Parse("2006-01-02", doc.Generated); err == nil {
			s.generated = t
		}
	}
	for name, p := range doc.Providers {
		prefixes := make([]netip.Prefix, 0, len(p.Prefixes))
		for _, raw := range p.Prefixes {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("provider %s: %q: %w", name, raw, err)
			}
			prefixes = append(prefixes, prefix.Masked())
		}
		s.providers[strings.ToLower(name)] = compact(prefixes)
	}
	return s, nil
}

// compact sorts prefixes and drops the ones a wider prefix already covers.
func compact(prefixes []netip.Prefix) []netip.Prefix {
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Less(prefixes[j].Addr())
	})
	out := prefixes[:0]
	for _, p := range prefixes {
		covered := false
		for _, kept := range out {
			if kept.Contains(p.Addr()) && kept.Bits() <= p.Bits() {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

// Generated is the date the snapshot was taken; zero if the file did not say.
func (s *Set) Generated() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.generated
}

// Providers lists the names in the table, sorted.
func (s *Set) Providers() []string {
	if s == nil {
		return nil
	}
	names := make([]string, 0, len(s.providers))
	for name := range s.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Has reports whether the table carries ranges for this provider.
func (s *Set) Has(provider string) bool {
	if s == nil {
		return false
	}
	_, ok := s.providers[strings.ToLower(provider)]
	return ok
}

// Prefixes returns the ranges for one provider.
func (s *Set) Prefixes(provider string) []netip.Prefix {
	if s == nil {
		return nil
	}
	return s.providers[strings.ToLower(provider)]
}

// Contains reports whether addr is inside this provider's official ranges. An
// invalid address is in nobody's range.
func (s *Set) Contains(provider string, addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range s.Prefixes(provider) {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
