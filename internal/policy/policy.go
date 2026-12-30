// Package policy reads policy.yaml and works out what should happen to a request.
//
// Design rules:
//   - rules are matched in written order and the first match wins, so order is priority;
//   - within one rule, several fields are AND; within one field, several values are OR;
//   - deciding and acting are separate: Decide returns a verdict, the server applies
//     it according to the mode.
package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/tianjinhan/blink-gate/internal/rdns"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Action is what should happen to a request.
type Action string

const (
	// ActionAllow lets the request through.
	ActionAllow Action = "allow"
	// ActionChallenge sends the visitor to a human-verification page.
	ActionChallenge Action = "challenge"
	// ActionDeny refuses the request; it never reaches the site.
	ActionDeny Action = "deny"
)

func (a Action) Valid() bool {
	switch a {
	case ActionAllow, ActionChallenge, ActionDeny:
		return true
	}
	return false
}

// Mode decides whether the policy only records or actually acts.
type Mode string

const (
	// ModeShadow records the verdict and lets everything through. Start here.
	ModeShadow Mode = "shadow"
	// ModeEnforce acts on the verdict: allow, challenge or deny.
	ModeEnforce Mode = "enforce"
)

func (m Mode) Valid() bool { return m == ModeShadow || m == ModeEnforce }

// File is the raw shape of policy.yaml, used only while parsing.
type File struct {
	Version      int      `yaml:"version"`
	Default      Action   `yaml:"default"`
	Mode         Mode     `yaml:"mode"`
	EnforceRatio *float64 `yaml:"enforce_ratio"`
	Rules        []Rule   `yaml:"rules"`
}

// Rule is one policy rule.
type Rule struct {
	Name   string `yaml:"name"`
	Action Action `yaml:"action"`
	Note   string `yaml:"note"`
	Match  Match  `yaml:"match"`
}

// Match describes which requests a rule applies to. An empty field means "no
// restriction".
type Match struct {
	UA       []string `yaml:"ua"`
	IP       []string `yaml:"ip"`
	ASN      []int    `yaml:"asn"`
	Path     []string `yaml:"path"`
	Host     []string `yaml:"host"`
	Verified []string `yaml:"verified"`
}

type compiledRule struct {
	name     string
	action   Action
	note     string
	uas      []*regexp.Regexp
	paths    []*regexp.Regexp
	hosts    []*regexp.Regexp
	ips      []netip.Prefix
	asns     []int
	verified []string
}

// ASNLookup answers the autonomous system number of an address, or 0 when the
// address is not covered. Implementations must be fast and safe for concurrent
// use; Policy calls it on the decision path.
type ASNLookup interface {
	Lookup(netip.Addr) int
}

// Policy is a compiled policy, safe to read concurrently.
type Policy struct {
	// verifiers holds the official range table used by `verified` conditions.
	// It is an atomic pointer so a background refresh can swap the snapshot
	// while requests are being decided.
	verifiers atomic.Pointer[verify.Set]
	// rdns, when set, serves DNS-verified providers from a TTL cache.
	rdns RDNSVerifier
	// asn, when set, answers `asn` conditions from a local ASN database.
	asn     ASNLookup
	Version int
	Default Action
	Mode    Mode
	// EnforceRatio is the share of visitors whose verdict is actually applied
	// in enforce mode. 1 means everyone; 0 means nobody (a second shadow).
	EnforceRatio float64
	Rules        []*compiledRule
	warnings     []string
	// hash is the SHA-256 of the policy file, so every decision can be tied to
	// the exact document that produced it.
	hash string
}

// UseVerifiers replaces the official range table used by `verified`
// conditions, for deployments that refresh the data on their own schedule.
func (p *Policy) UseVerifiers(s *verify.Set) { p.verifiers.Store(s) }

// Verifiers returns the range table in force.
func (p *Policy) Verifiers() *verify.Set { return p.verifiers.Load() }

// UsesVerifiedProvider reports whether any compiled rule references a given
// provider name in its verified list (including "challenge").
func (p *Policy) UsesVerifiedProvider(name string) bool {
	if p == nil {
		return false
	}
	for _, cr := range p.Rules {
		for _, v := range cr.verified {
			if v == name {
				return true
			}
		}
	}
	return false
}

// MissingRangeProviders lists, sorted, the range-table providers referenced by
// the policy's `verified` conditions that s does not carry. Reverse-DNS
// providers and the built-in challenge pass do not live in the range table, so
// they are never reported. Callers that swap range tables without recompiling
// the policy use this to refuse a table that would silently break a rule.
func (p *Policy) MissingRangeProviders(s *verify.Set) []string {
	if p == nil {
		return nil
	}
	seen := make(map[string]bool)
	var missing []string
	for _, cr := range p.Rules {
		for _, name := range cr.verified {
			if seen[name] || name == "challenge" || rdns.Supported(name) {
				continue
			}
			seen[name] = true
			if !s.Has(name) {
				missing = append(missing, name)
			}
		}
	}
	sort.Strings(missing)
	return missing
}

// RDNSVerifier answers whether an address belongs to a DNS-verified provider.
// Implementations must answer from memory (a cache), never block on DNS.
type RDNSVerifier interface {
	Contains(provider string, addr netip.Addr) bool
}

// UseRDNS sets the reverse-DNS cache used by `verified` conditions for
// providers that publish no range file.
func (p *Policy) UseRDNS(v RDNSVerifier) { p.rdns = v }

// RDNS returns the reverse-DNS verifier in force, if any.
func (p *Policy) RDNS() RDNSVerifier { return p.rdns }

// UseASN sets the ASN lookup used by `match.asn` conditions. Without one, rules
// with an `asn` condition never match (rather than ignoring the condition).
func (p *Policy) UseASN(l ASNLookup) { p.asn = l }

// ASN returns the ASN lookup in force, if any.
func (p *Policy) ASN() ASNLookup { return p.asn }

// UsesASN reports whether any rule in the policy has an `asn` condition.
func (p *Policy) UsesASN() bool {
	for _, cr := range p.Rules {
		if len(cr.asns) > 0 {
			return true
		}
	}
	return false
}

// RDNSProviders returns the DNS-verified providers referenced by `verified`
// rules in this policy, sorted and deduplicated.
func (p *Policy) RDNSProviders() []string {
	seen := map[string]bool{}
	for _, r := range p.Rules {
		for _, name := range r.verified {
			if rdns.Supported(name) && name != "challenge" {
				seen[name] = true
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Warnings returns the non-fatal problems found while loading (duplicates,
// ignored fields and so on).
func (p *Policy) Warnings() []string { return p.warnings }

// Hash returns the full SHA-256 of the policy document, hex encoded.
func (p *Policy) Hash() string { return p.hash }

// ShortHash returns the first 12 hex characters of Hash, the form that goes
// into the decision log and the X-Blink-Policy header.
func (p *Policy) ShortHash() string {
	if len(p.hash) <= 12 {
		return p.hash
	}
	return p.hash[:12]
}

// Samples reports whether this visitor falls inside the enforced fraction.
//
// The choice depends on the address alone, not on the request or on the policy
// contents: one visitor is not challenged on one page and let through on the
// next, and editing a rule does not reshuffle who is in the sample.
func (p *Policy) Samples(addr netip.Addr) bool {
	if p.EnforceRatio <= 0 {
		return false
	}
	if p.EnforceRatio >= 1 {
		return true
	}
	if !addr.IsValid() {
		// An address we cannot see is never enforced: sampling is the cautious
		// half of enforcement.
		return false
	}
	sum := sha256.Sum256([]byte("blink.sample.v1/" + addr.String()))
	h := binary.BigEndian.Uint64(sum[:8]) >> 11 // 53 bits, exact in a float64
	return float64(h)/float64(uint64(1)<<53) < p.EnforceRatio
}

// Store holds the policy in force, so a reload can replace it while requests
// are being served. The policy itself is immutable, so reads need no lock.
type Store struct{ v atomic.Pointer[Policy] }

// NewStore wraps a policy for swapping.
func NewStore(p *Policy) *Store {
	s := &Store{}
	s.v.Store(p)
	return s
}

// Get returns the policy currently in force.
func (s *Store) Get() *Policy {
	if s == nil {
		return nil
	}
	return s.v.Load()
}

// Set replaces the policy in force. Requests already in flight keep the policy
// they started with.
func (s *Store) Set(p *Policy) { s.v.Store(p) }

// Load reads a policy from a file.
func Load(path string) (*Policy, error) {
	return LoadWith(path, verify.Default())
}

// LoadWith compiles a policy against a specific range table, so a deployment
// that brings its own table can use providers the bundled snapshot does not
// carry.
func LoadWith(path string, set *verify.Set) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %s: %w", path, err)
	}
	p, err := ParseWith(data, set)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse compiles policy content against the bundled range table.
func Parse(data []byte) (*Policy, error) {
	return ParseWith(data, verify.Default())
}

// ParseWith compiles policy content. Unknown fields are an error, so a
// misspelled key cannot be ignored silently; the same goes for a `verified`
// provider that the range table does not carry.
func ParseWith(data []byte, verifiers *verify.Set) (*Policy, error) {
	f, err := decodeStrict(data)
	if err != nil {
		return nil, err
	}

	if f.Version != 1 {
		return nil, fmt.Errorf("version must be 1, got %d", f.Version)
	}

	sum := sha256.Sum256(data)
	p := &Policy{
		Version: f.Version,
		Rules:   make([]*compiledRule, 0, len(f.Rules)),
		hash:    hex.EncodeToString(sum[:]),
	}
	p.verifiers.Store(verifiers)

	switch {
	case f.Default == "":
		p.Default = ActionChallenge
		p.warnings = append(p.warnings, "default not set, using challenge")
	case !f.Default.Valid():
		return nil, fmt.Errorf("invalid default: %q (want allow/challenge/deny)", f.Default)
	default:
		p.Default = f.Default
	}

	switch {
	case f.Mode == "":
		p.Mode = ModeShadow
		p.warnings = append(p.warnings, "mode not set, using shadow (decide and log only)")
	case !f.Mode.Valid():
		return nil, fmt.Errorf("invalid mode: %q (want shadow/enforce)", f.Mode)
	default:
		p.Mode = f.Mode
	}

	// enforce_ratio defaults to 1: when you say enforce, everyone is enforced.
	// It is a pointer so that an explicit 0 (a dry run) is not mistaken for
	// "not set".
	p.EnforceRatio = 1
	if f.EnforceRatio != nil {
		if *f.EnforceRatio < 0 || *f.EnforceRatio > 1 {
			return nil, fmt.Errorf("enforce_ratio must be between 0 and 1, got %v", *f.EnforceRatio)
		}
		p.EnforceRatio = *f.EnforceRatio
		if p.Mode == ModeShadow {
			p.warnings = append(p.warnings,
				fmt.Sprintf("enforce_ratio %v has no effect in shadow mode", *f.EnforceRatio))
		}
	}

	seen := make(map[string]bool, len(f.Rules))
	for i, r := range f.Rules {
		idx := i + 1
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("rule %d has no name", idx)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("rule %d repeats the name %q", idx, r.Name)
		}
		seen[r.Name] = true

		if !r.Action.Valid() {
			return nil, fmt.Errorf("rule %q has an invalid action: %q (want allow/challenge/deny)", r.Name, r.Action)
		}
		if len(r.Match.UA) == 0 && len(r.Match.IP) == 0 && len(r.Match.ASN) == 0 &&
			len(r.Match.Path) == 0 && len(r.Match.Host) == 0 && len(r.Match.Verified) == 0 {
			return nil, fmt.Errorf("rule %q has no match condition, so it would catch every request", r.Name)
		}

		cr := &compiledRule{name: r.Name, action: r.Action, note: r.Note}

		for _, expr := range r.Match.UA {
			// UA matching is case-insensitive by default, so the difference
			// between "gptbot" and "GPTBot" cannot bite.
			re, err := regexp.Compile("(?i)" + expr)
			if err != nil {
				return nil, fmt.Errorf("rule %q has an invalid ua regex %q: %w", r.Name, expr, err)
			}
			cr.uas = append(cr.uas, re)
		}
		for _, expr := range r.Match.Path {
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("rule %q has an invalid path regex %q: %w", r.Name, expr, err)
			}
			cr.paths = append(cr.paths, re)
		}
		for _, expr := range r.Match.Host {
			re, err := regexp.Compile("(?i)" + expr)
			if err != nil {
				return nil, fmt.Errorf("rule %q has an invalid host regex %q: %w", r.Name, expr, err)
			}
			cr.hosts = append(cr.hosts, re)
		}
		for _, cidr := range r.Match.IP {
			pfx, err := parsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("rule %q has an invalid ip %q: %w", r.Name, cidr, err)
			}
			cr.ips = append(cr.ips, pfx)
		}

		for _, name := range r.Match.Verified {
			provider := strings.ToLower(strings.TrimSpace(name))
			if provider == "" {
				return nil, fmt.Errorf("rule %q has an empty verified provider", r.Name)
			}
			if provider == "challenge" {
				cr.verified = append(cr.verified, provider)
				continue
			}
			if !p.Verifiers().Has(provider) && !rdns.Supported(provider) {
				return nil, fmt.Errorf("rule %q wants verified provider %q, which is neither in the range table nor DNS-verified; known providers in the range table: %s (refresh with `make verifiers`), reverse-DNS providers: %s, plus the built-in challenge pass (verified: [challenge])",
					r.Name, provider, strings.Join(p.Verifiers().Providers(), ", "), strings.Join(rdns.ProviderNames(), ", "))
			}
			cr.verified = append(cr.verified, provider)
		}

		seenASN := make(map[int]bool, len(r.Match.ASN))
		for _, a := range r.Match.ASN {
			if a <= 0 || uint64(a) > 4294967295 {
				return nil, fmt.Errorf("rule %q has an invalid asn %d (want 1..4294967295)", r.Name, a)
			}
			if !seenASN[a] {
				seenASN[a] = true
				cr.asns = append(cr.asns, a)
			}
		}

		p.Rules = append(p.Rules, cr)
	}

	return p, nil
}

// parsePrefix accepts "1.2.3.4", "1.2.3.4/24" and "2001:db8::1".
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
