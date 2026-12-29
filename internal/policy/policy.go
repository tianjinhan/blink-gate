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
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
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
	Version int    `yaml:"version"`
	Default Action `yaml:"default"`
	Mode    Mode   `yaml:"mode"`
	Rules   []Rule `yaml:"rules"`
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
	UA   []string `yaml:"ua"`
	IP   []string `yaml:"ip"`
	ASN  []int    `yaml:"asn"`
	Path []string `yaml:"path"`
}

type compiledRule struct {
	name   string
	action Action
	note   string
	uas    []*regexp.Regexp
	paths  []*regexp.Regexp
	ips    []netip.Prefix
	asns   []int
	// inactive means this rule can never match in the current version (for
	// example it only has an asn condition and v0.1 does not load an ASN
	// database). It is skipped and reported through Warnings.
	inactive bool
}

// Policy is a compiled policy, safe to read concurrently.
type Policy struct {
	Version  int
	Default  Action
	Mode     Mode
	Rules    []*compiledRule
	warnings []string
	// hash is the SHA-256 of the policy file, so every decision can be tied to
	// the exact document that produced it.
	hash string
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

// Load reads a policy from a file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %s: %w", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse compiles policy content. Unknown fields are an error, so a misspelled
// key cannot be ignored silently.
func Parse(data []byte) (*Policy, error) {
	var f File
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parsing YAML: %w", err)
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
		if len(r.Match.UA) == 0 && len(r.Match.IP) == 0 && len(r.Match.ASN) == 0 && len(r.Match.Path) == 0 {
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
		for _, cidr := range r.Match.IP {
			pfx, err := parsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("rule %q has an invalid ip %q: %w", r.Name, cidr, err)
			}
			cr.ips = append(cr.ips, pfx)
		}

		if len(r.Match.ASN) > 0 {
			cr.asns = r.Match.ASN
			if len(cr.uas) == 0 && len(cr.paths) == 0 && len(cr.ips) == 0 {
				cr.inactive = true
				p.warnings = append(p.warnings, fmt.Sprintf(
					"rule %q only has an asn condition; v0.1 has no ASN database, so the rule is skipped", r.Name))
			} else {
				p.warnings = append(p.warnings, fmt.Sprintf(
					"rule %q: the asn condition is ignored in v0.1, its other conditions still apply", r.Name))
				cr.asns = nil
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
