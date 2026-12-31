// Package robots2policy converts Disallow/Allow entries from a robots.txt file
// into a blink-gate YAML policy.
package robots2policy

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"gopkg.in/yaml.v3"
)

// Options controls conversion.
type Options struct {
	// UserAgent selects the group by exact (case-insensitive) User-agent token.
	// Default "*".
	UserAgent string
	// Action is the action given to Disallow rules: allow, challenge or deny.
	// Default "challenge".
	Action string
	// Mode is the policy mode: shadow or enforce. Default "shadow" so converting
	// a robots file never immediately blocks real traffic until reviewed.
	Mode string
	// Default is the policy's default action when nothing matches (default "allow").
	Default string
	// Fragment, when true, emits only `version: 1` and `rules:` so the output can
	// be used directly as a local `import:` fragment or `-packs-dir` rule pack.
	Fragment bool
}

// Stats summarises a conversion.
type Stats struct {
	Groups         int
	MatchedGroups  int
	AllowRules     int
	DisallowRules  int
	SkippedEmpty   int
	SkippedNonPath int
	AvailableUAs   []string
	Warnings       []string
}

type rawRule struct {
	allow bool
	value string
}

type group struct {
	uas   []string
	rules []rawRule
}

func (g *group) hasUA(target string) bool {
	for _, ua := range g.uas {
		if ua == target {
			return true
		}
	}
	return false
}

// PathToRegex converts one robots.txt path pattern (prefix match with `*` for
// any run of characters and `$` ONLY as an end anchor when it is the last byte)
// into a Go RE2 regular expression for `match.path`.
//
// Literal characters are escaped with regexp.QuoteMeta so characters such as
// `.`, `+`, `(`, `?` and `$` never act as regex metacharacters. Consecutive `*`
// are collapsed to one `.*`.
func PathToRegex(pattern string) string {
	endAnchor := strings.HasSuffix(pattern, "$")
	body := pattern
	if endAnchor {
		body = body[:len(body)-1]
	}
	// Collapse runs of '*': semantically `.*.*` == `.*`, collapsing makes cleaner YAML.
	for strings.Contains(body, "**") {
		body = strings.ReplaceAll(body, "**", "*")
	}
	parts := strings.Split(body, "*")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	expr := "^" + strings.Join(parts, ".*")
	if endAnchor {
		expr += "$"
	}
	return expr
}

// specificity ranks Allow/Disallow rules so longer, more specific prefixes win
// over broad prefixes (standard longest-match convention, made explicit by
// blink-gate's ordered rule list).
func specificity(pattern string) int {
	s := strings.TrimSuffix(pattern, "$")
	return len(s) - strings.Count(s, "*")*2 // rough literal weight
}

// Convert parses robots.txt bytes and produces a blink-gate YAML policy plus
// conversion statistics and non-fatal warnings. The returned YAML is verified
// by compiling it through policy.Parse before it is returned.
func Convert(data []byte, opt Options) ([]byte, Stats, error) {
	st := Stats{}
	ua := strings.ToLower(strings.TrimSpace(opt.UserAgent))
	if ua == "" {
		ua = "*"
		opt.UserAgent = "*"
	} else {
		opt.UserAgent = ua
	}
	if opt.Action == "" {
		opt.Action = "challenge"
	}
	switch opt.Action {
	case "allow", "challenge", "deny":
	default:
		return nil, st, fmt.Errorf("action must be allow, challenge or deny, got %q", opt.Action)
	}
	if opt.Mode == "" {
		opt.Mode = "shadow"
	}
	switch opt.Mode {
	case "shadow", "enforce":
	default:
		return nil, st, fmt.Errorf("mode must be shadow or enforce, got %q", opt.Mode)
	}
	if opt.Default == "" {
		opt.Default = "allow"
	}
	switch opt.Default {
	case "allow", "challenge", "deny":
	default:
		return nil, st, fmt.Errorf("default action must be allow, challenge or deny, got %q", opt.Default)
	}

	groups, uas := parseGroups(data)
	st.Groups = len(groups)
	st.AvailableUAs = uas

	var rules []rawRule
	for _, g := range groups {
		if g.hasUA(ua) {
			st.MatchedGroups++
			rules = append(rules, g.rules...)
		}
	}
	if st.MatchedGroups == 0 {
		return nil, st, fmt.Errorf("no User-agent group matches %q in this robots.txt (groups present: %s)", opt.UserAgent, strings.Join(uas, ", "))
	}

	type allowItem struct {
		pattern string
		regex   string
		order   int
	}
	var allows, disallows []allowItem
	seenAllow := map[string]bool{}
	seenDisallow := map[string]bool{}
	ord := 0
	for _, r := range rules {
		val := strings.TrimSpace(r.value)
		if val == "" {
			if !r.allow {
				st.SkippedEmpty++
			}
			continue
		}
		if !strings.HasPrefix(val, "/") {
			st.SkippedNonPath++
			st.Warnings = append(st.Warnings, fmt.Sprintf("skipping pattern %q: not an absolute path starting with /", val))
			continue
		}
		if strings.Contains(val, "?") {
			st.Warnings = append(st.Warnings, fmt.Sprintf("pattern %q contains '?' which in robots.txt is literal: match.path excludes the URL query string, so this rule likely never matches (blink path rules do not include ?query)", val))
		}
		ord++
		item := allowItem{pattern: val, regex: PathToRegex(val), order: ord}
		if r.allow {
			if !seenAllow[item.regex] {
				seenAllow[item.regex] = true
				allows = append(allows, item)
			}
		} else {
			if !seenDisallow[item.regex] {
				seenDisallow[item.regex] = true
				disallows = append(disallows, item)
			}
		}
	}

	// Sort each list from most specific to broadest (ties: anchored `$` first,
	// then original order for determinism).
	sortItems := func(items []allowItem) {
		sort.SliceStable(items, func(i, j int) bool {
			si, sj := specificity(items[i].pattern), specificity(items[j].pattern)
			if si != sj {
				return si > sj
			}
			ai := strings.HasSuffix(items[i].pattern, "$")
			aj := strings.HasSuffix(items[j].pattern, "$")
			if ai != aj {
				return ai
			}
			return items[i].order < items[j].order
		})
	}
	sortItems(allows)
	sortItems(disallows)

	var outRules []policy.Rule
	// Allow rules always go first so they win over broader Disallow rules in
	// blink's first-matching hard-rule order (e.g. Allow: /admin/public$ beats
	// Disallow: /admin).
	for _, a := range allows {
		outRules = append(outRules, policy.Rule{
			Name:   fmt.Sprintf("robots-allow-%d", len(outRules)+1),
			Match:  policy.Match{Path: []string{a.regex}},
			Action: policy.ActionAllow,
		})
	}
	for _, d := range disallows {
		r := policy.Rule{
			Name:  fmt.Sprintf("robots-%s-%d", strings.ToLower(opt.Action), len(outRules)+1),
			Match: policy.Match{Path: []string{d.regex}},
		}
		switch opt.Action {
		case "allow":
			r.Action = policy.ActionAllow
		case "challenge":
			r.Action = policy.ActionChallenge
		case "deny":
			r.Action = policy.ActionDeny
		}
		outRules = append(outRules, r)
	}
	st.AllowRules = len(allows)
	st.DisallowRules = len(disallows)

	if outRules == nil {
		outRules = []policy.Rule{}
	}
	var doc any
	if opt.Fragment {
		doc = struct {
			Version int           `yaml:"version"`
			Rules   []policy.Rule `yaml:"rules"`
		}{Version: 1, Rules: outRules}
	} else {
		doc = struct {
			Version int           `yaml:"version"`
			Default policy.Action `yaml:"default"`
			Mode    policy.Mode   `yaml:"mode"`
			Rules   []policy.Rule `yaml:"rules"`
		}{Version: 1, Default: policy.Action(opt.Default), Mode: policy.Mode(opt.Mode), Rules: outRules}
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, st, fmt.Errorf("marshalling YAML: %w", err)
	}
	// Validate with the real compiler so generated YAML is guaranteed loadable.
	if _, err := policy.Parse(raw); err != nil {
		return nil, st, fmt.Errorf("generated policy did not pass policy.Parse: %w", err)
	}
	return bytes.TrimSpace(append(raw, '\n')), st, nil
}

func parseGroups(data []byte) ([]group, []string) {
	text := strings.TrimPrefix(string(data), "\ufeff")
	var groups []group
	var cur *group
	flush := func() {
		if cur != nil && len(cur.uas) > 0 {
			groups = append(groups, *cur)
		}
		cur = nil
	}
	uaSet := map[string]bool{}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "user-agent":
			uaLow := strings.ToLower(val)
			if cur == nil {
				cur = &group{}
			} else if len(cur.rules) > 0 {
				// A user-agent line after rules starts a new group.
				flush()
				cur = &group{}
			}
			if uaLow != "" {
				cur.uas = append(cur.uas, uaLow)
				uaSet[uaLow] = true
			}
		case "allow", "disallow":
			if cur == nil || len(cur.uas) == 0 {
				continue
			}
			cur.rules = append(cur.rules, rawRule{allow: key == "allow", value: val})
		default:
			// Sitemap, Crawl-delay, Host etc. are ignored; a following user-agent
			// after rules already starts a new group.
		}
	}
	flush()

	uas := make([]string, 0, len(uaSet))
	for u := range uaSet {
		uas = append(uas, u)
	}
	sort.Slice(uas, func(i, j int) bool {
		if uas[i] == "*" {
			return true
		}
		if uas[j] == "*" {
			return false
		}
		return uas[i] < uas[j]
	})
	return groups, uas
}
