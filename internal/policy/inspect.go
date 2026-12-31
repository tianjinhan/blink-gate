package policy

import (
	"fmt"
	"sort"
	"strings"
)

// RuleSummary is a read-only, inspection-friendly view of a compiled rule in
// evaluation order (after import: expansion and -packs-dir merging). It exists
// so tools like `blink check -doctor` can reason about rule structure without
// reaching into unexported fields or re-parsing YAML fragments by hand.
type RuleSummary struct {
	Name           string   `json:"name"`
	Action         Action   `json:"action,omitempty"` // empty for weight rules
	IsWeight       bool     `json:"is_weight"`
	Weight         int      `json:"weight,omitempty"`
	Plugin         string   `json:"plugin,omitempty"`
	Verified       []string `json:"verified,omitempty"` // lowercased provider tokens as compiled
	OtherCondCount int      `json:"other_conditions"`   // condition groups other than verified and plugin
	ConditionKey   string   `json:"-"`                  // canonical, order-insensitive condition signature
	HasExclude     bool     `json:"has_exclude,omitempty"`
	Simulation     bool     `json:"simulation,omitempty"`
	SimRatio       float64  `json:"simulation_ratio,omitempty"` // 0 means pure shadow simulation (ratio 0)
}

// HasChallengePass reports whether this rule's verified condition can match a
// challenge pass-cookie holder (verified list values are OR-ed).
func (r RuleSummary) HasChallengePass() bool {
	return containsString(r.Verified, "challenge")
}

// RuleSummaries returns a snapshot of the compiled rules in evaluation order.
func (p *Policy) RuleSummaries() []RuleSummary {
	if p == nil {
		return nil
	}
	out := make([]RuleSummary, 0, len(p.Rules))
	for _, cr := range p.Rules {
		other := 0
		if len(cr.uas) > 0 {
			other++
		}
		if len(cr.ips) > 0 || len(cr.ipSets) > 0 {
			other++
		}
		if len(cr.asns) > 0 {
			other++
		}
		if len(cr.countries) > 0 {
			other++
		}
		if len(cr.paths) > 0 {
			other++
		}
		if len(cr.hosts) > 0 {
			other++
		}
		if len(cr.methods) > 0 {
			other++
		}
		if len(cr.headers) > 0 {
			other++
		}
		if len(cr.queries) > 0 {
			other++
		}
		if cr.cssLoad != nil {
			other++
		}
		if cr.honeypot != nil {
			other++
		}
		out = append(out, RuleSummary{
			Name:           cr.name,
			Action:         cr.action,
			IsWeight:       cr.isWeight,
			Weight:         cr.weight,
			Plugin:         cr.plugin,
			Verified:       append([]string(nil), cr.verified...),
			OtherCondCount: other,
			ConditionKey:   conditionKeyOf(cr),
			HasExclude:     cr.hasExclude,
			Simulation:     cr.hasSim,
			SimRatio:       cr.simRatio,
		})
	}
	return out
}

func conditionKeyOf(cr *compiledRule) string {
	key := conditionKeyOfConds(&cr.matchConds, cr.plugin)
	if cr.hasExclude {
		key += "\nexclude\n" + conditionKeyOfConds(&cr.exclude, "")
	}
	return key
}

func conditionKeyOfConds(cr *matchConds, plugin string) string {
	var parts []string
	strList := func(prefix string, vals []string) {
		if len(vals) == 0 {
			return
		}
		c := append([]string(nil), vals...)
		sort.Strings(c)
		parts = append(parts, prefix+"="+strings.Join(c, "|"))
	}
	uas := make([]string, len(cr.uas))
	for i, r := range cr.uas {
		uas[i] = r.String()
	}
	strList("ua", uas)
	paths := make([]string, len(cr.paths))
	for i, r := range cr.paths {
		paths[i] = r.String()
	}
	strList("path", paths)
	hosts := make([]string, len(cr.hosts))
	for i, r := range cr.hosts {
		hosts[i] = r.String()
	}
	strList("host", hosts)
	strList("method", cr.methods)
	strList("verified", cr.verified)
	strList("country", cr.countries)

	ips := make([]string, 0, len(cr.ips)+4)
	for _, p := range cr.ips {
		ips = append(ips, p.String())
	}
	if len(ips) > 0 {
		sort.Strings(ips)
		parts = append(parts, "ip="+strings.Join(ips, "|"))
	}
	var setGroups []string
	for _, s := range cr.ipSets {
		var ps []string
		for _, p := range s.prefixes {
			ps = append(ps, p.String())
		}
		sort.Strings(ps)
		setGroups = append(setGroups, strings.Join(ps, "|"))
	}
	if len(setGroups) > 0 {
		sort.Strings(setGroups)
		parts = append(parts, "ip_set="+strings.Join(setGroups, "||"))
	}
	if len(cr.asns) > 0 {
		as := make([]string, len(cr.asns))
		for i, a := range cr.asns {
			as[i] = fmt.Sprint(a)
		}
		sort.Strings(as)
		parts = append(parts, "asn="+strings.Join(as, "|"))
	}
	if len(cr.headers) > 0 {
		var hs []string
		for _, h := range cr.headers {
			var rs []string
			for _, r := range h.res {
				rs = append(rs, r.String())
			}
			sort.Strings(rs)
			hs = append(hs, h.keyLower+":"+strings.Join(rs, "|"))
		}
		sort.Strings(hs)
		parts = append(parts, "headers="+strings.Join(hs, ";"))
	}
	if len(cr.queries) > 0 {
		var qs []string
		for _, q := range cr.queries {
			var rs []string
			for _, r := range q.res {
				rs = append(rs, r.String())
			}
			sort.Strings(rs)
			qs = append(qs, q.key+":"+strings.Join(rs, "|"))
		}
		sort.Strings(qs)
		parts = append(parts, "query="+strings.Join(qs, ";"))
	}
	if cr.cssLoad != nil {
		parts = append(parts, fmt.Sprintf("css_load=%v", *cr.cssLoad))
	}
	if cr.honeypot != nil {
		parts = append(parts, fmt.Sprintf("honeypot=%v", *cr.honeypot))
	}
	parts = append(parts, "plugin="+plugin)
	return strings.Join(parts, "\n")
}

// ListSizes returns the number of merged non-overlapping prefixes in each
// compiled CIDR list (0 means the list matched nothing).
func (p *Policy) ListSizes() map[string]int {
	if p == nil {
		return nil
	}
	out := make(map[string]int, len(p.lists))
	for name, s := range p.lists {
		if s == nil {
			out[name] = 0
		} else {
			out[name] = len(s.prefixes)
		}
	}
	return out
}

// ThresholdsSummary reports whether scoring mode is active and its challenge
// and deny thresholds.
func (p *Policy) ThresholdsSummary() (configured bool, challenge, deny int) {
	if p == nil || p.thresholds == nil {
		return false, 0, 0
	}
	return true, p.thresholds.Challenge, p.thresholds.Deny
}

// MatchedRuleNames returns the names of non-plugin rules whose base conditions
// match r, without applying verdict selection and without touching limit
// buckets or running WASM plugins. It exists for offline policy test coverage
// (`blink test`); plugin rules are attributed via the returned Verdict.Rule.
func (p *Policy) MatchedRuleNames(r Request) []string {
	if p == nil {
		return nil
	}
	lower := lowerHeaderMap(r.Headers)
	var out []string
	for _, cr := range p.Rules {
		if cr.plugin != "" {
			continue
		}
		if cr.matchesBase(r, p.Verifiers(), p.rdns, p.asn, p.country, lower) {
			out = append(out, cr.name)
		}
	}
	return out
}
