package policy

import (
	"net/netip"
	"regexp"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Request is the minimum a decision needs. Leave fields at their zero value if
// they are unknown.
type Request struct {
	IP   netip.Addr // client address; an invalid value means unknown
	UA   string     // User-Agent
	Path string     // request path, without the query string
}

// Verdict is the result of one decision.
type Verdict struct {
	// Action is the computed action, before mode is applied.
	Action Action
	// Rule is the name of the rule that matched, or "default".
	Rule string
	// Note comes from the rule's note field, to explain the decision in a log.
	Note string
}

// Decide matches rules in order and returns the first hit; if nothing matches it
// returns default.
//
// Decide only computes: whether to act on the result is the caller's job, based
// on Policy.Mode, so shadow mode reuses the same logic.
func (p *Policy) Decide(r Request) Verdict {
	for _, cr := range p.Rules {
		if cr.inactive {
			continue
		}
		if cr.matches(r, p.verifiers, p.rdns) {
			return Verdict{Action: cr.action, Rule: cr.name, Note: cr.note}
		}
	}
	return Verdict{Action: p.Default, Rule: "default"}
}

// matches reports whether a request hits this rule. Fields within a rule are
// AND; values within a field are OR.
func (cr *compiledRule) matches(r Request, v *verify.Set, d RDNSVerifier) bool {
	if len(cr.ips) > 0 {
		if !r.IP.IsValid() {
			return false
		}
		if !prefixMatches(cr.ips, r.IP) {
			return false
		}
	}
	if len(cr.uas) > 0 && !regexMatches(cr.uas, r.UA) {
		return false
	}
	if len(cr.paths) > 0 && !regexMatches(cr.paths, r.Path) {
		return false
	}
	if len(cr.verified) > 0 {
		verified := false
		for _, provider := range cr.verified {
			if v.Contains(provider, r.IP) || (d != nil && d.Contains(provider, r.IP)) {
				verified = true
				break
			}
		}
		if !verified {
			return false
		}
	}
	return true
}

func prefixMatches(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func regexMatches(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
