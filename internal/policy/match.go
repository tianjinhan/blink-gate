package policy

import (
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Request is the minimum a decision needs. Leave fields at their zero value if
// they are unknown.
type Request struct {
	IP     netip.Addr // client address; an invalid value means unknown
	UA     string     // User-Agent
	Path   string     // request path, without the query string
	Host   string     // hostname the visitor asked for (may carry a port)
	Passed []string   // things the caller already verified out-of-band, e.g. "challenge"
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
		if cr.matches(r, p.Verifiers(), p.rdns, p.asn) {
			return Verdict{Action: cr.action, Rule: cr.name, Note: cr.note}
		}
	}
	return Verdict{Action: p.Default, Rule: "default"}
}

// matches reports whether a request hits this rule. Fields within a rule are
// AND; values within a field are OR.
func (cr *compiledRule) matches(r Request, v *verify.Set, d RDNSVerifier, a ASNLookup) bool {
	if len(cr.ips) > 0 {
		if !r.IP.IsValid() {
			return false
		}
		if !prefixMatches(cr.ips, r.IP) {
			return false
		}
	}
	if len(cr.asns) > 0 {
		// An unknown ASN (no database, missing address, absent record) never
		// matches: silently dropping the condition would over-block or
		// over-allow an ASN-restricted rule.
		if a == nil || !r.IP.IsValid() {
			return false
		}
		got := a.Lookup(r.IP)
		found := false
		for _, want := range cr.asns {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(cr.uas) > 0 && !regexMatches(cr.uas, r.UA) {
		return false
	}
	if len(cr.paths) > 0 && !regexMatches(cr.paths, r.Path) {
		return false
	}
	if len(cr.hosts) > 0 && !regexMatches(cr.hosts, normalizeHost(r.Host)) {
		return false
	}
	if len(cr.verified) > 0 {
		verified := false
		for _, provider := range cr.verified {
			if provider == "challenge" {
				if containsString(r.Passed, "challenge") {
					verified = true
					break
				}
				continue
			}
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

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// normalizeHost drops the port and a trailing root dot so `^example\.com$`
// also matches `example.com:8080` and `example.com.`.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(h, ".")
	return strings.Trim(h, "[]")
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
