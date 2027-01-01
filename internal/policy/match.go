package policy

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Request is the minimum a decision needs. Leave fields at their zero value if
// they are unknown; an unknown condition never matches a rule that restricts it.
type Request struct {
	IP       netip.Addr
	UA       string
	Path     string
	Host     string
	Method   string
	Headers  map[string][]string
	Query    map[string][]string
	CSSLoad  bool
	Honeypot bool
	Passed   []string
	// Events carries explicit per-request behavior events to penalise on this
	// decision (currently "honeypot" from a fresh trap visit). Automatic
	// verdict events (deny/challenge/rate-limit) never need to be listed here.
	Events []string
}

// Verdict is the result of one decision.
type Verdict struct {
	Action Action
	Rule   string
	Note   string
	Score  int
	Scored bool
	// Challenge optionally customises the challenge page (method and PoW
	// difficulty) for this verdict. Non-nil only when Action is challenge and
	// the matching rule or score tier set `challenge:` / `tiers`. Read-only.
	Challenge *ChallengeSpec
	// Simulated lists rules whose conditions matched but that were held back
	// by `simulation` for this client (not enforced on the verdict).
	Simulated []SimulatedMatch
	// BehaviorScore is the client's decayed behavior penalty score after this
	// request (non-nil only when policy `behavior` applies to this client).
	BehaviorScore *float64
}

func (p *Policy) Decide(r Request) Verdict {
	return p.DecideAt(r, time.Now())
}

// DecideAt is Decide with an explicit clock, so replay and tests can simulate
// `limits` deterministically.
func (p *Policy) DecideAt(r Request, now time.Time) Verdict {
	if p.bans != nil {
		if mb, ok := p.bans.lookup(r.IP, now); ok {
			note := fmt.Sprintf("manual %s ban on %s (expires %s)", mb.Action, mb.Target, mb.ExpiresAt)
			if mb.Reason != "" {
				note += ": " + mb.Reason
			}
			return Verdict{Action: mb.Action, Rule: "admin-ban", Note: note}
		}
	}
	v := p.decideRules(r)
	if p.limiter != nil {
		if !containsString(r.Passed, "challenge") && r.IP.IsValid() && !p.limiter.isExempt(r.Path) && !p.limiter.allow(p.limiter.keyFor(r.IP), now) {
			if v.Action != ActionDeny {
				v = Verdict{
					Action:    p.limiter.action,
					Rule:      "rate-limit",
					Note:      fmt.Sprintf("over rate limit (%s bucket); action=%s", p.limiter.keyLabel(), p.limiter.action),
					Score:     v.Score,
					Scored:    v.Scored,
					Simulated: v.Simulated,
				}
			}
		}
	}
	if p.behavior == nil || !r.IP.IsValid() || containsString(r.Passed, "challenge") || p.behavior.isExemptPath(r.Path) {
		return v
	}
	return p.applyBehavior(r, now, v)
}

func (p *Policy) applyBehavior(r Request, now time.Time, v Verdict) Verdict {
	b := p.behavior
	delta := 0.0
	var labels, sources []string
	addPart := func(w int, label string) {
		if w > 0 {
			delta += float64(w)
			labels = append(labels, fmt.Sprintf("%s(+%d)", label, w))
			sources = append(sources, label)
		}
	}
	seenEv := make(map[string]bool, len(r.Events))
	for _, ev := range r.Events {
		ev = strings.ToLower(strings.TrimSpace(ev))
		if seenEv[ev] {
			continue
		}
		seenEv[ev] = true
		switch ev {
		case "honeypot":
			addPart(b.weights.honeypot, "honeypot")
		case "challenge_fail":
			addPart(b.weights.challengeFail, "challenge_fail")
		}
	}
	switch {
	case v.Rule == "rate-limit":
		addPart(b.weights.rateLimit, "rate_limit")
	case v.Action == ActionDeny:
		addPart(b.weights.deny, "deny")
	case v.Action == ActionChallenge:
		addPart(b.weights.challenge, "challenge")
	}
	key := b.keyFor(r.IP)
	s := b.table.decayOnly(key, now, b.halfLifeSec)
	if delta > 0 {
		var ok bool
		s, ok = b.table.add(key, delta, now, b.halfLifeSec, strings.Join(labels, ","), b.perShard)
		if ok {
			for _, src := range sources {
				p.observePenalty(src)
			}
		}
	}
	bs := math.Round(s*100) / 100
	v.BehaviorScore = &bs
	why := "accumulated score"
	if len(labels) > 0 {
		why = strings.Join(labels, ", ")
	}
	if b.denyThresh > 0 && s >= float64(b.denyThresh) && v.Action != ActionDeny {
		out := Verdict{
			Action: ActionDeny, Rule: "behavior-deny", Challenge: nil,
			Note:  fmt.Sprintf("behavior score %.1f >= deny threshold %d (%s)", bs, b.denyThresh, why),
			Score: v.Score, Scored: v.Scored, Simulated: v.Simulated, BehaviorScore: &bs,
		}
		p.observeEscalation("deny")
		return out
	}
	if b.chalThresh > 0 && s >= float64(b.chalThresh) && v.Action == ActionAllow {
		p.observeEscalation("challenge")
		return Verdict{
			Action: ActionChallenge, Rule: "behavior-challenge",
			Note:  fmt.Sprintf("behavior score %.1f >= challenge threshold %d (%s)", bs, b.chalThresh, why),
			Score: v.Score, Scored: v.Scored, Simulated: v.Simulated, BehaviorScore: &bs,
		}
	}
	return v
}

func (rl *rateLimiter) keyLabel() string {
	if rl.keyPrefix {
		return "ip_prefix"
	}
	return "ip"
}

func (p *Policy) decideRules(r Request) Verdict {
	var lowerHeaders map[string][]string
	if p.hasHeaderMap {
		lowerHeaders = lowerHeaderMap(r.Headers)
	}
	var simulated []SimulatedMatch
	addSim := func(sm SimulatedMatch) {
		if len(simulated) < 8 {
			simulated = append(simulated, sm)
		}
	}

	if !p.scoring {
		for _, cr := range p.Rules {
			if act, note, ok := cr.evalRule(r, p, lowerHeaders); ok {
				if cr.hasSim && !p.SamplesRule(cr.name, r.IP, cr.simRatio) {
					addSim(SimulatedMatch{Rule: cr.name, Action: act})
					continue
				}
				return Verdict{Action: act, Rule: cr.name, Note: note, Challenge: cr.challengeFor(act), Simulated: simulated}
			}
		}
		return Verdict{Action: p.Default, Rule: "default", Simulated: simulated}
	}

	for _, cr := range p.Rules {
		if !cr.isWeight {
			if act, note, ok := cr.evalRule(r, p, lowerHeaders); ok {
				if cr.hasSim && !p.SamplesRule(cr.name, r.IP, cr.simRatio) {
					addSim(SimulatedMatch{Rule: cr.name, Action: act})
					continue
				}
				return Verdict{Action: act, Rule: cr.name, Note: note, Challenge: cr.challengeFor(act), Simulated: simulated}
			}
		}
	}
	score := 0
	var hit []string
	for _, cr := range p.Rules {
		if cr.isWeight && cr.evalWeight(r, p, lowerHeaders) {
			if cr.hasSim && !p.SamplesRule(cr.name, r.IP, cr.simRatio) {
				addSim(SimulatedMatch{Rule: cr.name, Weight: cr.weight, IsWeight: true})
				continue
			}
			score += cr.weight
			if len(hit) < 5 {
				hit = append(hit, fmt.Sprintf("%s(%+d)", cr.name, cr.weight))
			}
		}
	}
	t := p.thresholds
	if t.Deny > 0 && score >= t.Deny {
		return Verdict{Action: ActionDeny, Rule: "score-deny", Note: scoreNote("deny", score, hit), Score: score, Scored: true, Simulated: simulated}
	}
	if ct, ok := p.matchTier(score); ok {
		note := fmt.Sprintf("score %d in tier %d %s (%s): %s", score, ct.index+1, ct.boundsLabel(), ct.action, strings.Join(hit, ", "))
		return Verdict{Action: ct.action, Rule: "score-tier", Note: note, Score: score, Scored: true, Challenge: ct.challengeFor(ct.action), Simulated: simulated}
	}
	if t.Challenge > 0 && score >= t.Challenge {
		return Verdict{Action: ActionChallenge, Rule: "score-challenge", Note: scoreNote("challenge", score, hit), Score: score, Scored: true, Simulated: simulated}
	}
	return Verdict{Action: p.Default, Rule: "score-default", Note: scoreNote(string(p.Default), score, hit), Score: score, Scored: true, Simulated: simulated}
}

func (cr *compiledRule) challengeFor(act Action) *ChallengeSpec {
	if act != ActionChallenge {
		return nil
	}
	return cr.challenge
}

func (ct compiledTier) challengeFor(act Action) *ChallengeSpec {
	if act != ActionChallenge {
		return nil
	}
	return ct.spec
}

// evalRule evaluates a non-weight rule. For plugin rules the plugin's return
// string can either match via the rule's action ("match") or supply its own
// allow/challenge/deny verdict.
func (cr *compiledRule) evalRule(r Request, p *Policy, lowerHeaders map[string][]string) (Action, string, bool) {
	if !cr.matchesBase(r, p.Verifiers(), p.rdns, p.asn, p.country, lowerHeaders) {
		return "", "", false
	}
	if cr.plugin == "" {
		return cr.action, cr.note, true
	}
	if p.plugins == nil {
		return "", "", false
	}
	verdict, err := p.plugins.EvaluatePlugin(cr.plugin, r, p.pluginCfg[cr.plugin])
	switch verdict {
	case wasmMatch:
		note := cr.note
		if err != nil {
			note = pluginNote(cr, err)
		}
		return cr.action, note, true
	case string(ActionAllow), string(ActionChallenge), string(ActionDeny):
		note := cr.note
		if err != nil {
			note = pluginNote(cr, err)
		}
		return Action(verdict), note, true
	default:
		return "", "", false
	}
}

func (cr *compiledRule) evalWeight(r Request, p *Policy, lowerHeaders map[string][]string) bool {
	if !cr.matchesBase(r, p.Verifiers(), p.rdns, p.asn, p.country, lowerHeaders) {
		return false
	}
	if cr.plugin == "" {
		return true
	}
	if p.plugins == nil {
		return false
	}
	verdict, _ := p.plugins.EvaluatePlugin(cr.plugin, r, p.pluginCfg[cr.plugin])
	return verdict == wasmMatch
}

const wasmMatch = "match"

func pluginNote(cr *compiledRule, err error) string {
	base := cr.note
	if base == "" {
		base = "plugin " + cr.plugin
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return base + " (fallback: " + msg + ")"
}

func scoreNote(thresholdLabel string, score int, hit []string) string {
	if len(hit) == 0 {
		return fmt.Sprintf("score=%d, below thresholds (%s)", score, thresholdLabel)
	}
	return fmt.Sprintf("score=%d (%s)", score, strings.Join(hit, ", "))
}

func lowerHeaderMap(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		out[lk] = append(out[lk], v...)
	}
	return out
}

func (cr *compiledRule) matchesBase(r Request, v *verify.Set, d RDNSVerifier, a ASNLookup, c CountryLookup, lowerHeaders map[string][]string) bool {
	if !cr.matchConds.matches(r, v, d, a, c, lowerHeaders) {
		return false
	}
	if cr.hasExclude && cr.exclude.matches(r, v, d, a, c, lowerHeaders) {
		return false
	}
	return true
}

func (mc *matchConds) matches(r Request, v *verify.Set, d RDNSVerifier, a ASNLookup, c CountryLookup, lowerHeaders map[string][]string) bool {
	cr := mc
	if len(cr.ips) > 0 {
		if !r.IP.IsValid() || !prefixMatches(cr.ips, r.IP) {
			return false
		}
	}
	if len(cr.ipSets) > 0 {
		if !r.IP.IsValid() {
			return false
		}
		inList := false
		for _, set := range cr.ipSets {
			if set.Contains(r.IP) {
				inList = true
				break
			}
		}
		if !inList {
			return false
		}
	}
	if len(cr.countries) > 0 {
		if c == nil {
			return false
		}
		got := strings.ToUpper(c.Country(r.IP))
		found := false
		for _, want := range cr.countries {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if cr.honeypot != nil {
		// Visitors who have already passed a blink challenge carry a valid pass
		// cookie: never penalise them on shared egress IPs for a honeypot hit.
		got := r.Honeypot && !containsString(r.Passed, "challenge")
		if *cr.honeypot != got {
			return false
		}
	}
	if len(cr.asns) > 0 {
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
	if len(cr.methods) > 0 {
		m := strings.ToUpper(strings.TrimSpace(r.Method))
		if m == "" || !containsString(cr.methods, m) {
			return false
		}
	}
	if len(cr.headers) > 0 {
		for _, hc := range cr.headers {
			vals, ok := lowerHeaders[hc.keyLower]
			if !ok || len(vals) == 0 {
				return false
			}
			matched := false
			for _, val := range vals {
				if regexMatches(hc.res, val) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}
	if len(cr.queries) > 0 {
		for _, qc := range cr.queries {
			vals, ok := r.Query[qc.key]
			if !ok || len(vals) == 0 {
				return false
			}
			matched := false
			for _, val := range vals {
				if regexMatches(qc.res, val) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}
	if cr.cssLoad != nil && *cr.cssLoad != r.CSSLoad {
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
