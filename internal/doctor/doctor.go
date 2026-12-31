// Package doctor implements offline deployment and policy sanity checks for
// `blink check -doctor`. It never issues DNS queries or upstream HTTP requests.
package doctor

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/tianjinhan/blink-gate/internal/asn"
	"github.com/tianjinhan/blink-gate/internal/country"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
	"gopkg.in/yaml.v3"
)

type Level string

const (
	LevelPass Level = "PASS"
	LevelWarn Level = "WARN"
	LevelFail Level = "FAIL"
	LevelInfo Level = "INFO"
)

type Finding struct {
	Code   string `json:"code"`
	Level  Level  `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

type Report struct {
	OK       bool      `json:"ok"`
	Pass     int       `json:"pass"`
	Warnings int       `json:"warnings"`
	Failures int       `json:"failures"`
	Infos    int       `json:"infos"`
	Findings []Finding `json:"findings"`
}

// DeployFlags describes the server-side flags a deployment runs (or plans to
// run) with. Secret key material is passed only as booleans or file paths; key
// values themselves are never included in findings.
type DeployFlags struct {
	Challenge        bool   // server -challenge (built-in challenge endpoint)
	ChallengeKeySet  bool   // server -challenge-key passed (command-line secret exposure check)
	ChallengeKeyFile string // server -challenge-key-file path
	EnvKeySet        bool   // BLINK_CHALLENGE_KEY is non-empty in the target environment
	ProxyUpstream    string // server -proxy-upstream URL
	TrustedProxies   string // server -trusted-proxies comma-separated list
	CSSProbe         bool   // server -css-probe
	Honeypot         bool   // server -honeypot
	HoneypotRobots   bool   // server -honeypot-robots
	HoneypotPrefix   string // server -honeypot-prefix
	GeoIPASNPath     string // server -geoip-asn
	GeoIPCountryPath string // server -geoip-country
	ListenAddr       string // server -listen address (for metrics.exposed-listen check)
}

type Input struct {
	PolicyPath string
	PacksDir   string
	Verifiers  *verify.Set // optional; nil uses verify.Default()
	Flags      DeployFlags
}

type collector struct {
	findings []Finding
}

func (c *collector) add(level Level, code, title, detail, fix string) {
	c.findings = append(c.findings, Finding{Code: code, Level: level, Title: title, Detail: detail, Fix: fix})
}

// Run evaluates the policy and deployment flags and returns a structured report.
func Run(in Input) Report {
	c := &collector{}
	set := in.Verifiers
	if set == nil {
		set = verify.Default()
	}
	p, err := policy.LoadWithPacks(in.PolicyPath, in.PacksDir, set)
	if err != nil {
		c.add(LevelFail, "policy.compile", "policy does not compile or fails safety validation", err.Error(),
			"fix the reported field and re-run `blink check -policy "+in.PolicyPath+" -validate` before deploying")
		return finish(c)
	}

	c.add(LevelPass, "policy.compile",
		fmt.Sprintf("policy compiles cleanly (%d expanded rules, mode=%s, default=%s, sha256=%s)", len(p.Rules), p.Mode, p.Default, p.ShortHash()),
		"", "")

	for _, w := range p.Warnings() {
		c.add(LevelInfo, "policy.compiler-note", "compiler note: "+w, "", "set the field explicitly in policy.yaml so defaults are intentional")
	}

	// 1. Enforcement posture.
	if p.Mode == policy.ModeShadow {
		c.add(LevelWarn, "policy.shadow-mode", "policy is in shadow mode — nothing is blocked or challenged on the wire",
			"`mode: shadow` logs decisions and returns verdict headers, but requests still reach your site with 200",
			"run `blink report` on the shadow log, then switch `mode: enforce` (optionally with `enforce_ratio`) when false positives look acceptable")
	} else if p.EnforceRatio < 1 {
		pct := p.EnforceRatio * 100
		c.add(LevelWarn, "policy.partial-rollout",
			fmt.Sprintf("enforce_ratio is %.2f (%g%% of client addresses enforced)", p.EnforceRatio, pct),
			"the remaining client addresses are decided and logged but not enforced",
			"raise `enforce_ratio` toward 1.0 once rollout metrics and `blink report` look right")
	} else {
		c.add(LevelPass, "policy.enforce-mode", "policy runs in enforce mode at enforce_ratio 1", "", "")
	}

	if p.Mode == policy.ModeEnforce && p.Default == policy.ActionDeny {
		c.add(LevelWarn, "policy.default-deny",
			"mode is enforce and default is deny — unmatched visitors get a hard block with no chance to prove humanity",
			"any rule miss (including missing GeoIP lookups or rDNS timeouts) turns into an unappealable 403",
			"use `default: challenge` so legitimate humans can pass a challenge instead of being hard-denied")
	}

	// 2. Pass-cookie rule analysis (prevents the classic infinite challenge loop).
	summaries := p.RuleSummaries()
	hasChallengeSignal := p.Default == policy.ActionChallenge || p.ScoringEnabled() || hasChallengeRule(summaries)
	uncondPassAction, foundUncondPass := firstUnconditionalPassRule(summaries)

	if foundUncondPass && uncondPassAction == policy.ActionAllow {
		c.add(LevelPass, "challenge.pass-rule", "an unconditional `verified: [challenge]` -> allow rule exists among hard rules", "", "")
	} else if hasChallengeSignal {
		detail := "pass cookies only add `challenge` to `verified`; policy rules still have to allow them. Without an unconditional pass rule, solving a puzzle does not guarantee access."
		fix := "put a hard rule `{name: pass-first, match: {verified: [challenge]}, action: allow}` before weight rules and narrow challenge rules"
		switch {
		case foundUncondPass && uncondPassAction != policy.ActionAllow:
			c.add(LevelFail, "challenge.pass-rule-blocks",
				fmt.Sprintf("a rule matching verified [challenge] unconditionally returns %s — pass-cookie holders are blocked or re-challenged", uncondPassAction), detail, fix)
		case p.Default == policy.ActionChallenge && !p.ScoringEnabled():
			c.add(LevelFail, "challenge.pass-cookie-loop",
				"default is challenge and there is no unconditional `verified: [challenge]` allow rule — pass-cookie holders fall back to challenge again",
				detail, fix)
		default:
			c.add(LevelWarn, "challenge.pass-cookie-not-guaranteed",
				"no unconditional `verified: [challenge]` allow rule — pass-cookie holders can still be caught by narrow challenge rules or score weights",
				"weight rules still score visitors who already hold a pass cookie (limits are exempt for pass cookies, but `thresholds` scoring is not)",
				fix)
		}
	}

	// 3. Duplicate-condition unreachable rules.
	seenHard := map[string]string{}
	shadowed := 0
	for _, r := range summaries {
		if r.IsWeight {
			continue
		}
		if firstName, dup := seenHard[r.ConditionKey]; dup {
			shadowed++
			c.add(LevelWarn, "rule.shadowed",
				fmt.Sprintf("rule %q has identical conditions to earlier hard rule %q and is unreachable", r.Name, firstName),
				"earlier first-match rule with the same condition signature consumes all matching requests",
				"merge the two rules, narrow the earlier rule, or delete the dead rule")
		} else {
			seenHard[r.ConditionKey] = r.Name
		}
	}
	if shadowed == 0 {
		c.add(LevelPass, "rule.no-duplicates", "no duplicate-condition unreachable hard rules found", "", "")
	}

	// 4. Trusted proxy boundary.
	tp := strings.TrimSpace(in.Flags.TrustedProxies)
	if tp == "" {
		tp = "127.0.0.0/8,::1/128"
	}
	tpBad := false
	for _, part := range strings.Split(tp, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if pref, err := netip.ParsePrefix(part); err == nil && pref.Bits() == 0 {
			tpBad = true
			c.add(LevelFail, "network.trusted-proxies-anyone",
				fmt.Sprintf("trusted-proxies entry %q trusts X-Forwarded-For / X-Real-IP from EVERY address on the internet", part),
				"attackers can spoof any client IP to bypass IP, CIDR list, ASN and country rules, or poison other visitors' honeypot prefixes",
				"restrict -trusted-proxies to the exact loopback or private CIDR of your front nginx/ingress proxy")
		}
	}
	if !tpBad {
		c.add(LevelPass, "network.trusted-proxies", "trusted-proxies list does not contain a 0.0.0.0/0 or ::/0 wildcard", "", "")
	}

	// 5. Challenge key handling.
	challengeMentioned := in.Flags.Challenge || in.Flags.ProxyUpstream != "" || mentionsChallengePass(summaries)
	if challengeMentioned {
		switch {
		case in.Flags.ChallengeKeySet:
			c.add(LevelWarn, "keys.inline-cli-key",
				"-challenge-key was given on the command line",
				"command-line arguments are readable via `ps` by other local users and stored in shell history",
				"use `-challenge-key-file` (mode 0600) or `BLINK_CHALLENGE_KEY` instead")
		case in.Flags.ChallengeKeyFile != "":
			if st, err := os.Stat(in.Flags.ChallengeKeyFile); err != nil {
				c.add(LevelWarn, "keys.file-unreadable", "-challenge-key-file cannot be stat'd from this machine", err.Error(),
					"verify the path and mount it into the server container/host with 0600 permissions")
			} else if st.Mode().Perm()&0o077 != 0 {
				c.add(LevelWarn, "keys.file-permissions",
					fmt.Sprintf("key file %s has permissions %o (group/world accessible)", in.Flags.ChallengeKeyFile, st.Mode().Perm()),
					"any local user able to read the key file can mint forged pass cookies",
					"run `chmod 600 "+in.Flags.ChallengeKeyFile+"` and restrict container volume permissions")
			} else {
				c.add(LevelPass, "keys.file-permissions", "key file exists with restricted permissions (0600/0400/0200 style)", "", "")
			}
		case in.Flags.EnvKeySet:
			c.add(LevelPass, "keys.env-key", "BLINK_CHALLENGE_KEY is set for signing keys", "", "")
		case in.Flags.Challenge && in.Flags.ProxyUpstream == "":
			c.add(LevelWarn, "keys.missing-for-challenge",
				"built-in `-challenge` without a signing key refuses to start",
				"`-challenge` (outside one-click proxy mode) requires -challenge-key-file, -challenge-key or BLINK_CHALLENGE_KEY",
				"pass `-challenge-key-file` in serve flags so restarts work")
		case in.Flags.ProxyUpstream != "":
			c.add(LevelWarn, "keys.ephemeral-random",
				"proxy mode has no configured challenge key — it generates a random in-memory key",
				"every process restart mints a new key and logs every verified visitor out",
				"set `-challenge-key-file` on the server so pass cookies survive restarts")
		}
	}

	// 6. GeoIP wiring (country and ASN).
	if p.UsesCountry() {
		if in.Flags.GeoIPCountryPath == "" {
			c.add(LevelWarn, "geoip.country-no-db",
				"policy uses `match.country` but no -geoip-country database was passed",
				"country conditions never match without a database (rules fall through to default)",
				"pass `-geoip-country /path/GeoLite2-Country.mmdb` to `blink serve`")
		} else if _, err := country.Open(in.Flags.GeoIPCountryPath); err != nil {
			c.add(LevelFail, "geoip.country-bad-db", "the -geoip-country file cannot be loaded as a Country database", err.Error(),
				"download a MaxMind GeoLite2-Country (Country, not ASN or City-only) .mmdb file; an ASN .mmdb is refused")
		} else {
			c.add(LevelPass, "geoip.country-db", "GeoIP Country database loads cleanly for match.country", "", "")
		}
	}
	if p.UsesASN() {
		if in.Flags.GeoIPASNPath == "" {
			c.add(LevelWarn, "geoip.asn-no-db",
				"policy uses `match.asn` but no -geoip-asn database was passed",
				"ASN conditions never match without a database (rules fall through to default)",
				"pass `-geoip-asn /path/GeoLite2-ASN.mmdb` to `blink serve`")
		} else if _, err := asn.Open(in.Flags.GeoIPASNPath); err != nil {
			c.add(LevelFail, "geoip.asn-bad-db", "the -geoip-asn file cannot be loaded as an ASN database", err.Error(),
				"supply a valid MaxMind ASN .mmdb file")
		} else {
			c.add(LevelPass, "geoip.asn-db", "GeoIP ASN database loads cleanly for match.asn", "", "")
		}
	}

	// 7. CSS-probe and WASM plugin failure mode wiring.
	if p.UsesCSSLoad() && !in.Flags.CSSProbe {
		c.add(LevelWarn, "css-probe.flag-disabled",
			"policy uses `match.css_load` but -css-probe is not enabled on the server",
			"without -css-probe no blink_css cookie is minted, so css_load is always false",
			"add `-css-probe` to `blink serve` (note: it relaxes style-src on the challenge page CSP to include 'self')")
	}
	for _, ps := range p.PluginSpecs() {
		if ps.OnError == "allow" {
			c.add(LevelWarn, "plugins.on-error-allow",
				fmt.Sprintf("WASM plugin %q uses on_error: allow", ps.Name),
				"a timing-out or panicking plugin silently lets traffic through (an easy bypass for clients able to trigger plugin edge cases)",
				"prefer `on_error: challenge` (or `skip` for optional weights) unless fail-open is a deliberate, reviewed choice")
		}
	}

	// 8. CIDR lists health and local file permissions.
	listSizes := p.ListSizes()
	var raw struct {
		Lists map[string]policy.ListSpec `yaml:"lists"`
	}
	if b, err := os.ReadFile(in.PolicyPath); err == nil {
		_ = yaml.Unmarshal(b, &raw)
	}
	policyDir := filepath.Dir(in.PolicyPath)
	for _, name := range p.ListNames() {
		if listSizes[name] == 0 {
			c.add(LevelWarn, "lists.empty",
				fmt.Sprintf("CIDR list %q compiled to zero network prefixes", name),
				"`match.ip_list` rules referencing this list will never match",
				"check that the file contains uncommented CIDR lines")
		}
		if spec, ok := raw.Lists[name]; ok && spec.File != "" {
			fp := filepath.Join(policyDir, spec.File)
			if st, err := os.Stat(fp); err == nil && st.Mode().Perm()&0o002 != 0 {
				c.add(LevelWarn, "lists.world-writable",
					fmt.Sprintf("CIDR list file %s is world-writable (mode %o)", fp, st.Mode().Perm()),
					"another local user could rewrite your allow/block networks before a SIGHUP",
					"set ownership to the config manager and `chmod 644 "+fp+"`")
			}
		}
	}

	// 9. Honeypot wiring consistency.
	if p.UsesHoneypot() && !in.Flags.Honeypot {
		c.add(LevelWarn, "honeypot.flag-disabled",
			"policy rules reference `match.honeypot` but server -honeypot is off",
			"with -honeypot disabled the signal is always false, so honeypot:true rules never fire",
			"add `-honeypot` to `blink serve` (or remove dead honeypot rules)")
	}
	if in.Flags.Honeypot && !p.UsesHoneypot() {
		c.add(LevelWarn, "honeypot.signal-unused",
			"server -honeypot is enabled but no policy rule uses `match.honeypot`",
			"trap visits are counted in metrics/report, but nothing in the policy weights or challenges flagged clients",
			"add a rule like `{match: {honeypot: true}, weight: 25}` under `thresholds`, or `{match: {honeypot: true}, action: challenge}` after pass-first")
	}
	if in.Flags.Honeypot && in.Flags.HoneypotRobots {
		prefix := in.Flags.HoneypotPrefix
		if prefix == "" {
			prefix = "/trap/"
		}
		c.add(LevelInfo, "honeypot.replaces-robots",
			fmt.Sprintf("-honeypot-robots serves blink's own /robots.txt (Disallow: %s, Allow: /)", prefix),
			"upstream /robots.txt Sitemap entries and bot-specific crawl rules are replaced rather than merged",
			"if upstream already has important robots.txt rules, turn off -honeypot-robots and add `Disallow: "+prefix+"` to it yourself")
	}
	if (p.UsesHoneypot() && in.Flags.Honeypot) || (!p.UsesHoneypot() && !in.Flags.Honeypot) {
		c.add(LevelPass, "honeypot.wiring", "honeypot server flag and policy match.honeypot usage are consistent", "", "")
	}

	checkListenAddr(c, in.Flags.ListenAddr)
	return finish(c)
}

func finish(c *collector) Report {
	return recount(Report{Findings: c.findings})
}

func recount(r Report) Report {
	r.Pass, r.Warnings, r.Failures, r.Infos = 0, 0, 0, 0
	for _, f := range r.Findings {
		switch f.Level {
		case LevelPass:
			r.Pass++
		case LevelWarn:
			r.Warnings++
		case LevelFail:
			r.Failures++
		case LevelInfo:
			r.Infos++
		}
	}
	r.OK = r.Failures == 0
	return r
}

func hasChallengeRule(s []policy.RuleSummary) bool {
	for _, r := range s {
		if !r.IsWeight && r.Action == policy.ActionChallenge {
			return true
		}
	}
	return false
}

func mentionsChallengePass(s []policy.RuleSummary) bool {
	for _, r := range s {
		if r.HasChallengePass() {
			return true
		}
	}
	return false
}

// firstUnconditionalPassRule finds the first non-weight hard rule that matches
// pass-cookie holders with no additional conditions (only verified containing
// "challenge" and optionally other verified providers).
func firstUnconditionalPassRule(s []policy.RuleSummary) (policy.Action, bool) {
	for _, r := range s {
		if r.IsWeight {
			continue
		}
		if r.Plugin == "" && r.OtherCondCount == 0 && r.HasChallengePass() {
			return r.Action, true
		}
	}
	return "", false
}
