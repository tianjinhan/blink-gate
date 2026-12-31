package doctor

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Profile is a deployment YAML file for `blink check -doctor -doctor-profile`.
// Explicit CLI flags always override values under deploy:; ignore: entries only
// suppress WARN findings and must carry both a reason and an expiry date.
type Profile struct {
	Deploy ProfileDeploy `yaml:"deploy"`
	Ignore []IgnoreRule  `yaml:"ignore"`
}

type ProfileDeploy struct {
	Listen           *string `yaml:"listen"`
	Challenge        *bool   `yaml:"challenge"`
	ProxyUpstream    *string `yaml:"proxy_upstream"`
	ChallengeKeyFile *string `yaml:"challenge_key_file"`
	TrustedProxies   *string `yaml:"trusted_proxies"`
	CSSProbe         *bool   `yaml:"css_probe"`
	Honeypot         *bool   `yaml:"honeypot"`
	HoneypotRobots   *bool   `yaml:"honeypot_robots"`
	HoneypotPrefix   *string `yaml:"honeypot_prefix"`
	GeoIPASN         *string `yaml:"geoip_asn"`
	GeoIPCountry     *string `yaml:"geoip_country"`
}

type IgnoreRule struct {
	Code   string `yaml:"code"`
	Reason string `yaml:"reason"`
	Until  string `yaml:"until"`
}

// LoadProfile reads and strictly validates a doctor profile YAML file.
// Relative key/database paths inside deploy: resolve relative to the profile
// file's directory so the profile works regardless of the caller's cwd.
func LoadProfile(path string) (Profile, error) {
	var p Profile
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("invalid doctor profile %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return p, fmt.Errorf("doctor profile %s must contain a single YAML document", path)
	}
	base := filepath.Dir(path)
	resolve := func(s *string) {
		if s != nil && *s != "" && !strings.Contains(*s, "://") {
			if !filepath.IsAbs(*s) {
				v := filepath.Join(base, *s)
				*s = v
			}
		}
	}
	resolve(p.Deploy.ChallengeKeyFile)
	resolve(p.Deploy.GeoIPASN)
	resolve(p.Deploy.GeoIPCountry)
	for i := range p.Ignore {
		r := &p.Ignore[i]
		r.Code = strings.TrimSpace(r.Code)
		r.Reason = strings.TrimSpace(r.Reason)
		r.Until = strings.TrimSpace(r.Until)
		if r.Code == "" || strings.ContainsAny(r.Code, "*?") {
			return Profile{}, fmt.Errorf("profile ignore[%d]: code must be a specific finding code without wildcards", i)
		}
		if r.Reason == "" {
			return Profile{}, fmt.Errorf("profile ignore[%d] (%s): reason must not be empty", i, r.Code)
		}
		if _, err := ignoreDeadline(r.Until); err != nil {
			return Profile{}, fmt.Errorf("profile ignore[%d] (%s): %w", i, r.Code, err)
		}
	}
	return p, nil
}

// ignoreDeadline returns the last instant an ignore rule is active. Date-only
// values (2006-01-02) are inclusive through the end of that UTC day.
func ignoreDeadline(until string) (time.Time, error) {
	if until == "" {
		return time.Time{}, fmt.Errorf("until is required (YYYY-MM-DD or RFC3339; never-expiring exemptions are not allowed)")
	}
	if t, err := time.Parse(time.RFC3339, until); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", until); err == nil {
		return t.AddDate(0, 0, 1).Add(-time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid until %q (want YYYY-MM-DD or RFC3339)", until)
}

// ApplyProfile applies WARN-only ignore exemptions to a doctor report.
// Every suppression is recorded as an INFO finding so the report stays honest;
// attempts to silence FAIL codes, expired rules or unused rules surface as WARN.
func ApplyProfile(rep Report, prof Profile, now time.Time) Report {
	out := make([]Finding, 0, len(rep.Findings))
	appliedInfo := []Finding{}
	for _, r := range prof.Ignore {
		deadline, _ := ignoreDeadline(r.Until)
		if now.After(deadline) {
			out = append(out, Finding{
				Code: "doctor.ignore-expired", Level: LevelWarn,
				Title:  fmt.Sprintf("ignore rule for %s expired on %s", r.Code, r.Until),
				Detail: r.Reason, Fix: "re-review the finding and remove or renew the ignore entry in -doctor-profile",
			})
			continue
		}
		matchedWarn := 0
		hasFail := false
		for _, f := range rep.Findings {
			if f.Code != r.Code {
				continue
			}
			switch f.Level {
			case LevelWarn:
				matchedWarn++
			case LevelFail:
				hasFail = true
			}
		}
		switch {
		case matchedWarn > 0:
			appliedInfo = append(appliedInfo, Finding{
				Code: "doctor.ignore-applied", Level: LevelInfo,
				Title:  fmt.Sprintf("suppressed %d WARN finding(s) with code %s (profile ignore until %s)", matchedWarn, r.Code, r.Until),
				Detail: "reason: " + r.Reason,
			})
		case hasFail:
			appliedInfo = append(appliedInfo, Finding{
				Code: "doctor.ignore-blocked-fail", Level: LevelWarn,
				Title: fmt.Sprintf("ignore rule for %s refused: %s is a FAIL finding, which profiles cannot silence", r.Code, r.Code),
				Fix:   "fix the failing check; remove the FAIL code from profile ignore:",
			})
		default:
			appliedInfo = append(appliedInfo, Finding{
				Code: "doctor.ignore-unused", Level: LevelWarn,
				Title: fmt.Sprintf("ignore rule for %s matched no current WARN finding", r.Code),
				Fix:   "remove this stale ignore rule from the doctor profile",
			})
		}
	}
	// Second pass keeps every finding that was not suppressed by an active rule.
	suppressed := map[string]int{}
	for _, r := range prof.Ignore {
		deadline, _ := ignoreDeadline(r.Until)
		if now.After(deadline) {
			continue
		}
		for _, f := range rep.Findings {
			if f.Code == r.Code && f.Level == LevelWarn {
				suppressed[r.Code]++
			}
		}
	}
	seenSuppressed := map[string]int{}
	for _, f := range rep.Findings {
		if f.Level == LevelWarn && suppressed[f.Code] > 0 {
			if seenSuppressed[f.Code] < suppressed[f.Code] {
				seenSuppressed[f.Code]++
				continue
			}
		}
		out = append(out, f)
	}
	out = append(out, appliedInfo...)
	return recount(Report{Findings: out})
}

func checkListenAddr(c *collector, listen string) {
	s := strings.TrimSpace(listen)
	if s == "" {
		return
	}
	if strings.HasPrefix(s, "unix:") || strings.HasSuffix(s, ".sock") {
		c.add(LevelPass, "metrics.listen-local", fmt.Sprintf("listener %s uses a Unix socket — /metrics is not exposed on a TCP port", s), "", "")
		return
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s // bare address without port
	}
	host = strings.Trim(host, "[]")
	switch {
	case host == "" || host == "*" || host == "0.0.0.0" || host == "::":
		c.add(LevelWarn, "metrics.exposed-listen",
			fmt.Sprintf("listener %s binds all interfaces — /metrics and /check are reachable off-host", s),
			"/metrics exposes rule names and traffic volumes; /check answers policy questions for arbitrary IPs",
			"bind blink serve to 127.0.0.1:<port> (or a specific loopback address) and let nginx connect locally, or firewall the port")
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() {
			c.add(LevelPass, "metrics.listen-local", fmt.Sprintf("listener %s is bound to loopback %s", s, addr), "", "")
		} else {
			c.add(LevelWarn, "metrics.exposed-listen",
				fmt.Sprintf("listener %s binds non-loopback address %s — /metrics is reachable from the network", s, host),
				"any host able to reach this port can scrape metrics and query /check",
				"bind blink serve to 127.0.0.1:<port> behind nginx, or restrict network access to the metrics port")
		}
		return
	}
	if strings.EqualFold(host, "localhost") {
		c.add(LevelPass, "metrics.listen-local", fmt.Sprintf("listener %s uses localhost", s), "", "")
		return
	}
	c.add(LevelInfo, "metrics.listen-unclassified",
		fmt.Sprintf("listener %s uses hostname %q (doctor never resolves DNS)", s, host),
		"", "verify the resolved interface is loopback or firewalled so /metrics is not publicly reachable")
}

// MergeDeployFlags overlays profile deploy settings onto base DeployFlags.
// A value from the profile is applied only when the corresponding CLI flag was
// NOT explicitly given on the command line (cliSet maps CLI flag names to true).
func MergeDeployFlags(base DeployFlags, pd ProfileDeploy, cliSet map[string]bool) DeployFlags {
	if pd.Listen != nil && !cliSet["listen"] {
		base.ListenAddr = *pd.Listen
	}
	if pd.Challenge != nil && !cliSet["challenge"] {
		base.Challenge = *pd.Challenge
	}
	if pd.ProxyUpstream != nil && !cliSet["proxy-upstream"] {
		base.ProxyUpstream = *pd.ProxyUpstream
	}
	if pd.ChallengeKeyFile != nil && !cliSet["challenge-key-file"] {
		base.ChallengeKeyFile = *pd.ChallengeKeyFile
	}
	if pd.TrustedProxies != nil && !cliSet["trusted-proxies"] {
		base.TrustedProxies = *pd.TrustedProxies
	}
	if pd.CSSProbe != nil && !cliSet["css-probe"] {
		base.CSSProbe = *pd.CSSProbe
	}
	if pd.Honeypot != nil && !cliSet["honeypot"] {
		base.Honeypot = *pd.Honeypot
	}
	if pd.HoneypotRobots != nil && !cliSet["honeypot-robots"] {
		base.HoneypotRobots = *pd.HoneypotRobots
	}
	if pd.HoneypotPrefix != nil && !cliSet["honeypot-prefix"] {
		base.HoneypotPrefix = *pd.HoneypotPrefix
	}
	if pd.GeoIPASN != nil && !cliSet["geoip-asn"] {
		base.GeoIPASNPath = *pd.GeoIPASN
	}
	if pd.GeoIPCountry != nil && !cliSet["geoip-country"] {
		base.GeoIPCountryPath = *pd.GeoIPCountry
	}
	return base
}
