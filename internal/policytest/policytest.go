// Package policytest runs declarative YAML test suites against compiled blink
// policies offline (`blink test`) and computes per-policy rule coverage.
package policytest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/asn"
	"github.com/tianjinhan/blink-gate/internal/country"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
	"gopkg.in/yaml.v3"
)

// Options tunes a test run.
type Options struct {
	// FailOnUncovered marks the run as failed when any rule stays uncovered.
	FailOnUncovered bool
	// VerifiersPath optionally loads verified-crawler ranges from a JSON file.
	VerifiersPath string
}

// FileSpec is one *.test.yaml suite. Policy paths are resolved relative to the
// test file's directory, so suites are portable across working directories.
type FileSpec struct {
	Policy       string     `yaml:"policy"`
	PacksDir     string     `yaml:"packs_dir"`
	Verifiers    string     `yaml:"verifiers"`
	GeoIPASN     string     `yaml:"geoip_asn"`
	GeoIPCountry string     `yaml:"geoip_country"`
	Country      string     `yaml:"country"` // default simulated country for all cases
	ASN          *int       `yaml:"asn"`     // default simulated ASN for all cases
	Cases        []CaseSpec `yaml:"cases"`
}

// CaseSpec is a single named request -> expected decision case.
type CaseSpec struct {
	Name    string      `yaml:"name"`
	Request RequestSpec `yaml:"request"`
	Expect  ExpectSpec  `yaml:"expect"`
}

// RequestSpec describes a synthetic request. It mirrors `blink check` flags:
// pass: pow|quiz|metarefresh sets verified: [challenge], country/asn simulate
// GeoIP lookups, query values may be strings or lists, and path may embed "?".
type RequestSpec struct {
	IP       string         `yaml:"ip"`
	UA       string         `yaml:"ua"`
	Path     string         `yaml:"path"`
	Method   string         `yaml:"method"`
	Host     string         `yaml:"host"`
	Headers  map[string]any `yaml:"headers"`
	Query    map[string]any `yaml:"query"`
	Pass     string         `yaml:"pass"`
	Passed   bool           `yaml:"passed"` // shorthand for pass: pow
	Verified []string       `yaml:"verified"`
	Country  string         `yaml:"country"`
	ASN      *int           `yaml:"asn"`
	CSSLoad  bool           `yaml:"css_load"`
	Honeypot bool           `yaml:"honeypot"`
	// Events simulates external penalty events on this request (e.g. honeypot).
	Events []string `yaml:"events"`
	// Advance moves the suite's simulated clock forward by a duration (e.g.
	// 10m) before evaluating this case, so behavior half-life decay can be tested.
	Advance string `yaml:"advance"`
}

// ExpectSpec declares the expected action and optionally the exact rule name.
type ExpectSpec struct {
	Action        string `yaml:"action"`
	Rule          string `yaml:"rule"`                     // optional; empty or "*" means any rule
	SimulatedRule string `yaml:"simulated_rule,omitempty"` // optional: expect this rule name to appear in simulated matches
}

// CaseResult reports one executed case.
type CaseResult struct {
	Name           string `json:"name"`
	Policy         string `json:"policy"`
	OK             bool   `json:"ok"`
	GotAction      string `json:"got_action"`
	GotRule        string `json:"got_rule"`
	GotScore       int    `json:"got_score,omitempty"`
	ExpectedAction string `json:"expected_action"`
	ExpectedRule   string `json:"expected_rule,omitempty"`
	Err            string `json:"error,omitempty"`
}

// PolicyCoverage summarizes rule coverage for one policy across all suites.
type PolicyCoverage struct {
	Policy         string   `json:"policy"`
	TotalRules     int      `json:"total_rules"`
	CoveredRules   int      `json:"covered_rules"`
	UncoveredRules []string `json:"uncovered_rules"`
	Percent        float64  `json:"percent"`
}

// Report is the complete machine-readable result of a test run.
type Report struct {
	OK         bool             `json:"ok"`
	TotalCases int              `json:"total_cases"`
	Passed     int              `json:"passed"`
	Failed     int              `json:"failed"`
	Cases      []CaseResult     `json:"cases"`
	Coverage   []PolicyCoverage `json:"coverage"`
	Errors     []string         `json:"errors,omitempty"` // suite-level load errors
}

type coverageTracker struct {
	display string
	ruleSet map[string]bool
	weights map[string]bool
	covered map[string]bool
}

// RunPaths runs all suites at the given file or directory paths. Directories
// are searched recursively for *.test.yaml and *.test.yml files.
func RunPaths(paths []string, opt Options) (*Report, error) {
	files, err := resolveTestFiles(paths)
	if err != nil {
		return nil, err
	}
	rep := &Report{OK: true, Cases: []CaseResult{}, Coverage: []PolicyCoverage{}}
	set := verify.Default()
	if opt.VerifiersPath != "" {
		vs, err := verify.Load(opt.VerifiersPath)
		if err != nil {
			return nil, fmt.Errorf("loading verifiers: %w", err)
		}
		set = vs
	}

	// Group suites per compiled policy so coverage is per policy, not per file.
	type loadedPolicy struct {
		p     *policy.Policy
		path  string // resolved path
		label string // path relative to repo/cwd for display
		cov   *coverageTracker
		base  FileSpec
		dir   string
	}
	byPolicy := map[string]*loadedPolicy{}
	order := []string{}

	for _, tf := range files {
		spec, err := loadFileSpec(tf)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", tf, err))
			continue
		}
		dir := filepath.Dir(tf)
		polPath := spec.Policy
		if !filepath.IsAbs(polPath) {
			polPath = filepath.Join(dir, polPath)
		}
		polPath = filepath.Clean(polPath)
		packsDir := spec.PacksDir
		if packsDir != "" && !filepath.IsAbs(packsDir) {
			packsDir = filepath.Join(dir, packsDir)
		}
		suiteSet := set
		if spec.Verifiers != "" {
			vp := spec.Verifiers
			if !filepath.IsAbs(vp) {
				vp = filepath.Join(dir, vp)
			}
			vs, err := verify.Load(vp)
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: loading verifiers: %v", tf, err))
				continue
			}
			suiteSet = vs
		}

		lp := byPolicy[polPath]
		if lp == nil {
			p, err := policy.LoadWithPacks(polPath, packsDir, suiteSet)
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: loading policy %s: %v", tf, spec.Policy, err))
				continue
			}
			if p.UsesPlugins() {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: policy %s uses WASM plugins, which blink test does not run offline", tf, spec.Policy))
				continue
			}
			baseLabel := spec.Policy
			rs := map[string]bool{}
			ws := map[string]bool{}
			for _, rsu := range p.RuleSummaries() {
				rs[rsu.Name] = true
				ws[rsu.Name] = rsu.IsWeight
			}
			lp = &loadedPolicy{
				p: p, path: polPath, label: baseLabel,
				cov:  &coverageTracker{display: baseLabel, ruleSet: rs, weights: ws, covered: map[string]bool{}},
				base: spec, dir: dir,
			}
			byPolicy[polPath] = lp
			order = append(order, polPath)
		}

		baseLookup := lp.p.ASN()
		baseCountry := lp.p.Country()
		clock := time.Now()
		for _, c := range spec.Cases {
			if strings.TrimSpace(c.Request.Advance) != "" {
				d, derr := time.ParseDuration(c.Request.Advance)
				if derr != nil || d < 0 {
					rep.Cases = append(rep.Cases, CaseResult{Name: c.Name, Policy: spec.Policy, ExpectedAction: c.Expect.Action, ExpectedRule: c.Expect.Rule, Err: fmt.Sprintf("invalid request.advance %q (want non-negative duration)", c.Request.Advance)})
					continue
				}
				clock = clock.Add(d)
			}
			if spec.Country != "" && c.Request.Country == "" {
				c.Request.Country = spec.Country
			}
			if spec.ASN != nil && c.Request.ASN == nil {
				v := *spec.ASN
				c.Request.ASN = &v
			}
			// Apply per-case GeoIP overrides without touching DNS.
			curASN := baseLookup
			curCountry := baseCountry
			if c.Request.ASN != nil {
				curASN = asn.Static(*c.Request.ASN)
			}
			if c.Request.Country != "" {
				cs := strings.ToUpper(strings.TrimSpace(c.Request.Country))
				if len(cs) != 2 {
					rep.Cases = append(rep.Cases, CaseResult{Name: c.Name, Policy: spec.Policy, ExpectedAction: c.Expect.Action, ExpectedRule: c.Expect.Rule, Err: "request.country must be a 2-letter ISO code"})
					continue
				}
				curCountry = country.Static(cs)
			}
			lp.p.UseASN(curASN)
			lp.p.UseCountry(curCountry)

			res, v, reqForCov := runCaseAt(lp.p, c, spec.Policy, clock)
			rep.Cases = append(rep.Cases, res)
			// Hard rules count as covered only when they actually produced a
			// decision; weight rules count when their condition matched.
			if v.Rule != "" {
				lp.cov.covered[v.Rule] = true
			}
			for _, sm := range v.Simulated {
				lp.cov.covered[sm.Rule] = true
			}
			if reqForCov.IP.IsValid() || res.Err == "" {
				for _, mn := range lp.p.MatchedRuleNames(reqForCov) {
					if lp.cov.weights[mn] {
						lp.cov.covered[mn] = true
					}
				}
			}
		}
		// Restore base lookups for next suite sharing the policy.
		lp.p.UseASN(baseLookup)
		lp.p.UseCountry(baseCountry)
	}

	sort.Strings(order)
	for _, key := range order {
		lp := byPolicy[key]
		uncov := []string{}
		for name := range lp.cov.ruleSet {
			if !lp.cov.covered[name] {
				uncov = append(uncov, name)
			}
		}
		sort.Strings(uncov)
		pct := 100.0
		if len(lp.cov.ruleSet) > 0 {
			pct = float64(len(lp.cov.ruleSet)-len(uncov)) * 100 / float64(len(lp.cov.ruleSet))
		}
		rep.Coverage = append(rep.Coverage, PolicyCoverage{
			Policy: lp.label, TotalRules: len(lp.cov.ruleSet),
			CoveredRules:   len(lp.cov.ruleSet) - len(uncov),
			UncoveredRules: uncov, Percent: pct,
		})
	}

	for _, c := range rep.Cases {
		rep.TotalCases++
		if c.OK {
			rep.Passed++
		} else {
			rep.Failed++
		}
	}
	rep.OK = rep.Failed == 0 && len(rep.Errors) == 0
	if opt.FailOnUncovered {
		for _, pc := range rep.Coverage {
			if len(pc.UncoveredRules) > 0 {
				rep.OK = false
			}
		}
	}
	return rep, nil
}

func resolveTestFiles(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, errors.New("no test paths given")
	}
	seen := map[string]bool{}
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			abs, _ := filepath.Abs(p)
			if !seen[abs] {
				seen[abs] = true
				files = append(files, abs)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if strings.HasSuffix(name, ".test.yaml") || strings.HasSuffix(name, ".test.yml") {
				abs, _ := filepath.Abs(path)
				if !seen[abs] {
					seen[abs] = true
					files = append(files, abs)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

func loadFileSpec(path string) (FileSpec, error) {
	var spec FileSpec
	raw, err := os.ReadFile(path)
	if err != nil {
		return spec, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&spec); err != nil {
		return spec, err
	}
	if strings.TrimSpace(spec.Policy) == "" {
		return spec, errors.New("missing required field `policy`")
	}
	if len(spec.Cases) == 0 {
		return spec, errors.New("test suite has no `cases`")
	}
	return spec, nil
}

func runCaseAt(p *policy.Policy, c CaseSpec, polLabel string, now time.Time) (CaseResult, policy.Verdict, policy.Request) {
	res := CaseResult{
		Name: c.Name, Policy: polLabel,
		ExpectedAction: c.Expect.Action, ExpectedRule: c.Expect.Rule,
	}
	if strings.TrimSpace(c.Name) == "" {
		res.Err = "case name must not be empty"
		return res, policy.Verdict{}, policy.Request{}
	}
	switch c.Expect.Action {
	case string(policy.ActionAllow), string(policy.ActionChallenge), string(policy.ActionDeny):
	default:
		res.Err = fmt.Sprintf("expect.action must be allow, challenge or deny, got %q", c.Expect.Action)
		return res, policy.Verdict{}, policy.Request{}
	}
	req, err := buildRequest(c.Request)
	if err != nil {
		res.Err = err.Error()
		return res, policy.Verdict{}, policy.Request{}
	}
	v := p.DecideAt(req, now)
	res.GotAction = string(v.Action)
	res.GotRule = v.Rule
	res.GotScore = v.Score
	res.OK = res.GotAction == c.Expect.Action && (c.Expect.Rule == "" || c.Expect.Rule == "*" || c.Expect.Rule == v.Rule)
	if res.OK && c.Expect.SimulatedRule != "" {
		found := false
		for _, sm := range v.Simulated {
			if sm.Rule == c.Expect.SimulatedRule {
				found = true
				break
			}
		}
		if !found {
			res.OK = false
			res.Err = fmt.Sprintf("expected simulated rule %q, got simulated=%v", c.Expect.SimulatedRule, v.Simulated)
		}
	}
	return res, v, req
}

func buildRequest(rs RequestSpec) (policy.Request, error) {
	ckPath := rs.Path
	if ckPath == "" {
		ckPath = "/"
	}
	ckQuery := url.Values{}
	if i := strings.IndexByte(ckPath, '?'); i >= 0 {
		if q, err := url.ParseQuery(ckPath[i+1:]); err == nil {
			ckQuery = q
		}
		ckPath = ckPath[:i]
	}
	for k, vs := range rs.Query {
		vals, err := toStrings(vs)
		if err != nil {
			return policy.Request{}, fmt.Errorf("query key %q: %v", k, err)
		}
		for _, v := range vals {
			ckQuery.Add(k, v)
		}
	}
	headers := map[string][]string{}
	for k, raw := range rs.Headers {
		vals, err := toStrings(raw)
		if err != nil {
			return policy.Request{}, fmt.Errorf("header %q: %v", k, err)
		}
		ck := textproto.CanonicalMIMEHeaderKey(k)
		headers[ck] = append(headers[ck], vals...)
	}
	method := strings.ToUpper(strings.TrimSpace(rs.Method))
	if method == "" {
		method = "GET"
	}
	req := policy.Request{
		UA: rs.UA, Path: ckPath, Host: rs.Host, Method: method,
		Headers: headers, Query: ckQuery, CSSLoad: rs.CSSLoad, Honeypot: rs.Honeypot,
		Events: append([]string(nil), rs.Events...),
	}
	if rs.Pass != "" {
		switch rs.Pass {
		case "pow", "quiz", "metarefresh":
			req.Passed = append(req.Passed, "challenge")
		default:
			return policy.Request{}, fmt.Errorf("request.pass must be pow, quiz or metarefresh, got %q", rs.Pass)
		}
	}
	if rs.Passed {
		req.Passed = append(req.Passed, "challenge")
	}
	req.Passed = append(req.Passed, rs.Verified...)
	if rs.IP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(rs.IP))
		if err != nil {
			return policy.Request{}, fmt.Errorf("invalid request.ip %q: %w", rs.IP, err)
		}
		req.IP = addr.Unmap()
	}
	return req, nil
}

func toStrings(v any) ([]string, error) {
	switch t := v.(type) {
	case string:
		return []string{t}, nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("list items must be strings")
			}
			out = append(out, s)
		}
		return out, nil
	case []string:
		return t, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("expected string or list of strings, got %T", v)
	}
}

// RenderJSON writes a pretty JSON report.
func RenderJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
