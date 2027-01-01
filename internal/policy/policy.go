// Package policy reads policy.yaml and works out what should happen to a request.
//
// Design rules:
//   - by default rules are matched in written order and the first match wins;
//     a policy that opts into `thresholds` also sums `weight` rules for requests
//     that no explicit `action` rule caught;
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
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/tianjinhan/blink-gate/internal/rdns"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Action is what should happen to a request.
type Action string

const (
	ActionAllow     Action = "allow"
	ActionChallenge Action = "challenge"
	ActionDeny      Action = "deny"
)

func (a Action) Valid() bool {
	switch a {
	case ActionAllow, ActionChallenge, ActionDeny:
		return true
	}
	return false
}

type Mode string

const (
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

func (m Mode) Valid() bool { return m == ModeShadow || m == ModeEnforce }

// File is the raw shape of policy.yaml, used only while parsing.
type File struct {
	Version      int                 `yaml:"version"`
	Default      Action              `yaml:"default"`
	Mode         Mode                `yaml:"mode"`
	EnforceRatio *float64            `yaml:"enforce_ratio"`
	Thresholds   *Thresholds         `yaml:"thresholds"`
	Limits       *Limits             `yaml:"limits"`
	Lists        map[string]ListSpec `yaml:"lists,omitempty"`
	Plugins      []PluginSpec        `yaml:"plugins,omitempty"`
	IgnoreRules  []string            `yaml:"ignore_rules,omitempty"`
	Behavior     *BehaviorSpec       `yaml:"behavior,omitempty"`
	Rules        []Rule              `yaml:"rules"`
}

type Thresholds struct {
	Challenge int    `yaml:"challenge"`
	Deny      int    `yaml:"deny"`
	Tiers     []Tier `yaml:"tiers,omitempty"`
}

type Rule struct {
	Name       string          `yaml:"name"`
	Action     Action          `yaml:"action"`
	Weight     *int            `yaml:"weight,omitempty"`
	Challenge  *ChallengeSpec  `yaml:"challenge,omitempty"`
	Import     string          `yaml:"import,omitempty"`
	Plugin     string          `yaml:"plugin,omitempty"`
	Note       string          `yaml:"note,omitempty"`
	Match      Match           `yaml:"match,omitempty"`
	Exclude    *Match          `yaml:"exclude,omitempty"`
	Simulation *SimulationSpec `yaml:"simulation,omitempty"`
}

type Match struct {
	UA       []string            `yaml:"ua,omitempty"`
	IP       []string            `yaml:"ip,omitempty"`
	IPList   []string            `yaml:"ip_list,omitempty"`
	ASN      []int               `yaml:"asn,omitempty"`
	Country  []string            `yaml:"country,omitempty"`
	Path     []string            `yaml:"path,omitempty"`
	Host     []string            `yaml:"host,omitempty"`
	Method   []string            `yaml:"method,omitempty"`
	Headers  map[string][]string `yaml:"headers,omitempty"`
	Query    map[string][]string `yaml:"query,omitempty"`
	CSSLoad  *bool               `yaml:"css_load,omitempty"`
	Honeypot *bool               `yaml:"honeypot,omitempty"`
	Verified []string            `yaml:"verified,omitempty"`
}

func matchIsEmpty(m Match) bool {
	return len(m.UA) == 0 && len(m.IP) == 0 && len(m.IPList) == 0 && len(m.ASN) == 0 &&
		len(m.Country) == 0 && len(m.Path) == 0 && len(m.Host) == 0 && len(m.Method) == 0 &&
		len(m.Headers) == 0 && len(m.Query) == 0 && m.CSSLoad == nil && m.Honeypot == nil &&
		len(m.Verified) == 0
}

type headerCond struct {
	keyLower string
	res      []*regexp.Regexp
}

type queryCond struct {
	key string
	res []*regexp.Regexp
}

type matchConds struct {
	uas       []*regexp.Regexp
	paths     []*regexp.Regexp
	hosts     []*regexp.Regexp
	methods   []string
	headers   []headerCond
	queries   []queryCond
	cssLoad   *bool
	ips       []netip.Prefix
	ipSets    []*cidrSet
	asns      []int
	countries []string
	honeypot  *bool
	verified  []string
}

type compiledRule struct {
	matchConds
	exclude    matchConds
	hasExclude bool
	hasSim     bool
	simRatio   float64
	name       string
	action     Action
	weight     int
	isWeight   bool
	note       string
	plugin     string
	challenge  *ChallengeSpec
}

type ASNLookup interface {
	Lookup(netip.Addr) int
}

// CountryLookup answers with the ISO 3166-1 alpha-2 country code of an address
// (or "" when unknown).
type CountryLookup interface {
	Country(netip.Addr) string
}

type Policy struct {
	verifiers    atomic.Pointer[verify.Set]
	rdns         RDNSVerifier
	asn          ASNLookup
	country      CountryLookup
	lists        map[string]*cidrSet
	limiter      *rateLimiter
	behavior     *compiledBehavior
	bans         *banTable
	runtimeObs   atomic.Pointer[runtimeObserverBox]
	thresholds   *Thresholds
	tiers        []compiledTier
	scoring      bool
	hasHeaderMap bool
	hasLimits    bool
	plugins      PluginEvaluator
	pluginCfg    map[string]string
	pluginSpecs  []PluginSpec

	Version      int
	Default      Action
	Mode         Mode
	EnforceRatio float64
	Rules        []*compiledRule
	warnings     []string
	importCount  int
	hash         string
}

func (p *Policy) UseVerifiers(s *verify.Set) { p.verifiers.Store(s) }
func (p *Policy) Verifiers() *verify.Set     { return p.verifiers.Load() }

func (p *Policy) UsesVerifiedProvider(name string) bool {
	if p == nil {
		return false
	}
	for _, cr := range p.Rules {
		if containsString(cr.verified, name) || containsString(cr.exclude.verified, name) {
			return true
		}
	}
	return false
}

func (p *Policy) MissingRangeProviders(s *verify.Set) []string {
	if p == nil {
		return nil
	}
	seen := make(map[string]bool)
	var missing []string
	for _, cr := range p.Rules {
		both := append(append([]string(nil), cr.verified...), cr.exclude.verified...)
		for _, name := range both {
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

type RDNSVerifier interface {
	Contains(provider string, addr netip.Addr) bool
}

func (p *Policy) UseRDNS(v RDNSVerifier) { p.rdns = v }
func (p *Policy) RDNS() RDNSVerifier     { return p.rdns }
func (p *Policy) UseASN(l ASNLookup)     { p.asn = l }
func (p *Policy) ASN() ASNLookup         { return p.asn }

func (p *Policy) UseCountry(c CountryLookup) { p.country = c }
func (p *Policy) Country() CountryLookup     { return p.country }

// UsesCountry reports whether any rule uses match.country.
func (p *Policy) UsesCountry() bool {
	for _, cr := range p.Rules {
		if len(cr.countries) > 0 || len(cr.exclude.countries) > 0 {
			return true
		}
	}
	return false
}

// ListNames returns the sorted names of CIDR lists declared in `lists:`.
func (p *Policy) ListNames() []string {
	names := make([]string, 0, len(p.lists))
	for name := range p.lists {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// UsesHoneypot reports whether any rule matches on the honeypot signal.
func (p *Policy) UsesHoneypot() bool {
	for _, cr := range p.Rules {
		if cr.honeypot != nil || cr.exclude.honeypot != nil {
			return true
		}
	}
	return false
}

func (p *Policy) UsesASN() bool {
	for _, cr := range p.Rules {
		if len(cr.asns) > 0 || len(cr.exclude.asns) > 0 {
			return true
		}
	}
	return false
}

func (p *Policy) UsesCSSLoad() bool {
	for _, cr := range p.Rules {
		if cr.cssLoad != nil || cr.exclude.cssLoad != nil {
			return true
		}
	}
	return false
}

func (p *Policy) UsesMethod() bool {
	for _, cr := range p.Rules {
		if len(cr.methods) > 0 || len(cr.exclude.methods) > 0 {
			return true
		}
	}
	return false
}

func (p *Policy) UsesHeadersOrQuery() bool {
	for _, cr := range p.Rules {
		if len(cr.headers) > 0 || len(cr.queries) > 0 || len(cr.exclude.headers) > 0 || len(cr.exclude.queries) > 0 {
			return true
		}
	}
	return false
}

func (p *Policy) HasLimits() bool      { return p != nil && p.hasLimits }
func (p *Policy) ScoringEnabled() bool { return p != nil && p.scoring }

func (p *Policy) ImportsResolved() int {
	if p == nil {
		return 0
	}
	return p.importCount
}

func (p *Policy) RDNSProviders() []string {
	seen := map[string]bool{}
	for _, r := range p.Rules {
		both := append(append([]string(nil), r.verified...), r.exclude.verified...)
		for _, name := range both {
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

func (p *Policy) Warnings() []string { return p.warnings }
func (p *Policy) Hash() string       { return p.hash }

func (p *Policy) ShortHash() string {
	if len(p.hash) <= 12 {
		return p.hash
	}
	return p.hash[:12]
}

func (p *Policy) Samples(addr netip.Addr) bool {
	if p.EnforceRatio <= 0 {
		return false
	}
	if p.EnforceRatio >= 1 {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	sum := sha256.Sum256([]byte("blink.sample.v1/" + addr.String()))
	h := binary.BigEndian.Uint64(sum[:8]) >> 11
	return float64(h)/float64(uint64(1)<<53) < p.EnforceRatio
}

type Store struct{ v atomic.Pointer[Policy] }

func NewStore(p *Policy) *Store {
	s := &Store{}
	s.v.Store(p)
	return s
}

func (s *Store) Get() *Policy {
	if s == nil {
		return nil
	}
	return s.v.Load()
}

func (s *Store) Set(p *Policy) { s.v.Store(p) }

func Load(path string) (*Policy, error) {
	return LoadWith(path, verify.Default())
}

func LoadWith(path string, set *verify.Set) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %s: %w", path, err)
	}
	originDir, realPath, rootDir := resolveBaseDirs(path)
	p, err := parseFileData(data, realPath, originDir, rootDir, true, set)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func resolveBaseDirs(path string) (originDir, realPath, rootDir string) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	originDir = filepath.Dir(absPath)
	rootDir = originDir
	realPath = absPath
	if rp, err := filepath.EvalSymlinks(absPath); err == nil {
		realPath = rp
		originDir = filepath.Dir(rp)
		rootDir = filepath.Dir(rp)
	}
	return originDir, realPath, rootDir
}

func Parse(data []byte) (*Policy, error) {
	return ParseWith(data, verify.Default())
}

func ParseWith(data []byte, verifiers *verify.Set) (*Policy, error) {
	return parseFileData(data, "<memory>", "", "", false, verifiers)
}

func parseFileData(data []byte, originLabel, originDir, rootDir string, allowLocal bool, verifiers *verify.Set) (*Policy, error) {
	f, err := decodeStrict(data)
	if err != nil {
		return nil, err
	}
	hashBytes := data
	importCount := 0
	if hasImportRule(f.Rules) {
		if err := checkDirectDuplicates(f.Rules); err != nil {
			return nil, err
		}
		ctx := newImportContext(rootDir)
		expanded, err := resolveImports(f.Rules, originDir, originLabel, ctx, allowLocal)
		if err != nil {
			return nil, err
		}
		f.Rules = expanded
		importCount = ctx.count
		hb, err := yaml.Marshal(f)
		if err != nil {
			return nil, fmt.Errorf("hashing resolved policy: %w", err)
		}
		hashBytes = hb
	}
	p, err := compileFile(f, hashBytes, verifiers, rootDir, allowLocal)
	if err != nil {
		return nil, err
	}
	p.importCount = importCount
	return p, nil
}

func checkDirectDuplicates(rules []Rule) error {
	seen := map[string]bool{}
	for _, r := range rules {
		if r.Import != "" {
			continue
		}
		if r.Name != "" {
			if seen[r.Name] {
				return fmt.Errorf("policy repeats rule name %q", r.Name)
			}
			seen[r.Name] = true
		}
	}
	return nil
}

func hasImportRule(rules []Rule) bool {
	for _, r := range rules {
		if strings.TrimSpace(r.Import) != "" {
			return true
		}
	}
	return false
}

func compileFile(f File, hashBytes []byte, verifiers *verify.Set, rootDir string, allowLocal bool) (*Policy, error) {
	if f.Version != 1 {
		return nil, fmt.Errorf("version must be 1, got %d", f.Version)
	}
	resolvedPlugins, pluginHash, err := resolvePlugins(f.Plugins, rootDir, allowLocal)
	if err != nil {
		return nil, err
	}
	pluginCfg := make(map[string]string, len(resolvedPlugins))
	pluginNames := make(map[string]bool, len(resolvedPlugins))
	for _, ps := range resolvedPlugins {
		pluginCfg[ps.Name] = ps.Config
		pluginNames[ps.Name] = true
	}
	lists, listHash, err := compileLists(f.Lists, rootDir, allowLocal)
	if err != nil {
		return nil, err
	}
	hashInput := hashBytes
	if len(pluginHash) > 0 {
		hashInput = append(append([]byte(nil), hashBytes...), pluginHash...)
	}
	if len(listHash) > 0 {
		hashInput = append(append([]byte(nil), hashInput...), listHash...)
	}
	sum := sha256.Sum256(hashInput)
	p := &Policy{Version: f.Version, Rules: make([]*compiledRule, 0, len(f.Rules)), hash: hex.EncodeToString(sum[:]), bans: newBanTable()}
	p.verifiers.Store(verifiers)
	p.lists = lists
	p.pluginCfg = pluginCfg
	p.pluginSpecs = resolvedPlugins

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

	p.EnforceRatio = 1
	if f.EnforceRatio != nil {
		if *f.EnforceRatio < 0 || *f.EnforceRatio > 1 {
			return nil, fmt.Errorf("enforce_ratio must be between 0 and 1, got %v", *f.EnforceRatio)
		}
		p.EnforceRatio = *f.EnforceRatio
		if p.Mode == ModeShadow {
			p.warnings = append(p.warnings, fmt.Sprintf("enforce_ratio %v has no effect in shadow mode", *f.EnforceRatio))
		}
	}

	if f.Thresholds != nil {
		t := *f.Thresholds
		if t.Challenge < 0 || t.Deny < 0 {
			return nil, fmt.Errorf("thresholds values must be positive integers (challenge=%d, deny=%d)", t.Challenge, t.Deny)
		}
		if t.Challenge == 0 && t.Deny == 0 {
			return nil, fmt.Errorf("thresholds must set challenge or deny (both omitted)")
		}
		if t.Challenge > 0 && t.Deny > 0 && t.Deny <= t.Challenge {
			return nil, fmt.Errorf("thresholds.deny (%d) must be greater than thresholds.challenge (%d)", t.Deny, t.Challenge)
		}
		p.thresholds = &t
		p.scoring = true
		tiers, err := compileTiers(f.Thresholds.Tiers)
		if err != nil {
			return nil, err
		}
		p.tiers = tiers
	}

	if f.Limits != nil {
		rl, err := compileLimits(f.Limits)
		if err != nil {
			return nil, err
		}
		p.limiter = rl
		p.hasLimits = true
	}

	if len(f.IgnoreRules) > 0 {
		ignoreSet := make(map[string]bool, len(f.IgnoreRules))
		for _, raw := range f.IgnoreRules {
			name := strings.TrimSpace(raw)
			if name == "" || name != raw {
				if name == "" {
					return nil, fmt.Errorf("ignore_rules entries must be non-empty rule names")
				}
			}
			ignoreSet[name] = true
		}
		allNames := make(map[string]bool, len(f.Rules))
		for _, r := range f.Rules {
			if r.Name != "" {
				allNames[r.Name] = true
			}
		}
		var unknown []string
		for name := range ignoreSet {
			if !allNames[name] {
				unknown = append(unknown, name)
			}
		}
		sort.Strings(unknown)
		for _, name := range unknown {
			p.warnings = append(p.warnings, fmt.Sprintf("ignore_rules names rule %q which is not present after imports/packs; nothing to ignore", name))
		}
		kept := make([]Rule, 0, len(f.Rules))
		var removed []string
		for _, r := range f.Rules {
			if ignoreSet[r.Name] {
				removed = append(removed, r.Name)
				continue
			}
			kept = append(kept, r)
		}
		sort.Strings(removed)
		if len(removed) > 0 {
			p.warnings = append(p.warnings, fmt.Sprintf("ignore_rules disabled %d rule(s): %s", len(removed), strings.Join(removed, ", ")))
		}
		f.Rules = kept
	}
	if f.Behavior != nil {
		cb, err := compileBehavior(f.Behavior)
		if err != nil {
			return nil, err
		}
		p.behavior = cb
	}

	seen := make(map[string]bool, len(f.Rules))
	for i, r := range f.Rules {
		idx := i + 1
		if strings.TrimSpace(r.Import) != "" {
			return nil, fmt.Errorf("internal error: unresolved import entry %q", r.Import)
		}
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("rule %d has no name", idx)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("rule %d repeats the name %q", idx, r.Name)
		}
		seen[r.Name] = true

		cr := &compiledRule{name: r.Name, note: r.Note}
		switch {
		case r.Weight != nil && r.Action != "":
			return nil, fmt.Errorf("rule %q sets both action and weight; choose either a direct verdict or a score weight", r.Name)
		case r.Weight != nil && p.thresholds == nil:
			return nil, fmt.Errorf("rule %q sets weight but top-level thresholds is not configured", r.Name)
		case r.Weight != nil:
			cr.isWeight = true
			cr.weight = *r.Weight
		case r.Action == "" && p.thresholds != nil:
			return nil, fmt.Errorf("rule %q needs either action or weight because thresholds is set", r.Name)
		case !r.Action.Valid():
			return nil, fmt.Errorf("rule %q has an invalid action: %q (want allow/challenge/deny)", r.Name, r.Action)
		default:
			cr.action = r.Action
		}

		if r.Challenge != nil {
			if r.Weight != nil {
				return nil, fmt.Errorf("rule %q sets challenge: on a weight rule; configure method/bits on thresholds.tiers instead", r.Name)
			}
			if r.Action != ActionChallenge {
				return nil, fmt.Errorf("rule %q sets challenge: but its action is %q (challenge options only apply to action: challenge)", r.Name, r.Action)
			}
			if err := validateChallengeSpec(fmt.Sprintf("rule %q", r.Name), r.Challenge); err != nil {
				return nil, err
			}
			spec := *r.Challenge
			cr.challenge = &spec
		}

		rp := strings.TrimSpace(r.Plugin)
		if rp != "" && !pluginNames[rp] {
			return nil, fmt.Errorf("rule %q references plugin %q which is not declared in the top-level plugins list", r.Name, rp)
		}
		if matchIsEmpty(r.Match) && rp == "" {
			return nil, fmt.Errorf("rule %q has no match condition, so it would catch every request", r.Name)
		}
		cr.plugin = rp
		mc, err := p.buildMatchConds(r.Name, "match", r.Match, lists)
		if err != nil {
			return nil, err
		}
		cr.matchConds = mc
		if r.Exclude != nil {
			if matchIsEmpty(*r.Exclude) {
				return nil, fmt.Errorf("rule %q has an empty exclude block (it would veto every request matching match)", r.Name)
			}
			ec, err := p.buildMatchConds(r.Name, "exclude", *r.Exclude, lists)
			if err != nil {
				return nil, err
			}
			cr.exclude = ec
			cr.hasExclude = true
		}
		if r.Simulation != nil && r.Simulation.Enabled {
			if r.Simulation.Ratio < 0 || r.Simulation.Ratio > 1 {
				return nil, fmt.Errorf("rule %q simulation.ratio must be between 0 and 1", r.Name)
			}
			cr.hasSim = true
			cr.simRatio = r.Simulation.Ratio
			p.warnings = append(p.warnings, fmt.Sprintf("rule %q simulation enabled (ratio %g): unsampled matches are reported as simulated and do not affect the verdict", r.Name, r.Simulation.Ratio))
		}
		if len(cr.headers) > 0 || len(cr.exclude.headers) > 0 {
			p.hasHeaderMap = true
		}
		p.Rules = append(p.Rules, cr)
	}
	return p, nil
}

func (p *Policy) buildMatchConds(ruleName, field string, m Match, lists map[string]*cidrSet) (matchConds, error) {
	mc := matchConds{}
	label := ruleName
	if field == "exclude" {
		label = ruleName + " (exclude)"
	}
	for _, expr := range m.UA {
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q has an invalid ua regex %q: %w", label, expr, err)
		}
		mc.uas = append(mc.uas, re)
	}
	for _, expr := range m.Path {
		re, err := regexp.Compile(expr)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q has an invalid path regex %q: %w", label, expr, err)
		}
		mc.paths = append(mc.paths, re)
	}
	for _, expr := range m.Host {
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q has an invalid host regex %q: %w", label, expr, err)
		}
		mc.hosts = append(mc.hosts, re)
	}
	for _, cidr := range m.IP {
		pfx, err := parsePrefix(cidr)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q has an invalid ip %q: %w", label, cidr, err)
		}
		mc.ips = append(mc.ips, pfx)
	}
	for _, mth := range m.Method {
		v := strings.ToUpper(strings.TrimSpace(mth))
		if !validToken(v) || len(v) > 64 {
			return matchConds{}, fmt.Errorf("rule %q has an invalid HTTP method %q", label, mth)
		}
		if !containsString(mc.methods, v) {
			mc.methods = append(mc.methods, v)
		}
	}

	headerKeys := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	seenHeader := make(map[string]bool, len(headerKeys))
	for _, k := range headerKeys {
		kc := canonicalHeader(k)
		if kc == "" {
			return matchConds{}, fmt.Errorf("rule %q has an invalid HTTP header name %q", label, k)
		}
		if seenHeader[kc] {
			return matchConds{}, fmt.Errorf("rule %q lists header %q twice under different capitalisations", label, kc)
		}
		seenHeader[kc] = true
		pats := m.Headers[k]
		if len(pats) == 0 {
			return matchConds{}, fmt.Errorf("rule %q header %q has an empty regex list", label, kc)
		}
		res, err := compileListRegex(pats)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q header %q: %w", label, kc, err)
		}
		mc.headers = append(mc.headers, headerCond{keyLower: strings.ToLower(kc), res: res})
	}

	queryKeys := make([]string, 0, len(m.Query))
	for k := range m.Query {
		queryKeys = append(queryKeys, k)
	}
	sort.Strings(queryKeys)
	for _, k := range queryKeys {
		if k == "" || len(k) > 128 || strings.ContainsAny(k, "=&\r\n\x00") {
			return matchConds{}, fmt.Errorf("rule %q has an invalid query parameter name %q", label, k)
		}
		pats := m.Query[k]
		if len(pats) == 0 {
			return matchConds{}, fmt.Errorf("rule %q query parameter %q has an empty regex list", label, k)
		}
		res, err := compileListRegex(pats)
		if err != nil {
			return matchConds{}, fmt.Errorf("rule %q query parameter %q: %w", label, k, err)
		}
		mc.queries = append(mc.queries, queryCond{key: k, res: res})
	}

	if m.CSSLoad != nil {
		v := *m.CSSLoad
		mc.cssLoad = &v
	}
	if m.Honeypot != nil {
		v := *m.Honeypot
		mc.honeypot = &v
	}
	seenList := make(map[string]bool, len(m.IPList))
	for _, ln := range m.IPList {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			return matchConds{}, fmt.Errorf("rule %q has an empty ip_list name", label)
		}
		set, ok := lists[ln]
		if !ok {
			return matchConds{}, fmt.Errorf("rule %q references CIDR list %q which is not declared under top-level lists: (available: %s)", label, ln, strings.Join(sortedListNames(lists), ", "))
		}
		if !seenList[ln] {
			seenList[ln] = true
			mc.ipSets = append(mc.ipSets, set)
		}
	}
	seenCountry := make(map[string]bool, len(m.Country))
	for _, c := range m.Country {
		code := strings.ToUpper(strings.TrimSpace(c))
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return matchConds{}, fmt.Errorf("rule %q has an invalid country code %q (want 2-letter ISO code like CN, US, DE)", label, c)
		}
		if !seenCountry[code] {
			seenCountry[code] = true
			mc.countries = append(mc.countries, code)
		}
	}

	seenASN := make(map[int]bool, len(m.ASN))
	for _, a := range m.ASN {
		if a <= 0 || uint64(a) > 4294967295 {
			return matchConds{}, fmt.Errorf("rule %q has an invalid asn %d (want 1..4294967295)", label, a)
		}
		if !seenASN[a] {
			seenASN[a] = true
			mc.asns = append(mc.asns, a)
		}
	}
	for _, name := range m.Verified {
		provider := strings.ToLower(strings.TrimSpace(name))
		if provider == "" {
			return matchConds{}, fmt.Errorf("rule %q has an empty verified provider (%s)", ruleName, field)
		}
		if provider == "challenge" {
			mc.verified = append(mc.verified, provider)
			continue
		}
		if !p.Verifiers().Has(provider) && !rdns.Supported(provider) {
			return matchConds{}, fmt.Errorf("rule %q (%s) wants verified provider %q, which is neither in the range table nor DNS-verified; known providers in the range table: %s (refresh with `make verifiers`), reverse-DNS providers: %s, plus the built-in challenge pass (verified: [challenge])",
				ruleName, field, provider, strings.Join(p.Verifiers().Providers(), ", "), strings.Join(rdns.ProviderNames(), ", "))
		}
		mc.verified = append(mc.verified, provider)
	}
	return mc, nil
}

func sortedListNames(lists map[string]*cidrSet) []string {
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func compileListRegex(pats []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, expr := range pats {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("invalid regex %q: %w", expr, err)
		}
		out = append(out, re)
	}
	return out, nil
}

func canonicalHeader(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !validToken(s) {
		return ""
	}
	return textproto.CanonicalMIMEHeaderKey(s)
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			continue
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
			continue
		default:
			return false
		}
	}
	return true
}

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
