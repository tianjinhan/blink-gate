package policy

import (
	"fmt"
	"hash/fnv"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	behaviorShardCount   = 32
	defaultBehaviorMax   = 65536
	minBehaviorMax       = 256
	maxManualBans        = 4096
	defaultBehaviorHalfL = 10 * time.Minute
	minBehaviorHalfLife  = time.Second
	behaviorFloor        = 0.05
)

// BehaviorSpec is the optional top-level `behavior:` block: an active penalty
// accumulator over a decaying time window. Suspicious outcomes add penalty
// points to a client's score; score halves every `half_life` (default 10m).
// Above thresholds.challenge / thresholds.deny the client is sent to a
// challenge or denied regardless of the underlying rule verdict (except that
// an existing `deny` is never downgraded).
type BehaviorSpec struct {
	HalfLife    string              `yaml:"half_life,omitempty"`
	Key         string              `yaml:"key,omitempty"` // "ip" (default) or "ip_prefix" (IPv4 /24, IPv6 /64)
	MaxEntries  int                 `yaml:"max_entries,omitempty"`
	Penalties   *BehaviorPenalties  `yaml:"penalties,omitempty"`
	Thresholds  *BehaviorThresholds `yaml:"thresholds,omitempty"`
	ExemptPaths []string            `yaml:"exempt_paths,omitempty"`
}

type BehaviorPenalties struct {
	Honeypot      *int `yaml:"honeypot,omitempty"`       // new trap visit (default 10)
	RateLimit     *int `yaml:"rate_limit,omitempty"`     // over limits rate bucket (default 5)
	Deny          *int `yaml:"deny,omitempty"`           // policy deny verdict (default 5)
	Challenge     *int `yaml:"challenge,omitempty"`      // policy challenge verdict (default 0)
	ChallengeFail *int `yaml:"challenge_fail,omitempty"` // failed built-in challenge solve (default 10)
}

type BehaviorThresholds struct {
	Challenge int `yaml:"challenge,omitempty"`
	Deny      int `yaml:"deny,omitempty"`
}

type behaviorWeights struct {
	honeypot      int
	rateLimit     int
	deny          int
	challenge     int
	challengeFail int
}

type compiledBehavior struct {
	halfLifeSec float64
	keyPrefix   bool
	maxEntries  int
	perShard    int
	weights     behaviorWeights
	chalThresh  int
	denyThresh  int
	exempt      []*regexp.Regexp
	table       *behaviorTable
}

func (p *Policy) BehaviorEnabled() bool { return p != nil && p.behavior != nil }

func compileBehavior(spec *BehaviorSpec) (*compiledBehavior, error) {
	halfLife := defaultBehaviorHalfL
	if strings.TrimSpace(spec.HalfLife) != "" {
		d, err := time.ParseDuration(spec.HalfLife)
		if err != nil {
			return nil, fmt.Errorf("behavior.half_life is not a valid duration %q: %w", spec.HalfLife, err)
		}
		if d < minBehaviorHalfLife {
			return nil, fmt.Errorf("behavior.half_life must be at least 1s, got %s", spec.HalfLife)
		}
		halfLife = d
	}
	keyPrefix := false
	switch strings.ToLower(strings.TrimSpace(spec.Key)) {
	case "", "ip":
	case "ip_prefix":
		keyPrefix = true
	default:
		return nil, fmt.Errorf("behavior.key must be ip or ip_prefix, got %q", spec.Key)
	}
	maxEntries := spec.MaxEntries
	if maxEntries == 0 {
		maxEntries = defaultBehaviorMax
	}
	if maxEntries < minBehaviorMax {
		return nil, fmt.Errorf("behavior.max_entries must be at least %d, got %d", minBehaviorMax, maxEntries)
	}
	if spec.Thresholds == nil {
		return nil, fmt.Errorf("behavior.thresholds is required (set challenge and/or deny > 0)")
	}
	tc, td := spec.Thresholds.Challenge, spec.Thresholds.Deny
	if tc < 0 || td < 0 || (tc == 0 && td == 0) {
		return nil, fmt.Errorf("behavior.thresholds must set challenge or deny to a positive integer (challenge=%d, deny=%d)", tc, td)
	}
	if tc > 0 && td > 0 && td <= tc {
		return nil, fmt.Errorf("behavior.thresholds.deny (%d) must be greater than behavior.thresholds.challenge (%d)", td, tc)
	}
	w := behaviorWeights{honeypot: 10, rateLimit: 5, deny: 5, challenge: 0, challengeFail: 10}
	if spec.Penalties != nil {
		setWeight := func(dst *int, src *int, name string) error {
			if src == nil {
				return nil
			}
			if *src < 0 || *src > 1000000 {
				return fmt.Errorf("behavior.penalties.%s must be between 0 and 1000000, got %d", name, *src)
			}
			*dst = *src
			return nil
		}
		for _, pair := range []struct {
			dst  *int
			src  *int
			name string
		}{
			{&w.honeypot, spec.Penalties.Honeypot, "honeypot"},
			{&w.rateLimit, spec.Penalties.RateLimit, "rate_limit"},
			{&w.deny, spec.Penalties.Deny, "deny"},
			{&w.challenge, spec.Penalties.Challenge, "challenge"},
			{&w.challengeFail, spec.Penalties.ChallengeFail, "challenge_fail"},
		} {
			if err := setWeight(pair.dst, pair.src, pair.name); err != nil {
				return nil, err
			}
		}
	}
	exempt := make([]*regexp.Regexp, 0, len(spec.ExemptPaths))
	for _, expr := range spec.ExemptPaths {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("behavior.exempt_paths has an invalid regex %q: %w", expr, err)
		}
		exempt = append(exempt, re)
	}
	perShard := (maxEntries + behaviorShardCount - 1) / behaviorShardCount
	if perShard < 8 {
		perShard = 8
	}
	return &compiledBehavior{
		halfLifeSec: halfLife.Seconds(), keyPrefix: keyPrefix, maxEntries: maxEntries,
		perShard: perShard, weights: w, chalThresh: tc, denyThresh: td,
		exempt: exempt, table: newBehaviorTable(),
	}, nil
}

func (b *compiledBehavior) keyFor(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	if b.keyPrefix {
		bits = 24
		if ip.Is6() {
			bits = 64
		}
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

func (b *compiledBehavior) isExemptPath(path string) bool {
	for _, re := range b.exempt {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// behaviorTable holds mutable decaying scores in memory. The table pointer is
// shared across SIGHUP reloads (see InheritRuntimeFrom) so changing thresholds
// or weights applies immediately without wiping accumulated scores.
type behaviorTable struct {
	shards [behaviorShardCount]behaviorShard
}

type behaviorShard struct {
	mu      sync.Mutex
	entries map[string]behaviorEntry
}

type behaviorEntry struct {
	score     float64
	last      time.Time
	lastLabel string
}

type BehaviorScoreEntry struct {
	Key       string  `json:"key"`
	Score     float64 `json:"score"`
	LastEvent string  `json:"last_event,omitempty"`
}

func newBehaviorTable() *behaviorTable {
	t := &behaviorTable{}
	for i := range t.shards {
		t.shards[i].entries = make(map[string]behaviorEntry)
	}
	return t
}

func decayedScore(e behaviorEntry, now time.Time, halfLifeSec float64) float64 {
	dt := now.Sub(e.last).Seconds()
	if dt <= 0 {
		return e.score
	}
	factor := math.Exp2(-dt / halfLifeSec)
	if factor < 1e-6 {
		return 0
	}
	return e.score * factor
}

func (t *behaviorTable) add(key string, delta float64, now time.Time, halfLifeSec float64, label string, perShard int) (float64, bool) {
	if key == "" {
		return 0, false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	idx := int(h.Sum32()) % behaviorShardCount
	sh := &t.shards[idx]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e, ok := sh.entries[key]; ok {
		s := decayedScore(e, now, halfLifeSec) + delta
		if s < behaviorFloor && delta == 0 {
			delete(sh.entries, key)
			return 0, true
		}
		if label != "" {
			e.lastLabel = label
		}
		e.score = s
		e.last = now
		sh.entries[key] = e
		return s, true
	}
	if delta <= 0 {
		return 0, true
	}
	if len(sh.entries) >= perShard {
		for k, e := range sh.entries {
			if decayedScore(e, now, halfLifeSec) < behaviorFloor {
				delete(sh.entries, k)
			}
		}
		if len(sh.entries) >= perShard {
			return 0, false
		}
	}
	sh.entries[key] = behaviorEntry{score: delta, last: now, lastLabel: label}
	return delta, true
}

func (t *behaviorTable) decayOnly(key string, now time.Time, halfLifeSec float64) float64 {
	if key == "" {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	sh := &t.shards[int(h.Sum32())%behaviorShardCount]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.entries[key]
	if !ok {
		return 0
	}
	return decayedScore(e, now, halfLifeSec)
}

func (t *behaviorTable) snapshot(now time.Time, halfLifeSec float64, limit int) []BehaviorScoreEntry {
	type scored struct {
		key string
		e   behaviorEntry
		s   float64
	}
	var all []scored
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for k, e := range sh.entries {
			s := decayedScore(e, now, halfLifeSec)
			if s >= behaviorFloor {
				all = append(all, scored{key: k, e: e, s: s})
			}
		}
		sh.mu.Unlock()
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].s != all[j].s {
			return all[i].s > all[j].s
		}
		return all[i].key < all[j].key
	})
	out := make([]BehaviorScoreEntry, 0, len(all))
	for _, it := range all {
		out = append(out, BehaviorScoreEntry{Key: it.key, Score: math.Round(it.s*100) / 100, LastEvent: it.e.lastLabel})
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (t *behaviorTable) activeCount(now time.Time, halfLifeSec float64) int {
	n := 0
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, e := range sh.entries {
			if decayedScore(e, now, halfLifeSec) >= behaviorFloor {
				n++
			}
		}
		sh.mu.Unlock()
	}
	return n
}

// reset removes scores whose stored CIDR overlaps target. A nil target resets all.
func (t *behaviorTable) reset(target *netip.Prefix) int {
	removed := 0
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for k := range sh.entries {
			if target != nil {
				kp, err := netip.ParsePrefix(k)
				if err != nil || !kp.Overlaps(*target) {
					continue
				}
			}
			delete(sh.entries, k)
			removed++
		}
		sh.mu.Unlock()
	}
	return removed
}

// RuntimeObserver receives bounded-label runtime events from a Policy. It is
// inherited across SIGHUP reloads so counters do not reset when rules change.
type RuntimeObserver interface {
	ObservePenalty(source string)
	ObserveEscalation(to string)
	ObserveBanEvent(event string, count uint64)
}

type runtimeObserverBox struct{ obs RuntimeObserver }

// SetRuntimeObserver attaches the observer used for penalty, escalation and
// manual-ban events. Safe to call before serving starts or on a live policy.
func (p *Policy) SetRuntimeObserver(o RuntimeObserver) {
	if p == nil {
		return
	}
	if o == nil {
		p.runtimeObs.Store(nil)
		return
	}
	p.runtimeObs.Store(&runtimeObserverBox{obs: o})
}

func (p *Policy) observePenalty(source string) {
	if p == nil {
		return
	}
	if b := p.runtimeObs.Load(); b != nil {
		b.obs.ObservePenalty(source)
	}
}

func (p *Policy) observeEscalation(to string) {
	if p == nil {
		return
	}
	if b := p.runtimeObs.Load(); b != nil {
		b.obs.ObserveEscalation(to)
	}
}

func (p *Policy) observeBanEvent(event string, count uint64) {
	if p == nil || count == 0 {
		return
	}
	if b := p.runtimeObs.Load(); b != nil {
		b.obs.ObserveBanEvent(event, count)
	}
}

// ManualBan is a runtime temporary block or challenge entry added via the
// local admin socket (in-memory only; cleared on process restart).
type ManualBan struct {
	Target    string `json:"target"` // canonical CIDR
	Action    Action `json:"action"`
	Reason    string `json:"reason,omitempty"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	Remaining int64  `json:"remaining_sec"`

	pfx       netip.Prefix
	expiresAt time.Time
}

type banTable struct {
	mu      sync.Mutex
	entries map[string]ManualBan
}

func newBanTable() *banTable {
	return &banTable{entries: make(map[string]ManualBan)}
}

// ParseBanTarget normalises an IP address or CIDR into a masked netip.Prefix.
func ParseBanTarget(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("target must be an IP address or CIDR")
	}
	pfx, err := parsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid target %q: %w", s, err)
	}
	if pfx.Addr().Is4In6() {
		// An IPv4-mapped IPv6 prefix narrower than /96 has no IPv4 meaning:
		// Bits()-96 would go negative and silently yield an invalid prefix that
		// never matches, so the ban would look accepted while doing nothing.
		if pfx.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("invalid target %q: an IPv4-mapped IPv6 prefix must be /96 or longer, got /%d", s, pfx.Bits())
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	pfx = pfx.Masked()
	if !pfx.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid target %q", s)
	}
	return pfx, nil
}

func (t *banTable) add(pfx netip.Prefix, action Action, reason string, ttl time.Duration, now time.Time) (ManualBan, error) {
	if action == "" {
		action = ActionDeny
	}
	if action != ActionDeny && action != ActionChallenge {
		return ManualBan{}, fmt.Errorf("ban action must be deny or challenge, got %q", action)
	}
	if ttl <= 0 || ttl > 30*24*time.Hour {
		return ManualBan{}, fmt.Errorf("ban ttl must be between 1s and 720h (30 days)")
	}
	pfx = pfx.Masked()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.entries {
		if !now.Before(e.expiresAt) {
			delete(t.entries, k)
		}
	}
	if _, ok := t.entries[pfx.String()]; !ok && len(t.entries) >= maxManualBans {
		return ManualBan{}, fmt.Errorf("manual ban table is full (%d active entries)", maxManualBans)
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		reason = reason[:200]
	}
	exp := now.Add(ttl)
	mb := ManualBan{
		Target: pfx.String(), Action: action, Reason: reason,
		CreatedAt: now.UTC().Format(time.RFC3339), ExpiresAt: exp.UTC().Format(time.RFC3339),
		Remaining: int64(ttl.Round(time.Second) / time.Second),
		pfx:       pfx, expiresAt: exp,
	}
	t.entries[pfx.String()] = mb
	return mb, nil
}

func (t *banTable) lookup(ip netip.Addr, now time.Time) (ManualBan, bool) {
	if !ip.IsValid() {
		return ManualBan{}, false
	}
	ip = ip.Unmap()
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) == 0 {
		return ManualBan{}, false
	}
	// Overlapping bans must resolve deterministically: the most specific prefix
	// wins, so an operator can narrow one host inside a wider ban, and equal
	// lengths fall back to the canonical key order because Go map iteration
	// order is randomised and would otherwise flip deny/challenge per request.
	var best ManualBan
	bestKey := ""
	for k, e := range t.entries {
		if !now.Before(e.expiresAt) {
			delete(t.entries, k)
			continue
		}
		if !e.pfx.Contains(ip) {
			continue
		}
		if bestKey != "" {
			if e.pfx.Bits() < best.pfx.Bits() {
				continue
			}
			if e.pfx.Bits() == best.pfx.Bits() && k > bestKey {
				continue
			}
		}
		best, bestKey = e, k
	}
	if bestKey == "" {
		return ManualBan{}, false
	}
	best.Remaining = int64(best.expiresAt.Sub(now).Seconds())
	if best.Remaining < 0 {
		best.Remaining = 0
	}
	return best, true
}

func (t *banTable) remove(pfx netip.Prefix) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := pfx.Masked().String()
	if _, ok := t.entries[key]; !ok {
		return false
	}
	delete(t.entries, key)
	return true
}

func (t *banTable) clear() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.entries)
	t.entries = make(map[string]ManualBan)
	return n
}

func (t *banTable) list(now time.Time) []ManualBan {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ManualBan, 0, len(t.entries))
	for k, e := range t.entries {
		if !now.Before(e.expiresAt) {
			delete(t.entries, k)
			continue
		}
		e.Remaining = int64(e.expiresAt.Sub(now).Seconds())
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

// InheritRuntimeFrom shares live behavior scores and manual bans from the
// previously active policy after a successful SIGHUP reload, so changing
// thresholds or rules never wipes in-flight penalties or operator bans.
func (p *Policy) InheritRuntimeFrom(prev *Policy) {
	if p == nil || prev == nil {
		return
	}
	p.runtimeObs.Store(prev.runtimeObs.Load())
	if p.behavior != nil && prev.behavior != nil {
		p.behavior.table = prev.behavior.table
	}
	if prev.bans != nil {
		p.bans = prev.bans
	}
}

// BanTable is exposed read-only style helpers via methods below so internal/admin
// never touches maps directly.
func (p *Policy) AddManualBan(target string, action Action, reason, ttl string) (ManualBan, error) {
	pfx, err := ParseBanTarget(target)
	if err != nil {
		p.observeBanEvent("reject", 1)
		return ManualBan{}, err
	}
	d, err := time.ParseDuration(strings.TrimSpace(ttl))
	if err != nil || ttl == "" {
		if strings.TrimSpace(ttl) == "" {
			d = 30 * time.Minute
		} else {
			p.observeBanEvent("reject", 1)
			return ManualBan{}, fmt.Errorf("invalid ban ttl %q: %w", ttl, err)
		}
	}
	if p == nil || p.bans == nil {
		p.observeBanEvent("reject", 1)
		return ManualBan{}, fmt.Errorf("manual ban table unavailable on uncompiled policy")
	}
	mb, err := p.bans.add(pfx, action, reason, d, time.Now())
	if err != nil {
		p.observeBanEvent("reject", 1)
		return ManualBan{}, err
	}
	p.observeBanEvent("add", 1)
	return mb, nil
}

func (p *Policy) RemoveManualBan(target string) (bool, error) {
	pfx, err := ParseBanTarget(target)
	if err != nil {
		p.observeBanEvent("reject", 1)
		return false, err
	}
	if p == nil || p.bans == nil {
		return false, nil
	}
	removed := p.bans.remove(pfx)
	if removed {
		p.observeBanEvent("remove", 1)
	}
	return removed, nil
}

func (p *Policy) ClearManualBans() int {
	if p == nil || p.bans == nil {
		return 0
	}
	n := p.bans.clear()
	p.observeBanEvent("remove", uint64(n))
	return n
}

func (p *Policy) ManualBans() []ManualBan {
	if p == nil || p.bans == nil {
		return []ManualBan{}
	}
	return p.bans.list(time.Now())
}

func (p *Policy) ResetBehavior(target string) (int, error) {
	if p == nil || p.behavior == nil {
		return 0, nil
	}
	if strings.TrimSpace(target) == "" {
		return p.behavior.table.reset(nil), nil
	}
	pfx, err := ParseBanTarget(target)
	if err != nil {
		return 0, err
	}
	return p.behavior.table.reset(&pfx), nil
}

func (p *Policy) BehaviorSnapshot(limit int) []BehaviorScoreEntry {
	if p == nil || p.behavior == nil {
		return []BehaviorScoreEntry{}
	}
	out := p.behavior.table.snapshot(time.Now(), p.behavior.halfLifeSec, limit)
	if out == nil {
		return []BehaviorScoreEntry{}
	}
	return out
}

func (p *Policy) BehaviorTracked() int {
	if p == nil || p.behavior == nil {
		return 0
	}
	return p.behavior.table.activeCount(time.Now(), p.behavior.halfLifeSec)
}

// RecordExternalEvent adds penalty points for a named event that happened
// outside a policy decision (currently challenge_fail from the challenge
// verify handler). Pass-cookie holders never trigger this path in the caller.
func (p *Policy) RecordExternalEvent(ip netip.Addr, event string, now time.Time) float64 {
	if p == nil || p.behavior == nil || !ip.IsValid() {
		return 0
	}
	b := p.behavior
	weight := 0
	switch event {
	case "challenge_fail":
		weight = b.weights.challengeFail
	default:
		return 0
	}
	if weight <= 0 {
		return 0
	}
	key := b.keyFor(ip)
	s, ok := b.table.add(key, float64(weight), now, b.halfLifeSec, event, b.perShard)
	if ok {
		p.observePenalty("challenge_fail")
	}
	return s
}
