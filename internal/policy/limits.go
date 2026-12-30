package policy

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

const limitShardCount = 32

// Limits is the optional top-level `limits` block: a bounded leaky bucket that
// sends over-limit visitors to `action` (default challenge).
type Limits struct {
	RatePerMin  int      `yaml:"rate_per_min"`
	Burst       int      `yaml:"burst"`
	Key         string   `yaml:"key"`
	Action      Action   `yaml:"action"`
	MaxEntries  int      `yaml:"max_entries"`
	TTL         string   `yaml:"ttl"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

type rateLimiter struct {
	ratePerSec float64
	burst      float64
	ttl        time.Duration
	action     Action
	keyPrefix  bool
	perShard   int
	exempt     []*regexp.Regexp
	shards     [limitShardCount]limitShard
}

type bucket struct {
	tokens     float64
	lastUpdate time.Time
}

type limitShard struct {
	mu      sync.Mutex
	buckets map[string]bucket
}

func compileLimits(l *Limits) (*rateLimiter, error) {
	if l.RatePerMin < 1 {
		return nil, fmt.Errorf("limits.rate_per_min must be at least 1, got %d", l.RatePerMin)
	}
	burst := l.Burst
	if burst == 0 {
		burst = l.RatePerMin
	}
	if burst < 1 {
		return nil, fmt.Errorf("limits.burst must be at least 1 (or omitted to use rate_per_min), got %d", burst)
	}
	key := strings.ToLower(strings.TrimSpace(l.Key))
	keyPrefix := false
	switch key {
	case "", "ip":
	case "ip_prefix":
		keyPrefix = true
	default:
		return nil, fmt.Errorf("limits.key must be ip or ip_prefix, got %q", l.Key)
	}
	action := l.Action
	if action == "" {
		action = ActionChallenge
	}
	if action != ActionChallenge && action != ActionDeny {
		return nil, fmt.Errorf("limits.action must be challenge or deny, got %q", action)
	}
	maxEntries := l.MaxEntries
	if maxEntries == 0 {
		maxEntries = 65536
	}
	if maxEntries < 256 {
		return nil, fmt.Errorf("limits.max_entries must be at least 256, got %d", maxEntries)
	}
	ttl := 10 * time.Minute
	if l.TTL != "" {
		d, err := time.ParseDuration(l.TTL)
		if err != nil {
			return nil, fmt.Errorf("limits.ttl is not a valid duration %q: %w", l.TTL, err)
		}
		if d < time.Second {
			return nil, fmt.Errorf("limits.ttl must be at least 1s, got %s", l.TTL)
		}
		ttl = d
	}
	exempt := make([]*regexp.Regexp, 0, len(l.ExemptPaths))
	for _, expr := range l.ExemptPaths {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("limits.exempt_paths has an invalid regex %q: %w", expr, err)
		}
		exempt = append(exempt, re)
	}
	perShard := (maxEntries + limitShardCount - 1) / limitShardCount
	if perShard < 8 {
		perShard = 8
	}

	rl := &rateLimiter{
		ratePerSec: float64(l.RatePerMin) / 60.0,
		burst:      float64(burst),
		ttl:        ttl,
		action:     action,
		keyPrefix:  keyPrefix,
		perShard:   perShard,
		exempt:     exempt,
	}
	// Initialise maps in place so the sync.Mutex values inside each shard are
	// never copied (go vet complains about copied locks).
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[string]bucket, perShard)
	}
	return rl, nil
}

func (rl *rateLimiter) isExempt(path string) bool {
	for _, re := range rl.exempt {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

func (rl *rateLimiter) keyFor(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	if rl.keyPrefix {
		bits := 24
		if ip.Is6() {
			bits = 48
		}
		return netip.PrefixFrom(ip, bits).Masked().String()
	}
	return ip.String()
}

func (rl *rateLimiter) allow(key string, now time.Time) bool {
	if key == "" {
		return true
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	sh := &rl.shards[h.Sum32()%limitShardCount]

	sh.mu.Lock()
	defer sh.mu.Unlock()

	b, exists := sh.buckets[key]
	if !exists && len(sh.buckets) >= rl.perShard {
		sh.evict(now, rl.ttl, rl.perShard)
	}
	if !exists {
		b = bucket{tokens: rl.burst, lastUpdate: now}
	}
	elapsed := now.Sub(b.lastUpdate).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	tokens := b.tokens + elapsed*rl.ratePerSec
	if tokens > rl.burst {
		tokens = rl.burst
	}
	b.lastUpdate = now
	allowed := tokens >= 1.0
	if allowed {
		tokens -= 1.0
	}
	b.tokens = tokens
	sh.buckets[key] = b
	return allowed
}

// evict runs with sh.mu held.
func (sh *limitShard) evict(now time.Time, ttl time.Duration, limit int) {
	scanned := 0
	for k, b := range sh.buckets {
		if now.Sub(b.lastUpdate) > ttl {
			delete(sh.buckets, k)
		}
		scanned++
		if scanned >= 256 {
			break
		}
	}
	if len(sh.buckets) < limit {
		return
	}
	type candidate struct {
		key  string
		last time.Time
	}
	var sample []candidate
	for k, b := range sh.buckets {
		sample = append(sample, candidate{k, b.lastUpdate})
		if len(sample) >= 32 {
			break
		}
	}
	if len(sample) == 0 {
		return
	}
	oldest := sample[0]
	for _, c := range sample[1:] {
		if c.last.Before(oldest.last) {
			oldest = c
		}
	}
	delete(sh.buckets, oldest.key)
}

func (rl *rateLimiter) size() int {
	total := 0
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		total += len(sh.buckets)
		sh.mu.Unlock()
	}
	return total
}
