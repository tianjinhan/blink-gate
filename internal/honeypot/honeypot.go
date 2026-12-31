// Package honeypot keeps a bounded, TTL-limited in-memory reputation table of
// clients that visited honeypot trap paths.
//
// Only IP prefixes are stored (IPv4 /24, IPv6 /64) — never raw URLs, query strings
// or cookies — and full shards never evict live entries to admit a flood.
package honeypot

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const shardCount = 32

var reservedPrefixes = []string{"/challenge", "/check", "/healthz", "/metrics", "/robots.txt"}

// Config tunes the trap URL prefix and the bounded reputation table.
type Config struct {
	// Prefix is the URL path prefix of the trap (default "/trap/"). A trailing
	// slash is added when missing.
	Prefix string
	// TTL is how long a trap visit keeps a client prefix flagged (default 30m).
	TTL time.Duration
	// MaxEntries caps the total number of flagged prefixes held in memory (default 65536).
	MaxEntries int
	// Robots enables serving a minimal built-in /robots.txt with Disallow: <prefix>.
	Robots bool
}

// Tracker is safe for concurrent use by all HTTP connections.
type Tracker struct {
	prefix   string
	ttl      time.Duration
	perShard int
	robots   bool
	shards   [shardCount]shard
	hits     atomic.Uint64
}

type shard struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

// New validates cfg and allocates the sharded table in place (so mutexes are
// never copied).
func New(cfg Config) (*Tracker, error) {
	p := strings.TrimSpace(cfg.Prefix)
	if p == "" {
		p = "/trap/"
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\r\n\t\x00") || strings.Contains(p, "?") {
		return nil, fmt.Errorf("honeypot prefix %q must be an absolute URL path starting with /", cfg.Prefix)
	}
	p = path.Clean(p)
	if p == "/" {
		return nil, fmt.Errorf("honeypot prefix cannot be / (it would shadow the whole site)")
	}
	p += "/"
	for _, rp := range reservedPrefixes {
		// Trap prefix must not cover a gate endpoint's path segment (while names
		// like /trap-challenge/ that merely share leading letters stay valid).
		rpDir := strings.TrimSuffix(rp, "/") + "/"
		if strings.HasPrefix(p, rpDir) || strings.HasPrefix(rpDir, p) {
			return nil, fmt.Errorf("honeypot prefix %q overlaps reserved gate path %s", p, rp)
		}
	}

	ttl := cfg.TTL
	if ttl == 0 {
		ttl = 30 * time.Minute
	}
	if ttl < 10*time.Second {
		return nil, fmt.Errorf("honeypot ttl must be at least 10s, got %s", ttl)
	}
	maxEntries := cfg.MaxEntries
	if maxEntries == 0 {
		maxEntries = 65536
	}
	if maxEntries < 256 {
		return nil, fmt.Errorf("honeypot max_entries must be at least 256, got %d", maxEntries)
	}
	perShard := (maxEntries + shardCount - 1) / shardCount
	if perShard < 8 {
		perShard = 8
	}

	t := &Tracker{prefix: p, ttl: ttl, perShard: perShard, robots: cfg.Robots}
	for i := range t.shards {
		t.shards[i].entries = make(map[string]time.Time, perShard)
	}
	return t, nil
}

// Prefix returns the normalised trap URL prefix (always ending in "/").
func (t *Tracker) Prefix() string { return t.prefix }

// Robots reports whether /robots.txt should be served by blink-gate itself.
func (t *Tracker) Robots() bool { return t != nil && t.robots }

// IsTrapPath reports whether a request path falls under the trap prefix.
func (t *Tracker) IsTrapPath(p string) bool {
	return t != nil && strings.HasPrefix(p, t.prefix)
}

// Hits returns the total number of trap visits recorded (without pass cookies).
func (t *Tracker) Hits() uint64 {
	if t == nil {
		return 0
	}
	return t.hits.Load()
}

func (t *Tracker) shardFor(key string) *shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &t.shards[h.Sum32()%shardCount]
}

func (t *Tracker) keyFor(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

// Record marks ip's prefix in the reputation table until now+TTL. It returns
// false (without evicting any live entry) when the shard is full of unexpired
// entries and ip is not already present — a flood of random addresses therefore
// cannot force memory growth or flush real trap hits out of the table.
func (t *Tracker) Record(ip netip.Addr, now time.Time) bool {
	if t == nil {
		return false
	}
	key := t.keyFor(ip)
	if key == "" {
		return false
	}
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if _, ok := sh.entries[key]; !ok && len(sh.entries) >= t.perShard {
		for k, exp := range sh.entries {
			if !now.Before(exp) {
				delete(sh.entries, k)
			}
		}
		if len(sh.entries) >= t.perShard {
			return false
		}
	}
	sh.entries[key] = now.Add(t.ttl)
	t.hits.Add(1)
	return true
}

// Flagged reports whether ip's prefix is currently in the reputation table.
func (t *Tracker) Flagged(ip netip.Addr, now time.Time) bool {
	if t == nil {
		return false
	}
	key := t.keyFor(ip)
	if key == "" {
		return false
	}
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	exp, ok := sh.entries[key]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(sh.entries, key)
		return false
	}
	return true
}

// Active returns the number of currently unexpired flagged prefixes.
func (t *Tracker) Active(now time.Time) int {
	if t == nil {
		return 0
	}
	n := 0
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for k, exp := range sh.entries {
			if now.Before(exp) {
				n++
			} else {
				delete(sh.entries, k)
			}
		}
		sh.mu.Unlock()
	}
	return n
}
