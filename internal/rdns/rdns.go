// Package rdns verifies crawlers whose operators publish no machine-readable
// address ranges, using forward-confirmed reverse DNS (FCrDNS).
//
// The rule set is the one the operators document themselves: look up the PTR
// name for the connecting address, require it to end in one of the operator's
// domains (with the dot boundary, so "notbaidu.com" cannot pass for
// ".baidu.com"), then resolve that name forward and require the original
// address in the answer. A PTR record alone is controlled by whoever owns the
// IP block, so without the forward step it proves nothing.
//
// Nothing on the request path ever waits on DNS:
//
//   - Contains only reads an in-memory TTL cache;
//   - a cold or expired address returns false ("not verified yet") and queues
//     one background lookup for it, so the next request from that address
//     sees the answer;
//   - a spoofed PTR or a negative answer is cached too, so a flood of fake
//     crawler names cannot turn every request into a fresh DNS query.
package rdns

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Provider is one crawler operator whose addresses can be checked by DNS.
type Provider struct {
	Name     string   // canonical lower-case name used in `verified`
	Suffixes []string // allowed name endings, lower-case with a leading dot
	Source   string   // where the operator states these rules
}

var known = []Provider{
	{
		Name:     "baiduspider",
		Suffixes: []string{".baidu.com", ".baidu.jp"},
		Source:   "https://ziyuan.baidu.com/college/articleinfo?id=1002",
	},
	{
		Name:     "yandexbot",
		Suffixes: []string{".yandex.ru", ".yandex.net", ".yandex.com"},
		Source:   "https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots",
	},
}

// Providers returns the DNS-verified providers, sorted by name. The returned
// slices are copies, safe to edit.
func Providers() []Provider {
	out := make([]Provider, len(known))
	for i, p := range known {
		out[i] = Provider{Name: p.Name, Source: p.Source, Suffixes: append([]string(nil), p.Suffixes...)}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ProviderNames returns the provider names, sorted, for error messages.
func ProviderNames() []string {
	names := make([]string, 0, len(known))
	for _, p := range known {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	return names
}

// Supported reports whether name is a DNS-verified provider. Names are
// matched case-insensitively, like range-table provider names.
func Supported(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range known {
		if p.Name == name {
			return true
		}
	}
	return false
}

func suffixesOf(name string) []string {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range known {
		if p.Name == name {
			return p.Suffixes
		}
	}
	return nil
}

// Resolver is the part of net.Resolver this package needs, as an interface so
// tests can answer DNS without touching a network.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// Config tunes the cache and its background workers. Zero fields get defaults.
type Config struct {
	Resolver Resolver
	// PositiveTTL is how long a confirmed FCrDNS match is believed (default 12h).
	PositiveTTL time.Duration
	// NegativeTTL is how long a proven non-match is remembered (default 1h).
	NegativeTTL time.Duration
	// ErrorTTL is how long a DNS timeout or server failure is remembered before
	// retrying (default 1m). Kept short so a resolver hiccup does not lock out
	// a real crawler for an hour.
	ErrorTTL time.Duration
	// Timeout bounds the PTR plus forward lookups of one address (default 2s).
	Timeout time.Duration
	// MaxEntries bounds the cache size (default 65536). When full and nothing
	// has expired, new results are dropped rather than evicting warm entries,
	// so a stranger spraying random IPs cannot push a crawler's entry out.
	MaxEntries int
	// Workers is the number of concurrent background lookups (default 8).
	Workers int
	// QueueSize bounds how many pending lookups can wait (default 1024).
	QueueSize int
	// Clock is the time source, for tests; nil uses time.Now.
	Clock func() time.Time
}

// Stats is a snapshot of cache counters, for /metrics.
type Stats struct {
	Entries   int
	Verified  uint64 // requests answered "verified" by a fresh cache entry
	Mismatch  uint64 // requests answered by a cached non-match
	Errors    uint64 // requests answered by a cached DNS error
	Cold      uint64 // requests with no fresh entry (queued or already in flight)
	Dropped   uint64 // lookups dropped because queue or cache was full, or on shutdown
	Refreshes uint64 // background FCrDNS checks completed
}

type outcome uint8

const (
	outcomeVerified outcome = iota
	outcomeMismatch
	outcomeError
)

type entry struct {
	outcome outcome
	expires time.Time
}

type job struct {
	key      string
	provider string
	ip       netip.Addr
}

// Cache serves `verified` answers from memory and refreshes them in the
// background. Safe for concurrent use. Close it when the server shuts down.
type Cache struct {
	resolver    Resolver
	positiveTTL time.Duration
	negativeTTL time.Duration
	errorTTL    time.Duration
	timeout     time.Duration
	maxEntries  int

	mu       sync.RWMutex
	entries  map[string]entry
	inflight map[string]struct{}

	jobs   chan job
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	now func() time.Time

	nVerified  atomic.Uint64
	nMismatch  atomic.Uint64
	nErrors    atomic.Uint64
	nCold      atomic.Uint64
	nDropped   atomic.Uint64
	nRefreshes atomic.Uint64
}

// New starts a cache with the given configuration and its background workers.
func New(cfg Config) *Cache {
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.PositiveTTL <= 0 {
		cfg.PositiveTTL = 12 * time.Hour
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = time.Hour
	}
	if cfg.ErrorTTL <= 0 {
		cfg.ErrorTTL = time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 65536
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 8
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Cache{
		resolver:    cfg.Resolver,
		positiveTTL: cfg.PositiveTTL,
		negativeTTL: cfg.NegativeTTL,
		errorTTL:    cfg.ErrorTTL,
		timeout:     cfg.Timeout,
		maxEntries:  cfg.MaxEntries,
		entries:     make(map[string]entry),
		inflight:    make(map[string]struct{}),
		jobs:        make(chan job, cfg.QueueSize),
		ctx:         ctx,
		cancel:      cancel,
		now:         cfg.Clock,
	}
	if c.now == nil {
		c.now = time.Now
	}
	for i := 0; i < cfg.Workers; i++ {
		c.wg.Add(1)
		go c.worker()
	}
	return c
}

// Close stops the workers and cancels any DNS lookups in flight. Cached
// answers must not be relied on afterwards.
func (c *Cache) Close() {
	if c == nil {
		return
	}
	c.cancel()
	c.wg.Wait()
}

// Contains reports whether addr is currently verified for provider. It never
// blocks on DNS: a miss returns false and schedules one background lookup.
func (c *Cache) Contains(provider string, addr netip.Addr) bool {
	if c == nil || !addr.IsValid() {
		return false
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if suffixesOf(provider) == nil {
		return false
	}
	addr = addr.Unmap()
	key := cacheKey(provider, addr)
	now := c.now()

	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()

	if ok && now.Before(e.expires) {
		switch e.outcome {
		case outcomeVerified:
			c.nVerified.Add(1)
			return true
		case outcomeMismatch:
			c.nMismatch.Add(1)
		default:
			c.nErrors.Add(1)
		}
		return false
	}

	c.nCold.Add(1)
	c.enqueue(job{key: key, provider: provider, ip: addr})
	return false
}

// Verify runs one synchronous FCrDNS check and caches the result, for one-shot
// callers such as `blink check` that would exit before a background lookup
// finished. The request path uses Contains, never Verify.
func (c *Cache) Verify(ctx context.Context, provider string, addr netip.Addr) bool {
	if c == nil || !addr.IsValid() {
		return false
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if suffixesOf(provider) == nil {
		return false
	}
	addr = addr.Unmap()
	key := cacheKey(provider, addr)
	if e, ok := c.cached(key); ok {
		return e.outcome == outcomeVerified
	}
	cctx, cancel := context.WithTimeout(ctx, c.timeout)
	out, ttl := c.check(cctx, provider, addr)
	cancel()
	c.store(key, out, ttl)
	return out == outcomeVerified
}

// Stats returns current counters and cache size.
func (c *Cache) Stats() Stats {
	if c == nil {
		return Stats{}
	}
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return Stats{
		Entries:   n,
		Verified:  c.nVerified.Load(),
		Mismatch:  c.nMismatch.Load(),
		Errors:    c.nErrors.Load(),
		Cold:      c.nCold.Load(),
		Dropped:   c.nDropped.Load(),
		Refreshes: c.nRefreshes.Load(),
	}
}

func cacheKey(provider string, ip netip.Addr) string {
	return provider + "\x00" + ip.String()
}

func (c *Cache) cached(key string) (entry, bool) {
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !c.now().Before(e.expires) {
		return entry{}, false
	}
	return e, true
}

func (c *Cache) enqueue(j job) {
	if c.ctx.Err() != nil {
		c.nDropped.Add(1)
		return
	}
	c.mu.Lock()
	if _, busy := c.inflight[j.key]; busy {
		c.mu.Unlock()
		return
	}
	c.inflight[j.key] = struct{}{}
	c.mu.Unlock()

	select {
	case c.jobs <- j:
	case <-c.ctx.Done():
		c.clearInflight(j.key)
		c.nDropped.Add(1)
	default:
		c.clearInflight(j.key)
		c.nDropped.Add(1)
	}
}

func (c *Cache) clearInflight(key string) {
	c.mu.Lock()
	delete(c.inflight, key)
	c.mu.Unlock()
}

func (c *Cache) worker() {
	defer c.wg.Done()
	for {
		select {
		case <-c.ctx.Done():
			return
		case j := <-c.jobs:
			cctx, cancel := context.WithTimeout(c.ctx, c.timeout)
			out, ttl := c.check(cctx, j.provider, j.ip)
			cancel()
			c.nRefreshes.Add(1)
			c.store(j.key, out, ttl)
		}
	}
}

// store writes a result and releases the singleflight slot. When the cache is
// full after expired entries are purged, it keeps the warm entries and drops
// the new one.
func (c *Cache) store(key string, out outcome, ttl time.Duration) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inflight, key)
	if c.ctx.Err() != nil {
		return
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			c.nDropped.Add(1)
			return
		}
	}
	c.entries[key] = entry{outcome: out, expires: now.Add(ttl)}
}

// check performs forward-confirmed reverse DNS and says which TTL applies.
func (c *Cache) check(ctx context.Context, provider string, addr netip.Addr) (outcome, time.Duration) {
	names, err := c.resolver.LookupAddr(ctx, addr.String())
	if err != nil {
		return outcomeError, c.errorTTL
	}

	suffixes := suffixesOf(provider)
	var candidates []string
	seen := make(map[string]bool)
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		for _, suffix := range suffixes {
			// The leading dot in suffix is the label boundary:
			// "notbaidu.com" does not end in ".baidu.com", and requiring a
			// label before it keeps ".baidu.com" itself out.
			if len(name) > len(suffix) && strings.HasSuffix(name, suffix) && !seen[name] {
				seen[name] = true
				candidates = append(candidates, name)
			}
		}
	}
	if len(candidates) == 0 {
		return outcomeMismatch, c.negativeTTL
	}

	hadErr := false
	for _, name := range candidates {
		ips, err := c.resolver.LookupIP(ctx, "ip", name)
		if err != nil {
			hadErr = true
			continue
		}
		for _, ip := range ips {
			a, ok := netip.AddrFromSlice(ip)
			if ok && a.Unmap().Compare(addr) == 0 {
				return outcomeVerified, c.positiveTTL
			}
		}
	}
	if hadErr {
		// The PTR name looked right but forward DNS could not answer: treat as
		// transient, not as proof that the crawler is fake.
		return outcomeError, c.errorTTL
	}
	return outcomeMismatch, c.negativeTTL
}
