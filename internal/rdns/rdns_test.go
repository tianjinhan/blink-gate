package rdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDNS answers from maps and counts every query, so tests never touch a
// real resolver and can assert how many lookups were made.
type fakeDNS struct {
	mu       sync.Mutex
	ptr      map[string][]string
	forward  map[string][]string
	ptrErr   error
	fwdErr   error
	ptrCalls int
	fwdCalls int
	onPTR    func() // called before answering, outside the lock
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{ptr: map[string][]string{}, forward: map[string][]string{}}
}

func (f *fakeDNS) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if f.onPTR != nil {
		f.onPTR()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ptrCalls++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.ptrErr != nil {
		return nil, f.ptrErr
	}
	return append([]string(nil), f.ptr[addr]...), nil
}

func (f *fakeDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fwdCalls++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.fwdErr != nil {
		return nil, f.fwdErr
	}
	var out []net.IP
	for _, s := range f.forward[strings.ToLower(host)] {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out, nil
}

func (f *fakeDNS) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ptrCalls, f.fwdCalls
}

type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	f := &fakeClock{}
	f.ns.Store(time.Now().UnixNano())
	return f
}

func (f *fakeClock) now() time.Time          { return time.Unix(0, f.ns.Load()) }
func (f *fakeClock) advance(d time.Duration) { f.ns.Add(int64(d)) }

// eventually polls cond until it is true or the deadline passes.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestFCrDNSPassesOnlyWhenBothDirectionsAgree(t *testing.T) {
	dns := newFakeDNS()
	// Real Baidu PTR, verified on dig: PTR ends in .baidu.com and forward resolves back.
	dns.ptr["220.181.108.75"] = []string{"BaiduSpider-220-181-108-75.Crawl.Baidu.Com."}
	dns.forward["baiduspider-220-181-108-75.crawl.baidu.com"] = []string{"220.181.108.75"}

	// PTR ends in .yandex.net and forward returns several addresses including ours.
	dns.ptr["5.255.255.10"] = []string{"robot-yandex.ru.evil.example", "spider-1.yandex.net."}
	dns.forward["spider-1.yandex.net"] = []string{"5.255.255.11", "5.255.255.10"}

	// PTR claims .baidu.com, but forward lookup does not return this address:
	// the classic forged PTR pointing at an attacker-chosen name.
	dns.ptr["203.0.113.9"] = []string{"baiduspider-220-181-108-75.crawl.baidu.com."}
	dns.forward["baiduspider-220-181-108-75.crawl.baidu.com"] = []string{"220.181.108.75"}

	// Lookalike suffixes that do NOT have the dot boundary must not match.
	dns.ptr["203.0.113.10"] = []string{"spider.notbaidu.com.", "x.yandex.com.evil.net.", "baidu.com."}
	dns.forward["spider.notbaidu.com"] = []string{"203.0.113.10"}

	c := New(Config{Resolver: dns})
	defer c.Close()

	ctx := context.Background()
	if !c.Verify(ctx, "baiduspider", netip.MustParseAddr("220.181.108.75")) {
		t.Fatal("real Baidu PTR+A pair was not verified")
	}
	if !c.Verify(ctx, "yandexbot", netip.MustParseAddr("5.255.255.10")) {
		t.Fatal("real Yandex name with multiple A records was not verified")
	}
	for _, tc := range [][3]string{
		{"baiduspider", "203.0.113.9"},
		{"baiduspider", "203.0.113.10"},
		{"yandexbot", "203.0.113.10"},
		{"baiduspider", "5.255.255.10"}, // yandex name cannot verify baiduspider
	} {
		if c.Verify(ctx, tc[0], netip.MustParseAddr(tc[1])) {
			t.Errorf("%s from %s must not verify", tc[0], tc[1])
		}
	}
	// Unknown provider and invalid address never verify and never query DNS.
	pBefore, fBefore := dns.counts()
	if c.Verify(ctx, "googlebot", netip.MustParseAddr("220.181.108.75")) ||
		c.Verify(ctx, "baiduspider", netip.Addr{}) {
		t.Fatal("unknown provider or invalid address verified")
	}
	if pAfter, _ := dns.counts(); pAfter != pBefore || fBefore != dns.fwdCalls {
		t.Fatal("unknown provider triggered a DNS lookup")
	}
}

func TestNegativeAndErrorResultsAreCachedWithTheirOwnTTLs(t *testing.T) {
	dns := newFakeDNS()
	clk := newFakeClock()
	dns.ptr["203.0.113.50"] = []string{"host.unrelated.example."}

	c := New(Config{
		Resolver:    dns,
		PositiveTTL: 12 * time.Hour,
		NegativeTTL: time.Hour,
		ErrorTTL:    time.Minute,
		Clock:       clk.now,
	})
	defer c.Close()
	ip50 := netip.MustParseAddr("203.0.113.50")
	ip51 := netip.MustParseAddr("203.0.113.51")

	// Cold: returns false immediately, then background fills the cache.
	start := time.Now()
	if c.Contains("baiduspider", ip50) {
		t.Fatal("cold entry cannot be verified yet")
	}
	if time.Since(start) > 20*time.Millisecond {
		t.Fatalf("cold Contains took %v; must not wait on DNS", time.Since(start))
	}
	eventually(t, "negative entry cached", func() bool {
		return c.Stats().Refreshes >= 1
	})

	// Warm negative answers come from cache without new DNS calls.
	p0, _ := dns.counts()
	for i := 0; i < 100; i++ {
		if c.Contains("baiduspider", ip50) {
			t.Fatal("negative cache entry verified")
		}
	}
	if p1, _ := dns.counts(); p1 != p0 {
		t.Fatalf("100 cached answers made %d extra PTR lookups", p1-p0)
	}

	// After NegativeTTL expires, the next request is cold again and re-queues a check.
	clk.advance(time.Hour + time.Second)
	c.Contains("baiduspider", ip50)
	eventually(t, "negative entry refreshed after TTL", func() bool {
		p, _ := dns.counts()
		return p > p0
	})

	// Error TTL: DNS failure is remembered for ErrorTTL, not NegativeTTL.
	c2 := New(Config{Resolver: dns, ErrorTTL: time.Minute, Clock: clk.now})
	defer c2.Close()
	dns.mu.Lock()
	dns.ptrErr = errors.New("server failure")
	dns.mu.Unlock()
	if c2.Verify(context.Background(), "baiduspider", ip51) {
		t.Fatal("DNS failure cannot verify")
	}
	pBefore, _ := dns.counts()
	dns.mu.Lock()
	dns.ptrErr = nil
	dns.ptr["203.0.113.51"] = []string{"spider.crawl.baidu.com."}
	dns.forward["spider.crawl.baidu.com"] = []string{"203.0.113.51"}
	dns.mu.Unlock()

	// Still inside ErrorTTL: cached error answers false, no new lookup.
	if c2.Contains("baiduspider", ip51) {
		t.Fatal("cached error must answer false")
	}
	if p, _ := dns.counts(); p != pBefore {
		t.Fatalf("cached error re-queried DNS (%d -> %d)", pBefore, p)
	}

	// Past ErrorTTL (but well before NegativeTTL): a fresh lookup runs and succeeds.
	clk.advance(time.Minute + time.Second)
	c2.Contains("baiduspider", ip51)
	eventually(t, "error entry recovered after ErrorTTL", func() bool {
		return c2.Contains("baiduspider", ip51)
	})
}

func TestPositiveTTLOutlastsNegativeTTL(t *testing.T) {
	dns := newFakeDNS()
	clk := newFakeClock()
	dns.ptr["111.206.198.69"] = []string{"baiduspider-111-206-198-69.crawl.baidu.com."}
	dns.forward["baiduspider-111-206-198-69.crawl.baidu.com"] = []string{"111.206.198.69"}
	c := New(Config{Resolver: dns, PositiveTTL: 2 * time.Hour, NegativeTTL: 5 * time.Minute, Clock: clk.now})
	defer c.Close()
	ip := netip.MustParseAddr("111.206.198.69")

	c.Contains("baiduspider", ip)
	eventually(t, "positive cached", func() bool { return c.Contains("baiduspider", ip) })
	clk.advance(90 * time.Minute)
	if !c.Contains("baiduspider", ip) {
		t.Fatal("positive entry should still be valid at 90m with PositiveTTL=2h")
	}
	p, _ := dns.counts()
	if p != 1 {
		t.Fatalf("expected 1 PTR lookup so far, got %d", p)
	}
	clk.advance(31 * time.Minute) // now 121m > 2h
	if c.Contains("baiduspider", ip) {
		t.Fatal("expired positive entry must not be served")
	}
}

func TestColdRequestsCoalesceIntoOneLookupPerIP(t *testing.T) {
	dns := newFakeDNS()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	dns.onPTR = func() {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}
	ip := netip.MustParseAddr("220.181.108.75")
	dns.ptr[ip.String()] = []string{"crawl.baidu.com."} // suffix matches, forward empty -> mismatch
	c := New(Config{Resolver: dns, Workers: 4, QueueSize: 16})
	defer c.Close()

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Contains("baiduspider", ip)
		}()
	}
	wg.Wait()
	<-started
	close(release)
	eventually(t, "one background refresh completed", func() bool { return c.Stats().Refreshes == 1 })
	time.Sleep(30 * time.Millisecond)
	p, _ := dns.counts()
	if p != 1 {
		t.Fatalf("64 concurrent misses for one IP caused %d PTR queries, want 1", p)
	}
}

func TestFullCacheKeepsWarmEntriesAndDropsNewOnes(t *testing.T) {
	dns := newFakeDNS()
	dns.ptr["198.51.100.1"] = []string{"a.example."}
	dns.ptr["198.51.100.2"] = []string{"b.example."}
	dns.ptr["198.51.100.3"] = []string{"c.example."}
	c := New(Config{Resolver: dns, MaxEntries: 2, Workers: 1, QueueSize: 16, NegativeTTL: time.Hour})
	defer c.Close()

	for _, s := range []string{"198.51.100.1", "198.51.100.2"} {
		ip := netip.MustParseAddr(s)
		c.Contains("baiduspider", ip)
		eventually(t, "cached "+s, func() bool { return c.Stats().Entries >= 1 && hasFreshEntry(c, cacheKey("baiduspider", ip)) })
	}
	c.Contains("baiduspider", netip.MustParseAddr("198.51.100.3"))
	eventually(t, "third entry attempted", func() bool { return c.Stats().Refreshes == 3 })

	if got := c.Stats().Entries; got != 2 {
		t.Fatalf("cache grew to %d entries, MaxEntries was 2", got)
	}
	if c.Stats().Dropped == 0 {
		t.Fatal("expected dropped store to be counted")
	}
	if !hasFreshEntry(c, cacheKey("baiduspider", netip.MustParseAddr("198.51.100.1"))) {
		t.Fatal("warm entry 1 was evicted by a cold stranger")
	}
}

func hasFreshEntry(c *Cache, key string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[key]
	return ok && c.now().Before(e.expires)
}

func TestBenchmarkWarmCacheLatency(t *testing.T) {
	// Warm cache lookups should sit far below the decision budget; guard against
	// accidentally adding a network call or an O(N) scan to Contains.
	dns := newFakeDNS()
	ip := netip.MustParseAddr("220.181.108.75")
	dns.ptr[ip.String()] = []string{"x.crawl.baidu.com."}
	dns.forward["x.crawl.baidu.com"] = []string{ip.String()}
	c := New(Config{Resolver: dns})
	defer c.Close()
	if !c.Verify(context.Background(), "baiduspider", ip) {
		t.Fatal("setup failed")
	}
	start := time.Now()
	const n = 100000
	for i := 0; i < n; i++ {
		if !c.Contains("baiduspider", ip) {
			t.Fatal("lost cached verification")
		}
	}
	avg := time.Since(start) / n
	t.Logf("warm Contains: %v/op", avg)
	if avg > 10*time.Microsecond {
		t.Fatalf("warm cache lookup too slow: %v/op", avg)
	}
}
