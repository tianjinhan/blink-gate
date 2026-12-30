package challenge

import (
	"sync"
	"time"
)

// limiter is a small in-memory token bucket per client address. It exists only
// to make ticket guessing and challenge farming cost something on the gate's
// own endpoints; the proxy's own rate limiting still comes first.
type limiter struct {
	mu      sync.Mutex
	perMin  float64
	burst   float64
	buckets map[string]bucket
	maxKeys int
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMin int, burst int) *limiter {
	if perMin <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = perMin
	}
	return &limiter{
		perMin:  float64(perMin),
		burst:   float64(burst),
		buckets: make(map[string]bucket),
		maxKeys: 32768,
	}
}

// allow takes one token from key's bucket. A nil limiter allows everything.
func (l *limiter) allow(key string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		// Bound memory on a distributed flood: reset when full rather than grow.
		if len(l.buckets) >= l.maxKeys {
			l.buckets = make(map[string]bucket, 256)
		}
		b = bucket{tokens: l.burst, last: now}
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * (l.perMin / 60.0)
			if b.tokens > l.burst {
				b.tokens = l.burst
			}
		}
	}
	b.last = now
	if b.tokens < 1 {
		l.buckets[key] = b
		return false
	}
	b.tokens--
	l.buckets[key] = b
	return true
}
