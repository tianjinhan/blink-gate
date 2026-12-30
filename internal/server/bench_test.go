package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func BenchmarkCheckHandlerParallel(b *testing.B) {
	p, err := policy.Parse([]byte(`version: 1
default: challenge
mode: enforce
rules:
  - name: verified-googlebot
    match:
      ua: ["Googlebot"]
      verified: ["googlebot"]
    action: allow
  - name: static
    match:
      path: ["\\.(css|js|png)$"]
    action: allow
  - name: ai-bots
    match:
      ua: ["GPTBot", "ClaudeBot"]
    action: deny
`))
	if err != nil {
		b.Fatal(err)
	}
	p.Mode = policy.ModeEnforce
	store := policy.NewStore(p)
	reg := metrics.New()
	h := Handler(Config{
		Policy:         store,
		Metrics:        reg,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	})

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			r := httptest.NewRequest(http.MethodGet, "/check", nil)
			r.RemoteAddr = "127.0.0.1:55555"
			r.Header.Set("X-Real-IP", "66.249.66.11")
			r.Header.Set("X-Original-URI", "/posts/demo")
			r.Header.Set("X-Original-UA", "Mozilla/5.0 (compatible; Googlebot/2.1)")
			if i%3 == 1 {
				r.Header.Set("X-Original-UA", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0")
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)
			i++
		}
	})
}
