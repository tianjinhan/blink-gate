package policy

import (
	"net/netip"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

const benchPolicyYAML = `version: 1
default: challenge
mode: shadow
rules:
  - name: static-assets
    match:
      path: ["\\.(css|js|png|webp)$"]
    action: allow
  - name: verified-googlebot
    match:
      ua: ["Googlebot"]
      verified: ["googlebot"]
    action: allow
  - name: verified-bingbot
    match:
      ua: ["bingbot"]
      verified: ["bingbot"]
    action: allow
  - name: baiduspider
    match:
      ua: ["Baiduspider"]
    action: allow
  - name: bad-ai-bots
    match:
      ua: ["GPTBot", "ClaudeBot", "Bytespider", "Amazonbot"]
      path: ["^/"]
    action: deny
  - name: headless-tools
    match:
      ua: ["python-requests", "curl/", "wget/", "HeadlessChrome"]
    action: challenge
  - name: datacenter-ranges
    match:
      ip: ["104.16.0.0/12", "172.64.0.0/13"]
      ua: ["Mozilla/5.0"]
    action: challenge
  - name: docs-host-rule
    match:
      host: ["^docs\\.example\\.com$"]
      verified: ["challenge"]
    action: allow
`

const benchVerifiersJSON = `{
  "generated": "2026-12-29",
  "providers": {
    "googlebot": {"source": "x", "fetched": "2026-12-29", "prefixes": ["66.249.64.0/19", "2001:4860:4801:10::/64"]},
    "bingbot": {"source": "x", "fetched": "2026-12-29", "prefixes": ["40.77.167.0/24", "157.55.39.0/24", "40.77.188.0/22", "40.77.202.0/24"]}
  }
}`

func benchmarkPolicy(b *testing.B) *Policy {
	b.Helper()
	set, err := verify.Parse([]byte(benchVerifiersJSON))
	if err != nil {
		b.Fatal(err)
	}
	p, err := ParseWith([]byte(benchPolicyYAML), set)
	if err != nil {
		b.Fatal(err)
	}
	return p
}

func BenchmarkDecide(b *testing.B) {
	p := benchmarkPolicy(b)
	reqs := []Request{
		{IP: netip.MustParseAddr("66.249.66.11"), UA: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", Path: "/posts/one", Host: "blog.example.com"},
		{IP: netip.MustParseAddr("40.77.167.9"), UA: "Mozilla/5.0 (compatible; bingbot/2.0)", Path: "/posts/two", Host: "blog.example.com"},
		{IP: netip.MustParseAddr("203.0.113.44"), UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36", Path: "/posts/three", Host: "blog.example.com"},
		{IP: netip.MustParseAddr("104.16.5.6"), UA: "Mozilla/5.0 (compatible; GPTBot/1.2)", Path: "/novel/chapter-12", Host: "novel.example.com"},
		{IP: netip.MustParseAddr("203.0.113.90"), UA: "curl/8.4.0", Path: "/api/health", Host: "api.example.com"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.Decide(reqs[i%len(reqs)])
	}
}

func BenchmarkDecideParallel(b *testing.B) {
	p := benchmarkPolicy(b)
	reqs := []Request{
		{IP: netip.MustParseAddr("66.249.66.11"), UA: "Mozilla/5.0 (compatible; Googlebot/2.1)", Path: "/posts/one", Host: "blog.example.com"},
		{IP: netip.MustParseAddr("203.0.113.44"), UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0", Path: "/posts/three", Host: "blog.example.com"},
		{IP: netip.MustParseAddr("104.16.5.6"), UA: "Mozilla/5.0 (compatible; GPTBot/1.2)", Path: "/novel/12", Host: "novel.example.com"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			p.Decide(reqs[i%len(reqs)])
			i++
		}
	})
}
