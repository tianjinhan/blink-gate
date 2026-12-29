package policy

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

type packRDNS map[string]bool

func (m packRDNS) Contains(provider string, addr netip.Addr) bool {
	return m[provider+"|"+addr.Unmap().String()]
}

const (
	baiduReal  = "220.181.108.75"
	yandexReal = "5.255.255.10"
)

// The packs are files people copy into /etc/blink, so they have to be valid and
// they have to keep the one promise every policy makes: robots.txt stays
// readable, even for a crawler the same file refuses everywhere else.
func TestPacksAreValidAndKeepRobotsReadable(t *testing.T) {
	files, err := filepath.Glob("../../examples/packs/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no packs found")
	}

	for _, path := range files {
		p, err := Load(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		p.UseRDNS(packRDNS{"baiduspider|" + baiduReal: true, "yandexbot|" + yandexReal: true})
		if p.Mode != ModeShadow {
			t.Errorf("%s: a pack must ship in shadow mode, got %q", path, p.Mode)
		}
		if len(p.Warnings()) > 0 {
			t.Errorf("%s: warnings on load: %v", path, p.Warnings())
		}

		gpt := Request{IP: netip.MustParseAddr("20.171.1.2"), UA: "GPTBot/1.2", Path: "/robots.txt"}
		if v := p.Decide(gpt); v.Action != ActionAllow {
			t.Errorf("%s: GPTBot asking for /robots.txt got %s (%s)", path, v.Action, v.Rule)
		}
		for _, page := range []string{"/sitemap.xml", "/feed.xml"} {
			r := Request{IP: gpt.IP, UA: gpt.UA, Path: page}
			if v := p.Decide(r); v.Action != ActionAllow {
				t.Errorf("%s: %s got %s (%s)", path, page, v.Action, v.Rule)
			}
		}
	}
}

func TestPacksNameTheirCrawlerGroups(t *testing.T) {
	// 66.249.66.1 is inside Googlebot's published ranges, 20.171.1.2 is not.
	const google, elsewhere = "66.249.66.1", "20.171.1.2"
	duck := verify.Default().Prefixes("duckduckbot")[0].Addr().String()

	for _, tc := range []struct {
		file string
		want []struct {
			ip, ua string
			action Action
		}
	}{
		{"no-training.yaml", []struct {
			ip, ua string
			action Action
		}{
			{google, "Googlebot/2.1", ActionAllow},
			{elsewhere, "Googlebot/2.1", ActionDeny}, // a name without the network
			{duck, "DuckDuckBot/1", ActionAllow},
			{elsewhere, "DuckDuckBot/1", ActionDeny},
			{baiduReal, "Baiduspider/2.0", ActionAllow},
			{elsewhere, "Baiduspider/2.0", ActionDeny},
			{yandexReal, "YandexBot/3.0", ActionAllow},
			{elsewhere, "YandexBot/3.0", ActionDeny},
			{elsewhere, "GPTBot/1.2", ActionDeny},
			{elsewhere, "ClaudeBot/1.2", ActionDeny},
			{elsewhere, "Mozilla/5.0", ActionAllow},
		}},
		{"search-only.yaml", []struct {
			ip, ua string
			action Action
		}{
			{google, "Googlebot/2.1", ActionAllow},
			{elsewhere, "Googlebot/2.1", ActionDeny},
			{duck, "DuckDuckBot/1", ActionAllow},
			{elsewhere, "DuckDuckBot/1", ActionDeny},
			{baiduReal, "Baiduspider/2.0", ActionAllow},
			{elsewhere, "Baiduspider/2.0", ActionDeny},
			{elsewhere, "GPTBot/1.2", ActionDeny},
			{elsewhere, "ChatGPT-User/1", ActionChallenge}, // the citation exception covers single pages only
			{elsewhere, "Mozilla/5.0", ActionChallenge},
		}},
		{"no-agents.yaml", []struct {
			ip, ua string
			action Action
		}{
			{google, "Googlebot/2.1", ActionAllow},
			{duck, "DuckDuckBot/1", ActionAllow},
			{elsewhere, "DuckDuckBot/1", ActionDeny},
			{elsewhere, "ChatGPT-User/1", ActionDeny},
			{elsewhere, "PerplexityBot/1", ActionDeny},
			{elsewhere, "Mozilla/5.0", ActionAllow},
		}},
	} {
		p, err := Load(filepath.Join("../../examples/packs", tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		p.UseRDNS(packRDNS{"baiduspider|" + baiduReal: true, "yandexbot|" + yandexReal: true})
		for _, c := range tc.want {
			r := Request{IP: netip.MustParseAddr(c.ip), UA: c.ua, Path: "/novel/1"}
			if got := p.Decide(r).Action; got != c.action {
				t.Errorf("%s: %s from %s got %s, want %s", tc.file, c.ua, c.ip, got, c.action)
			}
		}
	}
}

func TestPacksFailClosedWhenNoRDNSCacheIsAttached(t *testing.T) {
	p, err := Load("../../examples/packs/no-training.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Without UseRDNS, a Baiduspider UA from an unverified address is not
	// allowed by name alone — it lands on search-engine-fakers.
	v := p.Decide(Request{IP: netip.MustParseAddr(baiduReal), UA: "Baiduspider/2.0", Path: "/novel/1"})
	if v.Action != ActionDeny {
		t.Fatalf("without an rDNS cache Baiduspider got %s (%s), want deny", v.Action, v.Rule)
	}
}
