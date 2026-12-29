package verify

import (
	"net/netip"
	"testing"
)

const fixture = `{
  "generated": "2026-12-29",
  "providers": {
    "googlebot": {
      "source": "https://example.invalid/googlebot.json",
      "fetched": "2026-12-29",
      "prefixes": ["66.249.64.0/19", "66.249.64.0/27", "2001:4860:4801:10::/64"]
    },
    "bingbot": {
      "source": "https://example.invalid/bingbot.json",
      "fetched": "2026-12-29",
      "prefixes": ["157.55.39.0/24"]
    }
  }
}`

func TestParseCompactsAndAnswers(t *testing.T) {
	s, err := Parse([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}

	if got := s.Generated().Format("2006-01-02"); got != "2026-12-29" {
		t.Fatalf("generated is %q", got)
	}
	if got := s.Providers(); len(got) != 2 || got[0] != "bingbot" || got[1] != "googlebot" {
		t.Fatalf("providers are %v", got)
	}
	// The /27 sits inside the /19, so one of them has to go.
	if got := len(s.Prefixes("googlebot")); got != 2 {
		t.Fatalf("googlebot has %d prefixes after compacting, want 2", got)
	}

	for _, tc := range []struct {
		provider string
		addr     string
		want     bool
	}{
		{"googlebot", "66.249.66.1", true},
		{"googlebot", "66.249.95.255", true},
		{"googlebot", "66.249.96.1", false},
		{"googlebot", "20.171.1.2", false},
		{"googlebot", "2001:4860:4801:10::5", true},
		{"bingbot", "157.55.39.7", true},
		{"bingbot", "66.249.66.1", false},
		{"GoogleBot", "66.249.66.1", true}, // provider names are case-insensitive
		{"googlebot", "not-an-address", false},
		{"nobody", "66.249.66.1", false},
	} {
		addr, err := netip.ParseAddr(tc.addr)
		if tc.addr == "not-an-address" {
			addr = netip.Addr{}
		} else if err != nil {
			t.Fatalf("%s: %v", tc.addr, err)
		}
		if got := s.Contains(tc.provider, addr); got != tc.want {
			t.Errorf("Contains(%q, %s) = %v, want %v", tc.provider, tc.addr, got, tc.want)
		}
	}
}

func TestNilSetContainsNothing(t *testing.T) {
	var s *Set
	if s.Contains("googlebot", netip.MustParseAddr("66.249.66.1")) {
		t.Fatal("a nil set must verify nothing")
	}
	if s.Has("googlebot") || s.Providers() != nil || len(s.Prefixes("googlebot")) != 0 {
		t.Fatal("a nil set must look empty")
	}
	if !s.Generated().IsZero() {
		t.Fatal("a nil set has no date")
	}
}

// The compiled-in table is what every deployment gets by default, so a broken
// or empty snapshot has to fail here rather than quietly verify nothing.
func TestBundledTableIsUsable(t *testing.T) {
	s := Default()
	if s.Generated().IsZero() {
		t.Fatal("the bundled table has no snapshot date")
	}
	if len(s.Providers()) == 0 {
		t.Fatal("the bundled table is empty")
	}
	for _, name := range s.Providers() {
		if len(s.Prefixes(name)) == 0 {
			t.Errorf("provider %q has no ranges", name)
		}
	}
	// Every range must be able to answer for at least the first address in it.
	for _, name := range s.Providers() {
		for _, prefix := range s.Prefixes(name) {
			if !s.Contains(name, prefix.Addr()) {
				t.Errorf("provider %q does not contain the first address of its own range %s", name, prefix)
			}
		}
	}
}
