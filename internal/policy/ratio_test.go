package policy

import (
	"net/netip"
	"strings"
	"testing"
)

const yamlRatio = `version: 1
mode: enforce
enforce_ratio: %s
rules:
  - name: ai
    match: { ua: ["GPTBot"] }
    action: deny
`

func TestEnforceRatioParsing(t *testing.T) {
	cases := []struct {
		yaml    string
		want    float64
		wantErr bool
		warn    string
	}{
		{yamlRatio0("0"), 0, false, ""},
		{yamlRatio0("0.05"), 0.05, false, ""},
		{yamlRatio0("1"), 1, false, ""},
		{yamlRatio0("1.5"), 0, true, ""},
		{yamlRatio0("-0.1"), 0, true, ""},
		{"version: 1\nmode: enforce\nrules:\n  - name: ai\n    match: { ua: [\"GPTBot\"] }\n    action: deny\n", 1, false, ""},
		{"version: 1\nmode: shadow\nenforce_ratio: 0.5\nrules:\n  - name: ai\n    match: { ua: [\"GPTBot\"] }\n    action: deny\n", 0.5, false, "no effect in shadow"},
	}
	for _, c := range cases {
		p, err := Parse([]byte(c.yaml))
		if c.wantErr {
			if err == nil {
				t.Fatalf("want an error for %q, got none", c.yaml)
			}
			continue
		}
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.yaml, err)
		}
		if p.EnforceRatio != c.want {
			t.Fatalf("EnforceRatio is %v, want %v", p.EnforceRatio, c.want)
		}
		if c.warn != "" {
			found := false
			for _, w := range p.Warnings() {
				if strings.Contains(w, c.warn) {
					found = true
				}
			}
			if !found {
				t.Fatalf("want a warning containing %q, got %v", c.warn, p.Warnings())
			}
		}
	}
}

func yamlRatio0(v string) string {
	return strings.Replace(yamlRatio, "%s", v, 1)
}

// The sample has to be stable per visitor and close to the requested share,
// otherwise "5%" either flaps one reader between pages or means 12%.
func TestSamplesIsStableAndProportional(t *testing.T) {
	p, err := Parse([]byte(yamlRatio0("0.25")))
	if err != nil {
		t.Fatal(err)
	}

	const n = 20000
	in := 0
	for i := 0; i < n; i++ {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		first := p.Samples(addr)
		if second := p.Samples(addr); first != second {
			t.Fatalf("Samples(%s) changed between calls", addr)
		}
		if first {
			in++
		}
	}
	share := float64(in) / n
	if share < 0.22 || share > 0.28 {
		t.Fatalf("25%% sample came out at %.3f", share)
	}

	if p.Samples(netip.Addr{}) {
		t.Fatalf("an unknown address must never fall into the sample")
	}
}

func TestSamplesAtTheEnds(t *testing.T) {
	zero, err := Parse([]byte(yamlRatio0("0")))
	if err != nil {
		t.Fatal(err)
	}
	one, err := Parse([]byte(yamlRatio0("1")))
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("198.51.100.9")
	if zero.Samples(addr) {
		t.Fatalf("ratio 0 must enforce nobody")
	}
	if !one.Samples(addr) {
		t.Fatalf("ratio 1 must enforce everybody")
	}
}
