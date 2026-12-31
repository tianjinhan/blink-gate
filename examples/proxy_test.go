package examples_test

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"gopkg.in/yaml.v3"
)

func TestProxyExamplePolicyAndCompose(t *testing.T) {
	p := mustLoad(t, "proxy/policy.yaml")
	ip := netip.MustParseAddr("203.0.113.99")

	cases := []struct {
		ua           string
		wantA        policy.Action
		method, bits string
	}{
		{"Mozilla/5.0", policy.ActionAllow, "", ""},
		{"GPTBot/1.2", policy.ActionDeny, "", ""},
		{"curl-hard/8", policy.ActionChallenge, "pow", "12"},
		{"Mozilla/5.0 QuizBot/1", policy.ActionChallenge, "quiz", ""},
		{"Scrapy/2.11 (+https://scrapy.org)", policy.ActionChallenge, "pow", "12"}, // score 20 -> tier 1
		{"BulkCrawler/1.0", policy.ActionChallenge, "quiz", ""},                    // score 45 -> tier 2 quiz
	}
	for _, tc := range cases {
		v := p.Decide(policy.Request{IP: ip, UA: tc.ua, Path: "/"})
		if v.Action != tc.wantA {
			t.Errorf("ua %q: action %v, want %v (rule %s)", tc.ua, v.Action, tc.wantA, v.Rule)
			continue
		}
		if v.Challenge != nil {
			bits := ""
			if v.Challenge.Bits > 0 {
				bits = strconv.Itoa(v.Challenge.Bits)
			}
			if v.Challenge.Method != tc.method || bits != tc.bits {
				t.Errorf("ua %q: challenge spec (%s, %s), want (%s, %s)", tc.ua, v.Challenge.Method, bits, tc.method, tc.bits)
			}
		} else if tc.method != "" {
			t.Errorf("ua %q: missing challenge spec, want %s/%s", tc.ua, tc.method, tc.bits)
		}
	}

	raw, err := os.ReadFile("proxy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var comp struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &comp); err != nil {
		t.Fatal(err)
	}
	blink := comp.Services["blink"]
	cmd := strings.Join(toStrings(blink["command"]), " ")
	if !strings.Contains(cmd, "-proxy-upstream=http://app:80") || strings.Contains(cmd, "challenge-key=") {
		t.Fatalf("proxy compose blink command missing -proxy-upstream or leaking key: %q", cmd)
	}
	if blink["read_only"] != true {
		t.Fatal("proxy compose blink service should run read_only")
	}
	if comp.Services["nginx"] != nil {
		t.Fatal("proxy example must not require an nginx service")
	}
}
