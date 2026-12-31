package wasm

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestEncodeInputEscapesAndOrdersFields(t *testing.T) {
	req := policy.Request{
		IP:      netip.MustParseAddr("203.0.113.7"),
		Method:  "POST",
		Host:    "Example.com",
		Path:    "/submit\nline2",
		UA:      "Test%UA\r\nBot",
		CSSLoad: true,
		Passed:  []string{"challenge"},
		Headers: map[string][]string{
			"X-Custom":       {"one", "two"},
			"x-custom":       {"three"},
			"User-Agent":     {"first-ua"},
			"X-Empty-Header": {},
		},
		Query: map[string][]string{
			"z": {"last"},
			"a": {"hello world", "100%"},
		},
	}
	got := string(EncodeInput(req, "k=1&v=2"))
	for i := 0; i < 100; i++ {
		if again := string(EncodeInput(req, "k=1&v=2")); got != again {
			t.Fatalf("EncodeInput is not deterministic on iteration %d", i)
		}
	}
	if strings.Contains(got, "\nline2") {
		t.Fatalf("newline in path was not escaped:\n%s", got)
	}
	wantSubstrings := []string{
		"config=k=1&v=2\n",
		"css_load=1\n",
		"host=Example.com\n",
		"ip=203.0.113.7\n",
		"method=POST\n",
		"passed=challenge\n",
		"path=/submit%0Aline2\n",
		"ua=Test%25UA%0D%0ABot\n",
		"header:user-agent=first-ua\n",
		"header:x-custom=one,two,three\n",
		"query:a=hello world,100%25\n",
		"query:z=last\n",
	}
	for _, ws := range wantSubstrings {
		if !strings.Contains(got, ws) {
			t.Errorf("missing %q in:\n%s", ws, got)
		}
	}
	// Header keys must be sorted alphabetically.
	uaIdx := strings.Index(got, "header:user-agent=")
	xcIdx := strings.Index(got, "header:x-custom=")
	if uaIdx < 0 || xcIdx < 0 || uaIdx > xcIdx {
		t.Errorf("header keys not sorted: %d vs %d", uaIdx, xcIdx)
	}
}
