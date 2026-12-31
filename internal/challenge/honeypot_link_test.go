package challenge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChallengeHoneypotLinkOptInOnly(t *testing.T) {
	kr, err := ParseKeys([]byte(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		hpPath   string
		wantLink bool
	}{
		{"default-off", "", false},
		{"opt-in", "/trap/", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := New(Config{Keys: kr, Bits: 10, HoneypotPath: tc.hpPath})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/challenge?next=/", nil)
			h.ServeHTTP(rec, req)
			body := rec.Body.String()
			hasLink := strings.Contains(body, `href="`+tc.hpPath+`"`) && strings.Contains(body, `class="blink-hp"`)
			if tc.wantLink && !hasLink {
				t.Fatal("expected honeypot link when HoneypotPath configured")
			}
			if !tc.wantLink && (strings.Contains(body, "blink-hp") || strings.Contains(body, "Site archive")) {
				t.Fatal("honeypot markup present with default HoneypotPath=\"\"")
			}
		})
	}
}
