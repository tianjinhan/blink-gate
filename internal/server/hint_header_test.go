package server

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestCheckChallengeHintHeader(t *testing.T) {
	kr, _ := challenge.ParseKeys([]byte(strings.Repeat("c3", 32)))
	chal, err := challenge.New(challenge.Config{Keys: kr, Bits: 9, MobileBits: 7, TicketTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse([]byte(`
version: 1
default: allow
mode: enforce
rules:
  - {name: curl-easy, match: {ua: ["^curl-easy"]}, action: challenge, challenge: {method: pow, bits: 14}}
  - {name: curl-default, match: {ua: ["^curl-default"]}, action: challenge}
  - {name: bots, match: {ua: ["BadBot"]}, action: deny}
`))
	if err != nil {
		t.Fatal(err)
	}
	c := Config{
		Policy: policy.NewStore(p), Challenge: chal,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	h := Handler(c)
	ip := netip.MustParseAddr("203.0.113.77")

	// Rule with challenge spec: 401 + signed hint header parsing to bits 14.
	r := httptest.NewRequest("GET", "/check", nil)
	r.RemoteAddr = "127.0.0.1:4444"
	r.Header.Set("X-Real-IP", ip.String())
	r.Header.Set("X-Original-UA", "curl-easy/1.0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	raw := w.Header().Get("X-Blink-Challenge-Hint")
	if raw == "" {
		t.Fatal("missing X-Blink-Challenge-Hint header")
	}
	m, b, ok := chal.ParseHint(raw, ip, time.Now())
	if !ok || m != "pow" || b != 14 {
		t.Fatalf("parsed hint = (%q, %d, %v)", m, b, ok)
	}
	// Hint bound to X-Real-IP visitor, not loopback peer.
	if _, _, ok := chal.ParseHint(raw, netip.MustParseAddr("127.0.0.1"), time.Now()); ok {
		t.Fatal("hint was bound to peer instead of visitor IP")
	}

	// Rule without challenge spec: 401 and NO hint header (default behaviour unchanged).
	r2 := httptest.NewRequest("GET", "/check", nil)
	r2.RemoteAddr = "127.0.0.1:4444"
	r2.Header.Set("X-Real-IP", ip.String())
	r2.Header.Set("X-Original-UA", "curl-default/1.0")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != 401 || w2.Header().Get("X-Blink-Challenge-Hint") != "" {
		t.Fatalf("plain challenge: code=%d hint=%q", w2.Code, w2.Header().Get("X-Blink-Challenge-Hint"))
	}

	// Deny: 403 and no hint header.
	r3 := httptest.NewRequest("GET", "/check", nil)
	r3.RemoteAddr = "127.0.0.1:4444"
	r3.Header.Set("X-Real-IP", ip.String())
	r3.Header.Set("X-Original-UA", "BadBot/1.0")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != 403 || w3.Header().Get("X-Blink-Challenge-Hint") != "" {
		t.Fatalf("deny: code=%d", w3.Code)
	}

	// Shadow mode: 200 and no hint header.
	pShadow, _ := policy.Parse([]byte(`
version: 1
default: allow
mode: shadow
rules:
  - {name: curl-easy, match: {ua: ["^curl-easy"]}, action: challenge, challenge: {method: pow, bits: 14}}
`))
	cs := Config{Policy: policy.NewStore(pShadow), Challenge: chal}
	rs := httptest.NewRequest("GET", "/check", nil)
	rs.RemoteAddr = "127.0.0.1:4444"
	ws := httptest.NewRecorder()
	Handler(cs).ServeHTTP(ws, rs)
	if ws.Code != 200 || ws.Header().Get("X-Blink-Challenge-Hint") != "" {
		t.Fatalf("shadow mode: code=%d", ws.Code)
	}
}
