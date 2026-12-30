package server

import (
	"crypto/sha256"
	"encoding/json"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

func TestEndToEndChallengeThroughGate(t *testing.T) {
	kr, err := challenge.ParseKeys([]byte("k=" + strings.Repeat("7", 40)))
	if err != nil {
		t.Fatal(err)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	chal, err := challenge.New(challenge.Config{
		Keys:         kr,
		Bits:         8,
		Theme:        "clean",
		QuizMinDwell: 0,
		ClientIP:     func(r *http.Request) netip.Addr { return ClientIP(r, trusted) },
		IsHTTPS:      func(r *http.Request) bool { return r.Header.Get("X-Forwarded-Proto") == "https" },
	})
	if err != nil {
		t.Fatal(err)
	}

	polYAML := `version: 1
default: challenge
mode: enforce
rules:
  - name: passed-humans
    match:
      verified: ["challenge"]
    action: allow
  - name: good-host-unenforced
    match:
      host: ["^open\\.example\\.com$"]
    action: allow
`
	p, err := policy.ParseWith([]byte(polYAML), verify.Default())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Mode = policy.ModeEnforce
	store := policy.NewStore(p)
	reg := metrics.New()

	// Trusted proxy is 127.0.0.0/8 (default nginx on loopback).
	h := Handler(Config{
		Policy: store, TrustedProxies: trusted, Metrics: reg, Challenge: chal, AnyPath: true,
	})

	// 1. Unknown visitor hits /check → 401 challenge.
	r0 := httptest.NewRequest("GET", "/check", nil)
	r0.RemoteAddr = "127.0.0.1:40000"
	r0.Header.Set("X-Real-IP", "203.0.113.80")
	r0.Header.Set("X-Original-URI", "/article/1")
	rr0 := httptest.NewRecorder()
	h.ServeHTTP(rr0, r0)
	if rr0.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for first visit, got %d", rr0.Code)
	}

	_ = time.Now()
	// 2. Browser fetches /challenge via nginx — must NOT be swallowed by AnyPath catch-all.
	pgReq := httptest.NewRequest("GET", "/challenge?next=/article/1", nil)
	pgReq.RemoteAddr = "127.0.0.1:40001"
	pgReq.Header.Set("X-Real-IP", "203.0.113.80")
	pgRR := httptest.NewRecorder()
	h.ServeHTTP(pgRR, pgReq)
	if pgRR.Code != http.StatusOK || !strings.Contains(pgRR.Body.String(), "<html") {
		t.Fatalf("challenge page not served: %d", pgRR.Code)
	}
	// Grab JSON ticket instead via /challenge?format=json for deterministic parsing.
	tokReq := httptest.NewRequest("GET", "/challenge?format=json", nil)
	tokReq.RemoteAddr = "127.0.0.1:40002"
	tokReq.Header.Set("X-Real-IP", "203.0.113.80")
	tokRR := httptest.NewRecorder()
	h.ServeHTTP(tokRR, tokReq)
	var tj map[string]any
	if err := json.Unmarshal(tokRR.Body.Bytes(), &tj); err != nil {
		t.Fatal(err)
	}
	tok := tj["ticket"].(string)

	// 3. Solve PoW using browser-equivalent SHA-256 (ticket + ":" + nonce).
	var foundNonce string
	for n := 0; n < 10000000; n++ {
		cand := strconv.Itoa(n)
		// PoW verify happens server-side on POST; find via Go sha256 in helper below.
		if powMeetsBits(tok, cand, 8) {
			foundNonce = cand
			break
		}
	}
	if foundNonce == "" {
		t.Fatal("could not solve 8-bit PoW")
	}

	// 4. POST /challenge/verify from browser through nginx.
	jsonBody := `{"ticket":"` + tok + `","nonce":"` + foundNonce + `","next":"/article/1"}`
	vReq := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(jsonBody))
	vReq.Header.Set("Content-Type", "application/json")
	vReq.RemoteAddr = "127.0.0.1:40003"
	vReq.Header.Set("X-Real-IP", "203.0.113.80")
	vReq.Header.Set("X-Forwarded-Proto", "https")
	vRR := httptest.NewRecorder()
	h.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusOK {
		t.Fatalf("verify failed: %d %s", vRR.Code, vRR.Body.String())
	}
	cks := vRR.Result().Cookies()
	if len(cks) != 1 {
		t.Fatalf("expected pass cookie, got %v", cks)
	}
	ck := cks[0]

	// 5. Next /check carries cookie → 200 allow, and Host header from nginx is matched.
	r1 := httptest.NewRequest("GET", "/check", nil)
	r1.RemoteAddr = "127.0.0.1:40004"
	r1.Header.Set("X-Real-IP", "203.0.113.95") // another IP in same /24
	r1.Header.Set("X-Original-URI", "/article/2")
	r1.AddCookie(ck)
	rr1 := httptest.NewRecorder()
	h.ServeHTTP(rr1, r1)
	if rr1.Code != http.StatusOK || rr1.Header().Get("X-Blink-Rule") != "passed-humans" {
		t.Fatalf("cookie pass failed on /check: code=%d rule=%s", rr1.Code, rr1.Header().Get("X-Blink-Rule"))
	}

	// 6. Cookie presented from a completely different /24 must NOT pass.
	r2 := httptest.NewRequest("GET", "/check", nil)
	r2.RemoteAddr = "127.0.0.1:40005"
	r2.Header.Set("X-Real-IP", "198.51.100.10")
	r2.AddCookie(ck)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, r2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("cookie stolen to another /24 passed: %d", rr2.Code)
	}

	// 7. match.host through /check: visitor on open.example.com is allowed by host rule.
	rHost := httptest.NewRequest("GET", "/check", nil)
	rHost.RemoteAddr = "127.0.0.1:40006"
	rHost.Header.Set("X-Real-IP", "198.51.100.20")
	rHost.Host = "open.example.com"
	rrHost := httptest.NewRecorder()
	h.ServeHTTP(rrHost, rHost)
	if rrHost.Code != http.StatusOK || rrHost.Header().Get("X-Blink-Rule") != "good-host-unenforced" {
		t.Fatalf("match.host through /check failed: code=%d rule=%s", rrHost.Code, rrHost.Header().Get("X-Blink-Rule"))
	}

	// 8. Quiz cookie flow with real clock (no dwell).
}

func powMeetsBits(ticket, nonce string, wantBits int) bool {
	sum := sha256.Sum256([]byte(ticket + ":" + nonce))
	zeros := 0
	for _, b := range sum {
		if b == 0 {
			zeros += 8
			continue
		}
		zeros += bits.LeadingZeros8(b)
		break
	}
	return zeros >= wantBits
}
