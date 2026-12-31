package challenge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestHintRoundTripAndTamper(t *testing.T) {
	h := testHandler(t, func(c *Config) { c.Bits = 19 })
	ip := netip.MustParseAddr("203.0.113.44")
	now := time.Unix(1_800_000_000, 0)

	tok, err := h.signHintAt(ip, "Mozilla/5.0", "pow", 22, now)
	if err != nil {
		t.Fatal(err)
	}
	m, b, ok := h.ParseHint(tok, netip.MustParseAddr("203.0.113.200"), now.Add(30*time.Second))
	if !ok || m != "pow" || b != 22 {
		t.Fatalf("same /24 parse = (%q, %d, %v)", m, b, ok)
	}
	if _, _, ok := h.ParseHint(tok, netip.MustParseAddr("203.0.114.1"), now); ok {
		t.Fatal("different /24 accepted the hint")
	}
	// Tamper bits 22 -> 4 inside the token.
	parts := strings.Split(tok, ".")
	parts[4] = "4"
	forgedBits := strings.Join(parts, ".")
	if _, _, ok := h.ParseHint(forgedBits, ip, now); ok {
		t.Fatal("forged bits accepted")
	}
	// Tamper method.
	parts = strings.Split(tok, ".")
	parts[3] = "metarefresh"
	if _, _, ok := h.ParseHint(strings.Join(parts, "."), ip, now); ok {
		t.Fatal("forged method accepted")
	}
	// Extend expiry.
	parts = strings.Split(tok, ".")
	parts[2] = "9999999999"
	if _, _, ok := h.ParseHint(strings.Join(parts, "."), ip, now); ok {
		t.Fatal("forged expiry accepted")
	}
	// Expired naturally.
	if _, _, ok := h.ParseHint(tok, ip, now.Add(2*time.Minute)); ok {
		t.Fatal("expired hint accepted")
	}
	// Default bits resolves via bitsFor (mobile override honoured when bits==0).
	tokMob, err := h.signHintAt(ip, "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)", "pow", 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, b, ok := h.ParseHint(tokMob, ip, now); !ok || b != 6 {
		t.Fatalf("mobile default hint bits = %d ok=%v, want 6", b, ok)
	}
	// metarefresh forces bits 0; bad method refused by SignHint.
	tm, _ := h.signHintAt(ip, "ua", "metarefresh", 18, now)
	if m, b, ok := h.ParseHint(tm, ip, now); !ok || m != "metarefresh" || b != 0 {
		t.Fatalf("metarefresh hint = (%q,%d,%v)", m, b, ok)
	}
	if _, err := h.signHintAt(ip, "ua", "captcha", 10, now); err == nil {
		t.Fatal("SignHint accepted unknown method")
	}
}

func TestHintSurvivesKeyRotation(t *testing.T) {
	hOld := testHandler(t, func(c *Config) {
		c.Keys = testKeyring(t, "k1="+strings.Repeat("a1", 32))
	})
	hNew := testHandler(t, func(c *Config) {
		c.Keys = testKeyring(t, "k2="+strings.Repeat("b2", 32)+"\nk1="+strings.Repeat("a1", 32))
	})
	ip := netip.MustParseAddr("198.51.100.7")
	tok, err := hOld.SignHint(ip, "ua", "pow", 15)
	if err != nil {
		t.Fatal(err)
	}
	if _, b, ok := hNew.ParseHint(tok, ip, time.Now()); !ok || b != 15 {
		t.Fatal("rotated keyring failed to verify hint from previous key")
	}
}

var jsonCfgRe = regexp.MustCompile(`<script type="application/json" id="blink-config"[^>]*>(.*?)</script>`)

func pageConfig(t *testing.T, body string) map[string]any {
	t.Helper()
	m := jsonCfgRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no blink-config JSON found in HTML: %.200s", body)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(m[1]), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func ticketBitsOf(t *testing.T, h *Handler, rawTok string, ip netip.Addr) int {
	t.Helper()
	td, reason := h.parseTicket(rawTok, ip, time.Now())
	if reason != "" {
		t.Fatalf("parseTicket failed: %s", reason)
	}
	return td.bits
}

func TestChallengeHintEndToEndAndFallback(t *testing.T) {
	h := testHandler(t, nil) // default Bits=8, MobileBits=6
	ip := netip.MustParseAddr("203.0.113.50")

	// 1. Valid signed hint: page renders bits=12 and a PoW ticket carrying bits=12.
	hint, err := h.SignHint(ip, "Mozilla/5.0", "pow", 12)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/challenge?next=/story%3Fa%3D1&hint="+url.QueryEscape(hint), nil)
	req.RemoteAddr = "203.0.113.50:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	cfg := pageConfig(t, w.Body.String())
	if cfg["bits"].(float64) != 12 || cfg["hint"].(string) != hint {
		t.Fatalf("config bits/hint mismatch: %+v", cfg)
	}
	if got := ticketBitsOf(t, h, cfg["ticket"].(string), ip); got != 12 {
		t.Fatalf("ticket bits = %d, want 12", got)
	}

	// 2. Refresh ticket JSON also honours hint bits.
	r2 := httptest.NewRequest("GET", "/challenge?format=json&hint="+url.QueryEscape(hint), nil)
	r2.RemoteAddr = "203.0.113.50:1234"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	var jmap map[string]any
	_ = json.Unmarshal(w2.Body.Bytes(), &jmap)
	if jmap["bits"].(float64) != 12 || ticketBitsOf(t, h, jmap["ticket"].(string), ip) != 12 {
		t.Fatalf("refresh JSON did not preserve hint bits: %v", jmap)
	}

	// 3. Forged hint (bits edited) + method=metarefresh -> MUST NOT redirect to
	//    metarefresh and MUST fall back to default bits (8).
	forged := strings.Split(hint, ".")
	forged[4] = "4"
	forgedRaw := strings.Join(forged, ".")
	rf := httptest.NewRequest("GET", "/challenge?hint="+url.QueryEscape(forgedRaw)+"&method=metarefresh", nil)
	rf.RemoteAddr = "203.0.113.50:1234"
	wf := httptest.NewRecorder()
	h.ServeHTTP(wf, rf)
	if wf.Code != http.StatusOK {
		t.Fatalf("forged hint caused redirect/status %d (want 200 fallback)", wf.Code)
	}
	fcfg := pageConfig(t, wf.Body.String())
	if fcfg["bits"].(float64) != 8 {
		t.Fatalf("forged hint fallback bits = %v, want default 8", fcfg["bits"])
	}
	if ticketBitsOf(t, h, fcfg["ticket"].(string), ip) != 8 {
		t.Fatal("forged hint PoW ticket did not use default bits")
	}

	// 4. Garbage hint also falls back cleanly.
	rg := httptest.NewRequest("GET", "/challenge?hint=garbage", nil)
	rg.RemoteAddr = "203.0.113.50:1234"
	wg := httptest.NewRecorder()
	h.ServeHTTP(wg, rg)
	if wg.Code != http.StatusOK || pageConfig(t, wg.Body.String())["bits"].(float64) != 8 {
		t.Fatal("garbage hint did not fall back to default")
	}

	// 5. Valid quiz hint -> quiz box open, PoW box hidden, quizOnly set.
	qHint, _ := h.SignHint(ip, "Mozilla/5.0", "quiz", 0)
	rq := httptest.NewRequest("GET", "/challenge?hint="+url.QueryEscape(qHint), nil)
	rq.RemoteAddr = "203.0.113.50:1234"
	wq := httptest.NewRecorder()
	h.ServeHTTP(wq, rq)
	body := wq.Body.String()
	if !strings.Contains(body, `id="pow-box" hidden`) || pageConfig(t, body)["quizOnly"] != true {
		t.Fatal("quiz hint did not render quiz-only page")
	}

	// 6. Empty hint= (nginx empty variable) behaves like no hint: ?method=metarefresh still works.
	re := httptest.NewRequest("GET", "/challenge?hint=&method=metarefresh", nil)
	re.RemoteAddr = "203.0.113.50:1234"
	we := httptest.NewRecorder()
	h.ServeHTTP(we, re)
	if we.Code != http.StatusFound {
		t.Fatalf("empty hint= blocked explicit method=metarefresh: code=%d", we.Code)
	}
}

func TestPreserveReferrerCookieLifecycle(t *testing.T) {
	h := testHandler(t, func(c *Config) { c.PreserveReferrer = true })
	ip := netip.MustParseAddr("203.0.113.90")

	req := httptest.NewRequest("GET", "/challenge?next=/post", nil)
	req.Host = "blog.example.com"
	req.Header.Set("Referer", "https://www.google.com/search?q=secret+words")
	req.RemoteAddr = "203.0.113.90:1111"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	var refCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == "blink_pass_ref" {
			refCookie = c.Value
		}
	}
	if refCookie == "" {
		t.Fatal("expected blink_pass_ref cookie to be set")
	}
	rCheck := httptest.NewRequest("GET", "/post", nil)
	rCheck.AddCookie(&http.Cookie{Name: "blink_pass_ref", Value: refCookie})
	ref, ok := h.OriginalReferrer(rCheck, ip, time.Now())
	if !ok || ref != "https://www.google.com/search" {
		t.Fatalf("OriginalReferrer = %q, ok=%v (query should be stripped)", ref, ok)
	}
	// Different /24 cannot replay the cookie.
	if _, ok := h.OriginalReferrer(rCheck, netip.MustParseAddr("198.51.100.1"), time.Now()); ok {
		t.Fatal("referrer cookie accepted from foreign IP prefix")
	}
	// Tampered cookie rejected.
	parts := strings.Split(refCookie, ".")
	parts[2] = strings.Repeat("A", len(parts[2]))
	bad := strings.Join(parts, ".")
	rBad := httptest.NewRequest("GET", "/post", nil)
	rBad.AddCookie(&http.Cookie{Name: "blink_pass_ref", Value: bad})
	if _, ok := h.OriginalReferrer(rBad, ip, time.Now()); ok {
		t.Fatal("tampered referrer cookie accepted")
	}
	// Same-site Referer is not stored.
	same := httptest.NewRequest("GET", "/challenge", nil)
	same.Host = "blog.example.com"
	same.Header.Set("Referer", "https://blog.example.com/other")
	ws := httptest.NewRecorder()
	h.maybeStoreReferrer(ws, same, time.Now())
	for _, c := range ws.Result().Cookies() {
		if c.Name == "blink_pass_ref" {
			t.Fatal("stored same-site referrer")
		}
	}
	// Disabled config stores nothing.
	hOff := testHandler(t, nil)
	wOff := httptest.NewRecorder()
	rOff := httptest.NewRequest("GET", "/challenge", nil)
	rOff.Header.Set("Referer", "https://example.org/x")
	hOff.maybeStoreReferrer(wOff, rOff, time.Now())
	if len(wOff.Result().Cookies()) != 0 {
		t.Fatal("PreserveReferrer=false set a cookie")
	}
	// Brand string override for cookie_blocked is wired.
	hBrand := testHandler(t, func(c *Config) { c.Lang = "en" })
	wb := httptest.NewRecorder()
	rb := httptest.NewRequest("GET", "/challenge", nil)
	hBrand.ServeHTTP(wb, rb)
	cfg := pageConfig(t, wb.Body.String())
	smap := cfg["s"].(map[string]any)
	if !strings.Contains(smap["cookieBlocked"].(string), "Cookies are turned off") {
		t.Fatalf("cookieBlocked string missing: %+v", smap)
	}
}
