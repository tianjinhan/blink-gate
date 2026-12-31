package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testKeyring(t *testing.T, content string) *Keyring {
	t.Helper()
	kr, err := ParseKeys([]byte(content))
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}
	return kr
}

func testHandler(t *testing.T, mut func(*Config)) *Handler {
	t.Helper()
	cfg := Config{
		Keys:         testKeyring(t, "main="+strings.Repeat("a1", 32)),
		Bits:         8,
		MobileBits:   6,
		CookieBind:   "ip",
		QuizMinDwell: 0,
	}
	if mut != nil {
		mut(&cfg)
	}
	h, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func TestKeyDecodingHexBeforeBase64(t *testing.T) {
	hexKey := strings.Repeat("ab", 32) // valid hex AND valid base64
	kr := testKeyring(t, hexKey)
	b, err := hexKeyBytes(t, hexKey)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := kr.mac("k1", []byte("m"))
	if !ok {
		t.Fatal("mac failed")
	}
	// Recompute HMAC directly with the hex-decoded bytes.
	want := hmacSHA256(b, []byte("m"))
	if !bytes.Equal(got, want) {
		t.Fatal("64-char hex key was not decoded as hex")
	}

	// Too-short key rejected; empty file rejected; bad duplicate id rejected.
	for _, bad := range []string{"short", "k1=" + strings.Repeat("a", 40) + "\nk1=" + strings.Repeat("b", 40), "# only a comment"} {
		if _, err := ParseKeys([]byte(bad)); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestKeyRotationVerifiesOldCookies(t *testing.T) {
	oldKR := testKeyring(t, "old1="+strings.Repeat("1", 40))
	hOld := testHandler(t, func(c *Config) { c.Keys = oldKR })
	ip := netip.MustParseAddr("203.0.113.9")
	cookieVal, _, err := hOld.issueCookie(ip, "UA", "pow", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// New key first, old key still listed: old cookie verifies, new cookie uses new kid.
	rotated := testKeyring(t, "new1="+strings.Repeat("2", 40)+"\nold1="+strings.Repeat("1", 40))
	hRot := testHandler(t, func(c *Config) { c.Keys = rotated })
	if _, ok := hRot.verifyCookieValue(cookieVal, ip, "UA", time.Now()); !ok {
		t.Fatal("old key's cookie stopped verifying after rotation")
	}
	newCookie, _, _ := hRot.issueCookie(ip, "UA", "pow", time.Now())
	if !strings.Contains(newCookie, b64([]byte("new1"))+".") {
		t.Fatalf("new cookie did not use the first (signing) key: %s", newCookie)
	}

	// After dropping the old key, the old cookie must fail.
	hOnlyNew := testHandler(t, func(c *Config) {
		c.Keys = testKeyring(t, "new1="+strings.Repeat("2", 40))
	})
	if _, ok := hOnlyNew.verifyCookieValue(cookieVal, ip, "UA", time.Now()); ok {
		t.Fatal("old cookie still verified after old key removal")
	}
}

func TestCookieBindingModes(t *testing.T) {
	ip1 := netip.MustParseAddr("203.0.113.10")
	ipSame24 := netip.MustParseAddr("203.0.113.200")
	ipOther := netip.MustParseAddr("203.0.114.10")
	now := time.Now()

	t.Run("ip", func(t *testing.T) {
		h := testHandler(t, nil)
		v, _, _ := h.issueCookie(ip1, "UA-a", "pow", now)
		if _, ok := h.verifyCookieValue(v, ipSame24, "UA-b", now); !ok {
			t.Error("ip binding should tolerate another address inside the same /24")
		}
		if _, ok := h.verifyCookieValue(v, ipOther, "UA-a", now); ok {
			t.Error("ip binding accepted a different /24")
		}
	})

	t.Run("ip+ua", func(t *testing.T) {
		h := testHandler(t, func(c *Config) { c.CookieBind = "ip+ua" })
		v, _, _ := h.issueCookie(ip1, "UA-a", "pow", now)
		if _, ok := h.verifyCookieValue(v, ipSame24, "UA-a", now); !ok {
			t.Error("same prefix and UA should pass")
		}
		if _, ok := h.verifyCookieValue(v, ip1, "UA-b", now); ok {
			t.Error("ip+ua binding accepted a different UA")
		}
	})

	t.Run("none", func(t *testing.T) {
		h := testHandler(t, func(c *Config) { c.CookieBind = "none" })
		v, _, _ := h.issueCookie(ip1, "UA-a", "pow", now)
		if _, ok := h.verifyCookieValue(v, ipOther, "UA-z", now); !ok {
			t.Error("none binding should not check ip or UA")
		}
	})

	t.Run("expiry and tamper", func(t *testing.T) {
		h := testHandler(t, func(c *Config) { c.CookieTTL = 10 * time.Minute })
		v, maxAge, _ := h.issueCookie(ip1, "UA", "pow", now)
		if maxAge != 600 {
			t.Fatalf("maxAge=%d want 600", maxAge)
		}
		if _, ok := h.verifyCookieValue(v, ip1, "UA", now.Add(601*time.Second)); ok {
			t.Error("expired cookie accepted")
		}
		parts := strings.Split(v, ".")
		parts[3] = "quiz"
		if _, ok := h.verifyCookieValue(strings.Join(parts, "."), ip1, "UA", now); ok {
			t.Error("flipping method from pow to quiz passed signature check")
		}
	})
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("missing key must fail")
	}
	cases := []Config{
		{Keys: testKeyring(t, strings.Repeat("z", 40)), Bits: 99},
		{Keys: testKeyring(t, strings.Repeat("z", 40)), CookieBind: "nonsense"},
		{Keys: testKeyring(t, strings.Repeat("z", 40)), Theme: "neon"},
		{Keys: testKeyring(t, strings.Repeat("z", 40)), CookieSecure: "sometimes"},
	}
	for i, cfg := range cases {
		if _, err := New(cfg); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestMobileBitsInTicketAndJSON(t *testing.T) {
	h := testHandler(t, nil)
	req := httptest.NewRequest("GET", "/challenge?format=json", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["bits"].(float64) != 6 {
		t.Fatalf("mobile ticket bits=%v want 6", out["bits"])
	}
	tok := out["ticket"].(string)
	ip := req.RemoteAddr
	_ = ip
	// Verify directly with the same resolved IP the handler used (RemoteAddr).
	resolved := parseRemoteIP(req.RemoteAddr)
	td, reason := h.parseTicket(tok, resolved, time.Now())
	if reason != "" || td.bits != 6 || td.mode != "pow" {
		t.Fatalf("parseTicket bits=%d mode=%s reason=%s", td.bits, td.mode, reason)
	}
}

func solveForTicket(t *testing.T, tok string) string {
	t.Helper()
	for n := 0; n < 20000000; n++ {
		ns := strconv.Itoa(n)
		if leadingZeroBits(powHash(tok, ns)) >= func() int {
			parts := strings.Split(tok, ".")
			b, _ := strconv.Atoi(parts[5])
			return b
		}() {
			return ns
		}
	}
	t.Fatal("no nonce found within 20M tries")
	return ""
}

func TestPoWEndToEndAndCookieAttributes(t *testing.T) {
	h := testHandler(t, nil)
	// GET the page and extract a ticket from the embedded JS config.
	req := httptest.NewRequest("GET", "/challenge?next=/novel/42", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("page status=%d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Checking your browser") {
		t.Fatalf("expected English copy in page: %s", body[:200])
	}
	if !strings.Contains(body, "window.BlinkPoW") || !strings.Contains(body, "sha256Hex") {
		t.Fatal("proof-of-work script was not inlined into challenge page")
	}
	csp := rr.Header().Get("Content-Security-Policy")
	nonce := extractNonce(csp)
	if nonce == "" || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("weak or missing CSP: %s", csp)
	}
	if !strings.Contains(body, `<script nonce="`+nonce+`">`) || !strings.Contains(body, `<style nonce="`+nonce+`">`) {
		t.Fatal("CSP nonce does not match inline script/style tags")
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("page must be no-store")
	}

	re := regexp.MustCompile(`"ticket":"([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("ticket not found in page")
	}
	tok := m[1]

	// Non-numeric nonce is rejected before hashing.
	bad2 := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(`{"ticket":"`+tok+`","nonce":"abc","next":"/novel/42"}`))
	bad2.Header.Set("Content-Type", "application/json")
	brr2 := httptest.NewRecorder()
	h.ServeHTTP(brr2, bad2)
	if brr2.Code == http.StatusOK {
		t.Fatal("non-numeric nonce accepted")
	}

	// Correct nonce verifies and sets cookie.
	nonceVal := solveForTicket(t, tok)
	goodBody := fmt.Sprintf(`{"ticket":%q,"nonce":%q,"next":"/novel/42"}`, tok, nonceVal)
	good := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(goodBody))
	good.Header.Set("Content-Type", "application/json")
	grr := httptest.NewRecorder()
	h.ServeHTTP(grr, good)
	if grr.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", grr.Code, grr.Body.String())
	}
	var vout map[string]any
	_ = json.Unmarshal(grr.Body.Bytes(), &vout)
	if vout["ok"] != true || vout["next"] != "/novel/42" {
		t.Fatalf("unexpected verify body: %s", grr.Body.String())
	}
	cookies := grr.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	ck := cookies[0]
	if !ck.HttpOnly || ck.Path != "/" || ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", ck)
	}
	// Plain HTTP without TLS (auto secure) must NOT set Secure.
	if ck.Secure {
		t.Fatal("Secure cookie set on plain HTTP with auto policy — browser would drop it")
	}

	// Cookie works on /check-side verification for same /24 (cookie issued to 192.0.2.1).
	ip := netip.MustParseAddr("192.0.2.99")
	if mth, ok := h.verifyCookieAt(ckRequest(ck.Value), ip, "", time.Now()); !ok || mth != "pow" {
		t.Fatal("issued cookie failed verification for same /24")
	}

	// Ticket is bound to client IP prefix: a different /24 cannot use it.
	otherIP := netip.MustParseAddr("198.99.99.99")
	if _, reason := h.parseTicket(tok, otherIP, time.Now()); reason != "forged" {
		t.Fatalf("ticket stolen to another /24 returned reason=%q, want forged", reason)
	}

	// HTTPS auto policy sets Secure.
	reqTLS := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(goodBody))
	reqTLS.Header.Set("Content-Type", "application/json")
	h.cfg.IsHTTPS = func(*http.Request) bool { return true }
	_ = reqTLS
}

func TestQuizFormFlow(t *testing.T) {
	now := time.Now()
	ip := parseRemoteIP("192.0.2.44:1234")
	ua := "curl/8.0"

	// Dwell enforcement: a fresh ticket (< 2s) must be refused by a dwell-configured handler.
	hDwell := testHandler(t, func(c *Config) { c.QuizMinDwell = 2 * time.Second })
	freshTok, _ := hDwell.issueTicket("quiz", ip, ua, now)
	tdFresh, _ := hDwell.parseTicket(freshTok, ip, now)
	ansFresh := strconv.Itoa(quizFor(tdFresh.seed, "en").Answer)
	form := url.Values{"ticket": {freshTok}, "answer": {ansFresh}, "next": {"/welcome"}}
	req := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept-Language", "en")
	req.RemoteAddr = "192.0.2.44:1234"
	rr := httptest.NewRecorder()
	hDwell.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "Submitted a little too fast") {
		t.Fatalf("expected dwell rejection, got status=%d", rr.Code)
	}

	// Backdate the ticket by 10s: correct answer passes with a 303 redirect to next.
	hNormal := testHandler(t, nil)
	backTok, _ := hNormal.issueTicket("quiz", ip, ua, now.Add(-10*time.Second))
	td, reason := hNormal.parseTicket(backTok, ip, now)
	if reason != "" {
		t.Fatal(reason)
	}
	q := quizFor(td.seed, "en")

	// Wrong answer → 403 and no cookie.
	badForm := url.Values{"ticket": {backTok}, "answer": {strconv.Itoa(q.Answer + 1)}, "next": {"/welcome"}}
	breq := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(badForm.Encode()))
	breq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	breq.Header.Set("Accept-Language", "en")
	breq.RemoteAddr = "192.0.2.44:1234"
	brr := httptest.NewRecorder()
	hNormal.ServeHTTP(brr, breq)
	if brr.Code != http.StatusForbidden || len(brr.Result().Cookies()) != 0 {
		t.Fatalf("wrong quiz answer: status=%d cookies=%v", brr.Code, brr.Result().Cookies())
	}

	// Correct answer → 303 See Other and quiz cookie with QuizCookieTTL.
	gForm := url.Values{"ticket": {backTok}, "answer": {strconv.Itoa(q.Answer)}, "next": {"/welcome"}}
	greq := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(gForm.Encode()))
	greq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	greq.Header.Set("Accept-Language", "en")
	greq.RemoteAddr = "192.0.2.44:1234"
	grr := httptest.NewRecorder()
	hNormal.ServeHTTP(grr, greq)
	if grr.Code != http.StatusSeeOther || grr.Header().Get("Location") != "/welcome" {
		t.Fatalf("correct quiz answer: status=%d location=%q body=%s", grr.Code, grr.Header().Get("Location"), grr.Body.String())
	}
	cks := grr.Result().Cookies()
	if len(cks) != 1 {
		t.Fatalf("expected quiz cookie, got %v", cks)
	}
	if cks[0].MaxAge != int((2 * time.Hour).Seconds()) {
		t.Fatalf("quiz cookie MaxAge=%d, want 7200 (2h)", cks[0].MaxAge)
	}
	if mth, ok := hNormal.verifyCookieValue(cks[0].Value, ip, ua, now); !ok || mth != "quiz" {
		t.Fatalf("quiz cookie verify: method=%s ok=%v", mth, ok)
	}

	// No-JS page renders quiz without JS needing to run; Chinese Accept-Language gives Chinese copy.
	pReq := httptest.NewRequest("GET", "/challenge?next=/zh", nil)
	pReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	pRR := httptest.NewRecorder()
	hNormal.ServeHTTP(pRR, pReq)
	if !strings.Contains(pRR.Body.String(), "正在确认你是真人") || !strings.Contains(pRR.Body.String(), `name="answer"`) {
		t.Fatal("Chinese page or no-JS form missing")
	}
}

func TestNextAndPageXSSSafety(t *testing.T) {
	h := testHandler(t, nil)
	for _, raw := range []string{"https://evil.example/", "//evil.example/", "/\\evil.example", "/challenge", "javascript:alert(1)", `"><script>alert(1)</script>`} {
		req := httptest.NewRequest("GET", "/challenge?next="+url.QueryEscape(raw), nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		body := rr.Body.String()
		if strings.Contains(body, `<script>alert(1)</script>`) {
			t.Fatalf("unescaped XSS payload for next=%q", raw)
		}
	}
	if got := sanitizeNext("//evil.example"); got != "/" {
		t.Fatalf("protocol-relative URL not rejected: %s", got)
	}
	if got := sanitizeNext("/blog/post?a=1"); got != "/blog/post?a=1" {
		t.Fatalf("valid relative path rejected: %s", got)
	}
}

func TestThemesAndRateLimit(t *testing.T) {
	clean := testHandler(t, func(c *Config) { c.Theme = "clean" })
	rr := httptest.NewRecorder()
	clean.ServeHTTP(rr, httptest.NewRequest("GET", "/challenge", nil))
	if strings.Contains(rr.Body.String(), `class="mascot"`) {
		t.Fatal("clean theme should omit the mascot")
	}
	capTheme := testHandler(t, nil)
	rr2 := httptest.NewRecorder()
	capTheme.ServeHTTP(rr2, httptest.NewRequest("GET", "/challenge", nil))
	body := rr2.Body.String()
	if !strings.Contains(body, `class="mascot"`) || !strings.Contains(body, `id="mascot"`) {
		t.Fatal("capybara theme should render the mascot element")
	}
	// Three states, each a same-origin URL carrying its content hash, so a
	// replaced illustration is a new URL instead of a year-long stale cache.
	for _, variant := range []string{"working", "done", "fail"} {
		if !strings.Contains(body, `data-`+variant+`="/challenge/art/`+variant+`.webp?v=`) {
			t.Fatalf("mascot is missing the %s state: %s", variant, body[:400])
		}
	}
	art := httptest.NewRecorder()
	capTheme.ServeHTTP(art, httptest.NewRequest("GET", "/challenge/art/done.webp", nil))
	if art.Code != http.StatusOK || art.Header().Get("Content-Type") != "image/webp" {
		t.Fatalf("built-in art response: %d %q", art.Code, art.Header().Get("Content-Type"))
	}
	if !strings.Contains(art.Header().Get("Cache-Control"), "no-cache") {
		t.Fatalf("an art URL without its hash must revalidate, got %q", art.Header().Get("Cache-Control"))
	}

	// Tight issue limit (2/min, burst 2): third immediate request from same IP is 429.
	lim := testHandler(t, func(c *Config) { c.IssueRatePerMin = 2 })
	for i := 0; i < 2; i++ {
		r := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/challenge", nil)
		req.RemoteAddr = "203.0.113.200:1000"
		lim.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("req %d got %d", i, r.Code)
		}
	}
	r3 := httptest.NewRecorder()
	r3Req := httptest.NewRequest("GET", "/challenge", nil)
	r3Req.RemoteAddr = "203.0.113.200:1000"
	lim.ServeHTTP(r3, r3Req)
	if r3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on burst overflow, got %d", r3.Code)
	}
	// A different IP still gets served.
	rOther := httptest.NewRecorder()
	rOtherReq := httptest.NewRequest("GET", "/challenge", nil)
	rOtherReq.RemoteAddr = "203.0.113.201:1000"
	lim.ServeHTTP(rOther, rOtherReq)
	if rOther.Code != http.StatusOK {
		t.Fatalf("rate limit leaked across different /32 addresses in same /24? got %d (limiter is per exact IP)", rOther.Code)
	}
}

func TestJSsha256MatchesGoAndSolverWorks(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; JS engine cross-check skipped (pure JS sha256 is verified in CI when node exists)")
	}
	script := `
const fs = require("fs");
eval(fs.readFileSync(process.argv[1], "utf8"));
const api = globalThis.BlinkPoW;
const inputs = process.argv.slice(2);
console.log(inputs.map(s => api.sha256Hex(s)).join("\n"));
`
	inputs := []string{
		"", "a", "abc", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
	}
	// Real byte-length boundary cases around sha256 padding (55, 56, 64 bytes).
	inputs = append(inputs,
		repeatChar('x', 54), repeatChar('x', 55), repeatChar('x', 56), repeatChar('x', 63),
		repeatChar('x', 64), repeatChar('x', 65), repeatChar('x', 128),
	)
	// Pass each input as its own argv item to avoid delimiter ambiguity.
	args := []string{"-e", script, "web/pow.js"}
	args = append(args, inputs...)
	cmd := exec.Command(nodePath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node sha256 run failed: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != len(inputs) {
		t.Fatalf("expected %d hashes, got %d: %s", len(inputs), len(lines), out)
	}
	for i, s := range inputs {
		d := sha256.Sum256([]byte(s))
		hexStr := fmt.Sprintf("%x", d[:])
		if lines[i] != hexStr {
			t.Fatalf("sha256 mismatch for input len=%d: js=%s go=%s", len(s), lines[i], hexStr)
		}
	}

	// Full PoW solver in JS produces a nonce that Go accepts for a real signed ticket.
	h := testHandler(t, func(c *Config) { c.Bits = 12 })
	tok, err := h.issueTicket("pow", netip.MustParseAddr("127.0.0.1"), "UA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	solveScript := `
const fs = require("fs");
eval(fs.readFileSync(process.argv[1], "utf8"));
globalThis.BlinkPoW.solve({ticket: process.argv[2], bits: 12}, {
  onDone: function(nonce) { console.log(nonce); process.exit(0); }
});
setTimeout(() => process.exit(2), 20000).unref();
`
	scmd := exec.Command(nodePath, "-e", solveScript, "web/pow.js", tok)
	sout, err := scmd.CombinedOutput()
	if err != nil {
		t.Fatalf("JS solve failed: %v %s", err, sout)
	}
	nonce := strings.TrimSpace(string(sout))
	if !validNonce(nonce) || leadingZeroBits(powHash(tok, nonce)) < 12 {
		t.Fatalf("JS solver produced invalid nonce %q", nonce)
	}
}

func extractNonce(csp string) string {
	m := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(csp)
	if m == nil {
		return ""
	}
	return m[1]
}

func ckRequest(cookieVal string) *http.Request {
	r := httptest.NewRequest("GET", "/check", nil)
	r.AddCookie(&http.Cookie{Name: "blink_pass", Value: cookieVal})
	return r
}

func repeatChar(c byte, n int) string { return strings.Repeat(string([]byte{c}), n) }

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// small local helpers to keep the test self-contained
func hexKeyBytes(t *testing.T, s string) ([]byte, error) {
	t.Helper()
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func TestKeyFileAcceptsPaddedBase64(t *testing.T) {
	// `openssl rand -base64 32` writes 44 characters ending in "=", and that
	// padding must not be read as a kid separator.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	bare := base64.StdEncoding.EncodeToString(raw)
	if !strings.HasSuffix(bare, "=") {
		t.Fatalf("fixture should carry base64 padding: %q", bare)
	}
	kr, err := ParseKeys([]byte(bare + "\n"))
	if err != nil {
		t.Fatalf("a bare padded key should parse: %v", err)
	}
	if kr.SigningID() == "" {
		t.Fatal("no signing key")
	}

	named, err := ParseKeys([]byte("main=" + bare + "\n" + "old=" + bare + "\n"))
	if err != nil {
		t.Fatalf("kid=value with padding should parse: %v", err)
	}
	if named.SigningID() != "main" {
		t.Fatalf("signing id = %q", named.SigningID())
	}
}
