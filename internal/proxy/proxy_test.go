package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/server"
)

func mustPolicy(t *testing.T, y string) *policy.Store {
	t.Helper()
	p, err := policy.Parse([]byte(y))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return policy.NewStore(p)
}

func mustChallenge(t *testing.T, extra ...*int) *challenge.Handler {
	t.Helper()
	kr, _ := challenge.ParseKeys([]byte(strings.Repeat("d4", 32)))
	bits := 8
	if len(extra) > 0 {
		bits = *extra[0]
	}
	h, err := challenge.New(challenge.Config{
		Keys: kr, Bits: bits, MobileBits: 0, CookieTTL: time.Hour, QuizCookieTTL: time.Hour,
		ClientIP: func(r *http.Request) netip.Addr {
			return netip.MustParseAddr(strings.Split(r.RemoteAddr, ":")[0])
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const testPolicyYAML = `
version: 1
default: allow
mode: enforce
rules:
  - {name: robots, match: {path: ["^/robots\\.txt$"]}, action: allow}
  - {name: deny-bot, match: {ua: ["GPTBot"]}, action: deny}
  - {name: pass, match: {verified: ["challenge"]}, action: allow}
  - {name: curl-tier, match: {ua: ["^curl-hard"]}, action: challenge, challenge: {method: pow, bits: 10}}
  - {name: curl-quiz, match: {ua: ["^curl-quiz"]}, action: challenge, challenge: {method: quiz}}
  - {name: curl-plain, match: {ua: ["^curl"]}, action: challenge}
`

func newProxyPair(t *testing.T, upstream http.Handler, polYAML string, denyStatus int, preserve bool) (*httptest.Server, http.Handler) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	kr, _ := challenge.ParseKeys([]byte(strings.Repeat("d4", 32)))
	ch, err := challenge.New(challenge.Config{
		Keys: kr, Bits: 8, MobileBits: 0, CookieTTL: time.Hour, QuizCookieTTL: time.Hour,
		PreserveReferrer: preserve,
		ClientIP:         func(r *http.Request) netip.Addr { return netip.MustParseAddr(strings.Split(r.RemoteAddr, ":")[0]) },
	})
	if err != nil {
		t.Fatal(err)
	}
	gate := server.Config{
		Policy: mustPolicy(t, polYAML), Challenge: ch,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	ph, err := New(Config{
		Gate: gate, Upstream: up.URL, DenyStatus: denyStatus, PreserveReferrer: preserve,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ph)
	srv.Client().Jar, _ = cookiejar.New(nil)
	srv.Client().CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse // tests decide whether to follow redirects
	}
	t.Cleanup(srv.Close)
	return srv, ph
}

func solvePoW(t *testing.T, ticket string, bits int) string {
	t.Helper()
	need := bits
	for i := 0; ; i++ {
		sum := sha256.Sum256([]byte(ticket + ":" + strconv.Itoa(i)))
		zeros := 0
		for _, b := range sum {
			if b == 0 {
				zeros += 8
			} else {
				for j := 7; j >= 0; j-- {
					if b&(1<<uint(j)) == 0 {
						zeros++
					} else {
						break
					}
				}
				break
			}
		}
		if zeros >= need {
			return strconv.Itoa(i)
		}
	}
}

var cfgScriptRe = regexp.MustCompile(`<script type="application/json" id="blink-config"[^>]*>(.*?)</script>`)

func extractConfig(t *testing.T, html string) map[string]any {
	t.Helper()
	m := cfgScriptRe.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("challenge config missing: %.160s", html)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(m[1]), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpstreamValidation(t *testing.T) {
	good := []string{"http://127.0.0.1:8080", "https://app.internal:8443/", "http://app:80"}
	for _, g := range good {
		if _, err := ParseUpstream(g); err != nil {
			t.Errorf("%q should be valid: %v", g, err)
		}
	}
	bad := []string{
		"", "ftp://example.com", "http://", "http://user:pass@example.com",
		"http://example.com/prefix", "http://example.com/?x=1", "http://example.com/#frag",
		"http://example.com/\nX-Injected: 1",
	}
	for _, b := range bad {
		if _, err := ParseUpstream(b); err == nil {
			t.Errorf("%q should have been rejected", b)
		}
	}
}

func TestProxyAllowDenyAndCookiePassThrough(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set-cookie" {
			http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "xyz", Path: "/"})
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "UPSTREAM ok path=%s query=%s host=%s cookie=%s xrealip=%s xproto=%s method=%s",
			r.URL.Path, r.URL.RawQuery, r.Host, r.Header.Get("Cookie"), r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-Proto"), r.Method)
	})
	srv, _ := newProxyPair(t, upstream, testPolicyYAML, 0, false)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Normal browser passes straight to upstream; cookies and query pass both ways.
	req, _ := http.NewRequest("GET", srv.URL+"/hello%20world?a=1&b=2", nil)
	req.Host = "mysite.example"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Cookie", "app_session=abc")
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "UPSTREAM ok") || !strings.Contains(string(b), "cookie=app_session=abc") {
		t.Fatalf("allowed proxy response: %d %s", resp.StatusCode, b)
	}
	if !strings.Contains(string(b), "query=a=1&b=2") || !strings.Contains(string(b), "host=mysite.example") {
		t.Fatalf("query/host not forwarded properly: %s", b)
	}

	// Upstream Set-Cookie survives.
	reqC, _ := http.NewRequest("GET", srv.URL+"/set-cookie", nil)
	reqC.Header.Set("User-Agent", "Mozilla/5.0")
	respC, _ := noRedirect.Do(reqC)
	respC.Body.Close()
	found := false
	for _, ck := range respC.Cookies() {
		if ck.Name == "app_session" && ck.Value == "xyz" {
			found = true
		}
	}
	if !found {
		t.Fatal("upstream Set-Cookie was not forwarded to visitor")
	}

	// Deny default 403 and never reaches upstream.
	reqD, _ := http.NewRequest("GET", srv.URL+"/", nil)
	reqD.Header.Set("User-Agent", "GPTBot/1.2")
	respD, _ := noRedirect.Do(reqD)
	bodyD, _ := io.ReadAll(respD.Body)
	respD.Body.Close()
	if respD.StatusCode != 403 || strings.Contains(string(bodyD), "UPSTREAM") {
		t.Fatalf("deny: status=%d body=%s", respD.StatusCode, bodyD)
	}

	// /check still returns 401/403 auth_request codes (never proxy deny_status).
	reqChk, _ := http.NewRequest("GET", srv.URL+"/check", nil)
	reqChk.Header.Set("User-Agent", "curl/8.0")
	respChk, _ := noRedirect.Do(reqChk)
	respChk.Body.Close()
	if respChk.StatusCode != 401 {
		t.Fatalf("/check for curl got %d, want 401", respChk.StatusCode)
	}
}

func TestProxyDenyStatus200AndHeaderSpoofGuard(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("UPSTREAM SECRET PAGE"))
	})
	srv, _ := newProxyPair(t, upstream, testPolicyYAML, 200, false)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Deny with deny_status=200 -> 200 body, not upstream content.
	reqD, _ := http.NewRequest("GET", srv.URL+"/", nil)
	reqD.Header.Set("User-Agent", "GPTBot")
	respD, _ := client.Do(reqD)
	bD, _ := io.ReadAll(respD.Body)
	respD.Body.Close()
	if respD.StatusCode != 200 || strings.Contains(string(bD), "UPSTREAM SECRET") {
		t.Fatalf("deny_status=200: code=%d body=%s", respD.StatusCode, bD)
	}

	// Forged X-Original-* headers must not fool policy (curl-hard challenged even if claiming /robots.txt).
	reqS, _ := http.NewRequest("GET", srv.URL+"/private/page", nil)
	reqS.Header.Set("User-Agent", "curl-hard/8")
	reqS.Header.Set("X-Original-URI", "/robots.txt")
	reqS.Header.Set("X-Original-UA", "Mozilla/5.0")
	respS, _ := client.Do(reqS)
	bS, _ := io.ReadAll(respS.Body)
	respS.Body.Close()
	if strings.Contains(string(bS), "UPSTREAM SECRET") {
		t.Fatal("spoofed X-Original-URI/UA bypassed the challenge rule")
	}
	if !strings.Contains(string(bS), "Checking your browser") {
		t.Fatalf("expected challenge page HTML, got: %.120s", bS)
	}
}

func TestProxyChallengeSolvesAndThenReachesUpstream(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("UPSTREAM REAL CONTENT"))
	})
	srv, ph := newProxyPair(t, upstream, testPolicyYAML, 0, false)

	// curl-hard matches the rule with bits=10 -> served inline on original URL.
	c := &http.Client{Jar: srv.Client().Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/deep/article?id=42", nil)
	req.Header.Set("User-Agent", "curl-hard/8")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Checking your browser") {
		t.Fatalf("expected inline challenge page, got %d %.80s", resp.StatusCode, body)
	}
	cfg := extractConfig(t, string(body))
	if int(cfg["bits"].(float64)) != 10 {
		t.Fatalf("proxy challenge bits = %v, want hint bits 10", cfg["bits"])
	}
	if !strings.Contains(cfg["next"].(string), "/deep/article") || !strings.Contains(cfg["next"].(string), "id=42") {
		t.Fatalf("next lost original URI: %v", cfg["next"])
	}
	hintStr, _ := cfg["hint"].(string)
	if hintStr == "" {
		t.Fatal("expected hint forwarded into challenge page config")
	}
	// Verify method on URL is honoured via hint (hint mode=pow here), and tampered hint in URL falls back to default.
	tampered := strings.Split(hintStr, ".")
	tampered[4] = "4"
	rT, _ := http.NewRequest("GET", srv.URL+"/challenge?hint="+url.QueryEscape(strings.Join(tampered, "."))+"&method=metarefresh", nil)
	rT.Header.Set("User-Agent", "curl-hard/8")
	respT, _ := c.Do(rT)
	bT, _ := io.ReadAll(respT.Body)
	respT.Body.Close()
	if respT.StatusCode != 200 || int(extractConfig(t, string(bT))["bits"].(float64)) != 8 {
		t.Fatalf("tampered hint on proxy did not fall back to global default: code=%d", respT.StatusCode)
	}
	_ = ph

	// Solve PoW from the page's ticket and verify -> get blink_pass -> revisit original URL.
	nonce := solvePoW(t, cfg["ticket"].(string), int(cfg["bits"].(float64)))
	vBody := strings.NewReader(fmt.Sprintf(`{"ticket":%q,"nonce":%q,"next":%q}`, cfg["ticket"].(string), nonce, cfg["next"].(string)))
	reqV, _ := http.NewRequest("POST", srv.URL+"/challenge/verify", vBody)
	reqV.Header.Set("Content-Type", "application/json")
	reqV.Header.Set("User-Agent", "curl-hard/8")
	respV, err := c.Do(reqV)
	if err != nil {
		t.Fatal(err)
	}
	vb, _ := io.ReadAll(respV.Body)
	respV.Body.Close()
	if respV.StatusCode != 200 || !strings.Contains(string(vb), `"ok":true`) {
		t.Fatalf("verify failed: %d %s", respV.StatusCode, vb)
	}

	reqAfter, _ := http.NewRequest("GET", srv.URL+"/deep/article?id=42", nil)
	reqAfter.Header.Set("User-Agent", "curl-hard/8")
	respAfter, _ := c.Do(reqAfter)
	bAfter, _ := io.ReadAll(respAfter.Body)
	respAfter.Body.Close()
	if !strings.Contains(string(bAfter), "UPSTREAM REAL CONTENT") {
		t.Fatalf("after pass cookie, still not reaching upstream: %s", bAfter)
	}
}

func TestProxyQuizTierAndWebSocketUpgrade(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.ToLower(r.Header.Get("Upgrade")) == "websocket" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", 500)
				return
			}
			conn, buf, _ := hj.Hijack()
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n")
			_ = buf.Flush()
			// Echo one raw payload line back to prove full-duplex bytes pass.
			line := make([]byte, 5)
			_, _ = io.ReadFull(conn, line)
			_, _ = conn.Write(bytes.ToUpper(line))
			return
		}
		_, _ = w.Write([]byte("UPSTREAM"))
	})
	srv, _ := newProxyPair(t, upstream, testPolicyYAML, 0, false)
	client := &http.Client{Jar: srv.Client().Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// quiz method rule -> quiz-only page.
	rq, _ := http.NewRequest("GET", srv.URL+"/a", nil)
	rq.Header.Set("User-Agent", "curl-quiz/1")
	rqResp, _ := client.Do(rq)
	rb, _ := io.ReadAll(rqResp.Body)
	rqResp.Body.Close()
	qcfg := extractConfig(t, string(rb))
	if qcfg["quizOnly"] != true {
		t.Fatalf("quiz rule did not set quizOnly on proxy: %v", qcfg)
	}

	// WebSocket upgrade on an allowed UA goes straight to upstream through ReverseProxy.
	u, _ := url.Parse(srv.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	rawReq := "GET /ws HTTP/1.1\r\nHost: example.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nUser-Agent: Mozilla/5.0\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	_, _ = io.WriteString(conn, rawReq)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket handshake through proxy failed: resp=%v err=%v", resp, err)
	}
	_, _ = io.WriteString(conn, "hello")
	out := make([]byte, 5)
	if _, err := io.ReadFull(conn, out); err != nil || string(out) != "HELLO" {
		t.Fatalf("websocket tunnel bytes = %q err=%v", out, err)
	}
}

func TestProxyShadowAndPreserveReferrerAnd502(t *testing.T) {
	var sawReferer string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawReferer = r.Header.Get("Referer")
		w.Header().Add("Set-Cookie", "upstream_app=keepme; Path=/")
		_, _ = w.Write([]byte("UPSTREAM BODY"))
	})

	shadowYAML := strings.Replace(testPolicyYAML, "mode: enforce", "mode: shadow", 1)
	srvS, _ := newProxyPair(t, upstream, shadowYAML, 0, false)
	req, _ := http.NewRequest("GET", srvS.URL+"/x", nil)
	req.Header.Set("User-Agent", "GPTBot")
	resp, _ := srvS.Client().Do(req)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "UPSTREAM BODY") {
		t.Fatalf("shadow policy should proxy through: %d %s", resp.StatusCode, b)
	}

	// PreserveReferrer end-to-end: challenge captures external Referer, after pass
	// upstream sees the external origin (query stripped) and _ref cookie cleared.
	upstream2 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawReferer = r.Header.Get("Referer")
		http.SetCookie(w, &http.Cookie{Name: "upstream_app", Value: "1", Path: "/"})
		_, _ = w.Write([]byte("UPSTREAM AFTER"))
	})
	srv, _ := newProxyPair(t, upstream2, testPolicyYAML, 0, true)
	c := &http.Client{Jar: srv.Client().Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, _ := http.NewRequest("GET", srv.URL+"/story", nil)
	r1.Header.Set("User-Agent", "curl-hard/8")
	r1.Header.Set("Referer", "https://news.ycombinator.com/item?id=12345")
	res1, _ := c.Do(r1)
	b1, _ := io.ReadAll(res1.Body)
	res1.Body.Close()
	cfg := extractConfig(t, string(b1))

	nonce := solvePoW(t, cfg["ticket"].(string), int(cfg["bits"].(float64)))
	vReq, _ := http.NewRequest("POST", srv.URL+"/challenge/verify", strings.NewReader(fmt.Sprintf(`{"ticket":%q,"nonce":%q,"next":%q}`, cfg["ticket"].(string), nonce, cfg["next"].(string))))
	vReq.Header.Set("Content-Type", "application/json")
	vReq.Header.Set("User-Agent", "curl-hard/8")
	vRes, _ := c.Do(vReq)
	vRes.Body.Close()
	if vRes.StatusCode != 200 {
		t.Fatalf("verify status %d", vRes.StatusCode)
	}

	// Browser's favicon request races in first after pass: must NOT eat the referrer cookie.
	rf, _ := http.NewRequest("GET", srv.URL+"/favicon.ico", nil)
	rf.Header.Set("User-Agent", "curl-hard/8")
	rf.Header.Set("Sec-Fetch-Dest", "image")
	resF, _ := c.Do(rf)
	io.Copy(io.Discard, resF.Body)
	resF.Body.Close()

	// Browser lands back on /story with an empty Referer (challenge used no-referrer policy).
	r2, _ := http.NewRequest("GET", srv.URL+"/story", nil)
	r2.Header.Set("User-Agent", "curl-hard/8")
	r2.Header.Set("Sec-Fetch-Dest", "document")
	r2.Header.Del("Referer")
	res2, _ := c.Do(r2)
	b2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if !strings.Contains(string(b2), "UPSTREAM AFTER") || sawReferer != "https://news.ycombinator.com/item" {
		t.Fatalf("upstream saw referer=%q body=%s", sawReferer, b2)
	}
	// Referrer cookie must be cleared in the response (alongside upstream cookie).
	sawClearRef := false
	sawUpstreamCookie := false
	for _, ck := range res2.Cookies() {
		if ck.Name == "blink_pass_ref" && ck.MaxAge < 0 {
			sawClearRef = true
		}
		if ck.Name == "upstream_app" {
			sawUpstreamCookie = true
		}
	}
	if !sawClearRef || !sawUpstreamCookie {
		t.Fatalf("expected both cleared ref cookie and upstream Set-Cookie, got clearRef=%v up=%v all=%+v", sawClearRef, sawUpstreamCookie, res2.Cookies())
	}

	// Closed upstream -> 502 Bad Gateway.
	upClosed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	upClosed.Close()
	ch := mustChallenge(t)
	gate := server.Config{Policy: mustPolicy(t, testPolicyYAML), Challenge: ch}
	ph, err := New(Config{Gate: gate, Upstream: upClosed.URL})
	if err != nil {
		t.Fatal(err)
	}
	w502 := httptest.NewRecorder()
	r502 := httptest.NewRequest("GET", "http://example/", nil)
	r502.Header.Set("User-Agent", "Mozilla/5.0")
	ph.ServeHTTP(w502, r502)
	if w502.Code != http.StatusBadGateway {
		t.Fatalf("closed upstream status = %d, want 502", w502.Code)
	}
}
