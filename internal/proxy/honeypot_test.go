package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/honeypot"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/server"
)

func TestHoneypotEndToEndProxy(t *testing.T) {
	const upstreamHTML = `<!doctype html><html><body><h1>Real article</h1><p>Genuine 200 content.</p></body></html>`
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/robots.txt" {
			_, _ = io.WriteString(w, "User-agent: *\nDisallow: /private\n")
			return
		}
		_, _ = io.WriteString(w, upstreamHTML)
	}))
	defer upstream.Close()

	pstore := mustPolicy(t, `
version: 1
default: allow
mode: enforce
thresholds:
  challenge: 25
  deny: 100
rules:
  - name: pass-first
    match: {verified: ["challenge"]}
    action: allow
  - name: hp-weight
    match: {honeypot: true}
    weight: 25
`)

	kr, _ := challenge.ParseKeys([]byte(strings.Repeat("d4", 32)))
	tr, err := honeypot.New(honeypot.Config{Prefix: "/trap/", TTL: 30 * time.Minute, Robots: true})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := challenge.New(challenge.Config{
		Keys: kr, Bits: 8, MobileBits: 0, CookieTTL: time.Hour, QuizCookieTTL: time.Hour,
		HoneypotPath: tr.Prefix(),
		ClientIP:     func(r *http.Request) netip.Addr { return netip.MustParseAddr(r.Header.Get("X-Real-IP")) },
	})
	if err != nil {
		t.Fatal(err)
	}
	mreg := metrics.New()
	gateCfg := server.Config{
		Policy: pstore, Challenge: ch, Metrics: mreg,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Honeypot:       tr,
	}
	ph, err := New(Config{Gate: gateCfg, Upstream: upstream.URL, DenyStatus: 403})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ph)
	defer srv.Close()

	newReq := func(method, path, realIP, ua string) *http.Request {
		r, err := http.NewRequest(method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Real-IP", realIP)
		r.Header.Set("User-Agent", ua)
		return r
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	doGet := func(cl *http.Client, path, ip, ua string) (int, http.Header, string) {
		resp, err := cl.Do(newReq("GET", path, ip, ua))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	// Acceptance 1: normal upstream 200 page is byte-identical and never has honeypot markup.
	code, _, body := doGet(noFollow, "/article", "203.0.113.50", "Mozilla/5.0 clean")
	if code != 200 || body != upstreamHTML || strings.Contains(body, "trap") || strings.Contains(body, "blink-hp") {
		t.Fatalf("normal 200 page altered or contains honeypot: code=%d body=%q", code, body)
	}

	// Upstream /robots.txt untouched by default vs overridden only when Robots=true.
	_, _, rb := doGet(noFollow, "/robots.txt", "198.51.100.5", "Mozilla/5.0 clean")
	if !strings.Contains(rb, "Disallow: /trap/") || strings.Contains(rb, "/private") {
		t.Fatalf("expected gate robots.txt when honeypot robots enabled, got %q", rb)
	}

	// Challenge page has hidden link inside nonce CSS and not inline style.
	_, _, chBody := doGet(noFollow, "/challenge?next=/article", "203.0.113.50", "Mozilla/5.0 clean")
	if !strings.Contains(chBody, `href="/trap/"`) || !strings.Contains(chBody, `class="blink-hp"`) || !strings.Contains(chBody, ".blink-hp{") {
		t.Fatalf("challenge page missing CSS-hidden honeypot link")
	}
	if strings.Contains(chBody, `<div class="blink-hp" style=`) {
		t.Fatal("honeypot hiding must not rely on inline style under nonce CSP")
	}

	// Acceptance 2a: Visitor WITH a valid pass cookie who visits the trap path is NOT recorded.
	jar, _ := cookiejar.New(nil)
	humanClient := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	hGet := func(path string) (int, string) {
		r := newReq("GET", path, "198.51.100.42", "Mozilla/5.0 human")
		resp, err := humanClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	_, hpPage := hGet("/challenge?next=/article")
	cfg := extractConfig(t, hpPage)
	nonce := solvePoW(t, cfg["ticket"].(string), int(cfg["bits"].(float64)))
	vr, _ := http.NewRequest("POST", srv.URL+"/challenge/verify", strings.NewReader(fmt.Sprintf(`{"ticket":%q,"nonce":%q,"next":%q}`, cfg["ticket"].(string), nonce, "/article")))
	vr.Header.Set("Content-Type", "application/json")
	vr.Header.Set("X-Real-IP", "198.51.100.42")
	vr.Header.Set("User-Agent", "Mozilla/5.0 human")
	vresp, err := humanClient.Do(vr)
	if err != nil {
		t.Fatal(err)
	}
	vb, _ := io.ReadAll(vresp.Body)
	vresp.Body.Close()
	if vresp.StatusCode != 200 || !strings.Contains(string(vb), `"ok":true`) {
		t.Fatalf("pass cookie mint failed: %d %s", vresp.StatusCode, vb)
	}
	// Human with pass cookie visits trap:
	codeH, bodyH := hGet("/trap/hidden-link")
	if codeH != 200 || !strings.Contains(bodyH, "Document index") {
		t.Fatalf("trap page for human unexpected: %d %s", codeH, bodyH)
	}
	// And a neighbour in the SAME /24 without a cookie? Human's /24 (198.51.100.0/24) must NOT be flagged!
	codeNeighbour, _, _ := doGet(noFollow, "/article", "198.51.100.43", "Mozilla/5.0 neighbour")
	if codeNeighbour != 200 {
		t.Fatalf("pass-cookie holder's trap visit flagged their /24: neighbour got %d (want 200)", codeNeighbour)
	}

	// Bot (no cookie) from a different /24 hits trap -> gets tiny static decoy (not proxied), and its /24 gets flagged.
	beforeUp := upstreamHits.Load()
	codeB, _, bodyB := doGet(noFollow, "/trap/some/subpath.html", "203.0.113.77", "bad-bot/1.0")
	if codeB != 200 || strings.Contains(bodyB, "<a ") || upstreamHits.Load() != beforeUp {
		t.Fatalf("bot trap visit wrong: code=%d upstreamHits delta=%d body=%q", codeB, upstreamHits.Load()-beforeUp, bodyB)
	}
	// Subsequent request from same /24 (different last octet) without pass cookie: match.honeypot weight pushes to challenge.
	codeNext, hdrNext, bodyNext := doGet(noFollow, "/article", "203.0.113.99", "bad-bot/1.0")
	if codeNext == 200 && bodyNext == upstreamHTML {
		t.Fatalf("flagged /24 neighbour was NOT penalised: hdr=%v body=%q", hdrNext, bodyNext)
	}

	// Metrics counter counts only non-pass-cookie trap visits (bot=1; human pass visit=0; other requests never hit trap).
	mw := httptest.NewRecorder()
	mreg.Handler().ServeHTTP(mw, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(mw.Body.String(), "blink_honeypot_hits_total 1") {
		t.Fatalf("expected blink_honeypot_hits_total 1:\n%s", mw.Body.String())
	}
}
