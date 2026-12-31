package challenge

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func cookieFromResponse(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var defaultRemoteIP = netip.MustParseAddr("192.0.2.1")

func TestMetaRefreshFlowAndDwell(t *testing.T) {
	h := testHandler(t, func(c *Config) {
		c.MetaMinDwell = time.Second
		c.MetaCookieTTL = 30 * time.Minute
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://example.test/challenge/metarefresh?next=/articles/1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("landing code = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("missing meta refresh tag: %s", body)
	}
	if cookieFromResponse(rec.Result(), "blink_pass") != nil {
		t.Fatalf("landing page must not set a pass cookie")
	}
	m := regexp.MustCompile(`href="(/challenge/metarefresh\?[^"]+)"`).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("no meta href found in page")
	}
	rawHref := strings.ReplaceAll(m[1], "&amp;", "&")

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("GET", rawHref, nil))
	if cookieFromResponse(rec2.Result(), "blink_pass") != nil {
		t.Fatalf("early meta refresh fetch must not issue a pass cookie")
	}

	time.Sleep(1100 * time.Millisecond)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest("GET", rawHref, nil))
	if rec3.Code != http.StatusSeeOther {
		t.Fatalf("after dwell code = %d, want 303", rec3.Code)
	}
	if rec3.Header().Get("Location") != "/articles/1" {
		t.Fatalf("redirect location = %q", rec3.Header().Get("Location"))
	}
	passC := cookieFromResponse(rec3.Result(), "blink_pass")
	if passC == nil {
		t.Fatalf("no pass cookie after dwell")
	}
	if passC.MaxAge != 1800 {
		t.Fatalf("metarefresh cookie MaxAge = %d, want 1800", passC.MaxAge)
	}
	carrier := httptest.NewRequest("GET", "http://example.test/", nil)
	carrier.AddCookie(passC)
	if method, ok := h.VerifyCookie(carrier, defaultRemoteIP, "any-ua"); !ok || method != "metarefresh" {
		t.Fatalf("VerifyCookie on metarefresh cookie = (%q, %v)", method, ok)
	}

	h2 := testHandler(t, func(c *Config) { c.DefaultMethod = "metarefresh" })
	r4 := httptest.NewRecorder()
	h2.ServeHTTP(r4, httptest.NewRequest("GET", "/challenge?next=/a", nil))
	if r4.Code != http.StatusFound || !strings.HasPrefix(r4.Header().Get("Location"), "/challenge/metarefresh") {
		t.Fatalf("default metarefresh redirect: %d %s", r4.Code, r4.Header().Get("Location"))
	}
	r5 := httptest.NewRecorder()
	h.ServeHTTP(r5, httptest.NewRequest("GET", "/challenge?method=metarefresh&next=/b", nil))
	if r5.Code != http.StatusFound || !strings.Contains(r5.Header().Get("Location"), "next=%2Fb") {
		t.Fatalf("?method=metarefresh redirect: %d %s", r5.Code, r5.Header().Get("Location"))
	}

	powTok, err := h.issueTicket("pow", defaultRemoteIP, "ua", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r6 := httptest.NewRecorder()
	h.ServeHTTP(r6, httptest.NewRequest("GET", "/challenge/metarefresh?ticket="+url.QueryEscape(powTok), nil))
	if cookieFromResponse(r6.Result(), "blink_pass") != nil {
		t.Fatalf("pow ticket must not mint a metarefresh cookie")
	}
}

func TestMetaRefreshOpenRedirectRefused(t *testing.T) {
	h := testHandler(t, func(c *Config) { c.MetaMinDwell = 50 * time.Millisecond })
	for _, bad := range []string{"https://evil.example/x", "//evil.example/x", `/\evil.example`, "/challenge/verify"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", "/challenge/metarefresh?next="+url.QueryEscape(bad), nil))
		m := regexp.MustCompile(`href="(/challenge/metarefresh\?[^"]+)"`).FindStringSubmatch(r.Body.String())
		if len(m) != 2 {
			t.Fatalf("no link for %q", bad)
		}
		href := strings.ReplaceAll(m[1], "&amp;", "&")
		time.Sleep(60 * time.Millisecond)
		r2 := httptest.NewRecorder()
		h.ServeHTTP(r2, httptest.NewRequest("GET", href, nil))
		if loc := r2.Header().Get("Location"); loc != "/" {
			t.Fatalf("unsafe next %q led to Location %q, want /", bad, loc)
		}
	}
}

func TestCSSProbeCookieSeparationAndHeaders(t *testing.T) {
	hOff := testHandler(t, nil)
	rOff := httptest.NewRecorder()
	hOff.ServeHTTP(rOff, httptest.NewRequest("GET", "/challenge", nil))
	if strings.Contains(rOff.Body.String(), "css-probe.css") {
		t.Fatalf("css probe link must not appear when disabled")
	}
	rCSSOff := httptest.NewRecorder()
	hOff.ServeHTTP(rCSSOff, httptest.NewRequest("GET", "/challenge/css-probe.css", nil))
	if rCSSOff.Code != http.StatusNotFound {
		t.Fatalf("disabled css-probe endpoint code = %d, want 404", rCSSOff.Code)
	}

	h := testHandler(t, func(c *Config) { c.CSSProbe = true })
	rPage := httptest.NewRecorder()
	h.ServeHTTP(rPage, httptest.NewRequest("GET", "/challenge", nil))
	if !strings.Contains(rPage.Body.String(), `/challenge/css-probe.css`) {
		t.Fatalf("challenge page missing css probe link when enabled")
	}
	csp := rPage.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "style-src 'nonce-") || !strings.Contains(csp, " 'self'") {
		t.Fatalf("CSP style-src should allow the same-origin probe stylesheet: %s", csp)
	}
	cspOff := rOff.Header().Get("Content-Security-Policy")
	styleDir := ""
	if i := strings.Index(cspOff, "style-src "); i >= 0 {
		styleDir = cspOff[i:]
		if j := strings.IndexByte(styleDir, ';'); j >= 0 {
			styleDir = styleDir[:j]
		}
	}
	if styleDir == "" || strings.Contains(styleDir, "'self'") {
		t.Fatalf("default CSP style-src should stay nonce-only: %s", cspOff)
	}

	rCSS := httptest.NewRecorder()
	h.ServeHTTP(rCSS, httptest.NewRequest("GET", "/challenge/css-probe.css", nil))
	if rCSS.Code != http.StatusOK || !strings.HasPrefix(rCSS.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("css probe response: %d %s", rCSS.Code, rCSS.Header().Get("Content-Type"))
	}
	if cc := rCSS.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("css probe must be no-store, got %q", cc)
	}
	cssC := cookieFromResponse(rCSS.Result(), "blink_css")
	if cssC == nil || !cssC.HttpOnly {
		t.Fatalf("css probe did not set HttpOnly blink_css cookie")
	}

	reqCSS := httptest.NewRequest("GET", "/", nil)
	reqCSS.AddCookie(cssC)
	if !h.VerifyCSSCookie(reqCSS, defaultRemoteIP, reqCSS.UserAgent()) {
		t.Fatalf("valid CSS cookie was rejected by VerifyCSSCookie")
	}

	reqForgedPass := httptest.NewRequest("GET", "/", nil)
	reqForgedPass.AddCookie(&http.Cookie{Name: "blink_pass", Value: cssC.Value})
	if method, ok := h.VerifyCookie(reqForgedPass, defaultRemoteIP, ""); ok {
		t.Fatalf("CSS cookie acted as pass cookie! method=%s", method)
	}

	valPow, _, err := h.issueCookie(defaultRemoteIP, "", "pow", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reqPowAsCSS := httptest.NewRequest("GET", "/", nil)
	reqPowAsCSS.AddCookie(&http.Cookie{Name: "blink_css", Value: valPow})
	if h.VerifyCSSCookie(reqPowAsCSS, defaultRemoteIP, "") {
		t.Fatalf("pow pass cookie must not satisfy CSS probe signal")
	}

	reqBad := httptest.NewRequest("GET", "/", nil)
	reqBad.AddCookie(&http.Cookie{Name: "blink_css", Value: strings.Replace(cssC.Value, "c1", "c1x", 1)})
	if h.VerifyCSSCookie(reqBad, defaultRemoteIP, "") {
		t.Fatalf("forged CSS cookie accepted")
	}

	if h.VerifyCSSCookie(reqCSS, netip.MustParseAddr("203.0.113.77"), "") {
		t.Fatalf("CSS cookie replayed from another IP accepted")
	}
}
