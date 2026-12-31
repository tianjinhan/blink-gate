// Package challenge serves the optional built-in human-verification page and
// checks the signed cookies it issues.
//
// The gate itself still decides verdicts from policy.yaml. When a visitor is
// challenged, nginx sends them here; once they solve a small proof of work (or
// answer a question when JavaScript is off), blink-gate issues an HMAC-signed,
// expiring cookie. Policy rules can then name `verified: [challenge]` and the
// normal /check decision path handles the rest — nothing in nginx has to parse
// or trust a token.
package challenge

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

//go:embed web/page.html
var pageHTML string

//go:embed web/pow.js
var powJS string

//go:embed web/metarefresh.html
var metarefreshHTML string

//go:embed web/themes/capybara.css
var cssCapybara string

//go:embed web/themes/clean.css
var cssClean string

//go:embed web/mascot_working.webp
var mascotWorking []byte

//go:embed web/mascot_done.webp
var mascotDone []byte

//go:embed web/mascot_fail.webp
var mascotFail []byte

// builtinArt is the illustration set compiled into the binary: the capybara
// working out the puzzle, having passed, and having given up. A brand pack
// replaces any of the three by shipping a file with the same base name.
var builtinArt = map[string][]byte{
	"working": mascotWorking,
	"done":    mascotDone,
	"fail":    mascotFail,
}

// Config configures the challenge handler.
type Config struct {
	// Keys signs tickets and cookies; required.
	Keys *Keyring
	// HintTTL bounds how long a signed X-Blink-Challenge-Hint token from
	// /check is accepted on /challenge (default 60s).
	HintTTL time.Duration
	// PreserveReferrer stores an external http(s) Referer in a short-lived
	// signed cookie so it can be replayed once onto the upstream request.
	PreserveReferrer bool
	// HoneypotPath, when non-empty, renders a visually hidden, CSS-offscreen
	// decoy link pointing at the trap prefix on challenge pages ONLY. Never
	// enabled by default and never injected into upstream pages.
	HoneypotPath string
	// Bits is the PoW difficulty for desktop clients (default 19).
	Bits int
	// MobileBits overrides Bits for phone user-agents when > 0 (default 16).
	MobileBits int
	// TicketTTL is how long a fresh ticket is good for (default 90s).
	TicketTTL time.Duration
	// CookieTTL is the lifetime of a cookie earned via PoW (default 24h).
	CookieTTL time.Duration
	// QuizCookieTTL is the lifetime of a cookie earned via the no-JS quiz
	// (default 2h; shorter than PoW because answers can be guessed).
	QuizCookieTTL time.Duration
	// CookieBind is "ip" (default), "ip+ua" or "none".
	CookieBind string
	// CookieName defaults to "blink_pass".
	CookieName string
	// CookieSecure is "auto" (default: set when TLS or trusted https proto),
	// "always", or "never".
	CookieSecure string
	// Theme is "capybara" (default) or "clean".
	Theme string
	// BrandDir is a directory holding an appearance pack (brand.yaml,
	// override.css, working.webp/done.webp/fail.webp — all optional). Empty
	// keeps the built-in page.
	BrandDir string
	// Lang forces the page language: "" or "auto" (default: from
	// Accept-Language), "zh-CN", or "en".
	Lang string
	// Preview keeps the page still on load and renders the state switcher that
	// `blink brand preview` uses. For local inspection, not for serving.
	Preview bool
	// SiteName is shown above the card; empty uses the request's Host.
	SiteName string
	// IssueRatePerMin limits ticket issuance per client IP (default 30).
	IssueRatePerMin int
	// VerifyRatePerMin limits verify attempts per client IP (default 60).
	VerifyRatePerMin int
	// QuizMinDwell is how long a quiz page must exist before its answer is
	// accepted (default 2s), which blunts instant scripted guesses.
	QuizMinDwell  time.Duration
	MetaMinDwell  time.Duration
	MetaCookieTTL time.Duration
	DefaultMethod string
	CSSProbe      bool
	CSSCookieName string
	CSSCookieTTL  time.Duration

	// ClientIP resolves the visitor address from a request. When nil,
	// r.RemoteAddr is used without trusting any forwarding header.
	ClientIP func(*http.Request) netip.Addr
	// IsHTTPS reports whether the original request was HTTPS. Used for the
	// cookie's Secure attribute in "auto" mode.
	IsHTTPS func(*http.Request) bool

	// Log records challenge stages into the decision log (optional).
	Log *checklog.Logger
	// OnEvent is called with (stage, method) for metrics (optional).
	// Stages: "issued", "verified", "failed".
	OnEvent func(stage, method string)
	// OnIPEvent is optional and additionally receives the visitor IP (used by
	// policy behavior `challenge_fail` penalties on failed solves).
	OnIPEvent func(stage, method string, ip netip.Addr)
}

// Handler serves /challenge and /challenge/verify and verifies cookies.
type Handler struct {
	cfg          Config
	template     *template.Template
	metaTemplate *template.Template
	themeCSS     string
	issuer       *limiter
	verifier     *limiter
	// art is the built-in illustration set, fixed at construction.
	art map[string]brandAsset
	// brand is the appearance pack in force; swapped atomically on reload.
	brand atomic.Pointer[brandView]
}

type stringsUI struct {
	Title, Heading, Lead, Starting, QuizToggle             string
	QuizHeading, QuizLead, QuizLabel, QuizSubmit           string
	ErrWrong, ErrTooFast, ErrExpired, ErrBadToken, ErrRate string
	verifying, retrying, manualHint                        string
	Retry, Passed, ExplainTitle, ExplainBody, Contact      string
	CookieBlocked                                          string
}

func uiStrings(lang string) stringsUI {
	if strings.HasPrefix(lang, "zh") {
		return stringsUI{
			Title: "正在确认你是真人", Heading: "正在确认你是真人",
			Lead:        "你的浏览器正在完成一道很小的计算题，通常只要一两秒，不会收集你的个人信息。",
			Starting:    "正在计算，请稍候……",
			QuizToggle:  "没有开启 JavaScript？点这里答题验证",
			QuizHeading: "回答一个小问题",
			QuizLead:    "不需要运行脚本，算出答案提交即可。答对后就可以正常浏览本站。",
			QuizLabel:   "你的答案（整数）", QuizSubmit: "提交答案并继续",
			ErrWrong:    "答案不对，请再试一次。",
			ErrTooFast:  "提交得太快了，请读完题目再回答一次。",
			ErrExpired:  "验证已过期，页面已为你生成新题目，请重新作答。",
			ErrBadToken: "这次验证凭证无法识别，已为你换了一张新凭证。",
			ErrRate:     "尝试次数有点多，请稍等一会儿再试。",
			verifying:   "验证中……", retrying: "正在重新尝试……",
			manualHint: "自动验证未完成，可以点击下方按钮用答题方式验证。",
			Retry:      "再试一次", Passed: "通过，正在返回原页面……",
			ExplainTitle:  "为什么会有这个页面？",
			ExplainBody:   "本站入口加了一道很轻的检查，用来把批量抓取和自动脚本挡在门外，正常访问通常一两秒就能通过。这个页面不读取你的账号、不加载第三方脚本、不采集设备指纹；通过之后会安静一段时间，不会再打扰你。如果一直卡在这里，可以点上面的按钮改用答题方式验证，或者联系站主。",
			Contact:       "联系站主",
			CookieBlocked: "你的浏览器禁用了 Cookie。开启 Cookie 后点击「再试一次」，才能记住这次验证。",
		}
	}
	return stringsUI{
		Title: "Checking your browser", Heading: "Checking your browser",
		Lead:        "Your browser is working out a tiny puzzle — usually a second or two. Nothing personal is collected.",
		Starting:    "Working…",
		QuizToggle:  "JavaScript off? Answer a quick question instead",
		QuizHeading: "Answer one quick question",
		QuizLead:    "No scripts needed. Answer correctly and you can keep browsing.",
		QuizLabel:   "Your answer (a whole number)", QuizSubmit: "Submit and continue",
		ErrWrong:    "That answer is not right — please try again.",
		ErrTooFast:  "Submitted a little too fast. Read the question and give it another go.",
		ErrExpired:  "This check expired. A fresh question is ready below.",
		ErrBadToken: "That check token could not be read. A fresh one is ready below.",
		ErrRate:     "Too many attempts from your address. Please wait a moment and try again.",
		verifying:   "Checking…", retrying: "Trying again…",
		manualHint: "Automatic check did not finish. Use the button below to answer a question instead.",
		Retry:      "Try again", Passed: "Passed — taking you back…",
		ExplainTitle:  "Why am I seeing this?",
		ExplainBody:   "This site runs a small check at the door to keep bulk scrapers and scripted traffic out; an ordinary visit clears it in a second or two. The page reads nothing about you, loads no third-party scripts and does not fingerprint the device, and once you pass it stays quiet for a while. If it keeps spinning, use the button above to answer a question instead, or contact the site owner.",
		Contact:       "Contact the site owner",
		CookieBlocked: "Cookies are turned off in your browser. Turn them on and choose \"Try again\" so we can remember this check.",
	}
}

// New validates cfg and builds a ready-to-mount http.Handler.
func New(cfg Config) (*Handler, error) {
	if cfg.Keys == nil || cfg.Keys.SigningID() == "" {
		return nil, fmt.Errorf("challenge: a signing key is required (-challenge-key)")
	}
	if cfg.Bits == 0 {
		cfg.Bits = 19
	}
	if cfg.Bits < 4 || cfg.Bits > 30 {
		return nil, fmt.Errorf("challenge: -challenge-bits must be between 4 and 30, got %d", cfg.Bits)
	}
	if cfg.MobileBits < 0 || cfg.MobileBits > 30 {
		return nil, fmt.Errorf("challenge: -challenge-bits-mobile must be between 0 and 30, got %d", cfg.MobileBits)
	}
	if cfg.TicketTTL <= 0 {
		cfg.TicketTTL = 90 * time.Second
	}
	if cfg.CookieTTL <= 0 {
		cfg.CookieTTL = 24 * time.Hour
	}
	if cfg.QuizCookieTTL < 0 {
		return nil, fmt.Errorf("challenge: -challenge-quiz-ttl cannot be negative")
	}
	if cfg.QuizCookieTTL == 0 {
		cfg.QuizCookieTTL = 2 * time.Hour
	}
	switch cfg.CookieBind {
	case "":
		cfg.CookieBind = "ip"
	case "ip", "ip+ua", "none":
	default:
		return nil, fmt.Errorf("challenge: -cookie-bind must be ip, ip+ua or none, got %q", cfg.CookieBind)
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "blink_pass"
	}
	switch cfg.CookieSecure {
	case "":
		cfg.CookieSecure = "auto"
	case "auto", "always", "never":
	default:
		return nil, fmt.Errorf("challenge: -cookie-secure must be auto, always or never, got %q", cfg.CookieSecure)
	}

	var css string
	switch cfg.Theme {
	case "", "capybara":
		cfg.Theme = "capybara"
		css = cssCapybara
	case "clean":
		css = cssClean
	default:
		return nil, fmt.Errorf("challenge: unknown -challenge-theme %q (want capybara or clean)", cfg.Theme)
	}

	if cfg.ClientIP == nil {
		cfg.ClientIP = func(r *http.Request) netip.Addr {
			return parseRemoteIP(r.RemoteAddr)
		}
	}
	if cfg.QuizMinDwell <= 0 {
		cfg.QuizMinDwell = 2 * time.Second
	}
	if cfg.MetaMinDwell < 0 {
		return nil, fmt.Errorf("challenge: -challenge-meta-min-dwell cannot be negative")
	}
	if cfg.MetaMinDwell == 0 {
		cfg.MetaMinDwell = 4 * time.Second
	}
	if cfg.MetaCookieTTL < 0 {
		return nil, fmt.Errorf("challenge: -challenge-meta-ttl cannot be negative")
	}
	if cfg.MetaCookieTTL == 0 {
		cfg.MetaCookieTTL = time.Hour
	}
	switch cfg.DefaultMethod {
	case "":
		cfg.DefaultMethod = "pow"
	case "pow", "metarefresh":
	default:
		return nil, fmt.Errorf("challenge: -challenge-default-method must be pow or metarefresh, got %q", cfg.DefaultMethod)
	}
	if cfg.CSSCookieName == "" {
		cfg.CSSCookieName = "blink_css"
	}
	if strings.ContainsAny(cfg.CSSCookieName, " \t\r\n;=") || cfg.CSSCookieName == "" {
		return nil, fmt.Errorf("challenge: invalid CSS cookie name %q", cfg.CSSCookieName)
	}
	if cfg.CSSCookieName == cfg.CookieName {
		return nil, fmt.Errorf("challenge: CSS cookie name %q must differ from the pass cookie name", cfg.CSSCookieName)
	}
	if cfg.CSSCookieTTL < 0 {
		return nil, fmt.Errorf("challenge: CSS cookie TTL cannot be negative")
	}
	if cfg.CSSCookieTTL == 0 {
		cfg.CSSCookieTTL = cfg.CookieTTL
	}
	issueRate := cfg.IssueRatePerMin
	if issueRate == 0 {
		issueRate = 30
	}
	verifyRate := cfg.VerifyRatePerMin
	if verifyRate == 0 {
		verifyRate = 60
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Lang)) {
	case "", "auto":
		cfg.Lang = ""
	case "zh", "zh-cn", "zh-hans":
		cfg.Lang = "zh-CN"
	case "en":
		cfg.Lang = "en"
	default:
		return nil, fmt.Errorf("challenge: -challenge-lang must be auto, zh-CN or en, got %q", cfg.Lang)
	}

	tmpl, err := template.New("challenge").Parse(pageHTML)
	if err != nil {
		return nil, fmt.Errorf("challenge: parsing page template: %w", err)
	}
	metaTmpl, err := template.New("metarefresh").Parse(metarefreshHTML)
	if err != nil {
		return nil, fmt.Errorf("challenge: parsing metarefresh template: %w", err)
	}

	art := make(map[string]brandAsset, len(builtinArt))
	for variant, data := range builtinArt {
		art[variant] = brandAsset{
			File:        variant + ".webp",
			Data:        data,
			ContentType: "image/webp",
			Version:     assetVersion(data),
		}
	}

	h := &Handler{
		cfg:          cfg,
		template:     tmpl,
		metaTemplate: metaTmpl,
		themeCSS:     css,
		art:          art,
		issuer:       newLimiter(issueRate, minInt(10, issueRate)),
		verifier:     newLimiter(verifyRate, minInt(20, verifyRate)),
	}
	h.applyBrand(nil)
	if strings.TrimSpace(cfg.BrandDir) != "" {
		b, err := LoadBrand(cfg.BrandDir)
		if err != nil {
			return nil, err
		}
		h.applyBrand(b)
	}
	return h, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func parseRemoteIP(rp string) netip.Addr {
	if a, err := netip.ParseAddrPort(rp); err == nil {
		return a.Addr().Unmap()
	}
	if i := strings.LastIndexByte(rp, ':'); i >= 0 && strings.Count(rp, ":") == 1 {
		rp = rp[:i]
	}
	if a, err := netip.ParseAddr(rp); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

// CookieName returns the name of the cookie VerifyCookie checks.
func (h *Handler) CookieName() string { return h.cfg.CookieName }

func (h *Handler) verifyCookieAt(r *http.Request, ip netip.Addr, ua string, now time.Time) (string, bool) {
	c, err := r.Cookie(h.cfg.CookieName)
	if err != nil || len(c.Value) > 300 {
		return "", false
	}
	return h.verifyCookieValue(c.Value, ip, ua, now)
}

type pageData struct {
	Lang         string
	SiteName     string
	Nonce        string
	CSS          template.CSS
	Theme        string
	ShowMascot   bool
	MascotWork   template.URL
	MascotDone   template.URL
	MascotFail   template.URL
	CSSProbe     bool
	PowJS        template.JS
	ConfigJSON   template.JS
	QuizTicket   string
	Next         string
	QuizQuestion string
	Error        string
	ForceQuiz    bool
	VerifyPath   string
	Hint         string
	Preview      bool
	FooterText   string
	ContactURL   string
	ContactLabel string
	HoneypotURL  string
	FooterBy     string
	FooterByURL  string
	S            stringsUI
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Illustration routes are prefix matches, so they are handled before the
	// exact-path switch below.
	if strings.HasPrefix(r.URL.Path, "/challenge/art/") {
		h.serveArt(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/challenge/brand/") {
		h.serveBrandAsset(w, r)
		return
	}
	switch r.URL.Path {
	case "/challenge", "/challenge/":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.servePage(w, r)
	case "/challenge/verify", "/challenge/verify/":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.serveVerify(w, r)
	case "/challenge/metarefresh", "/challenge/metarefresh/":
		h.serveMetaRefresh(w, r)
	case "/challenge/css-probe.css", "/challenge/css-probe":
		h.serveCSSProbe(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) secureHeaders(w http.ResponseWriter, nonce string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	styleSrc := "'nonce-" + nonce + "'"
	if h.cfg.CSSProbe {
		styleSrc += " 'self'"
	}
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; img-src 'self' data:; style-src "+styleSrc+"; script-src 'nonce-"+nonce+"'; connect-src 'self'; form-action 'self'; base-uri 'none'")
}

func newNonce() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	return b64(b), nil
}

func sanitizeNext(raw string) string {
	if raw == "" || len(raw) > 2048 {
		return "/"
	}
	// Same-origin absolute paths only: reject "//host" and "/\host".
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "/"
	}
	if strings.ContainsAny(raw, "\r\n") {
		return "/"
	}
	if strings.HasPrefix(raw, "/challenge") {
		return "/"
	}
	return raw
}

func (h *Handler) langFor(r *http.Request) string {
	// An explicit flag wins over the pack, which wins over the browser: a pack
	// that pins a language should not flip per visitor, but an operator who
	// forces one on the command line still has the last word.
	if h.cfg.Lang != "" {
		return h.cfg.Lang
	}
	if bv := h.brandView(); bv != nil && bv.lang != "" {
		return bv.lang
	}
	return negotiateLang(r.Header.Get("Accept-Language"))
}

// negotiateLang picks zh-CN or en out of an Accept-Language header. It honours
// q values, so "en;q=0.9, zh-CN;q=0.8" gets English even though Chinese comes
// first in the string, while "zh-CN, en;q=0.5" still gets Chinese.
func negotiateLang(header string) string {
	type pref struct {
		tag string
		q   float64
	}
	var prefs []pref
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag := part
		q := 1.0
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			tag = strings.TrimSpace(part[:semi])
			for _, param := range strings.Split(part[semi+1:], ";") {
				param = strings.TrimSpace(param)
				if !strings.HasPrefix(strings.ToLower(param), "q=") {
					continue
				}
				if v, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
					q = v
				}
			}
		}
		if q <= 0 {
			continue // "zh;q=0" means "not Chinese, please"
		}
		prefs = append(prefs, pref{tag: strings.ToLower(tag), q: q})
	}
	// Stable sort keeps the header's own order between equal q values.
	sort.SliceStable(prefs, func(a, b int) bool { return prefs[a].q > prefs[b].q })
	for _, p := range prefs {
		if p.tag == "zh" || strings.HasPrefix(p.tag, "zh-") {
			return "zh-CN"
		}
		if p.tag == "en" || strings.HasPrefix(p.tag, "en-") {
			return "en"
		}
	}
	return "en"
}

// hostName is the fallback eyebrow label: the Host header, port stripped.
func (h *Handler) hostName(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return "blink-gate"
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 && strings.Count(host, ":") == 1 {
		host = host[:i]
	}
	return host
}

func (h *Handler) servePage(w http.ResponseWriter, r *http.Request) {
	ip := h.cfg.ClientIP(r)
	if r.URL.Query().Get("format") != "json" && r.URL.Query().Get("force") != "1" {
		if _, ok := h.VerifyCookie(r, ip, r.UserAgent()); ok {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			http.Redirect(w, r, sanitizeNext(r.URL.Query().Get("next")), http.StatusFound)
			return
		}
	}
	mode := h.resolvePageMode(r, ip)
	if mode.method == "metarefresh" {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/challenge/metarefresh?"+url.Values{"next": {sanitizeNext(r.URL.Query().Get("next"))}}.Encode(), http.StatusFound)
		return
	}
	if !h.issuer.allow(ip.String(), time.Now()) {
		h.emit("failed", "rate", r, ip, "")
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Robots-Tag", "noindex")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "Too many verification requests from your address. Please try again in a minute.\n")
		return
	}
	if r.URL.Query().Get("format") == "json" {
		tok, err := h.issueTicketWithBits("pow", ip, r.UserAgent(), mode.bits, time.Now())
		if err != nil {
			http.Error(w, "could not issue ticket", http.StatusInternalServerError)
			return
		}
		h.emit("issued", "pow", r, ip, "")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ticket": tok, "bits": mode.bits, "ticket_ttl": int(h.cfg.TicketTTL.Seconds()),
		})
		return
	}
	h.maybeStoreReferrer(w, r, time.Now())
	h.renderPageMode(w, r, http.StatusOK, nil, mode)
}

type pageMode struct {
	method    string
	bits      int
	hintRaw   string
	validHint bool
}

// resolvePageMode decides the effective method and PoW difficulty for a
// challenge page or ticket refresh. A non-empty `hint` is authoritative ONLY
// when its HMAC signature, expiry and IP-prefix binding check out. When a
// non-empty hint fails verification we deliberately fall back to global
// defaults and ignore `?method=` too, so tampering with a harder challenge can
// never steer the visitor onto an easier metarefresh path. An empty `hint=`
// (what nginx emits when /check set no hint) counts as "no hint".
func (h *Handler) resolvePageMode(r *http.Request, ip netip.Addr) pageMode {
	m := pageMode{method: h.cfg.DefaultMethod, bits: h.bitsFor(r.UserAgent())}
	m.hintRaw = r.URL.Query().Get("hint")
	if m.hintRaw == "" && r.Method == http.MethodPost {
		m.hintRaw = r.FormValue("hint")
	}
	if m.hintRaw != "" {
		if hm, hb, ok := h.ParseHint(m.hintRaw, ip, time.Now()); ok {
			m.validHint = true
			m.method = hm
			if hm == "pow" {
				m.bits = hb
			}
		}
		return m
	}
	switch qm := r.URL.Query().Get("method"); qm {
	case "pow", "quiz", "metarefresh":
		m.method = qm
	}
	return m
}

type pageError struct {
	errKey    string
	forceQuiz bool
}

func (h *Handler) bitsFor(ua string) int {
	if h.cfg.MobileBits > 0 && isMobileUA(ua) {
		return h.cfg.MobileBits
	}
	return h.cfg.Bits
}

func (h *Handler) renderPage(w http.ResponseWriter, r *http.Request, status int, perr *pageError) {
	ip := h.cfg.ClientIP(r)
	h.renderPageMode(w, r, status, perr, h.resolvePageMode(r, ip))
}

func (h *Handler) renderPageMode(w http.ResponseWriter, r *http.Request, status int, perr *pageError, mode pageMode) {
	now := time.Now()
	ip := h.cfg.ClientIP(r)
	ua := r.UserAgent()
	powBits := mode.bits
	powTok, err1 := h.issueTicketWithBits("pow", ip, ua, powBits, now)
	quizTok, err2 := h.issueTicket("quiz", ip, ua, now)
	nonce, err3 := newNonce()
	if err1 != nil || err2 != nil || err3 != nil {
		http.Error(w, "could not prepare challenge", http.StatusInternalServerError)
		return
	}

	bv := h.brandView()
	lang := h.langFor(r)
	s := bv.stringsFor(lang)
	quizTokData, _ := h.parseTicket(quizTok, ip, now)
	q := quizFor(quizTokData.seed, lang)
	errText := ""
	forceQuiz := mode.method == "quiz"
	if perr != nil {
		switch perr.errKey {
		case "wrong":
			errText = s.ErrWrong
		case "too_fast":
			errText = s.ErrTooFast
		case "expired":
			errText = s.ErrExpired
		case "rate":
			errText = s.ErrRate
		default:
			errText = s.ErrBadToken
		}
		forceQuiz = forceQuiz || perr.forceQuiz
	}

	nextRaw := r.URL.Query().Get("next")
	if nextRaw == "" && r.Method == http.MethodPost {
		nextRaw = r.FormValue("next")
	}
	next := sanitizeNext(nextRaw)
	hintRaw := mode.hintRaw
	if len(hintRaw) > 512 {
		hintRaw = ""
	}
	cfgBytes, err := json.Marshal(map[string]any{
		"verifyURL":      "/challenge/verify",
		"refreshURL":     "/challenge",
		"ticket":         powTok,
		"bits":           powBits,
		"next":           next,
		"hint":           hintRaw,
		"quizOnly":       forceQuiz,
		"cookieTestName": h.cfg.CookieName + "_test",
		"maxRetries":     3,
		"preview":        h.cfg.Preview,
		"s": map[string]string{
			"starting": s.Starting, "verifying": s.verifying, "retrying": s.retrying,
			"manualHint": s.manualHint, "passed": s.Passed, "cookieBlocked": s.CookieBlocked,
		},
	})
	if err != nil {
		http.Error(w, "could not prepare challenge", http.StatusInternalServerError)
		return
	}

	siteName := bv.siteName
	if siteName == "" {
		siteName = h.hostName(r)
	}
	contactLabel := s.Contact
	if bv.contactLabel != "" {
		contactLabel = bv.contactLabel
	}

	cssWithHoneypot := bv.css
	if h.cfg.HoneypotPath != "" {
		cssWithHoneypot += "\n.blink-hp{position:absolute;left:-10000px;top:-10000px;width:1px;height:1px;overflow:hidden}\n"
	}
	pd := pageData{
		Lang: lang, SiteName: siteName, Nonce: nonce,
		HoneypotURL: h.cfg.HoneypotPath,
		CSS:         template.CSS(cssWithHoneypot), Theme: bv.theme,
		ShowMascot: bv.showsMascot(),
		MascotWork: bv.mascotURL(h, "working"), MascotDone: bv.mascotURL(h, "done"),
		MascotFail: bv.mascotURL(h, "fail"), CSSProbe: h.cfg.CSSProbe,
		PowJS: template.JS(powJS), ConfigJSON: template.JS(cfgBytes),
		QuizTicket: quizTok, Next: next,
		QuizQuestion: q.Question, Error: errText, ForceQuiz: forceQuiz,
		VerifyPath: "/challenge/verify", Hint: hintRaw, Preview: h.cfg.Preview,
		FooterText: bv.footerText, ContactURL: bv.contactURL, ContactLabel: contactLabel,
		FooterBy: bv.footerBy, FooterByURL: bv.footerByURL,
		S: s,
	}

	var buf bytes.Buffer
	if err := h.template.Execute(&buf, pd); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	h.secureHeaders(w, nonce)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, buf.String())
	h.emit("issued", "pow", r, ip, next)
}

func (h *Handler) emit(stage, method string, r *http.Request, ip netip.Addr, path string) {
	if h.cfg.OnEvent != nil {
		h.cfg.OnEvent(stage, method)
	}
	if h.cfg.OnIPEvent != nil {
		h.cfg.OnIPEvent(stage, method, ip)
	}
	if h.cfg.Log != nil {
		e := checklog.Entry{
			Mode: "challenge", IP: ip.String(), UA: r.UserAgent(), Path: path,
			Stage: stage, Method: method,
		}
		_ = h.cfg.Log.Log(e)
	}
}

func (h *Handler) serveVerify(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ip := h.cfg.ClientIP(r)
	ua := r.UserAgent()

	ct := r.Header.Get("Content-Type")
	isJSON := strings.HasPrefix(ct, "application/json")

	var tokStr, nonce, answer, next string
	if isJSON {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var body struct {
			Ticket string `json:"ticket"`
			Nonce  string `json:"nonce"`
			Next   string `json:"next"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			h.writeVerifyResult(w, r, false, "malformed", "/", nil, ip, "")
			return
		}
		tokStr, nonce, next = body.Ticket, body.Nonce, body.Next
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			h.renderPage(w, r, http.StatusBadRequest, &pageError{errKey: "bad", forceQuiz: true})
			return
		}
		tokStr = r.FormValue("ticket")
		answer = r.FormValue("answer")
		next = r.FormValue("next")
	}
	next = sanitizeNext(next)

	if !h.verifier.allow(ip.String(), now) {
		h.writeVerifyResult(w, r, false, "rate", next, nil, ip, "")
		return
	}

	td, reason := h.parseTicket(tokStr, ip, now)
	if reason != "" {
		if isJSON {
			h.writeVerifyResult(w, r, false, reason, next, nil, ip, "pow")
			return
		}
		key := "bad"
		if reason == "expired" {
			key = "expired"
		}
		h.renderPage(w, r, http.StatusForbidden, &pageError{errKey: key, forceQuiz: true})
		return
	}

	switch td.mode {
	case "pow":
		if !validNonce(nonce) || leadingZeroBits(powHash(td.raw, nonce)) < td.bits {
			h.writeVerifyResult(w, r, false, "wrong", next, nil, ip, "pow")
			return
		}
		method := "pow"
		h.setPassCookie(w, r, ip, ua, method, now)
		h.writeVerifyResult(w, r, true, "", next, &method, ip, method)
	case "quiz":
		if now.Unix() < td.iat+int64(h.cfg.QuizMinDwell/time.Second) {
			if isJSON {
				h.writeVerifyResult(w, r, false, "too_fast", next, nil, ip, "quiz")
			} else {
				h.renderPage(w, r, http.StatusForbidden, &pageError{errKey: "too_fast", forceQuiz: true})
			}
			return
		}
		lang := h.langFor(r)
		q := quizFor(td.seed, lang)
		ansStr := strings.TrimSpace(answer)
		if isJSON {
			// JSON callers only use pow; refuse quiz via JSON to keep one code path.
			h.writeVerifyResult(w, r, false, "wrong", next, nil, ip, "quiz")
			return
		}
		got, convErr := parseIntStrict(ansStr)
		if convErr != nil || got != q.Answer {
			h.renderPage(w, r, http.StatusForbidden, &pageError{errKey: "wrong", forceQuiz: true})
			h.emit("failed", "quiz", r, ip, next)
			return
		}
		method := "quiz"
		h.setPassCookie(w, r, ip, ua, method, now)
		h.writeVerifyResult(w, r, true, "", next, &method, ip, method)
	default:
		h.writeVerifyResult(w, r, false, "malformed", next, nil, ip, "")
	}
}

func parseIntStrict(s string) (int, error) {
	if s == "" || len(s) > 10 {
		return 0, fmt.Errorf("bad int")
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("bad digit")
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, nil
}

func (h *Handler) setPassCookie(w http.ResponseWriter, r *http.Request, ip netip.Addr, ua, method string, now time.Time) {
	val, maxAge, err := h.issueCookie(ip, ua, method, now)
	if err != nil {
		return
	}
	secure := false
	switch h.cfg.CookieSecure {
	case "always":
		secure = true
	case "never":
		secure = false
	default: // auto
		secure = r.TLS != nil || (h.cfg.IsHTTPS != nil && h.cfg.IsHTTPS(r))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.CookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  now.Add(time.Duration(maxAge) * time.Second),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) writeVerifyResult(w http.ResponseWriter, r *http.Request, ok bool, reason, next string, methodOut *string, ip netip.Addr, method string) {
	if ok {
		if methodOut != nil {
			method = *methodOut
		}
		h.emit("verified", method, r, ip, next)
	} else {
		if method == "" {
			method = "pow"
		}
		h.emit("failed", method, r, ip, next)
	}

	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex")
		if ok {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "next": next})
			return
		}
		code := http.StatusForbidden
		if reason == "rate" {
			code = http.StatusTooManyRequests
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": reason})
		return
	}

	if ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if reason == "rate" {
		w.Header().Set("Retry-After", "30")
	}
	// Non-JSON requests only come from the quiz form; re-render with a fresh quiz.
	h.renderPage(w, r, http.StatusForbidden, &pageError{errKey: reason, forceQuiz: true})
}
