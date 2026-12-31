package challenge

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

type metaUI struct {
	Title, Heading, Lead, Hint, Fallback string
	ErrExpired, ErrBadToken              string
}

func metaStrings(lang string) metaUI {
	if lang == "zh-CN" {
		return metaUI{
			Title:       "正在确认你是真人",
			Heading:     "正在确认你是真人",
			Lead:        "不需要开启 JavaScript，也不用答题。浏览器将在几秒后自动继续。",
			Hint:        "如果页面没有自动跳转，请点击下方链接继续。",
			Fallback:    "继续访问本站",
			ErrExpired:  "刚才的验证链接已过期，已为你生成新的自动跳转页面。",
			ErrBadToken: "验证链接无法识别，已为你生成新的自动跳转页面。",
		}
	}
	return metaUI{
		Title:       "Checking your browser",
		Heading:     "Checking your browser",
		Lead:        "No JavaScript and no puzzle needed. Your browser will continue automatically in a few seconds.",
		Hint:        "If nothing happens, use the link below.",
		Fallback:    "Continue to the site",
		ErrExpired:  "That check link expired. Here is a fresh page that redirects automatically.",
		ErrBadToken: "That check link could not be read. Here is a fresh page that redirects automatically.",
	}
}

type metaPageData struct {
	Lang, Nonce, ErrText, RefreshContent, MetaHref string
	CSS                                            template.CSS
	Theme                                          string
	ShowMascot                                     bool
	Mascot                                         template.URL
	S                                              metaUI
}

// CSSProbeEnabled reports whether the stylesheet probe is switched on.
func (h *Handler) CSSProbeEnabled() bool { return h != nil && h.cfg.CSSProbe }

// VerifyCSSCookie reports whether the request carries a valid, unexpired
// CSS-probe cookie for this visitor. A CSS cookie NEVER satisfies
// VerifyCookie (pass cookies); the two token families are separate.
func (h *Handler) VerifyCSSCookie(r *http.Request, ip netip.Addr, ua string) bool {
	if h == nil || !h.cfg.CSSProbe {
		return false
	}
	c, err := r.Cookie(h.cfg.CSSCookieName)
	if err != nil || len(c.Value) > 300 {
		return false
	}
	_, ok := h.verifyCookieMethod(c.Value, ip, ua, time.Now(), func(m string) bool { return m == "css" })
	return ok
}

func (h *Handler) serveCSSProbe(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.CSSProbe {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")

	ip := h.cfg.ClientIP(r)
	now := time.Now()
	val, maxAge, err := h.issueCookie(ip, r.UserAgent(), "css", now)
	if err == nil {
		http.SetCookie(w, &http.Cookie{
			Name:     h.cfg.CSSCookieName,
			Value:    val,
			Path:     "/",
			MaxAge:   maxAge,
			Expires:  now.Add(time.Duration(maxAge) * time.Second),
			HttpOnly: true,
			Secure:   h.cookieSecure(r),
			SameSite: http.SameSiteLaxMode,
		})
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, "/* blink-gate css probe */\n:root{--blink-css-probe:1}\n")
}

func (h *Handler) serveMetaRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	ip := h.cfg.ClientIP(r)
	ua := r.UserAgent()
	next := sanitizeNext(r.URL.Query().Get("next"))

	if r.URL.Query().Get("force") != "1" {
		if _, ok := h.VerifyCookie(r, ip, ua); ok {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
	}

	tokStr := r.URL.Query().Get("ticket")
	if tokStr == "" {
		if !h.issuer.allow(ip.String(), now) {
			h.emit("failed", "metarefresh", r, ip, next)
			w.Header().Set("Retry-After", "30")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Robots-Tag", "noindex")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "Too many verification requests from your address. Please try again in a minute.\n")
			return
		}
		tok, err := h.issueTicket("metarefresh", ip, ua, now)
		if err != nil {
			http.Error(w, "could not prepare check", http.StatusInternalServerError)
			return
		}
		h.emit("issued", "metarefresh", r, ip, next)
		h.renderMetaRefresh(w, r, tok, h.metaDwellSeconds(), next, "")
		return
	}

	if !h.verifier.allow(ip.String(), now) {
		h.emit("failed", "metarefresh", r, ip, next)
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Robots-Tag", "noindex")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "Too many verification attempts from your address. Please try again in a minute.\n")
		return
	}

	td, reason := h.parseTicket(tokStr, ip, now)
	if reason != "" || td.mode != "metarefresh" {
		h.emit("failed", "metarefresh", r, ip, next)
		tok, err := h.issueTicket("metarefresh", ip, ua, now)
		if err != nil {
			http.Error(w, "could not prepare check", http.StatusInternalServerError)
			return
		}
		msg := metaStrings(h.langFor(r)).ErrBadToken
		if reason == "expired" {
			msg = metaStrings(h.langFor(r)).ErrExpired
		}
		h.renderMetaRefresh(w, r, tok, h.metaDwellSeconds(), next, msg)
		return
	}

	// Exact wall-clock minimum dwell: a script that fetches and immediately
	// requests the meta-refresh target gets another countdown, never a cookie.
	deadline := time.Unix(td.iat, 0).Add(h.cfg.MetaMinDwell)
	if now.Before(deadline) {
		remaining := int(math.Ceil(deadline.Sub(now).Seconds()))
		if remaining < 1 {
			remaining = 1
		}
		h.emit("failed", "metarefresh", r, ip, next)
		h.renderMetaRefresh(w, r, tokStr, remaining, next, "")
		return
	}

	method := "metarefresh"
	h.setPassCookie(w, r, ip, ua, method, now)
	h.emit("verified", method, r, ip, next)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *Handler) metaDwellSeconds() int {
	sec := int(math.Ceil(h.cfg.MetaMinDwell.Seconds()))
	if sec < 1 {
		sec = 1
	}
	return sec
}

func (h *Handler) renderMetaRefresh(w http.ResponseWriter, r *http.Request, tok string, seconds int, next, errText string) {
	if seconds < 1 {
		seconds = 1
	}
	nonce, err := newNonce()
	if err != nil {
		http.Error(w, "could not prepare check", http.StatusInternalServerError)
		return
	}
	q := url.Values{"ticket": {tok}, "next": {next}}
	metaURL := "/challenge/metarefresh?" + q.Encode()

	bv := h.brandView()
	lang := h.langFor(r)
	pd := metaPageData{
		Lang:           lang,
		Nonce:          nonce,
		ErrText:        errText,
		RefreshContent: fmt.Sprintf("%d;url=%s", seconds, metaURL),
		MetaHref:       metaURL,
		CSS:            template.CSS(bv.css),
		Theme:          bv.theme,
		ShowMascot:     bv.showsMascot(),
		Mascot:         bv.mascotURL(h, "working"),
		S:              metaStrings(lang),
	}
	var buf bytes.Buffer
	if err := h.metaTemplate.Execute(&buf, pd); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	h.secureHeaders(w, nonce)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, buf.String())
}

func (h *Handler) cookieSecure(r *http.Request) bool {
	switch h.cfg.CookieSecure {
	case "always":
		return true
	case "never":
		return false
	default:
		return r.TLS != nil || (h.cfg.IsHTTPS != nil && h.cfg.IsHTTPS(r))
	}
}
