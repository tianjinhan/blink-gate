package challenge

import (
	"crypto/hmac"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const referrerCookieTTL = 10 * time.Minute

func (h *Handler) refCookieName() string {
	return h.cfg.CookieName + "_ref"
}

// maybeStoreReferrer saves an external http(s) Referer (origin + path, query
// stripped) into a short-lived, HMAC-signed, HttpOnly cookie so that a visitor
// bounced through a challenge does not lose the attribution of how they found
// the site. Only runs when -preserve-referrer is enabled.
func (h *Handler) maybeStoreReferrer(w http.ResponseWriter, r *http.Request, now time.Time) {
	if !h.cfg.PreserveReferrer {
		return
	}
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref == "" || len(ref) > 2048 || strings.ContainsAny(ref, "\r\n") {
		return
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return
	}
	// Same-site navigation is natural browser state, not external attribution.
	if strings.EqualFold(u.Host, r.Host) || strings.EqualFold(u.Hostname(), hostnameOnly(r.Host)) {
		return
	}
	clean := u.Scheme + "://" + u.Host
	if u.Path != "" && u.Path != "/" {
		clean += u.EscapedPath()
	}
	if len(clean) > 256 || hasControl(clean) {
		return
	}
	ip := h.cfg.ClientIP(r)
	expStr := strconv.FormatInt(now.Add(referrerCookieTTL).Unix(), 10)
	b64Ref := b64([]byte(clean))
	msg := strings.Join([]string{"blink-ref-v1", b64Ref, expStr, ipPrefix(ip)}, "|")
	mac, ok := h.cfg.Keys.mac(h.cfg.Keys.SigningID(), []byte(msg))
	if !ok {
		return
	}
	kidB64 := b64([]byte(h.cfg.Keys.SigningID()))
	val := strings.Join([]string{"r1", kidB64, b64Ref, expStr, b64(mac)}, ".")
	http.SetCookie(w, &http.Cookie{
		Name:     h.refCookieName(),
		Value:    val,
		Path:     "/",
		MaxAge:   int(referrerCookieTTL / time.Second),
		Expires:  now.Add(referrerCookieTTL),
		HttpOnly: true,
		Secure:   h.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// OriginalReferrer returns the stored, signature-verified original referrer
// for this visitor's network prefix.
func (h *Handler) OriginalReferrer(r *http.Request, ip netip.Addr, now time.Time) (string, bool) {
	if h == nil {
		return "", false
	}
	c, err := r.Cookie(h.refCookieName())
	if err != nil || len(c.Value) > 600 {
		return "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 5 || parts[0] != "r1" {
		return "", false
	}
	kidBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	refBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(refBytes) == 0 || len(refBytes) > 256 {
		return "", false
	}
	macGiven, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || len(macGiven) != sha256Size {
		return "", false
	}
	msg := strings.Join([]string{"blink-ref-v1", parts[2], parts[3], ipPrefix(ip)}, "|")
	want, ok := h.cfg.Keys.mac(string(kidBytes), []byte(msg))
	if !ok || !hmac.Equal(want, macGiven) {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || now.Unix() > exp {
		return "", false
	}
	return string(refBytes), true
}

// ClearReferrer expires the stored original-referrer cookie after its value
// has been replayed once onto the upstream request.
func (h *Handler) ClearReferrer(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.refCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		Secure:   h.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func hostnameOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}
