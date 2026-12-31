package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type ticketData struct {
	kid     string
	iat     int64
	exp     int64
	mode    string // "pow", "quiz" or "metarefresh"
	bits    int
	seed    []byte // 16 random bytes
	seedStr string // raw base64url of seed, as written in the token
	raw     string // original token, used as part of the PoW input
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func (h *Handler) issueTicket(mode string, ip netip.Addr, ua string, now time.Time) (string, error) {
	return h.issueTicketWithBits(mode, ip, ua, 0, now)
}

func (h *Handler) issueTicketWithBits(mode string, ip netip.Addr, ua string, bitsOverride int, now time.Time) (string, error) {
	kid := h.cfg.Keys.SigningID()
	iat := now.Unix()
	exp := now.Add(h.cfg.TicketTTL).Unix()
	bitsN := 0
	if mode == "pow" {
		bitsN = h.cfg.Bits
		if h.cfg.MobileBits > 0 && isMobileUA(ua) {
			bitsN = h.cfg.MobileBits
		}
		if bitsOverride > 0 {
			bitsN = bitsOverride
		}
	}
	seed, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	kidB64 := b64([]byte(kid))
	seedStr := b64(seed)
	iatStr := strconv.FormatInt(iat, 10)
	expStr := strconv.FormatInt(exp, 10)
	bitsStr := strconv.Itoa(bitsN)
	msg := ticketMACInput(kid, iatStr, expStr, mode, bitsStr, seedStr, ipPrefix(ip))
	mac, ok := h.cfg.Keys.mac(kid, []byte(msg))
	if !ok {
		return "", fmt.Errorf("signing key %q not found", kid)
	}
	token := strings.Join([]string{"t1", kidB64, iatStr, expStr, mode, bitsStr, seedStr, b64(mac)}, ".")
	return token, nil
}

func ticketMACInput(kid, iat, exp, mode, bitsStr, seedStr, ipB string) string {
	return strings.Join([]string{"blink-ticket-v1", kid, iat, exp, mode, bitsStr, seedStr, ipB}, "|")
}

func (h *Handler) parseTicket(raw string, ip netip.Addr, now time.Time) (ticketData, string) {
	if len(raw) > 512 {
		return ticketData{}, "malformed"
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 8 || parts[0] != "t1" {
		return ticketData{}, "malformed"
	}
	kidBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ticketData{}, "malformed"
	}
	kid := string(kidBytes)
	seed, err := base64.RawURLEncoding.DecodeString(parts[6])
	if err != nil || len(seed) != 16 {
		return ticketData{}, "malformed"
	}
	macGiven, err := base64.RawURLEncoding.DecodeString(parts[7])
	if err != nil {
		return ticketData{}, "malformed"
	}
	bitsN, err := strconv.Atoi(parts[5])
	if err != nil || bitsN < 0 || bitsN > 40 {
		return ticketData{}, "malformed"
	}
	msg := ticketMACInput(kid, parts[2], parts[3], parts[4], parts[5], parts[6], ipPrefix(ip))
	want, ok := h.cfg.Keys.mac(kid, []byte(msg))
	if !ok || !hmac.Equal(want, macGiven) {
		return ticketData{}, "forged"
	}
	iat, err1 := strconv.ParseInt(parts[2], 10, 64)
	exp, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil {
		return ticketData{}, "malformed"
	}
	if now.Unix() > exp || now.Unix() < iat-5 {
		return ticketData{}, "expired"
	}
	mode := parts[4]
	if !validTicketMode(mode) {
		return ticketData{}, "malformed"
	}
	return ticketData{
		kid: kid, iat: iat, exp: exp, mode: mode, bits: bitsN,
		seed: seed, seedStr: parts[6], raw: raw,
	}, ""
}

func ipPrefix(ip netip.Addr) string {
	if !ip.IsValid() {
		return "unknown"
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 24).Masked().String()
	}
	return netip.PrefixFrom(ip, 48).Masked().String()
}

func (h *Handler) cookieBindString(ip netip.Addr, ua string) string {
	switch h.cfg.CookieBind {
	case "ip+ua":
		sum := sha256.Sum256([]byte(ua))
		return ipPrefix(ip) + "|ua:" + hex.EncodeToString(sum[:8])
	case "none":
		return "any"
	default: // "ip"
		return ipPrefix(ip)
	}
}

func (h *Handler) issueCookie(ip netip.Addr, ua, method string, now time.Time) (value string, maxAge int, err error) {
	kid := h.cfg.Keys.SigningID()
	ttl := h.cfg.CookieTTL
	switch method {
	case "quiz":
		if h.cfg.QuizCookieTTL > 0 {
			ttl = h.cfg.QuizCookieTTL
		}
	case "metarefresh":
		if h.cfg.MetaCookieTTL > 0 {
			ttl = h.cfg.MetaCookieTTL
		}
	case "css":
		if h.cfg.CSSCookieTTL > 0 {
			ttl = h.cfg.CSSCookieTTL
		}
	}
	exp := now.Add(ttl).Unix()
	expStr := strconv.FormatInt(exp, 10)
	msg := cookieMACInput(kid, expStr, method, h.cookieBindString(ip, ua))
	mac, ok := h.cfg.Keys.mac(kid, []byte(msg))
	if !ok {
		return "", 0, fmt.Errorf("signing key %q not found", kid)
	}
	return strings.Join([]string{"c1", b64([]byte(kid)), expStr, method, b64(mac)}, "."), int(ttl.Seconds()), nil
}

func cookieMACInput(kid, expStr, method, bind string) string {
	return strings.Join([]string{"blink-cookie-v1", kid, expStr, method, bind}, "|")
}

// VerifyCookie reports whether the request carries a valid challenge cookie.
// The method returned is "pow", "quiz" or "metarefresh" for logging.
func (h *Handler) VerifyCookie(r *http.Request, ip netip.Addr, ua string) (string, bool) {
	return h.verifyCookieAt(r, ip, ua, time.Now())
}

func validTicketMode(mode string) bool {
	return mode == "pow" || mode == "quiz" || mode == "metarefresh"
}

// validPassMethod lists methods that may satisfy `verified: [challenge]`.
// The CSS-probe cookie ("css") is deliberately NOT a pass method.
func validPassMethod(method string) bool {
	return method == "pow" || method == "quiz" || method == "metarefresh"
}

func (h *Handler) verifyCookieValue(val string, ip netip.Addr, ua string, now time.Time) (string, bool) {
	return h.verifyCookieMethod(val, ip, ua, now, validPassMethod)
}

func (h *Handler) verifyCookieMethod(val string, ip netip.Addr, ua string, now time.Time, okMethod func(string) bool) (string, bool) {
	parts := strings.Split(val, ".")
	if len(parts) != 5 || parts[0] != "c1" {
		return "", false
	}
	kidBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	kid := string(kidBytes)
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || now.Unix() > exp {
		return "", false
	}
	method := parts[3]
	if !okMethod(method) {
		return "", false
	}
	macGiven, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return "", false
	}
	msg := cookieMACInput(kid, parts[2], method, h.cookieBindString(ip, ua))
	want, ok := h.cfg.Keys.mac(kid, []byte(msg))
	if !ok || !hmac.Equal(want, macGiven) {
		return "", false
	}
	return method, true
}
