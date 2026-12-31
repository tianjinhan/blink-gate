package challenge

import (
	"crypto/hmac"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// HintTTL bounds how long a signed challenge hint from /check stays usable on
// /challenge. It is a hand-off token, not a credential: passing it still means
// solving a challenge.
const defaultHintTTL = 60 * time.Second

func (h *Handler) hintTTL() time.Duration {
	if h.cfg.HintTTL > 0 {
		return h.cfg.HintTTL
	}
	return defaultHintTTL
}

// SignHint mints an HMAC-signed, IP-prefix-bound difficulty/method hint for
// /check's X-Blink-Challenge-Hint response header. Because the signature covers
// method, bits, expiry and the caller's network prefix, a visitor cannot edit
// bits=22 down to bits=4 or replay another network's harder hint.
func (h *Handler) SignHint(ip netip.Addr, ua, method string, bits int) (string, error) {
	return h.signHintAt(ip, ua, method, bits, time.Now())
}

func (h *Handler) signHintAt(ip netip.Addr, ua, method string, bits int, now time.Time) (string, error) {
	if method == "" {
		method = h.cfg.DefaultMethod
	}
	switch method {
	case "pow", "quiz", "metarefresh":
	default:
		return "", fmt.Errorf("challenge: invalid hint method %q", method)
	}
	if method != "pow" {
		bits = 0
	} else if bits == 0 {
		bits = h.bitsFor(ua)
	}
	if method == "pow" && (bits < 4 || bits > 30) {
		return "", fmt.Errorf("challenge: hint bits %d out of range (4..30)", bits)
	}
	kid := h.cfg.Keys.SigningID()
	expStr := strconv.FormatInt(now.Add(h.hintTTL()).Unix(), 10)
	bitsStr := strconv.Itoa(bits)
	msg := hintMACInput(kid, expStr, method, bitsStr, ipPrefix(ip))
	mac, ok := h.cfg.Keys.mac(kid, []byte(msg))
	if !ok {
		return "", fmt.Errorf("signing key %q not found", kid)
	}
	return strings.Join([]string{"h1", b64([]byte(kid)), expStr, method, bitsStr, b64(mac)}, "."), nil
}

// ParseHint verifies a hint presented to /challenge. It returns ok=false for
// any malformed, forged or expired token (or out-of-range bits inside a valid
// envelope). Callers must treat ok=false as "no override" (global defaults),
// never as an instruction to trust the unsigned numbers in the URL.
func (h *Handler) ParseHint(raw string, ip netip.Addr, now time.Time) (method string, bits int, ok bool) {
	if len(raw) > 512 || raw == "" {
		return "", 0, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 6 || parts[0] != "h1" {
		return "", 0, false
	}
	kidBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", 0, false
	}
	macGiven, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil || len(macGiven) != sha256Size {
		return "", 0, false
	}
	kid := string(kidBytes)
	msg := hintMACInput(kid, parts[2], parts[3], parts[4], ipPrefix(ip))
	want, kerr := h.cfg.Keys.mac(kid, []byte(msg))
	if !kerr || !hmac.Equal(want, macGiven) {
		return "", 0, false
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || now.Unix() > exp || exp-now.Unix() > int64(h.hintTTL().Seconds())+5 {
		return "", 0, false
	}
	method = parts[3]
	bits, err = strconv.Atoi(parts[4])
	if err != nil {
		return "", 0, false
	}
	switch method {
	case "pow":
		if bits < 4 || bits > 30 {
			return "", 0, false
		}
	case "quiz", "metarefresh":
		if bits != 0 {
			return "", 0, false
		}
	default:
		return "", 0, false
	}
	return method, bits, true
}

const sha256Size = 32

func hintMACInput(kid, exp, method, bitsStr, ipB string) string {
	return strings.Join([]string{"blink-hint-v1", kid, exp, method, bitsStr, ipB}, "|")
}
