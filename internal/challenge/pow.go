package challenge

import (
	"crypto/sha256"
	"math/bits"
	"strings"
)

// powHash hashes the exact string the browser hashes: ticket + ":" + nonce.
func powHash(ticket, nonce string) [32]byte {
	return sha256.Sum256([]byte(ticket + ":" + nonce))
}

func leadingZeroBits(d [32]byte) int {
	n := 0
	for _, b := range d {
		if b == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(b)
		break
	}
	return n
}

func validNonce(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isMobileUA(ua string) bool {
	ua = strings.ToLower(ua)
	for _, token := range []string{"mobile", "android", "iphone", "ipod", "windows phone"} {
		if strings.Contains(ua, token) {
			return true
		}
	}
	return false
}
