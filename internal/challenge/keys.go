package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Keyring holds the HMAC signing keys. The first key in the file signs new
// tickets and cookies; every key in the file is accepted when verifying, so a
// key can be rotated by prepending the new key and removing the old one after
// one cookie lifetime.
type Keyring struct {
	ids  []string
	keys map[string][]byte
}

// LoadKeys reads a key file: one entry per line, either "kid=value" or a bare
// value (which gets the id "k1"). Values may be base64 (standard or raw URL) or
// hex, and must decode to at least 32 bytes; a 32-character plain string is also
// accepted as raw key material. Blank lines and '#' comments are skipped.
func LoadKeys(path string) (*Keyring, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeys(data)
}

// ParseKeys parses key file content.
func ParseKeys(data []byte) (*Keyring, error) {
	kr := &Keyring{keys: map[string][]byte{}}
	bare := 0
	for lineNo, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, val := "", line
		// A bare base64 key ends with "=" or "==" padding, which is not a kid
		// separator: only split when something follows that is more than
		// padding. `openssl rand -base64 32` produces exactly that shape.
		if eq := strings.IndexByte(line, '='); eq > 0 && strings.Trim(line[eq+1:], "=") != "" {
			id, val = strings.TrimSpace(line[:eq]), strings.TrimSpace(line[eq+1:])
		} else {
			bare++
			id = fmt.Sprintf("k%d", bare)
		}
		if id == "" || strings.ContainsAny(id, ". \t") {
			return nil, fmt.Errorf("line %d: invalid key id %q", lineNo+1, id)
		}
		if _, dup := kr.keys[id]; dup {
			return nil, fmt.Errorf("line %d: duplicate key id %q", lineNo+1, id)
		}
		key, ok := decodeKey(val)
		if !ok || len(key) < 32 {
			return nil, fmt.Errorf("line %d (key %q): key must be at least 32 bytes of base64, hex or raw characters", lineNo+1, id)
		}
		kr.ids = append(kr.ids, id)
		kr.keys[id] = key
	}
	if len(kr.ids) == 0 {
		return nil, fmt.Errorf("no keys found (expected one or more 'kid=<base64>' lines)")
	}
	return kr, nil
}

func decodeKey(s string) ([]byte, bool) {
	// Check hex before base64: a 64-char hex string is also valid base64 and
	// would decode into different bytes without an error.
	if len(s) >= 64 && len(s)%2 == 0 {
		if b, err := hex.DecodeString(s); err == nil && len(b) >= 32 {
			return b, true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) >= 32 {
			return b, true
		}
	}
	if len(s) >= 32 {
		return []byte(s), true
	}
	return nil, false
}

// SigningID is the kid used for newly issued tokens.
func (k *Keyring) SigningID() string {
	if k == nil || len(k.ids) == 0 {
		return ""
	}
	return k.ids[0]
}

func (k *Keyring) mac(id string, msg []byte) ([]byte, bool) {
	if k == nil {
		return nil, false
	}
	key, ok := k.keys[id]
	if !ok {
		return nil, false
	}
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil), true
}
