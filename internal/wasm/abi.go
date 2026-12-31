// Package wasm embeds the WebAssembly host runtime for blink-gate plugins.
package wasm

import (
	"sort"
	"strings"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

// ABIVersion is the guest-host plugin ABI version reported by blink_abi_version.
const ABIVersion = 1

// Guest return tokens for blink_decide.
const (
	VerdictSkip      = "skip"
	VerdictMatch     = "match"
	VerdictAllow     = "allow"
	VerdictChallenge = "challenge"
	VerdictDeny      = "deny"
)

// MaxOutputLen is the maximum byte length of a guest verdict string.
const MaxOutputLen = 64

// EscapeValue percent-encodes '%', LF and CR so each field occupies exactly one
// line in the guest input block. Decoders unescape %25, %0A and %0D (case-insensitive hex).
func EscapeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '%':
			b.WriteString("%25")
		case '\n':
			b.WriteString("%0A")
		case '\r':
			b.WriteString("%0D")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// EncodeInput serializes a policy request into newline-delimited key=value lines
// for blink_decide. Keys are deterministic (sorted header and query keys), so
// tests and guest parsers can rely on stable ordering. Each line's value has
// percent, LF and CR escaped by EscapeValue.
//
// Keys:
//   - config: the plugin's `config:` string from policy.yaml
//   - ip, method, host, path, ua: standard request fields
//   - css_load: "1" or "0"
//   - passed: comma-separated passed signals (for example "challenge")
//   - header:<lowercase-name>: comma-joined values for that header
//   - query:<key>: comma-joined values for that exact query key
func EncodeInput(req policy.Request, config string) []byte {
	css := "0"
	if req.CSSLoad {
		css = "1"
	}
	ip := ""
	if req.IP.IsValid() {
		ip = req.IP.String()
	}

	var lines []string
	lines = append(lines,
		"config="+EscapeValue(config),
		"css_load="+css,
		"host="+EscapeValue(req.Host),
		"ip="+EscapeValue(ip),
		"method="+EscapeValue(req.Method),
		"passed="+EscapeValue(strings.Join(req.Passed, ",")),
		"path="+EscapeValue(req.Path),
		"ua="+EscapeValue(req.UA),
	)

	// Merge header values across differently-cased keys under a lowercase name.
	// Iterate original keys in sorted order so merged value order is deterministic.
	origKeys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		origKeys = append(origKeys, k)
	}
	sort.Strings(origKeys)
	headerKeys := make(map[string][]string, len(req.Headers))
	var lowerNames []string
	for _, k := range origKeys {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		if _, seen := headerKeys[lk]; !seen {
			lowerNames = append(lowerNames, lk)
		}
		headerKeys[lk] = append(headerKeys[lk], req.Headers[k]...)
	}
	sort.Strings(lowerNames)
	for _, lk := range lowerNames {
		lines = append(lines, "header:"+lk+"="+EscapeValue(strings.Join(headerKeys[lk], ",")))
	}

	qKeys := make([]string, 0, len(req.Query))
	for k := range req.Query {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	for _, k := range qKeys {
		lines = append(lines, "query:"+k+"="+EscapeValue(strings.Join(req.Query[k], ",")))
	}

	return []byte(strings.Join(lines, "\n") + "\n")
}

// validVerdict reports whether a trimmed guest output string is one of the
// five protocol tokens.
func validVerdict(s string) bool {
	switch s {
	case VerdictSkip, VerdictMatch, VerdictAllow, VerdictChallenge, VerdictDeny:
		return true
	}
	return false
}
