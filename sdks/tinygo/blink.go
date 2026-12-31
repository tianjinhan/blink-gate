// Package blink is the TinyGo SDK for blink-gate WebAssembly plugins (ABI v1).
//
// Build plugins with:
//
//	tinygo build -target=wasip1 -gc=leaking -opt=z -no-debug -o plugin.wasm .
package blink

import "unsafe"

const ABIVersion = 1

const (
	Skip      = "skip"
	Match     = "match"
	Allow     = "allow"
	Challenge = "challenge"
	Deny      = "deny"
)

// Request holds the parsed fields passed by the blink-gate host.
type Request struct {
	IP      string
	Method  string
	Host    string
	Path    string
	UA      string
	Passed  string
	Config  string
	CSSLoad bool
	kv      []kvPair
}

type kvPair struct{ key, val string }

// Header looks up a request header case-insensitively (e.g. "x-api-key").
func (r *Request) Header(lowerName string) string {
	want := "header:" + asciiLower(lowerName)
	for _, p := range r.kv {
		if p.key == want {
			return p.val
		}
	}
	return ""
}

// Query returns the comma-joined values of a query parameter, or "".
func (r *Request) Query(key string) string {
	want := "query:" + key
	for _, p := range r.kv {
		if p.key == want {
			return p.val
		}
	}
	return ""
}

// HasPassed reports whether a signal (for example "challenge") is in passed.
func (r *Request) HasPassed(token string) bool {
	for _, p := range splitComma(r.Passed) {
		if p == token {
			return true
		}
	}
	return false
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func unescape(s string) string {
	b := []byte(s)
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) {
			h, hok := hexVal(b[i+1])
			l, lok := hexVal(b[i+2])
			if hok && lok {
				out = append(out, h*16+l)
				i += 2
				continue
			}
		}
		out = append(out, b[i])
	}
	return string(out)
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func parseRequest(src string) *Request {
	r := &Request{}
	for _, line := range splitLines(src) {
		eq := -1
		for i := 0; i < len(line); i++ {
			if line[i] == '=' {
				eq = i
				break
			}
		}
		if eq < 0 {
			continue
		}
		k := line[:eq]
		v := unescape(line[eq+1:])
		switch k {
		case "config":
			r.Config = v
		case "css_load":
			r.CSSLoad = line[eq+1:] == "1"
		case "host":
			r.Host = v
		case "ip":
			r.IP = v
		case "method":
			r.Method = v
		case "passed":
			r.Passed = v
		case "path":
			r.Path = v
		case "ua":
			r.UA = v
		default:
			r.kv = append(r.kv, kvPair{key: k, val: v})
		}
	}
	return r
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			line := s[start:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if line != "" {
				out = append(out, line)
			}
			start = i + 1
		}
	}
	return out
}

var (
	handler func(*Request) string
	arena   [262144]byte // 256 KiB BSS arena; zero file-size cost in .wasm
	bump    int
	outBuf  [64]byte
)

// Handle registers the plugin's decision function. Call it from main or init.
func Handle(fn func(*Request) string) {
	handler = fn
}

//export blink_abi_version
func blinkABIVersion() int32 { return ABIVersion }

//export blink_alloc
func blinkAlloc(size int32) int32 {
	if size < 0 {
		return -1
	}
	p := bump
	aligned := (int(size) + 7) &^ 7
	if p+aligned > len(arena) {
		return -1
	}
	bump = p + aligned
	return int32(uintptr(unsafe.Pointer(&arena[p])))
}

//export blink_decide
func blinkDecide(ptr int32, n int32) int64 {
	in := make([]byte, int(n))
	for i := 0; i < int(n); i++ {
		in[i] = *(*byte)(unsafe.Pointer(uintptr(ptr) + uintptr(i)))
	}
	req := parseRequest(string(in))
	res := Skip
	if handler != nil {
		res = handler(req)
	}
	if len(res) > 60 {
		res = res[:60]
	}
	for i := 0; i < len(res); i++ {
		outBuf[i] = res[i]
	}
	p := uint64(uintptr(unsafe.Pointer(&outBuf[0])))
	return int64((p << 32) | uint64(len(res)))
}
