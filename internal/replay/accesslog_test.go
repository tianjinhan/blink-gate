package replay

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func mustParsePolicy(t *testing.T, y string) *policy.Policy {
	t.Helper()
	p, err := policy.ParseWith([]byte(y), nil)
	if err != nil {
		t.Fatalf("ParseWith: %v", err)
	}
	return p
}

func TestSummarizeAccessCombinedAndQuery(t *testing.T) {
	p := mustParsePolicy(t, `
version: 1
default: allow
rules:
  - name: preview-bots
    match:
      query: { preview: ["^1$"] }
    action: challenge
  - name: deny-bots
    match:
      ua: ["BadBot"]
    action: deny
`)
	in := strings.Join([]string{
		`203.0.113.1 - - [31/Dec/2026:10:00:01 +0800] "GET /a?preview=1 HTTP/1.1" 200 123 "-" "Mozilla/5.0"`,
		`198.51.100.2 - alice [31/Dec/2026:10:00:02 +0800] "GET /b HTTP/1.1" 404 12 "-" "BadBot/1.0"`,
		`not an access log line at all`,
		`203.0.113.3 - - [31/Dec/2026:10:00:03 +0800] "-" 400 0 "-" "-"`,
		``,
	}, "\n")

	s, err := SummarizeAccess(strings.NewReader(in), Options{LogFormat: "nginx-combined"}, p)
	if err != nil {
		t.Fatalf("SummarizeAccess: %v", err)
	}
	if s.Replayed != 2 || s.Skipped != 2 {
		t.Fatalf("replayed=%d skipped=%d, want 2 and 2", s.Replayed, s.Skipped)
	}
	if s.CandidateActions["challenge"] != 1 || s.CandidateActions["deny"] != 1 {
		t.Fatalf("candidate actions wrong: %+v", s.CandidateActions)
	}
	// Status matrix: 200 -> 1 challenge, 404 -> 1 deny.
	if s.StatusMatrix[200]["challenge"] != 1 || s.StatusMatrix[404]["deny"] != 1 {
		t.Fatalf("status matrix wrong: %+v", s.StatusMatrix)
	}
	var out bytes.Buffer
	renderAccess(&out, "combined.log", s, Options{Top: 5}, p)
	if !strings.Contains(out.String(), "requests replayed\t2 (bad lines skipped: 2)") {
		t.Fatalf("renderAccess missing totals:\n%s", out.String())
	}
}

func TestReplayRunGzipAndCombinedAlias(t *testing.T) {
	p := mustParsePolicy(t, "version: 1\ndefault: deny\nrules: []\n")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	gw.Write([]byte("192.0.2.10 - - [31/Dec/2026:10:00:01 +0800] \"GET / HTTP/1.1\" 200 10 \"-\" \"curl/8.0\"\n"))
	gw.Close()

	s, err := SummarizeAccess(mustGunzipReader(t, gzBuf.Bytes()), Options{LogFormat: "nginx-main"}, p)
	if err != nil || s.Replayed != 1 || s.CandidateActions["deny"] != 1 {
		t.Fatalf("gzip access replay got %+v err=%v", s, err)
	}
}

func mustGunzipReader(t *testing.T, raw []byte) io.Reader {
	t.Helper()
	out, ok, err := maybeGunzip(bytes.NewReader(raw))
	if err != nil || !ok {
		t.Fatalf("maybeGunzip: ok=%v err=%v", ok, err)
	}
	return out
}

func TestCustomLogFormatAndXFFAndHeaders(t *testing.T) {
	p := mustParsePolicy(t, `
version: 1
default: allow
rules:
  - name: xff-owner
    match:
      ip: ["9.9.9.0/24"]
    action: allow
  - name: hdr-deny
    match:
      headers: { X-Block: ["^yes$"] }
    action: deny
`)
	format := `$remote_addr - [$time_local] "$request" $status "$http_user_agent" "$http_x_block" "$http_x_forwarded_for"`
	re, vars, err := compileLogFormat(format)
	if err != nil {
		t.Fatalf("compileLogFormat: %v", err)
	}
	// First request: XFF has 9.9.9.5 -> with UseXFF=true matches xff-owner (allow).
	// Second request: X-Block: yes -> hdr-deny unless first rule wins.
	line1 := `10.0.0.1 - [31/Dec/2026:10:00:01 +0800] "GET /p HTTP/1.1" 200 "curl/8" "-" "9.9.9.5, 10.0.0.1"`
	line2 := `10.0.0.1 - [31/Dec/2026:10:00:02 +0800] "GET /q HTTP/1.1" 200 "curl/8" "yes" "-"`

	s, err := SummarizeAccess(strings.NewReader(line1+"\n"+line2+"\n"), Options{
		LogFormatString: format, UseXFF: true,
	}, p)
	_ = re
	_ = vars
	if err != nil {
		t.Fatalf("SummarizeAccess custom: %v", err)
	}
	// line1 matches xff-owner -> allow. line2 XFF is "-", X-Block=yes -> deny.
	if s.CandidateActions["allow"] != 1 || s.CandidateActions["deny"] != 1 {
		t.Fatalf("custom header/xff replay unexpected: %+v", s.CandidateActions)
	}

	// Without -xff, remote_addr is 10.0.0.1 so line1 falls through xff-owner and stays allow via default.
	s2, err := SummarizeAccess(strings.NewReader(line1+"\n"), Options{LogFormatString: format}, p)
	if err != nil || s2.CandidateActions["allow"] != 1 {
		t.Fatalf("without xff unexpected: %+v err=%v", s2, err)
	}
	// Malformed format string (no variables) rejected with clear error.
	if _, _, err := compileLogFormat("plain literal"); err == nil {
		t.Fatal("expected error for format with no variables")
	}
}

func TestNginxJSONFormatAndSuggestedLogfmt(t *testing.T) {
	p := mustParsePolicy(t, "version: 1\ndefault: allow\nrules:\n  - name: block-post\n    match:\n      method: [POST]\n    action: challenge\n")
	// Both quoted status (escape=json) and numeric status parse.
	in := `{"ts":"2026-12-31T10:00:01+08:00","remote_addr":"203.0.113.7","host":"example.com","request_method":"POST","request_uri":"/login?a=1","http_user_agent":"curl/8","status":"401"}` + "\n" +
		`{"time_local":"31/Dec/2026:10:00:02 +0800","remote_addr":"203.0.113.8","method":"GET","uri":"/ok","status":200}` + "\n"
	s, err := SummarizeAccess(strings.NewReader(in), Options{LogFormat: "nginx-json"}, p)
	if err != nil {
		t.Fatalf("SummarizeAccess json: %v", err)
	}
	if s.Replayed != 2 || s.CandidateActions["challenge"] != 1 || s.CandidateActions["allow"] != 1 || s.Skipped != 0 {
		t.Fatalf("json access stats wrong: %+v", s)
	}
	snippet := SuggestedNginxLogFormat("")
	if !strings.Contains(snippet, "log_format blink_json escape=json") {
		t.Fatalf("unexpected logfmt snippet: %s", snippet)
	}
	if _, ok := (Options{}).AccessFormat(); ok {
		t.Fatal("default Options must select legacy blink-json replay")
	}
}
