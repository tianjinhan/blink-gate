package replay

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

// Access log formats accepted by Options.LogFormat. An empty value (or
// "blink-json") keeps the decision-log replay behaviour.
const (
	FormatBlinkJSON     = "blink-json"
	FormatNginxCombined = "nginx-combined"
	FormatNginxMain     = "nginx-main"
	FormatNginxJSON     = "nginx-json"
	FormatCustom        = "custom"
)

// AccessFormat normalizes opt.LogFormat; custom format strings select custom
// parsing. The boolean reports whether this is an access-log replay.
func (opt Options) AccessFormat() (string, bool) {
	if opt.LogFormatString != "" {
		return FormatCustom, true
	}
	switch strings.ToLower(strings.TrimSpace(opt.LogFormat)) {
	case "", "blink", "blink-json", "decision", "decisions", "decisions.jsonl":
		return FormatBlinkJSON, false
	case "nginx-combined", "combined":
		return FormatNginxCombined, true
	case "nginx-main", "main":
		return FormatNginxMain, true
	case "nginx-json", "json":
		return FormatNginxJSON, true
	default:
		return strings.ToLower(strings.TrimSpace(opt.LogFormat)), true
	}
}

type accessRecord struct {
	ip      string
	xff     string
	host    string
	method  string
	uri     string
	ua      string
	status  int
	hasTime bool
	ts      time.Time
	headers map[string][]string
}

var errMalformedLine = errors.New("malformed log line")

// maybeGunzip transparently decompresses gzip streams (detected by the 1f 8b
// magic bytes, works for both files and piped stdin).
func maybeGunzip(r io.Reader) (io.Reader, bool, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, false, err
		}
		return gz, true, nil
	}
	return br, false, nil
}

// SummarizeAccess parses web-server access logs from r and evaluates every
// parseable request against candidate policy p.
func SummarizeAccess(r io.Reader, opt Options, p *policy.Policy) (*Summary, error) {
	if opt.Top <= 0 {
		opt.Top = 10
	}
	format, ok := opt.AccessFormat()
	if !ok {
		return nil, errors.New("internal: SummarizeAccess called with blink-json format")
	}
	var customParser *regexp.Regexp
	var customVars []string
	var err error
	if format == FormatCustom {
		customParser, customVars, err = compileLogFormat(opt.LogFormatString)
		if err != nil {
			return nil, err
		}
	} else if format != FormatNginxCombined && format != FormatNginxMain && format != FormatNginxJSON {
		return nil, fmt.Errorf("unknown -log-format %q (want blink-json, nginx-combined, nginx-main, nginx-json or -log-format-string)", opt.LogFormat)
	}

	s := &Summary{
		Format:           format,
		Matrix:           map[string]map[string]int{},
		PolicyHashes:     map[string]int{},
		LoggedModes:      map[string]int{},
		CandidateActions: map[string]int{},
		RestrictedRules:  map[string]int{},
		StatusMatrix:     map[int]map[string]int{},
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec accessRecord
		switch format {
		case FormatNginxCombined, FormatNginxMain:
			rec, err = parseCombinedLine(line)
		case FormatNginxJSON:
			rec, err = parseJSONAccessLine(line)
		default:
			rec, err = parseCustomLine(line, customParser, customVars)
		}
		if err != nil {
			s.Skipped++
			continue
		}
		act := replayAccessRecord(rec, opt, p)
		actRec(s, act, rec.status)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func replayAccessRecord(rec accessRecord, opt Options, p *policy.Policy) policy.Verdict {
	ipStr := strings.TrimSpace(rec.ip)
	if opt.UseXFF && strings.TrimSpace(rec.xff) != "" {
		ipStr = strings.TrimSpace(strings.Split(rec.xff, ",")[0])
	}
	var ip netip.Addr
	if addr, err := netip.ParseAddr(ipStr); err == nil {
		ip = addr.Unmap()
	} else if host, _, serr := net.SplitHostPort(ipStr); serr == nil {
		if a2, err2 := netip.ParseAddr(host); err2 == nil {
			ip = a2.Unmap()
		}
	}

	ckPath := rec.uri
	q := url.Values{}
	if i := strings.IndexByte(rec.uri, '?'); i >= 0 {
		ckPath = rec.uri[:i]
		if parsed, err := url.ParseQuery(rec.uri[i+1:]); err == nil {
			q = parsed
		}
	}
	req := policy.Request{
		IP:      ip,
		UA:      rec.ua,
		Path:    ckPath,
		Host:    rec.host,
		Method:  strings.ToUpper(strings.TrimSpace(rec.method)),
		Headers: rec.headers,
		Query:   q,
	}
	if rec.hasTime {
		return p.DecideAt(req, rec.ts)
	}
	return p.Decide(req)
}

func actRec(s *Summary, v policy.Verdict, status int) {
	s.Replayed++
	act := string(v.Action)
	s.CandidateActions[act]++
	s.RestrictedRules[v.Rule]++
	// Count every non-default/non-allow rule only in RestrictedRules when it
	// restricts; keep rule transition map filled so Summary stays self-contained.
	if m := s.Matrix["access-log"]; m == nil {
		m = map[string]int{}
		s.Matrix["access-log"] = m
	}
	s.Matrix["access-log"][act]++

	if s.StatusMatrix == nil {
		s.StatusMatrix = map[int]map[string]int{}
	}
	if s.StatusMatrix[status] == nil {
		s.StatusMatrix[status] = map[string]int{}
	}
	s.StatusMatrix[status][act]++
}

// parseCombinedLine parses Apache/nginx "combined" and nginx default "main"
// layout (both are: $remote_addr - $remote_user [$time_local] "$request" $status
// $body_bytes_sent "$http_referer" "$http_user_agent").
func parseCombinedLine(line string) (accessRecord, error) {
	var rec accessRecord
	rest := strings.TrimLeft(line, " ")
	readToken := func() (string, bool) {
		rest = strings.TrimLeft(rest, " ")
		i := strings.IndexByte(rest, ' ')
		if i < 0 {
			if rest == "" {
				return "", false
			}
			t := rest
			rest = ""
			return t, true
		}
		t := rest[:i]
		rest = rest[i+1:]
		return t, true
	}
	readQuoted := func() (string, bool) {
		rest = strings.TrimLeft(rest, " ")
		if !strings.HasPrefix(rest, "\"") {
			return "", false
		}
		s := rest[1:]
		for i := 0; i < len(s); i++ {
			if s[i] == '"' && (i == 0 || s[i-1] != '\\') {
				t := s[:i]
				rest = s[i+1:]
				return t, true
			}
		}
		return "", false
	}

	ip, ok1 := readToken()
	_, ok2 := readToken() // ident ("-")
	_, ok3 := readToken() // authuser ("-")
	if !ok1 || !ok2 || !ok3 {
		return rec, errMalformedLine
	}
	rest = strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(rest, "[") {
		return rec, errMalformedLine
	}
	endBracket := strings.IndexByte(rest, ']')
	if endBracket < 0 {
		return rec, errMalformedLine
	}
	timeStr := rest[1:endBracket]
	rest = rest[endBracket+1:]

	reqStr, ok := readQuoted()
	if !ok {
		return rec, errMalformedLine
	}
	statusStr, ok := readToken()
	if !ok {
		return rec, errMalformedLine
	}
	status, err := strconv.Atoi(statusStr)
	if err != nil || status < 100 || status > 999 {
		return rec, errMalformedLine
	}
	if _, ok := readToken(); !ok { // body_bytes_sent
		return rec, errMalformedLine
	}
	if _, ok := readQuoted(); !ok { // referer
		return rec, errMalformedLine
	}
	ua, ok := readQuoted()
	if !ok {
		return rec, errMalformedLine
	}
	method, uri, ok := splitRequestField(reqStr)
	if !ok {
		return rec, errMalformedLine
	}
	rec.ip = ip
	rec.ua = ua
	rec.status = status
	rec.method = method
	rec.uri = uri
	if ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", strings.TrimSpace(timeStr)); err == nil {
		rec.ts = ts
		rec.hasTime = true
	}
	return rec, nil
}

func splitRequestField(req string) (method, uri string, ok bool) {
	if req == "" || req == "-" {
		return "", "", false
	}
	parts := strings.Fields(req)
	if len(parts) == 3 {
		return parts[0], parts[1], true
	}
	if len(parts) == 2 {
		return parts[0], parts[1], true
	}
	return "", "", false
}

func parseJSONAccessLine(line string) (accessRecord, error) {
	var rec accessRecord
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return rec, errMalformedLine
	}
	strVal := func(k string) string {
		switch v := m[k].(type) {
		case string:
			return v
		case json.Number:
			return v.String()
		default:
			return ""
		}
	}
	rec.ip = firstNonEmpty(strVal("remote_addr"), strVal("ip"), strVal("client_ip"), strVal("client"))
	rec.xff = firstNonEmpty(strVal("http_x_forwarded_for"), strVal("xff"))
	rec.host = firstNonEmpty(strVal("host"), strVal("$host"))
	rec.method = firstNonEmpty(strVal("request_method"), strVal("method"))
	rec.ua = firstNonEmpty(strVal("http_user_agent"), strVal("ua"))
	rec.uri = firstNonEmpty(strVal("request_uri"), strVal("uri"))
	statusStr := strVal("status")
	status, err := strconv.Atoi(statusStr)
	if err != nil {
		return rec, errMalformedLine
	}
	rec.status = status
	if rec.method == "" || rec.uri == "" {
		if mth, u, ok := splitRequestField(strVal("request")); ok {
			if rec.method == "" {
				rec.method = mth
			}
			if rec.uri == "" {
				rec.uri = u
			}
		}
	}
	if rec.uri == "" {
		return rec, errMalformedLine
	}
	if qs := strVal("query_string"); qs != "" && !strings.Contains(rec.uri, "?") {
		rec.uri += "?" + qs
	}
	if tsStr := firstNonEmpty(strVal("time_iso8601"), strVal("ts")); tsStr != "" {
		if ts, err := time.Parse(time.RFC3339, tsStr); err == nil {
			rec.ts, rec.hasTime = ts, true
		}
	} else if tl := strVal("time_local"); tl != "" {
		if ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", strings.TrimSpace(tl)); err == nil {
			rec.ts, rec.hasTime = ts, true
		}
	}
	// Any http_* key also feeds match.headers (for custom JSON logs).
	headers := map[string][]string{}
	for k := range m {
		if strings.HasPrefix(k, "http_") && k != "http_x_forwarded_for" && k != "http_user_agent" {
			if v := strVal(k); v != "" && v != "-" {
				canon := http.CanonicalHeaderKey(strings.ReplaceAll(strings.TrimPrefix(k, "http_"), "_", "-"))
				headers[canon] = append(headers[canon], v)
			}
		}
	}
	if len(headers) > 0 {
		rec.headers = headers
	}
	return rec, nil
}

var nginxVarRe = regexp.MustCompile(`\$\{?[A-Za-z0-9_]+\}?`)

// compileLogFormat compiles an nginx log_format string into an anchored regular
// expression with literal separators quoted and variables captured positionally.
func compileLogFormat(format string) (*regexp.Regexp, []string, error) {
	trimmed := strings.TrimSpace(format)
	if trimmed == "" {
		return nil, nil, errors.New("empty -log-format-string")
	}
	locs := nginxVarRe.FindAllStringIndex(trimmed, -1)
	if len(locs) == 0 {
		return nil, nil, errors.New("-log-format-string contains no $variable references")
	}
	vars := make([]string, 0, len(locs))
	var sb strings.Builder
	sb.WriteString("^")
	lastEnd := 0
	for i, loc := range locs {
		literal := trimmed[lastEnd:loc[0]]
		varName := strings.TrimSuffix(strings.TrimPrefix(trimmed[loc[0]:loc[1]], "$"), "}")
		varName = strings.TrimSuffix(strings.TrimPrefix(varName, "{"), "}")
		sb.WriteString(regexp.QuoteMeta(literal))
		// Non-greedy capture up to the next literal separator; greedy at the end.
		if i == len(locs)-1 {
			sb.WriteString("(.*)")
		} else {
			sb.WriteString("(.*?)")
		}
		vars = append(vars, varName)
		lastEnd = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(trimmed[lastEnd:]))
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil, nil, fmt.Errorf("compiling -log-format-string: %w", err)
	}
	return re, vars, nil
}

func parseCustomLine(line string, re *regexp.Regexp, vars []string) (accessRecord, error) {
	m := re.FindStringSubmatch(line)
	if m == nil {
		return accessRecord{}, errMalformedLine
	}
	rec := accessRecord{headers: map[string][]string{}}
	vals := map[string]string{}
	for i, name := range vars {
		vals[name] = m[i+1]
	}
	rec.ip = vals["remote_addr"]
	rec.xff = vals["http_x_forwarded_for"]
	rec.host = vals["host"]
	rec.ua = vals["http_user_agent"]
	rec.method = vals["request_method"]
	rec.uri = vals["request_uri"]
	if rec.uri == "" {
		if p, ok := vals["uri"]; ok {
			rec.uri = p
			if qs := vals["query_string"]; qs != "" && !strings.Contains(rec.uri, "?") {
				rec.uri += "?" + qs
			}
		}
	}
	if rec.method == "" || rec.uri == "" {
		if mth, u, ok := splitRequestField(vals["request"]); ok {
			if rec.method == "" {
				rec.method = mth
			}
			if rec.uri == "" {
				rec.uri = u
			}
		}
	}
	statusStr := strings.TrimSpace(vals["status"])
	if statusStr == "" || statusStr == "-" {
		// Status is optional in a custom format; treat absent status as 200 so
		// status-less log formats still replay.
		if _, present := vals["status"]; !present {
			rec.status = 200
		} else {
			return rec, errMalformedLine
		}
	} else {
		st, err := strconv.Atoi(statusStr)
		if err != nil {
			return rec, errMalformedLine
		}
		rec.status = st
	}
	if rec.uri == "" {
		return rec, errMalformedLine
	}
	for name, val := range vals {
		if strings.HasPrefix(name, "http_") && val != "" && val != "-" &&
			name != "http_user_agent" && name != "http_x_forwarded_for" {
			canon := http.CanonicalHeaderKey(strings.ReplaceAll(strings.TrimPrefix(name, "http_"), "_", "-"))
			rec.headers[canon] = append(rec.headers[canon], val)
		}
	}
	if len(rec.headers) == 0 {
		rec.headers = nil
	}
	if tl := strings.TrimSpace(vals["time_local"]); tl != "" && tl != "-" {
		if ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", tl); err == nil {
			rec.ts, rec.hasTime = ts, true
		}
	}
	if tiso := strings.TrimSpace(vals["time_iso8601"]); tiso != "" && tiso != "-" && !rec.hasTime {
		if ts, err := time.Parse(time.RFC3339, tiso); err == nil {
			rec.ts, rec.hasTime = ts, true
		}
	}
	return rec, nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// SuggestedLogFormatName is the nginx log_format name emitted by `blink logfmt`.
const SuggestedLogFormatName = "blink_json"

// SuggestedNginxLogFormat renders the `log_format` snippet matching
// -log-format nginx-json. All values are quoted strings so escape=json output
// is always syntactically valid JSON.
func SuggestedNginxLogFormat(name string) string {
	if strings.TrimSpace(name) == "" {
		name = SuggestedLogFormatName
	}
	fields := []string{
		`"ts":"$time_iso8601"`,
		`"remote_addr":"$remote_addr"`,
		`"http_x_forwarded_for":"$http_x_forwarded_for"`,
		`"host":"$host"`,
		`"request_method":"$request_method"`,
		`"request_uri":"$request_uri"`,
		`"http_user_agent":"$http_user_agent"`,
		`"status":"$status"`,
	}
	return fmt.Sprintf("log_format %s escape=json '{%s}';", name, strings.Join(fields, ","))
}

func renderAccess(w io.Writer, source string, s *Summary, opt Options, p *policy.Policy) {
	fmt.Fprintf(w, "access-log replay source\t%s\n", source)
	fmt.Fprintf(w, "candidate policy\t%d rules, default=%s, mode=%s, sha256=%s\n", len(p.Rules), p.Default, p.Mode, p.ShortHash())
	ipMode := "remote_addr field"
	if opt.UseXFF {
		ipMode = "first XFF hop (-xff)"
	}
	fmt.Fprintf(w, "format / client IP\t%s / %s\n", s.Format, ipMode)
	fmt.Fprintf(w, "requests replayed\t%d (bad lines skipped: %d)\n\n", s.Replayed, s.Skipped)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "candidate action\trequests\tshare")
	for _, a := range []string{"allow", "challenge", "deny"} {
		n := s.CandidateActions[a]
		fmt.Fprintf(tw, "%s\t%d\t%s\n", a, n, pct(n, s.Replayed))
	}
	other := 0
	for a, n := range s.CandidateActions {
		if a != "allow" && a != "challenge" && a != "deny" {
			other += n
		}
	}
	if other > 0 {
		fmt.Fprintf(tw, "other\t%d\t%s\n", other, pct(other, s.Replayed))
	}
	tw.Flush()

	fmt.Fprintln(w)
	renderStatusMatrix(w, s)
	fmt.Fprintln(w)

	// Top rules that produced challenge or deny decisions.
	type kv struct {
		k string
		v int
	}
	rows := make([]kv, 0, len(s.RestrictedRules))
	for k, n := range s.RestrictedRules {
		if k != "" {
			rows = append(rows, kv{k, n})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].v != rows[j].v {
			return rows[i].v > rows[j].v
		}
		return rows[i].k < rows[j].k
	})
	fmt.Fprintln(w, "top rules behind candidate challenge/deny decisions:")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  rule\tcount\tshare of all replayed")
	shown := 0
	for _, r := range rows {
		if shown >= opt.Top {
			break
		}
		fmt.Fprintf(tw, "  %s\t%d\t%s\n", r.k, r.v, pct(r.v, s.Replayed))
		shown++
	}
	if shown == 0 {
		fmt.Fprintln(tw, "  (none)\t0\t0.0%")
	}
	tw.Flush()

	fmt.Fprintln(w, "\nnotes:")
	for _, n := range accessReplayNotes(p, s, opt) {
		fmt.Fprintf(w, "  - %s\n", n)
	}
}

// renderStatusMatrix renders the nginx status x candidate action cross-table.
func renderStatusMatrix(w io.Writer, s *Summary) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "nginx $status\tcandidate allow\tcandidate challenge\tcandidate deny\tcandidate other\trow total")
	codes := make([]int, 0, len(s.StatusMatrix))
	for c := range s.StatusMatrix {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	for _, c := range codes {
		m := s.StatusMatrix[c]
		tot := 0
		for _, n := range m {
			tot += n
		}
		o := tot - m["allow"] - m["challenge"] - m["deny"]
		fmt.Fprintf(tw, "%d\t%d\t%d\t%d\t%d\t%d\n", c, m["allow"], m["challenge"], m["deny"], o, tot)
	}
	if len(codes) == 0 {
		fmt.Fprintln(tw, "-\t0\t0\t0\t0\t0")
	}
	tw.Flush()
}

func accessReplayNotes(p *policy.Policy, s *Summary, opt Options) []string {
	var notes []string
	notes = append(notes, "raw access logs do not record blink pass cookies, css_load cookies, honeypot hit flags or enforced-vs-shadow mode: those fields are replayed as false/absent; compiled IP range tables (e.g. googlebot) still verify offline from the client IP")
	if p.RDNSProviders() != nil {
		notes = append(notes, "policy uses reverse DNS: replay never queries DNS on historical addresses, so rDNS-based verified rules evaluate as unverified")
	}
	if opt.UseXFF {
		notes = append(notes, "-xff is on: client IP is the FIRST address in the logged X-Forwarded-For header. Only enable this if your edge overwrites XFF from untrusted clients; otherwise spoofed XFF in the log skews ip rules")
	} else {
		notes = append(notes, "client IP comes from remote_addr; pass -xff if nginx logged the proxy address in remote_addr and the real client in X-Forwarded-For (only when your edge sanitizes XFF)")
	}
	notes = append(notes, "match.query IS evaluated because access logs carry the URI query string; match.headers is evaluated only when the format includes http_* variables (custom -log-format-string or nginx-json http_* keys)")
	notes = append(notes, fmt.Sprintf("nginx status codes are shown for cross-reference only and never feed policy rules; candidate mode is %s (computed actions, not enforced responses)", p.Mode))
	if p.HasLimits() {
		notes = append(notes, "limits buckets are simulated sequentially in log line order using parsed timestamps (unparseable timestamps fall back to current time)")
	}
	if s.Skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d line(s) were skipped because they did not parse as the selected format (never treated as allow/deny)", s.Skipped))
	}
	return notes
}
