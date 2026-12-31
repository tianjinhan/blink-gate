// Package report turns a decision log into the few numbers that decide whether
// to enforce: what would have happened, to whom, and which rule did the work.
//
// The point is to make a shadow week a five-second command instead of a pile of
// greps, and to name the mistakes that are easy to make and hard to notice:
// rules that swallow robots.txt, a policy that never enforced anything, records
// where the judged address is not the address that connected.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

// Options tunes the tables.
type Options struct {
	// Top is how many rows each ranking keeps. Default 8.
	Top int
	// ExplainIP, when non-empty, prints a single address's timeline instead
	// of the site-wide tables.
	ExplainIP string
	// ExplainLimit caps timeline rows (default 300, newest kept last).
	ExplainLimit int
	// Format selects the output rendering: "" or "text" (default), "json" or "html".
	Format string
	// AnonymizeIP masks client and peer addresses to /24 (IPv4) or /64 (IPv6)
	// networks before aggregation and rendering.
	AnonymizeIP bool
	// RefreshSec adds a meta refresh tag to HTML reports when > 0.
	RefreshSec int
}

type ruleStat struct {
	verdict  string
	records  int
	enforced int
	uas      map[string]int
	paths    map[string]int
	ips      map[string]int
}

type summary struct {
	total    int
	skipped  int
	shadow   int
	enforce  int
	verdicts map[string]int
	enforced int
	rules    map[string]*ruleStat
	ips      map[string]int
	hours    [24]int
	first    time.Time
	last     time.Time

	peerDiff   int
	peerSame   int
	peers      map[string]int
	emptyUA    int
	sampledOut int
	// infraNotAllowed counts requests for robots.txt, sitemaps, feeds or
	// /.well-known/ that a rule other than allow claimed.
	infraNotAllowed map[string]int

	chEvents    int
	chIssued    map[string]int
	chVerified  map[string]int
	chFailed    map[string]int
	passCookies map[string]int
	hpFlagged   int
	hpIPs       map[string]int
	hpPaths     map[string]int
}

func newSummary() *summary {
	return &summary{
		verdicts:        map[string]int{},
		rules:           map[string]*ruleStat{},
		ips:             map[string]int{},
		peers:           map[string]int{},
		infraNotAllowed: map[string]int{},
		chIssued:        map[string]int{},
		chVerified:      map[string]int{},
		chFailed:        map[string]int{},
		passCookies:     map[string]int{},
		hpIPs:           map[string]int{},
		hpPaths:         map[string]int{},
	}
}

// Run reads a JSONL decision log and writes a report. A path of "-" reads
// standard input.
func Run(w io.Writer, path string, opt Options) error {
	if opt.Top <= 0 {
		opt.Top = 8
	}
	if opt.ExplainLimit <= 0 {
		opt.ExplainLimit = 300
	}
	format := strings.ToLower(strings.TrimSpace(opt.Format))
	if format == "" {
		format = "text"
	}
	switch format {
	case "text", "json", "html":
	default:
		return fmt.Errorf("unsupported report format %q (want text, json or html)", opt.Format)
	}
	if opt.RefreshSec < 0 {
		return fmt.Errorf("refresh interval must be >= 0 seconds, got %d", opt.RefreshSec)
	}
	if opt.RefreshSec > 0 && format != "html" {
		return fmt.Errorf("-refresh only applies to -format html")
	}
	opt.Format = format

	var r io.Reader
	name := path
	if path == "-" {
		r = os.Stdin
		name = "stdin"
	} else {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}

	s := newSummary()
	var explain []checklog.Entry
	var explainSkipped int
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var e checklog.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			s.skipped++
			continue
		}
		if opt.ExplainIP != "" {
			if e.IP == opt.ExplainIP || (opt.AnonymizeIP && anonymizeIP(e.IP) == opt.ExplainIP) {
				if opt.AnonymizeIP {
					e = maskEntryIPs(e)
				}
				explain = append(explain, e)
			}
			continue
		}
		if opt.AnonymizeIP {
			e = maskEntryIPs(e)
		}
		s.add(e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if opt.ExplainIP != "" {
		explainSkipped = 0
		if len(explain) > opt.ExplainLimit {
			explainSkipped = len(explain) - opt.ExplainLimit
			explain = explain[explainSkipped:]
		}
		explainLabel := opt.ExplainIP
		if opt.AnonymizeIP {
			explainLabel = anonymizeIP(opt.ExplainIP)
		}
		switch format {
		case "json":
			return renderExplainJSON(w, name, explainLabel, explain, explainSkipped, opt)
		case "html":
			return renderExplainHTML(w, name, explainLabel, explain, explainSkipped, opt)
		default:
			renderExplain(w, name, explainLabel, explain, explainSkipped)
			return nil
		}
	}

	switch format {
	case "json":
		return renderJSON(w, name, s, opt)
	case "html":
		return renderHTML(w, name, s, opt)
	default:
		render(w, name, s, opt)
		return nil
	}
}

func anonymizeIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	bits := 24
	if addr.Is6() {
		bits = 64
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return raw
	}
	return p.String()
}

func maskEntryIPs(e checklog.Entry) checklog.Entry {
	if e.IP != "" {
		e.IP = anonymizeIP(e.IP)
	}
	if e.Peer != "" {
		e.Peer = anonymizeIP(e.Peer)
	}
	return e
}

func (s *summary) add(e checklog.Entry) {
	if e.Stage != "" {
		s.chEvents++
		m := e.Method
		if m == "" {
			m = "pow"
		}
		switch e.Stage {
		case "issued":
			s.chIssued[m]++
		case "verified":
			s.chVerified[m]++
		case "failed":
			s.chFailed[m]++
		}
		return
	}
	if e.Method != "" {
		s.passCookies[e.Method]++
	}
	if e.Honeypot {
		s.hpFlagged++
		s.hpIPs[e.IP]++
		s.hpPaths[e.Path]++
	}
	s.total++
	switch e.Mode {
	case "shadow":
		s.shadow++
	case "enforce":
		s.enforce++
	}
	s.verdicts[e.Verdict]++
	if e.Enforced {
		s.enforced++
	} else if e.Mode == "enforce" && e.Verdict != "allow" {
		s.sampledOut++
	}

	rs := s.rules[e.Rule]
	if rs == nil {
		rs = &ruleStat{
			verdict: e.Verdict,
			uas:     map[string]int{},
			paths:   map[string]int{},
			ips:     map[string]int{},
		}
		s.rules[e.Rule] = rs
	}
	rs.records++
	if e.Enforced {
		rs.enforced++
	}
	if e.UA == "" {
		s.emptyUA++
	}
	rs.uas[e.UA]++
	rs.paths[e.Path]++
	rs.ips[e.IP]++

	s.ips[e.IP]++
	if e.IP != "" && e.Peer != "" {
		if e.IP != e.Peer {
			s.peerDiff++
		} else {
			s.peerSame++
		}
		if e.Peer != "" {
			s.peers[e.Peer]++
		}
	}
	if e.Verdict != "allow" && isInfrastructure(e.Path) {
		s.infraNotAllowed[e.Rule]++
	}

	if t, err := time.Parse(time.RFC3339, e.Time); err == nil {
		s.hours[t.Hour()]++
		if s.first.IsZero() || t.Before(s.first) {
			s.first = t
		}
		if s.last.IsZero() || t.After(s.last) {
			s.last = t
		}
	}
}

func isInfrastructure(path string) bool {
	switch {
	case path == "/robots.txt":
		return true
	case strings.HasPrefix(path, "/sitemap"):
		return true
	case strings.HasPrefix(path, "/.well-known/"):
		return true
	case strings.HasPrefix(path, "/feed"), strings.HasPrefix(path, "/rss"), strings.HasPrefix(path, "/atom"):
		return true
	}
	return false
}

func render(w io.Writer, name string, s *summary, opt Options) {
	if s.total == 0 {
		fmt.Fprintf(w, "%s: no decisions yet\n", name)
		if s.chEvents > 0 {
			writeChallenge(w, s)
		}
		return
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\t%d records\n", truncate(name, 40), s.total)
	if !s.first.IsZero() {
		fmt.Fprintf(tw, "span\t%s → %s\n", s.first.Format("2006-01-02 15:04"), s.last.Format("2006-01-02 15:04"))
	}
	fmt.Fprintf(tw, "mode\t%d shadow, %d enforce\t%d enforced\n", s.shadow, s.enforce, s.enforced)
	if s.skipped > 0 {
		fmt.Fprintf(tw, "skipped\t%d unreadable line(s)\n", s.skipped)
	}
	tw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "verdict")
	writeVerdicts(w, s)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "rules")
	writeRules(w, s, opt)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "top addresses")
	writeRanking(w, s.ips, s.total, opt.Top, func(k string) string {
		if k == "" {
			return "(unknown)"
		}
		return k
	})

	fmt.Fprintln(w)
	fmt.Fprintln(w, "hours")
	writeHours(w, s)

	if s.chEvents > 0 || len(s.passCookies) > 0 {
		fmt.Fprintln(w)
		writeChallenge(w, s)
	}
	if s.hpFlagged > 0 {
		fmt.Fprintln(w)
		writeHoneypot(w, s, opt)
	}

	checks := s.checks()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "checks")
	if len(checks) == 0 {
		fmt.Fprintln(w, "  nothing to flag")
	}
	for _, c := range checks {
		fmt.Fprintf(w, "  %s\n", c)
	}
}

func writeVerdicts(w io.Writer, s *summary) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  verdict\trecords\tshare")
	for _, v := range []string{"allow", "challenge", "deny"} {
		n := s.verdicts[v]
		if n == 0 {
			continue
		}
		fmt.Fprintf(tw, "  %s\t%d\t%.1f%%\n", v, n, percent(n, s.total))
	}
	for v, n := range s.verdicts {
		if v != "allow" && v != "challenge" && v != "deny" {
			fmt.Fprintf(tw, "  %s\t%d\t%.1f%%\n", v, n, percent(n, s.total))
		}
	}
	tw.Flush()
}

func writeRules(w io.Writer, s *summary, opt Options) {
	rules := make([]string, 0, len(s.rules))
	for name := range s.rules {
		rules = append(rules, name)
	}
	sort.Slice(rules, func(i, j int) bool {
		a, b := s.rules[rules[i]], s.rules[rules[j]]
		if a.records != b.records {
			return a.records > b.records
		}
		return rules[i] < rules[j]
	})

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  rule\tverdict\trecords\tshare\tmost common UA")
	for i, name := range rules {
		if i >= opt.Top {
			break
		}
		rs := s.rules[name]
		fmt.Fprintf(tw, "  %s\t%s\t%d\t%.1f%%\t%s\n",
			name, rs.verdict, rs.records, percent(rs.records, s.total), topUA(rs.uas))
	}
	if len(rules) > opt.Top {
		fmt.Fprintf(tw, "  …\t\t%d more rule(s)\n", len(rules)-opt.Top)
	}
	tw.Flush()
}

func writeRanking(w io.Writer, counts map[string]int, total, top int, format func(string) string) {
	type row struct {
		key   string
		count int
	}
	rows := make([]row, 0, len(counts))
	for k, n := range counts {
		rows = append(rows, row{k, n})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].count != rows[j].count {
			return rows[i].count > rows[j].count
		}
		return rows[i].key < rows[j].key
	})
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for i, r := range rows {
		if i >= top {
			break
		}
		fmt.Fprintf(tw, "  %s\t%d\t%.1f%%\n", format(r.key), r.count, percent(r.count, total))
	}
	if len(rows) > top {
		fmt.Fprintf(tw, "  …\t%d more\n", len(rows)-top)
	}
	tw.Flush()
}

func writeHours(w io.Writer, s *summary) {
	peak, peakHour := 0, 0
	for h, n := range s.hours {
		if n > peak {
			peak, peakHour = n, h
		}
	}
	if peak == 0 {
		fmt.Fprintln(w, "  no timestamps in this log")
		return
	}

	blocks := []rune("·▁▂▃▄▅▆▇█")
	var spark strings.Builder
	for _, n := range s.hours {
		idx := 1
		if n > 0 {
			idx = 1 + (n*7)/peak
		}
		spark.WriteRune(blocks[idx])
	}
	fmt.Fprintf(w, "  00–23  %s  peak %02d:00 (%d)\n", spark.String(), peakHour, peak)

	order := make([]int, 24)
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return s.hours[order[i]] > s.hours[order[j]] })
	parts := make([]string, 0, 3)
	for _, h := range order[:3] {
		if s.hours[h] == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%02d:00 %d", h, s.hours[h]))
	}
	if len(parts) > 1 {
		fmt.Fprintf(w, "  busiest   %s\n", strings.Join(parts, "  ·  "))
	}
}

func (s *summary) checks() []string {
	var out []string

	if total := sum(s.infraNotAllowed); total > 0 {
		rules := make([]string, 0, len(s.infraNotAllowed))
		for r := range s.infraNotAllowed {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		parts := make([]string, 0, len(rules))
		for _, r := range rules {
			parts = append(parts, fmt.Sprintf("%s %d", r, s.infraNotAllowed[r]))
		}
		out = append(out, fmt.Sprintf("! %d request(s) for robots.txt, sitemaps, feeds or /.well-known/ were not allowed (%s). "+
			"Put an allow rule above the others, or enforce mode hides your rules from crawlers.",
			total, strings.Join(parts, ", ")))
	}
	switch {
	case s.peerDiff > 0 && s.peerSame > 0:
		out = append(out, fmt.Sprintf("! %d of %d records came with a trusted forwarded header and %d did not (ip vs peer). "+
			"If you run one nginx in front of blink-gate, every request should look the same; a mix means "+
			"some traffic reaches blink-gate directly, or -trusted-proxies is narrower than the hop you actually run.",
			s.peerDiff, s.peerDiff+s.peerSame, s.peerSame))
	case s.peerDiff > 0:
		out = append(out, fmt.Sprintf("· All %d records came through %s, so the forwarded header was believed every time. "+
			"Worth a glance that the proxy sets X-Real-IP from $remote_addr and the proxy is itself on a trusted address.",
			s.peerDiff, joinPeers(s.peers)))
	}
	if s.emptyUA > 0 {
		out = append(out, fmt.Sprintf("· %d request(s) with an empty User-Agent — usually scripts; a rule with ua: [\"^$\"] can name them.", s.emptyUA))
	}
	if s.enforced == 0 && s.enforce == 0 {
		out = append(out, "· This log is shadow-only: nothing was blocked. Read the challenge/deny rows, then set mode: enforce "+
			"(enforce_ratio: 0.05 is a safe first step).")
	} else if s.sampledOut > 0 {
		out = append(out, fmt.Sprintf("· %d decision(s) were computed but not enforced, because the visitor fell outside enforce_ratio.", s.sampledOut))
	}
	return out
}

func joinPeers(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for p := range counts {
		names = append(names, p)
	}
	sort.Strings(names)
	if len(names) > 3 {
		names = append(names[:3], "…")
	}
	return strings.Join(names, ", ")
}

func topUA(counts map[string]int) string {
	best, bestN := "", 0
	for ua, n := range counts {
		if n > bestN || (n == bestN && ua < best) {
			best, bestN = ua, n
		}
	}
	if best == "" {
		return fmt.Sprintf("(empty) %d", bestN)
	}
	return fmt.Sprintf("%s (%d)", truncate(best, 48), bestN)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func percent(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) * 100 / float64(total)
}

func sum(m map[string]int) int {
	total := 0
	for _, n := range m {
		total += n
	}
	return total
}

func writeChallenge(w io.Writer, s *summary) {
	fmt.Fprintln(w, "challenge")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  stage	pow	quiz	metarefresh	total")
	for _, row := range []struct {
		label string
		m     map[string]int
	}{{"tickets issued", s.chIssued}, {"verified (passed)", s.chVerified}, {"failed (rejected)", s.chFailed}} {
		fmt.Fprintf(tw, "  %s	%d	%d	%d	%d\n", row.label, row.m["pow"], row.m["quiz"], row.m["metarefresh"], sum(row.m))
	}
	attPow := s.chVerified["pow"] + s.chFailed["pow"]
	attQuiz := s.chVerified["quiz"] + s.chFailed["quiz"]
	attMeta := s.chVerified["metarefresh"] + s.chFailed["metarefresh"]
	if attPow+attQuiz+attMeta > 0 {
		fmt.Fprintf(tw, "  pass rate (verified / attempts)\t%.1f%%\t%.1f%%\t%.1f%%\t%.1f%%\n",
			percent(s.chVerified["pow"], attPow),
			percent(s.chVerified["quiz"], attQuiz),
			percent(s.chVerified["metarefresh"], attMeta),
			percent(s.chVerified["pow"]+s.chVerified["quiz"]+s.chVerified["metarefresh"], attPow+attQuiz+attMeta))
	}
	if len(s.passCookies) > 0 {
		fmt.Fprintf(tw, "  /check requests with valid pass cookie	%d	%d	%d	%d\n",
			s.passCookies["pow"], s.passCookies["quiz"], s.passCookies["metarefresh"], sum(s.passCookies))
	}
	tw.Flush()
}

func renderExplain(w io.Writer, name, ip string, rows []checklog.Entry, omitted int) {
	fmt.Fprintf(w, "timeline for %s (%s)\n", ip, name)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  time\tevent\tresult\tmethod\trule\tenforced\tpath\tuser-agent")
	passSeen := map[string]int{}
	failures := 0
	for _, e := range rows {
		ts := e.Time
		if len(ts) > 19 {
			ts = ts[11:19]
		}
		event, result := "decision", e.Verdict
		if e.Stage != "" {
			event, result = "challenge", e.Stage
		}
		method := e.Method
		if event == "challenge" && method == "" {
			method = "pow"
		}
		if event == "challenge" && e.Stage == "verified" {
			passSeen[method]++
		}
		if event == "challenge" && e.Stage == "failed" {
			failures++
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%v\t%s\t%s\n",
			ts, event, result, method, e.Rule, e.Enforced, e.Path, truncate(e.UA, 40))
	}
	tw.Flush()
	if omitted > 0 {
		fmt.Fprintf(w, "  … %d earlier record(s) omitted (raise with -explain-limit)\n", omitted)
	}
	fmt.Fprintln(w)
	if passSeen["metarefresh"] > 0 {
		fmt.Fprintf(w, "summary: %d challenge pass(es) (%d via pow, %d via quiz, %d via metarefresh), %d failed attempt(s)\n",
			sum(passSeen), passSeen["pow"], passSeen["quiz"], passSeen["metarefresh"], failures)
	} else {
		fmt.Fprintf(w, "summary: %d challenge pass(es) (%d via pow, %d via quiz), %d failed attempt(s)\n",
			passSeen["pow"]+passSeen["quiz"], passSeen["pow"], passSeen["quiz"], failures)
	}
	if len(rows) == 0 {
		fmt.Fprintln(w, "no log records for this address")
	}
}

func writeHoneypot(w io.Writer, s *summary, opt Options) {
	fmt.Fprintln(w, "honeypot")
	fmt.Fprintf(w, "  flagged requests (no pass cookie)\t%d\n  distinct addresses\t%d\n", s.hpFlagged, len(s.hpIPs))
	writeRanking(w, s.hpPaths, s.hpFlagged, opt.Top, func(k string) string { return "  path " + k })
}
