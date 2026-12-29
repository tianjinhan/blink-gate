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
}

func newSummary() *summary {
	return &summary{
		verdicts:        map[string]int{},
		rules:           map[string]*ruleStat{},
		ips:             map[string]int{},
		peers:           map[string]int{},
		infraNotAllowed: map[string]int{},
	}
}

// Run reads a JSONL decision log and writes a report. A path of "-" reads
// standard input.
func Run(w io.Writer, path string, opt Options) error {
	if opt.Top <= 0 {
		opt.Top = 8
	}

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
		s.add(e)
	}
	if err := sc.Err(); err != nil {
		return err
	}

	render(w, name, s, opt)
	return nil
}

func (s *summary) add(e checklog.Entry) {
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
