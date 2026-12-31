// Package replay evaluates a candidate policy against a recorded decision log
// and compares what the policy in force decided with what the candidate would
// decide on the same requests.
package replay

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
	"github.com/tianjinhan/blink-gate/internal/policy"
)

// Options tunes a replay report.
type Options struct {
	// Top bounds how many rows the rule-transition table prints. Defaults to 10.
	Top int
	// LogFormat selects input format: "" or "blink-json" (decision log, default),
	// "nginx-combined" (also "combined" / "nginx-main"), "nginx-json".
	LogFormat string
	// LogFormatString is an nginx log_format template with $variable names;
	// when non-empty it overrides LogFormat.
	LogFormatString string
	// UseXFF takes the client IP from the first X-Forwarded-For entry instead of
	// remote_addr when replaying access logs (only safe behind an edge that
	// overwrites XFF).
	UseXFF bool
}

// Transition is one (old verdict/rule -> new verdict/rule) pair and its count.
type Transition struct {
	FromVerdict string
	FromRule    string
	ToVerdict   string
	ToRule      string
	Count       int
}

// Summary holds replay totals and tables.
type Summary struct {
	Replayed          int
	Skipped           int
	ChallengeEvents   int
	Changed           int
	NewlyRestricted   int // logged allow -> candidate challenge or deny
	NowAllowed        int // logged challenge or deny -> candidate allow
	Matrix            map[string]map[string]int
	Transitions       []Transition
	PolicyHashes      map[string]int
	LoggedModes       map[string]int
	MissingHTTPMethod int
	BadTimestamps     int
	// Access-log replay fields (populated when LogFormat is an access format).
	Format           string
	CandidateActions map[string]int
	RestrictedRules  map[string]int
	StatusMatrix     map[int]map[string]int
}

// Summarize reads JSONL from r and evaluates every /check decision against p.
// Challenge lifecycle records (Stage != "") and unparseable lines are counted
// separately and never treated as page requests.
func Summarize(r io.Reader, opt Options, p *policy.Policy) (*Summary, error) {
	if opt.Top <= 0 {
		opt.Top = 10
	}
	s := &Summary{
		Matrix:       map[string]map[string]int{},
		PolicyHashes: map[string]int{},
		LoggedModes:  map[string]int{},
	}
	type key struct {
		fv, fr, tv, tr string
	}
	counts := map[key]int{}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e checklog.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			s.Skipped++
			continue
		}
		if e.Stage != "" {
			s.ChallengeEvents++
			continue
		}

		var ip netip.Addr
		if addr, err := netip.ParseAddr(strings.TrimSpace(e.IP)); err == nil {
			ip = addr.Unmap()
		}
		req := policy.Request{
			IP: ip, UA: e.UA, Path: e.Path, Host: e.Host,
			Method: e.HTTPMethod, CSSLoad: e.CSSLoad, Honeypot: e.Honeypot,
		}
		if e.HTTPMethod == "" {
			s.MissingHTTPMethod++
		}
		if e.Method == "pow" || e.Method == "quiz" || e.Method == "metarefresh" {
			req.Passed = []string{"challenge"}
		}
		var v policy.Verdict
		if ts, err := time.Parse(time.RFC3339, e.Time); err == nil {
			v = p.DecideAt(req, ts)
		} else {
			s.BadTimestamps++
			v = p.Decide(req)
		}

		fromV := e.Verdict
		if fromV == "" {
			fromV = "unknown"
		}
		toV := string(v.Action)
		fromR := e.Rule
		if fromR == "" {
			fromR = "unknown"
		}
		toR := v.Rule

		s.Replayed++
		if m := s.Matrix[fromV]; m == nil {
			m = map[string]int{}
			s.Matrix[fromV] = m
		}
		s.Matrix[fromV][toV]++
		s.PolicyHashes[e.Policy]++
		s.LoggedModes[e.Mode]++
		counts[key{fromV, fromR, toV, toR}]++

		if toV != fromV {
			s.Changed++
			if fromV == string(policy.ActionAllow) && toV != string(policy.ActionAllow) {
				s.NewlyRestricted++
			}
			if fromV != string(policy.ActionAllow) && toV == string(policy.ActionAllow) {
				s.NowAllowed++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	s.Transitions = make([]Transition, 0, len(counts))
	for k, n := range counts {
		s.Transitions = append(s.Transitions, Transition{
			FromVerdict: k.fv, FromRule: k.fr,
			ToVerdict: k.tv, ToRule: k.tr, Count: n,
		})
	}
	sort.Slice(s.Transitions, func(i, j int) bool {
		a, b := s.Transitions[i], s.Transitions[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.FromRule != b.FromRule {
			return a.FromRule < b.FromRule
		}
		return a.ToRule < b.ToRule
	})
	return s, nil
}

// Run opens path ("-" reads stdin), replays it against p and writes the report.
func Run(w io.Writer, path string, opt Options, p *policy.Policy) error {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	r, _, err := maybeGunzip(r)
	if err != nil {
		return fmt.Errorf("opening gzip stream: %w", err)
	}
	if _, isAccess := opt.AccessFormat(); isAccess {
		s, err := SummarizeAccess(r, opt, p)
		if err != nil {
			return err
		}
		renderAccess(w, path, s, opt, p)
		return nil
	}
	s, err := Summarize(r, opt, p)
	if err != nil {
		return err
	}
	render(w, path, s, opt, p)
	return nil
}

func pct(n, total int) string {
	if total == 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", float64(n)*100/float64(total))
}

func topPairs(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	rows := make([]kv, 0, len(m))
	for k, v := range m {
		rows = append(rows, kv{k, v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].v != rows[j].v {
			return rows[i].v > rows[j].v
		}
		return rows[i].k < rows[j].k
	})
	if len(rows) > n {
		rows = rows[:n]
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		label := r.k
		if label == "" {
			label = "(no hash)"
		}
		out = append(out, fmt.Sprintf("%s (%d)", label, r.v))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

func render(w io.Writer, source string, s *Summary, opt Options, p *policy.Policy) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "replay source\t%s\n", source)
	fmt.Fprintf(tw, "candidate policy\t%d rules, default=%s, mode=%s, sha256=%s\n", len(p.Rules), p.Default, p.Mode, p.ShortHash())
	fmt.Fprintf(tw, "logged policy hashes\t%s\n", topPairs(s.PolicyHashes, 5))
	fmt.Fprintf(tw, "logged modes\t%s\n", topPairs(s.LoggedModes, 4))
	fmt.Fprintf(tw, "decisions replayed\t%d (challenge events skipped: %d, bad lines skipped: %d)\n\n",
		s.Replayed, s.ChallengeEvents, s.Skipped)

	fmt.Fprintln(tw, "logged verdict\tcandidate allow\tcandidate challenge\tcandidate deny\tcandidate other\trow total")
	order := []string{string(policy.ActionAllow), string(policy.ActionChallenge), string(policy.ActionDeny)}
	rowSeen := map[string]bool{}
	rows := append([]string(nil), order...)
	var extra []string
	for k := range s.Matrix {
		if k != "allow" && k != "challenge" && k != "deny" {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	rows = append(rows, extra...)
	for _, rv := range rows {
		if rowSeen[rv] {
			continue
		}
		rowSeen[rv] = true
		m := s.Matrix[rv]
		if m == nil {
			m = map[string]int{}
		}
		total := 0
		for _, v := range m {
			total += v
		}
		other := total - m["allow"] - m["challenge"] - m["deny"]
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\n", rv, m["allow"], m["challenge"], m["deny"], other, total)
	}
	fmt.Fprintln(tw)

	pctStr := pct(s.Changed, s.Replayed)
	fmt.Fprintf(tw, "verdict changed\t%d (%s)\n", s.Changed, pctStr)
	fmt.Fprintf(tw, "newly restricted (allow -> challenge/deny)\t%d\n", s.NewlyRestricted)
	fmt.Fprintf(tw, "now allowed (challenge/deny -> allow)\t%d\n\n", s.NowAllowed)

	fmt.Fprintln(w)
	tw.Flush()
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "top changed rule/verdict transitions:")
	fmt.Fprintln(tw, "from rule\tfrom verdict\tto rule\tto verdict\tcount\tshare")
	shown := 0
	for _, t := range s.Transitions {
		if t.FromRule == t.ToRule && t.FromVerdict == t.ToVerdict {
			continue
		}
		if shown >= opt.Top {
			break
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n",
			t.FromRule, t.FromVerdict, t.ToRule, t.ToVerdict, t.Count, pct(t.Count, s.Replayed))
		shown++
	}
	if shown == 0 {
		fmt.Fprintln(tw, "(none)\t-\t-\t-\t0\t0.0%")
	}
	tw.Flush()

	notes := replayNotes(p, s)
	if len(notes) > 0 {
		fmt.Fprintln(w, "\nnotes:")
		for _, n := range notes {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	}
}

func replayNotes(p *policy.Policy, s *Summary) []string {
	var notes []string
	if names := p.RDNSProviders(); len(names) > 0 {
		notes = append(notes, fmt.Sprintf("policy uses reverse DNS (%s): replay never queries DNS on historical addresses, so those verified checks evaluate as unverified", strings.Join(names, ", ")))
	}
	if p.UsesASN() {
		if p.ASN() == nil {
			notes = append(notes, "policy uses match.asn without -geoip-asn: asn conditions never match and rules carrying them fall through")
		} else {
			notes = append(notes, "match.asn uses the -geoip-asn database given to replay, which may differ from the database in force when the log was written")
		}
	}
	if p.UsesMethod() && s.MissingHTTPMethod > 0 {
		notes = append(notes, fmt.Sprintf("%d replayed decision(s) have no http_method field (recorded by an older blink-gate); rules with match.method never match those entries", s.MissingHTTPMethod))
	}
	if p.UsesHeadersOrQuery() {
		notes = append(notes, "header and query values are deliberately not written to decision logs (they can carry cookies, tokens or personal data), so match.headers / match.query conditions never match during replay")
	}
	if p.HasLimits() {
		notes = append(notes, "limits buckets are simulated sequentially from each record's ts timestamp (second resolution); sub-second bursts and real arrival timing differ from live traffic, and state starts empty at the beginning of the log")
	}
	if p.Mode != policy.ModeEnforce {
		notes = append(notes, fmt.Sprintf("candidate policy mode is %s: the candidate verdicts above are computed actions, not enforced responses", p.Mode))
	}
	if p.UsesPlugins() {
		notes = append(notes, "policy uses WebAssembly plugins: plugins run live during replay, but logic reading header: or query: input fields sees empty values because decision logs omit raw header and query values")
	}
	notes = append(notes, "requests logged with a pass cookie (method pow/quiz/metarefresh) are replayed with verified: [challenge] satisfied; css_load is replayed from the logged css_load flag; enforcement ratios are not simulated")
	return notes
}
