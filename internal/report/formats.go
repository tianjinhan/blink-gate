package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/tianjinhan/blink-gate/internal/checklog"
)

type shareRow struct {
	Key     string  `json:"key"`
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

type ruleRow struct {
	Rule     string  `json:"rule"`
	Verdict  string  `json:"verdict"`
	Records  int     `json:"records"`
	Enforced int     `json:"enforced"`
	Percent  float64 `json:"percent"`
	TopUA    string  `json:"top_ua"`
}

type reportJSON struct {
	Source        string            `json:"source"`
	ModeReport    string            `json:"mode_report"`
	Total         int               `json:"total"`
	Skipped       int               `json:"skipped"`
	AnonymizedIP  bool              `json:"anonymized_ip"`
	Span          map[string]string `json:"span,omitempty"`
	Verdicts      []shareRow        `json:"verdicts"`
	TopRules      []ruleRow         `json:"top_rules"`
	TopIPs        []shareRow        `json:"top_ips"`
	Hours         [24]int           `json:"hours"`
	Challenge     map[string]any    `json:"challenge"`
	Honeypot      map[string]any    `json:"honeypot"`
	InfraNotAllow map[string]int    `json:"infra_not_allowed"`
	Checks        []string          `json:"checks"`
}

func roundedPct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return math.Round(float64(n)*10000/float64(total)) / 100
}

func sortedShareRows(m map[string]int, total, top int) []shareRow {
	rows := make([]shareRow, 0, len(m))
	for k, n := range m {
		rows = append(rows, shareRow{Key: k, Count: n, Percent: roundedPct(n, total)})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	if top > 0 && len(rows) > top {
		rows = rows[:top]
	}
	return rows
}

func buildReportJSON(name string, s *summary, opt Options) reportJSON {
	rules := make([]string, 0, len(s.rules))
	for k := range s.rules {
		rules = append(rules, k)
	}
	sort.Slice(rules, func(i, j int) bool {
		a, b := s.rules[rules[i]], s.rules[rules[j]]
		if a.records != b.records {
			return a.records > b.records
		}
		return rules[i] < rules[j]
	})
	rrows := make([]ruleRow, 0, len(rules))
	for i, k := range rules {
		if i >= opt.Top {
			break
		}
		rs := s.rules[k]
		rrows = append(rrows, ruleRow{Rule: k, Verdict: rs.verdict, Records: rs.records, Enforced: rs.enforced, Percent: roundedPct(rs.records, s.total), TopUA: topUA(rs.uas)})
	}
	span := map[string]string{}
	if !s.first.IsZero() {
		span["first"] = s.first.Format("2006-01-02T15:04:05Z07:00")
		span["last"] = s.last.Format("2006-01-02T15:04:05Z07:00")
	}
	challenge := map[string]any{
		"events": s.chEvents, "issued": s.chIssued, "verified": s.chVerified, "failed": s.chFailed, "pass_cookies": s.passCookies,
	}
	honeypot := map[string]any{
		"flagged": s.hpFlagged, "top_ips": sortedShareRows(s.hpIPs, maxInt(1, s.hpFlagged), opt.Top), "top_paths": sortedShareRows(s.hpPaths, maxInt(1, s.hpFlagged), opt.Top),
	}
	checks := s.checks()
	if checks == nil {
		checks = []string{}
	}
	return reportJSON{
		Source: name, ModeReport: "summary", Total: s.total, Skipped: s.skipped, AnonymizedIP: opt.AnonymizeIP,
		Span: span, Verdicts: sortedShareRows(s.verdicts, s.total, 0), TopRules: rrows, TopIPs: sortedShareRows(s.ips, s.total, opt.Top),
		Hours: s.hours, Challenge: challenge, Honeypot: honeypot, InfraNotAllow: s.infraNotAllowed, Checks: checks,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func renderJSON(w io.Writer, name string, s *summary, opt Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(buildReportJSON(name, s, opt))
}

func renderExplainJSON(w io.Writer, name, ip string, rows []checklog.Entry, omitted int, opt Options) error {
	type item struct {
		Time       string `json:"ts"`
		IP         string `json:"ip"`
		Event      string `json:"event"`
		Result     string `json:"result"`
		Method     string `json:"method,omitempty"`
		Rule       string `json:"rule,omitempty"`
		Enforced   bool   `json:"enforced"`
		HTTPMethod string `json:"http_method,omitempty"`
		Path       string `json:"path"`
		UA         string `json:"ua"`
	}
	items := make([]item, 0, len(rows))
	for _, e := range rows {
		event, result := "decision", e.Verdict
		if e.Stage != "" {
			event, result = "challenge", e.Stage
		}
		items = append(items, item{Time: e.Time, IP: e.IP, Event: event, Result: result, Method: e.Method, Rule: e.Rule, Enforced: e.Enforced, HTTPMethod: e.HTTPMethod, Path: e.Path, UA: e.UA})
	}
	payload := map[string]any{
		"source": name, "mode_report": "explain", "ip": ip, "anonymized_ip": opt.AnonymizeIP,
		"omitted": omitted, "entries": items,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

// barClasses generates static width classes bar-0..bar-100 so HTML bars need
// zero inline style attributes (and pass strict CSP style-src 'unsafe-inline').
var barCSS = sync.OnceValue(func() string {
	var b strings.Builder
	b.WriteString("<style>\n")
	b.WriteString("body{font-family:system-ui,-apple-system,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#17211c;background:#f7f8f6}\n")
	b.WriteString("h1{font-size:1.35rem;margin-bottom:.2rem}h2{font-size:1.05rem;margin-top:1.8rem}.meta{color:#55615a;font-size:.88rem;margin-bottom:1.2rem}\n")
	b.WriteString(".cards{display:flex;flex-wrap:wrap;gap:.8rem;margin:1rem 0}.card{background:#fff;border:1px solid #dde3dc;border-radius:10px;padding:.7rem 1rem;min-width:120px}\n")
	b.WriteString(".card b{display:block;font-size:1.3rem}.card span{font-size:.8rem;color:#55615a}\n")
	b.WriteString("table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dde3dc;border-radius:10px;overflow:hidden;font-size:.88rem}\n")
	b.WriteString("th,td{text-align:left;padding:.45rem .65rem;border-bottom:1px solid #edf0ec}th{background:#eef2ec;font-weight:600}\n")
	b.WriteString("code{font-family:ui-monospace,monospace;font-size:.85em;word-break:break-all}.bar{display:inline-block;height:8px;background:#5c8d6c;border-radius:4px;vertical-align:middle}\n")
	b.WriteString(".warn{color:#8a4b00}footer{margin-top:2rem;font-size:.8rem;color:#6b756f}\n")
	for i := 0; i <= 100; i++ {
		fmt.Fprintf(&b, ".w%d{width:%dpx}\n", i*2, i*2)
	}
	b.WriteString("</style>\n")
	return b.String()
})

type htmlBarRow struct {
	Label string
	Count int
	Pct   string
	Width int
}

func toBarRows(rows []shareRow) []htmlBarRow {
	out := make([]htmlBarRow, 0, len(rows))
	max := 0
	for _, r := range rows {
		if r.Count > max {
			max = r.Count
		}
	}
	for _, r := range rows {
		w := 0
		if max > 0 {
			w = int(math.Round(float64(r.Count) * 200 / float64(max)))
		}
		out = append(out, htmlBarRow{Label: r.Key, Count: r.Count, Pct: fmt.Sprintf("%.1f%%", r.Percent), Width: w})
	}
	return out
}

var htmlTpl = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
{{if gt .RefreshSec 0}}<meta http-equiv="refresh" content="{{.RefreshSec}}">{{end}}
<title>blink-gate report — {{.Source}}</title>
` + barCSS() + `</head><body>
<h1>blink-gate decision report</h1>
<div class="meta">source: <code>{{.Source}}</code>{{if .First}} · span {{.First}} → {{.Last}}{{end}}{{if .Anon}} · client IPs anonymized to /24 (IPv4) or /64 (IPv6){{end}}</div>
<div class="cards">
  <div class="card"><b>{{.Total}}</b><span>decisions</span></div>
  <div class="card"><b>{{.Shadow}}</b><span>shadow mode</span></div>
  <div class="card"><b>{{.Enforce}}</b><span>enforce mode</span></div>
  <div class="card"><b>{{.Enforced}}</b><span>actually enforced</span></div>
  {{if .Skipped}}<div class="card"><b class="warn">{{.Skipped}}</b><span>unreadable lines skipped</span></div>{{end}}
</div>
<h2>Verdicts</h2>
<table><tr><th>verdict</th><th>count</th><th>share</th><th></th></tr>
{{range .Verdicts}}<tr><td><code>{{.Label}}</code></td><td>{{.Count}}</td><td>{{.Pct}}</td><td><span class="bar w{{.Width}}"></span></td></tr>{{else}}<tr><td colspan="4">no decisions yet</td></tr>{{end}}
</table>
<h2>Top rules</h2>
<table><tr><th>rule</th><th>verdict</th><th>records</th><th>share</th><th>enforced</th><th>most common UA</th></tr>
{{range .Rules}}<tr><td><code>{{.Rule}}</code></td><td>{{.Verdict}}</td><td>{{.Records}}</td><td>{{.Pct}}</td><td>{{.Enforced}}</td><td>{{.TopUA}}</td></tr>{{else}}<tr><td colspan="6">none</td></tr>{{end}}
</table>
<h2>Top addresses</h2>
<table><tr><th>address</th><th>count</th><th>share</th><th></th></tr>
{{range .IPs}}<tr><td><code>{{if .Label}}{{.Label}}{{else}}(unknown){{end}}</code></td><td>{{.Count}}</td><td>{{.Pct}}</td><td><span class="bar w{{.Width}}"></span></td></tr>{{else}}<tr><td colspan="4">none</td></tr>{{end}}
</table>
<h2>Checks</h2>
<ul>{{range .Checks}}<li>{{.}}</li>{{else}}<li>nothing to flag</li>{{end}}</ul>
<footer>Generated locally by blink-gate report. Self-contained page: no external scripts, styles, fonts or trackers.</footer>
</body></html>
`))

type htmlRuleRow struct {
	Rule, Verdict, Pct, TopUA string
	Records, Enforced         int
}

func renderHTML(w io.Writer, name string, s *summary, opt Options) error {
	rules := make([]htmlRuleRow, 0, len(s.rules))
	type rk struct {
		name string
		n    int
	}
	keys := make([]rk, 0, len(s.rules))
	for k, rs := range s.rules {
		keys = append(keys, rk{k, rs.records})
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].n != keys[j].n {
			return keys[i].n > keys[j].n
		}
		return keys[i].name < keys[j].name
	})
	for i, k := range keys {
		if i >= opt.Top {
			break
		}
		rs := s.rules[k.name]
		rules = append(rules, htmlRuleRow{Rule: k.name, Verdict: rs.verdict, Records: rs.records, Pct: fmt.Sprintf("%.1f%%", percent(rs.records, s.total)), Enforced: rs.enforced, TopUA: topUA(rs.uas)})
	}
	var vrows []shareRow
	for _, v := range []string{"allow", "challenge", "deny"} {
		if s.verdicts[v] > 0 {
			vrows = append(vrows, shareRow{Key: v, Count: s.verdicts[v], Percent: percent(s.verdicts[v], s.total)})
		}
	}
	for v, n := range s.verdicts {
		if v != "allow" && v != "challenge" && v != "deny" {
			vrows = append(vrows, shareRow{Key: v, Count: n, Percent: percent(n, s.total)})
		}
	}
	ipRows := toBarRows(sortedShareRows(s.ips, s.total, opt.Top))
	checks := s.checks()
	if len(checks) == 0 {
		checks = []string{"nothing to flag"}
	}
	first, last := "", ""
	if !s.first.IsZero() {
		first, last = s.first.Format("2006-01-02 15:04"), s.last.Format("2006-01-02 15:04")
	}
	data := map[string]any{
		"Source": name, "Total": s.total, "Shadow": s.shadow, "Enforce": s.enforce, "Enforced": s.enforced,
		"Skipped": s.skipped, "Anon": opt.AnonymizeIP, "First": first, "Last": last, "RefreshSec": opt.RefreshSec,
		"Verdicts": toBarRows(vrows), "Rules": rules, "IPs": ipRows, "Checks": checks,
	}
	var buf bytes.Buffer
	if err := htmlTpl.Execute(&buf, data); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func renderExplainHTML(w io.Writer, name, ip string, rows []checklog.Entry, omitted int, opt Options) error {
	type line struct{ Time, Event, Result, Rule, Path, UA string }
	lines := make([]line, 0, len(rows))
	for _, e := range rows {
		event, result := "decision", e.Verdict
		if e.Stage != "" {
			event, result = "challenge", e.Stage
		}
		lines = append(lines, line{e.Time, event, result, e.Rule, e.Path, e.UA})
	}
	t := template.Must(template.New("ex").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
` + barCSS() + `</head><body><h1>Timeline for <code>{{.IP}}</code></h1><div class="meta">source: {{.Source}} · {{.Omitted}} older record(s) omitted</div>
<table><tr><th>time</th><th>event</th><th>result</th><th>rule</th><th>path</th><th>user-agent</th></tr>
{{range .Lines}}<tr><td>{{.Time}}</td><td>{{.Event}}</td><td>{{.Result}}</td><td><code>{{.Rule}}</code></td><td><code>{{.Path}}</code></td><td>{{.UA}}</td></tr>{{end}}</table></body></html>`))
	var buf bytes.Buffer
	if err := t.Execute(&buf, map[string]any{"IP": ip, "Source": name, "Omitted": omitted, "Lines": lines}); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
