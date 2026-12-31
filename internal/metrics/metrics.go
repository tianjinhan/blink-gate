// Package metrics exposes the few numbers worth scraping, in the Prometheus
// text format.
//
// It exists so a shadow week and a ratio rollout can be watched from a
// dashboard without running jq on the box. Nothing here is a dependency: the
// endpoint is optional and the counters are three atomics on the request path.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tianjinhan/blink-gate/internal/rdns"
)

type decisionKey struct {
	verdict  string
	rule     string
	enforced bool
}

type counter struct{ n atomic.Uint64 }

// Registry holds counters and renders them.
type Registry struct {
	decisions sync.Map // decisionKey → *counter

	latencyCount   atomic.Uint64
	latencySumNS   atomic.Uint64
	latencyBuckets [len(latencyBucketNS)]atomic.Uint64 // non-cumulative; summed on scrape

	reloadsOK     atomic.Uint64
	reloadsFailed atomic.Uint64

	verReloadsOK      atomic.Uint64
	verReloadsRefused atomic.Uint64
	verReloadsFailed  atomic.Uint64

	chalIssued   atomic.Uint64
	chalVerified atomic.Uint64
	chalFailed   atomic.Uint64
	chalPassHits atomic.Uint64
	chalQuizHits atomic.Uint64
	chalMetaHits atomic.Uint64
	hpHits       atomic.Uint64

	rules atomic.Int64
	mode  atomic.Value // string

	// LogStats, when set, is called at scrape time, so the logger keeps
	// ownership of its own counters.
	LogStats func() (dropped, writeErrors uint64)
	// RdnsStats, when set, is called at scrape time to report the reverse-DNS cache.
	RdnsStats func() rdns.Stats
	// VerifiersStats, when set, is called at scrape time to report the range
	// table snapshot date and provider count currently in force.
	VerifiersStats func() (generated time.Time, providers int)
}

// Histogram buckets for one decision, chosen around microsecond loopback calls
// up to 10 ms so slow outliers still land in a named bucket. Fixed and small so
// /metrics never grows a label series per visitor.
var latencyBucketNS = [10]int64{
	10_000,     // 10us
	25_000,     // 25us
	50_000,     // 50us
	100_000,    // 100us
	250_000,    // 250us
	500_000,    // 500us
	1_000_000,  // 1ms
	2_500_000,  // 2.5ms
	5_000_000,  // 5ms
	10_000_000, // 10ms
}

var latencyBucketLE = [10]string{
	"0.00001", "0.000025", "0.00005", "0.0001", "0.00025",
	"0.0005", "0.001", "0.0025", "0.005", "0.01",
}

// New returns an empty registry.
func New() *Registry { return &Registry{} }

// Observe records one decision.
// ObserveHoneypot counts a trap-path visit that did not present a valid pass cookie.
func (r *Registry) ObserveHoneypot() {
	if r != nil {
		r.hpHits.Add(1)
	}
}

func (r *Registry) Observe(verdict, rule string, enforced bool, d time.Duration) {
	if r == nil {
		return
	}
	k := decisionKey{verdict: verdict, rule: rule, enforced: enforced}
	if v, ok := r.decisions.Load(k); ok {
		v.(*counter).n.Add(1)
	} else {
		v, _ := r.decisions.LoadOrStore(k, &counter{})
		v.(*counter).n.Add(1)
	}
	r.latencyCount.Add(1)
	if d < 0 {
		d = 0
	}
	r.latencySumNS.Add(uint64(d))
	ns := d.Nanoseconds()
	for i, ub := range latencyBucketNS {
		if ns <= ub {
			r.latencyBuckets[i].Add(1)
			break
		}
	}
}

// ObserveChallenge counts built-in challenge lifecycle events. stage is
// "issued", "verified" or "failed"; method is "pow" or "quiz". Only failures
// for quiz are separated because those are cheap to hammer.
func (r *Registry) ObserveChallenge(stage, method string) {
	if r == nil {
		return
	}
	switch stage {
	case "issued":
		r.chalIssued.Add(1)
	case "verified":
		r.chalVerified.Add(1)
	case "failed":
		r.chalFailed.Add(1)
	}
}

// ObserveChallengeCookie counts requests to /check that carried a valid pass
// cookie, split by how that cookie was earned.
func (r *Registry) ObserveChallengeCookie(method string) {
	if r == nil {
		return
	}
	switch method {
	case "quiz":
		r.chalQuizHits.Add(1)
	case "metarefresh":
		r.chalMetaHits.Add(1)
	case "css":
		return
	default:
		r.chalPassHits.Add(1)
	}
}

// SetPolicy records what is in force, so a dashboard can tell a reload happened.
func (r *Registry) SetPolicy(rules int, mode string) {
	if r == nil {
		return
	}
	r.rules.Store(int64(rules))
	r.mode.Store(mode)
}

// ReloadOK and ReloadFailed count SIGHUP reloads by outcome.
func (r *Registry) ReloadOK() {
	if r != nil {
		r.reloadsOK.Add(1)
	}
}

// ReloadFailed counts a reload that was refused because the new file was bad.
func (r *Registry) ReloadFailed() {
	if r != nil {
		r.reloadsFailed.Add(1)
	}
}

// VerifiersReload counts range-table reload attempts by result:
// "ok", "refused" (missing a provider the policy needs) or "failed" (bad file).
func (r *Registry) VerifiersReload(result string) {
	if r == nil {
		return
	}
	switch result {
	case "ok":
		r.verReloadsOK.Add(1)
	case "refused":
		r.verReloadsRefused.Add(1)
	case "failed":
		r.verReloadsFailed.Add(1)
	}
}

// Handler serves the registry.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.Write(w)
	})
}

// Write renders the Prometheus text exposition format.
func (r *Registry) Write(w io.Writer) error {
	var b strings.Builder

	b.WriteString("# HELP blink_decisions_total Decisions since start, by verdict, rule and whether the verdict was applied.\n")
	b.WriteString("# TYPE blink_decisions_total counter\n")
	keys := make([]decisionKey, 0, 16)
	n := make(map[decisionKey]uint64, 16)
	r.decisions.Range(func(k, v any) bool {
		key := k.(decisionKey)
		keys = append(keys, key)
		n[key] = v.(*counter).n.Load()
		return true
	})
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].enforced != keys[j].enforced {
			return !keys[i].enforced
		}
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].verdict < keys[j].verdict
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "blink_decisions_total{enforced=\"%s\",rule=\"%s\",verdict=\"%s\"} %d\n",
			boolLabel(k.enforced), label(k.rule), label(k.verdict), n[k])
	}

	b.WriteString("# HELP blink_decision_duration_seconds Time spent deciding one request.\n")
	b.WriteString("# TYPE blink_decision_duration_seconds histogram\n")
	var cum uint64
	for i, le := range latencyBucketLE {
		cum += r.latencyBuckets[i].Load()
		fmt.Fprintf(&b, "blink_decision_duration_seconds_bucket{le=\"%s\"} %d\n", le, cum)
	}
	count := r.latencyCount.Load()
	fmt.Fprintf(&b, "blink_decision_duration_seconds_bucket{le=\"+Inf\"} %d\n", count)
	fmt.Fprintf(&b, "blink_decision_duration_seconds_sum %.6f\n", float64(r.latencySumNS.Load())/1e9)
	fmt.Fprintf(&b, "blink_decision_duration_seconds_count %d\n", count)

	b.WriteString("# HELP blink_log_dropped_total Decision records discarded because the log queue was full.\n")
	b.WriteString("# TYPE blink_log_dropped_total counter\n")
	b.WriteString("# HELP blink_log_write_errors_total Writes that failed.\n")
	b.WriteString("# TYPE blink_log_write_errors_total counter\n")
	if r.LogStats != nil {
		dropped, errs := r.LogStats()
		fmt.Fprintf(&b, "blink_log_dropped_total %d\n", dropped)
		fmt.Fprintf(&b, "blink_log_write_errors_total %d\n", errs)
	}

	b.WriteString("# HELP blink_policy_reloads_total Policy reloads by result.\n")
	b.WriteString("# TYPE blink_policy_reloads_total counter\n")
	fmt.Fprintf(&b, "blink_policy_reloads_total{result=\"ok\"} %d\n", r.reloadsOK.Load())
	fmt.Fprintf(&b, "blink_policy_reloads_total{result=\"failed\"} %d\n", r.reloadsFailed.Load())

	b.WriteString("# HELP blink_verifiers_reloads_total Range table reload attempts by result.\n")
	b.WriteString("# TYPE blink_verifiers_reloads_total counter\n")
	fmt.Fprintf(&b, "blink_verifiers_reloads_total{result=\"ok\"} %d\n", r.verReloadsOK.Load())
	fmt.Fprintf(&b, "blink_verifiers_reloads_total{result=\"refused\"} %d\n", r.verReloadsRefused.Load())
	fmt.Fprintf(&b, "blink_verifiers_reloads_total{result=\"failed\"} %d\n", r.verReloadsFailed.Load())
	if r.VerifiersStats != nil {
		gen, providers := r.VerifiersStats()
		var ts int64
		if !gen.IsZero() {
			ts = gen.Unix()
		}
		b.WriteString("# HELP blink_verifiers_snapshot_timestamp_seconds Unix timestamp of the range table snapshot date in force (0 if undated).\n")
		b.WriteString("# TYPE blink_verifiers_snapshot_timestamp_seconds gauge\n")
		fmt.Fprintf(&b, "blink_verifiers_snapshot_timestamp_seconds %d\n", ts)
		b.WriteString("# HELP blink_verifiers_providers Number of crawler providers in the range table in force.\n")
		b.WriteString("# TYPE blink_verifiers_providers gauge\n")
		fmt.Fprintf(&b, "blink_verifiers_providers %d\n", providers)
	}

	if r.RdnsStats != nil {
		st := r.RdnsStats()
		b.WriteString("# HELP blink_rdns_cache_entries Entries currently in the reverse-DNS cache.\n")
		b.WriteString("# TYPE blink_rdns_cache_entries gauge\n")
		fmt.Fprintf(&b, "blink_rdns_cache_entries %d\n", st.Entries)
		b.WriteString("# HELP blink_rdns_answers_total What the reverse-DNS cache answered on the request path.\n")
		b.WriteString("# TYPE blink_rdns_answers_total counter\n")
		fmt.Fprintf(&b, "blink_rdns_answers_total{result=\"verified\"} %d\n", st.Verified)
		fmt.Fprintf(&b, "blink_rdns_answers_total{result=\"mismatch\"} %d\n", st.Mismatch)
		fmt.Fprintf(&b, "blink_rdns_answers_total{result=\"error\"} %d\n", st.Errors)
		fmt.Fprintf(&b, "blink_rdns_answers_total{result=\"cold\"} %d\n", st.Cold)
		b.WriteString("# HELP blink_rdns_dropped_total Reverse-DNS lookups dropped because the queue or cache was full.\n")
		b.WriteString("# TYPE blink_rdns_dropped_total counter\n")
		fmt.Fprintf(&b, "blink_rdns_dropped_total %d\n", st.Dropped)
		b.WriteString("# HELP blink_rdns_refreshes_total Background reverse-DNS checks completed.\n")
		b.WriteString("# TYPE blink_rdns_refreshes_total counter\n")
		fmt.Fprintf(&b, "blink_rdns_refreshes_total %d\n", st.Refreshes)
	}

	b.WriteString("# HELP blink_challenge_events_total Built-in challenge events by stage (issued, verified, failed).\n")
	b.WriteString("# TYPE blink_challenge_events_total counter\n")
	if r.chalIssued.Load() > 0 || r.chalVerified.Load() > 0 || r.chalFailed.Load() > 0 {
		fmt.Fprintf(&b, "blink_challenge_events_total{stage=\"issued\"} %d\n", r.chalIssued.Load())
		fmt.Fprintf(&b, "blink_challenge_events_total{stage=\"verified\"} %d\n", r.chalVerified.Load())
		fmt.Fprintf(&b, "blink_challenge_events_total{stage=\"failed\"} %d\n", r.chalFailed.Load())
	}
	b.WriteString("# HELP blink_challenge_cookie_passes_total Requests to /check that presented a valid pass cookie, by method.\n")
	b.WriteString("# TYPE blink_challenge_cookie_passes_total counter\n")
	fmt.Fprintf(&b, "blink_challenge_cookie_passes_total{method=\"pow\"} %d\n", r.chalPassHits.Load())
	fmt.Fprintf(&b, "blink_challenge_cookie_passes_total{method=\"quiz\"} %d\n", r.chalQuizHits.Load())
	fmt.Fprintf(&b, "blink_challenge_cookie_passes_total{method=\"metarefresh\"} %d\n", r.chalMetaHits.Load())

	b.WriteString("# HELP blink_policy_rules Rules in the policy currently in force.\n")
	b.WriteString("# TYPE blink_policy_rules gauge\n")
	fmt.Fprintf(&b, "blink_policy_rules %d\n", r.rules.Load())

	b.WriteString("# HELP blink_policy_mode 1 for the mode currently in force.\n")
	b.WriteString("# TYPE blink_policy_mode gauge\n")
	if m, ok := r.mode.Load().(string); ok && m != "" {
		fmt.Fprintf(&b, "blink_policy_mode{mode=\"%s\"} 1\n", label(m))
	}

	b.WriteString("# HELP blink_honeypot_hits_total Trap-path visits recorded without a valid pass cookie.\n")
	b.WriteString("# TYPE blink_honeypot_hits_total counter\n")
	fmt.Fprintf(&b, "blink_honeypot_hits_total %d\n", r.hpHits.Load())

	_, err := io.WriteString(w, b.String())
	return err
}

func boolLabel(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// label escapes a Prometheus label value.
func label(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\r", `\r`)
}
