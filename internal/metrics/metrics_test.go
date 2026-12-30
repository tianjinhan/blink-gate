package metrics

import (
	"strings"

	"github.com/tianjinhan/blink-gate/internal/rdns"
	"testing"
	"time"
)

func TestWriteRendersCounters(t *testing.T) {
	r := New()
	r.SetPolicy(3, "enforce")
	r.LogStats = func() (uint64, uint64) { return 7, 2 }
	r.Observe("deny", "ai-training-crawlers", true, 5*time.Millisecond)
	r.Observe("deny", "ai-training-crawlers", true, 5*time.Millisecond)
	r.Observe("allow", "default", false, time.Millisecond)
	r.ReloadOK()
	r.ReloadFailed()

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := b.String()

	wants := []string{
		`blink_decisions_total{enforced="true",rule="ai-training-crawlers",verdict="deny"} 2`,
		`blink_decisions_total{enforced="false",rule="default",verdict="allow"} 1`,
		`blink_decision_duration_seconds_count 3`,
		`blink_decision_duration_seconds_sum 0.011000`,
		`blink_log_dropped_total 7`,
		`blink_log_write_errors_total 2`,
		`blink_policy_reloads_total{result="ok"} 1`,
		`blink_policy_reloads_total{result="failed"} 1`,
		`blink_verifiers_reloads_total{result="ok"} 0`,
		`blink_verifiers_reloads_total{result="refused"} 0`,
		`blink_verifiers_reloads_total{result="failed"} 0`,
		`blink_policy_rules 3`,
		`blink_policy_mode{mode="enforce"} 1`,
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("output is missing %q:\n%s", want, out)
		}
	}
}

func TestLabelEscaping(t *testing.T) {
	r := New()
	r.Observe("deny", `weird"name\here`, true, time.Millisecond)

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `rule="weird\"name\\here"`) {
		t.Fatalf("label was not escaped:\n%s", b.String())
	}
}

func TestRdnsMetricsAreRenderedWhenConfigured(t *testing.T) {
	r := New()
	r.RdnsStats = func() rdns.Stats {
		return rdns.Stats{Entries: 12, Verified: 40, Mismatch: 5, Errors: 2, Cold: 9, Dropped: 1, Refreshes: 30}
	}
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"blink_rdns_cache_entries 12",
		`blink_rdns_answers_total{result="verified"} 40`,
		`blink_rdns_answers_total{result="mismatch"} 5`,
		`blink_rdns_answers_total{result="error"} 2`,
		`blink_rdns_answers_total{result="cold"} 9`,
		"blink_rdns_dropped_total 1",
		"blink_rdns_refreshes_total 30",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in metrics output", want)
		}
	}
}

func TestVerifiersMetricsRendered(t *testing.T) {
	r := New()
	gen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	r.VerifiersStats = func() (time.Time, int) { return gen, 9 }
	r.VerifiersReload("ok")
	r.VerifiersReload("ok")
	r.VerifiersReload("refused")
	r.VerifiersReload("failed")

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`blink_verifiers_reloads_total{result="ok"} 2`,
		`blink_verifiers_reloads_total{result="refused"} 1`,
		`blink_verifiers_reloads_total{result="failed"} 1`,
		`blink_verifiers_snapshot_timestamp_seconds 1796083200`,
		`blink_verifiers_providers 9`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in metrics output:\n%s", want, out)
		}
	}
}

func TestLatencyHistogramBucketsAreCumulative(t *testing.T) {
	r := New()
	r.Observe("allow", "default", false, 5*time.Microsecond)   // <= 10us
	r.Observe("allow", "default", false, 25*time.Microsecond)  // <= 25us
	r.Observe("allow", "default", false, 100*time.Microsecond) // <= 100us
	r.Observe("allow", "default", false, time.Second)          // +Inf only

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE blink_decision_duration_seconds histogram",
		`blink_decision_duration_seconds_bucket{le="0.00001"} 1`,
		`blink_decision_duration_seconds_bucket{le="0.000025"} 2`,
		`blink_decision_duration_seconds_bucket{le="0.00005"} 2`,
		`blink_decision_duration_seconds_bucket{le="0.0001"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.00025"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.0005"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.001"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.0025"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.005"} 3`,
		`blink_decision_duration_seconds_bucket{le="0.01"} 3`,
		`blink_decision_duration_seconds_bucket{le="+Inf"} 4`,
		`blink_decision_duration_seconds_count 4`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in histogram output:\n%s", want, out)
		}
	}
}
