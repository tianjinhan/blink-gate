package metrics

import (
	"strings"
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
