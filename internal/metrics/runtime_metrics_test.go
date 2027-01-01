package metrics

import (
	"strings"
	"testing"
)

func TestBehaviorAndBanMetricsRenderAndBoundLabels(t *testing.T) {
	r := New()
	r.BehaviorStats = func() int { return 4 }
	r.BanStats = func() (int, int) { return 3, 1 }
	r.ObservePenalty("deny")
	r.ObservePenalty("deny")
	r.ObservePenalty("challenge")
	r.ObservePenalty("honeypot")
	r.ObservePenalty("rate_limit")
	r.ObservePenalty("challenge_fail")
	r.ObservePenalty(`evil="label"`)
	r.ObserveEscalation("challenge")
	r.ObserveEscalation("deny")
	r.ObserveEscalation("allow")
	r.ObserveBanEvent("add", 5)
	r.ObserveBanEvent("remove", 2)
	r.ObserveBanEvent("reject", 1)
	r.ObserveBanEvent("unknown", 99)
	r.ObserveBanEvent("add", 0)

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE blink_behavior_entries gauge",
		"blink_behavior_entries 4",
		`blink_behavior_penalties_total{source="deny"} 2`,
		`blink_behavior_penalties_total{source="challenge"} 1`,
		`blink_behavior_penalties_total{source="honeypot"} 1`,
		`blink_behavior_penalties_total{source="rate_limit"} 1`,
		`blink_behavior_penalties_total{source="challenge_fail"} 1`,
		`blink_behavior_escalations_total{to="challenge"} 1`,
		`blink_behavior_escalations_total{to="deny"} 1`,
		`blink_manual_bans{action="deny"} 3`,
		`blink_manual_bans{action="challenge"} 1`,
		`blink_manual_bans_total{event="add"} 5`,
		`blink_manual_bans_total{event="remove"} 2`,
		`blink_manual_bans_total{event="reject"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "evil=") || strings.Contains(out, "unknown") {
		t.Fatalf("unbounded label values leaked into output:\n%s", out)
	}
}

func TestNewRuntimeMetricsDefaultToZero(t *testing.T) {
	var r *Registry
	r.ObservePenalty("deny")
	r.ObserveEscalation("deny")
	r.ObserveBanEvent("add", 1)
	var b strings.Builder
	if err := New().Write(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"blink_behavior_entries 0",
		`blink_behavior_penalties_total{source="deny"} 0`,
		`blink_behavior_escalations_total{to="deny"} 0`,
		`blink_manual_bans{action="deny"} 0`,
		`blink_manual_bans_total{event="reject"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected default zero series %q, got:\n%s", want, out)
		}
	}
}
