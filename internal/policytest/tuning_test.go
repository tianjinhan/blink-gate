package policytest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEventsAdvanceAndSimulatedExpect(t *testing.T) {
	dir := t.TempDir()
	pol := `version: 1
default: allow
mode: enforce
behavior:
  half_life: 10m
  penalties: {honeypot: 10, challenge: 0, deny: 0, rate_limit: 0, challenge_fail: 0}
  thresholds: {challenge: 25}
rules:
  - name: sim-challenge
    action: challenge
    simulation: true
    match: {path: ["^/sim"]}
`
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	suite := `policy: p.yaml
cases:
  - name: simulated match expected
    request: {ip: "203.0.113.1", path: "/sim"}
    expect: {action: allow, simulated_rule: sim-challenge}
  - name: first honeypot event score 10
    request: {ip: "203.0.113.2", path: "/a", events: [honeypot]}
    expect: {action: allow}
  - name: second honeypot event score 20 still allow
    request: {ip: "203.0.113.2", path: "/b", events: [honeypot]}
    expect: {action: allow}
  - name: advance one half life decays score
    request: {ip: "203.0.113.2", path: "/c", advance: "10m"}
    expect: {action: allow}
`
	if err := os.WriteFile(filepath.Join(dir, "p.test.yaml"), []byte(suite), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := RunPaths([]string{filepath.Join(dir, "p.test.yaml")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rep.Errors {
		t.Errorf("suite error: %s", e)
	}
	for _, c := range rep.Cases {
		if !c.OK {
			t.Errorf("case %q failed: %s (got action=%s rule=%s)", c.Name, c.Err, c.GotAction, c.GotRule)
		}
	}
	if len(rep.Coverage) != 1 || len(rep.Coverage[0].UncoveredRules) != 0 {
		t.Fatalf("simulated rule should count toward coverage: %+v", rep.Coverage)
	}
}
