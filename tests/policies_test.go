package tests_test

import (
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policytest"
)

// TestRepositoryPolicySuites runs every tests/**/*.test.yaml suite inside
// `go test ./...`, so CI enforces the shipped examples and built-in packs on
// every push without a separate workflow job.
func TestRepositoryPolicySuites(t *testing.T) {
	rep, err := policytest.RunPaths([]string{"."}, policytest.Options{})
	if err != nil {
		t.Fatalf("RunPaths: %v", err)
	}
	for _, e := range rep.Errors {
		t.Errorf("suite error: %s", e)
	}
	for _, c := range rep.Cases {
		if !c.OK {
			t.Errorf("case %q (%s): expected action=%s rule=%q, got action=%s rule=%q (%s)",
				c.Name, c.Policy, c.ExpectedAction, c.ExpectedRule, c.GotAction, c.GotRule, c.Err)
		}
	}
	if rep.TotalCases < 30 {
		t.Fatalf("expected at least 30 repository test cases, got %d", rep.TotalCases)
	}
	t.Logf("repository policy suites: %d cases passed, %d policies checked", rep.Passed, len(rep.Coverage))

	for _, pc := range rep.Coverage {
		if pc.TotalRules == 0 {
			continue
		}
		// Every rule in the repo fixtures must be exercised except the rDNS-only
		// rule in search-verified-allow, which cannot fire without live DNS.
		if len(pc.UncoveredRules) == 0 {
			continue
		}
		if pc.TotalRules == 2 && len(pc.UncoveredRules) == 1 && pc.UncoveredRules[0] == "bi-verified-search-rdns" {
			continue
		}
		t.Errorf("policy %s has uncovered rules: %v", pc.Policy, pc.UncoveredRules)
	}
}
