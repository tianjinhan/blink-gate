package policytest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunnerCoversQueryHeadersPassCountryASN(t *testing.T) {
	dir := t.TempDir()
	pol := `version: 1
default: allow
mode: enforce
rules:
  - name: us-bot-challenge
    match:
      country: [US]
      ua: [BotUA]
    action: challenge
  - name: asn-deny
    match:
      asn: [16509]
      path: ["^/admin"]
    action: deny
  - name: preview-header
    match:
      headers: { X-Preview: ["^yes$"] }
      query: { draft: ["^1$"] }
    action: deny
  - name: pass-first
    match:
      verified: [challenge]
    action: allow
  - name: never-hit-rule
    match:
      method: [PURGE]
    action: deny
`
	os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(pol), 0o600)
	suite := `policy: policy.yaml
cases:
  - name: US bot challenged
    request: { ip: "203.0.113.1", ua: "BotUA/1", country: "US" }
    expect: { action: challenge, rule: us-bot-challenge }
  - name: non-US bot allowed
    request: { ip: "203.0.113.1", ua: "BotUA/1", country: "DE" }
    expect: { action: allow, rule: default }
  - name: ASN admin denied
    request: { ip: "203.0.113.2", asn: 16509, path: "/admin/panel" }
    expect: { action: deny, rule: asn-deny }
  - name: header and query draft denied
    request: { ip: "203.0.113.3", path: "/post?draft=1", headers: { "x-preview": "yes" } }
    expect: { action: deny, rule: preview-header }
  - name: pass cookie wins before default
    request: { ip: "203.0.113.4", ua: "BotUA/1", pass: quiz }
    expect: { action: allow, rule: pass-first }
`
	os.WriteFile(filepath.Join(dir, "suite.test.yaml"), []byte(suite), 0o600)

	rep, err := RunPaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("RunPaths: %v", err)
	}
	if !rep.OK || rep.TotalCases != 5 || rep.Passed != 5 {
		t.Fatalf("expected 5 passing cases: %+v", rep)
	}
	if len(rep.Coverage) != 1 || rep.Coverage[0].CoveredRules != 4 || rep.Coverage[0].TotalRules != 5 {
		t.Fatalf("expected 4/5 covered rules: %+v", rep.Coverage)
	}
	if rep.Coverage[0].UncoveredRules[0] != "never-hit-rule" {
		t.Fatalf("wrong uncovered rule list: %+v", rep.Coverage[0].UncoveredRules)
	}

	// -fail-on-uncovered flips OK to false despite zero failing cases.
	rep2, _ := RunPaths([]string{dir}, Options{FailOnUncovered: true})
	if rep2.OK || rep2.Failed != 0 {
		t.Fatalf("FailOnUncovered should make OK=false with zero case failures: %+v", rep2)
	}

	// Bad expectation flips a single case to FAIL with detailed diagnostics.
	bad := `policy: policy.yaml
cases:
  - name: wrong expectation
    request: { ip: "1.2.3.4", method: PURGE }
    expect: { action: allow, rule: never-hit-rule }
`
	os.WriteFile(filepath.Join(dir, "fail.test.yaml"), []byte(bad), 0o600)
	rep3, _ := RunPaths([]string{filepath.Join(dir, "fail.test.yaml")}, Options{})
	if rep3.OK || rep3.Failed != 1 || rep3.Cases[0].GotAction != "deny" {
		t.Fatalf("failing case not reported properly: %+v", rep3)
	}

	// Typo keys caught by strict KnownFields.
	typo := `policy: policy.yaml
cases:
  - name: typo
    request: { ip: "1.2.3.4" }
    expekt: { action: allow }
`
	os.WriteFile(filepath.Join(dir, "typo.test.yaml"), []byte(typo), 0o600)
	rep4, _ := RunPaths([]string{filepath.Join(dir, "typo.test.yaml")}, Options{})
	if rep4.OK || len(rep4.Errors) != 1 {
		t.Fatalf("strict KnownFields should reject typo field `expekt`: %+v", rep4)
	}
}
