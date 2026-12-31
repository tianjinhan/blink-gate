package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadProfileValidationAndRelativePaths(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "doctor.yaml")
	os.WriteFile(good, []byte(`deploy:
  challenge: true
  listen: "127.0.0.1:9100"
  challenge_key_file: "./key"
ignore:
  - code: policy.shadow-mode
    reason: "staging soak for another day"
    until: "2099-01-31"
`), 0o600)
	p, err := LoadProfile(good)
	if err != nil {
		t.Fatalf("LoadProfile good: %v", err)
	}
	wantKey := filepath.Join(dir, "key")
	if p.Deploy.ChallengeKeyFile == nil || *p.Deploy.ChallengeKeyFile != wantKey {
		t.Fatalf("relative challenge_key_file not resolved to profile dir: %+v", p.Deploy.ChallengeKeyFile)
	}

	badCases := map[string]string{
		"missing reason": `ignore: [{code: policy.shadow-mode, until: "2099-01-01"}]`,
		"missing until":  `ignore: [{code: policy.shadow-mode, reason: "x"}]`,
		"wildcard code":  `ignore: [{code: "*", reason: "x", until: "2099-01-01"}]`,
		"typo field":     `ignor: [{code: policy.shadow-mode, reason: "x", until: "2099-01-01"}]`,
		"bad until":      `ignore: [{code: policy.shadow-mode, reason: "x", until: "next tuesday"}]`,
		"multi doc":      "ignore: []\n---\nignore: []\n",
	}
	for name, content := range badCases {
		p := filepath.Join(dir, "bad.yaml")
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := LoadProfile(p); err == nil {
			t.Fatalf("%s: expected LoadProfile error, got nil", name)
		}
	}
}

func TestApplyProfileWARNOnlyAndExpiry(t *testing.T) {
	base := Report{OK: true, Pass: 1, Warnings: 1, Findings: []Finding{
		{Code: "policy.compile", Level: LevelPass, Title: "ok"},
		{Code: "policy.shadow-mode", Level: LevelWarn, Title: "shadow"},
	}}
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	// Valid WARN exemption suppresses WARN, adds INFO transparency note.
	r := ApplyProfile(base, Profile{Ignore: []IgnoreRule{{Code: "policy.shadow-mode", Reason: "soak", Until: "2026-12-31"}}}, now)
	if !r.OK || r.Warnings != 0 || r.Infos != 1 {
		t.Fatalf("valid ignore unexpected report: %+v", r)
	}

	// Expired (previous day) does not suppress and adds doctor.ignore-expired WARN.
	r = ApplyProfile(base, Profile{Ignore: []IgnoreRule{{Code: "policy.shadow-mode", Reason: "soak", Until: "2026-12-30"}}}, now)
	if r.Warnings != 2 || !hasFindingCode(r, "doctor.ignore-expired") || !hasFindingCode(r, "policy.shadow-mode") {
		t.Fatalf("expired ignore must keep WARN and add ignore-expired: %+v", r)
	}

	// FAIL findings can never be suppressed by a profile.
	failRep := Report{OK: false, Failures: 1, Findings: []Finding{{Code: "policy.pass-loop", Level: LevelFail, Title: "loop"}}}
	r = ApplyProfile(failRep, Profile{Ignore: []IgnoreRule{{Code: "policy.pass-loop", Reason: "oops", Until: "2099-01-01"}}}, now)
	if r.OK || r.Failures != 1 || !hasFindingCode(r, "policy.pass-loop") || !hasFindingCode(r, "doctor.ignore-blocked-fail") {
		t.Fatalf("FAIL ignore must be refused: %+v", r)
	}
}

func hasFindingCode(r Report, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestMergeDeployFlagsCLIWins(t *testing.T) {
	tBool := true
	sProxy := "http://127.0.0.1:9000"
	base := DeployFlags{Challenge: false, ProxyUpstream: ""}
	merged := MergeDeployFlags(base, ProfileDeploy{Challenge: &tBool, ProxyUpstream: &sProxy}, map[string]bool{"challenge": true})
	if merged.Challenge != false {
		t.Fatal("explicit CLI -challenge=false must win over profile challenge: true")
	}
	if merged.ProxyUpstream != sProxy {
		t.Fatal("non-visited CLI proxy-upstream should inherit profile value")
	}
}

func TestListenAddrExposureCheck(t *testing.T) {
	pol := writeProfileTestPolicy(t, "version: 1\ndefault: allow\nmode: enforce\nrules:\n  - {name: pass, match: {verified: [challenge]}, action: allow}\n")
	for _, tc := range []struct {
		addr string
		warn bool
	}{
		{"127.0.0.1:9100", false},
		{"[::1]:9100", false},
		{"0.0.0.0:9100", true},
		{":9100", true},
		{"192.168.1.5:9100", true},
		{"unix:///run/blink.sock", false},
	} {
		rep := Run(Input{PolicyPath: pol, Flags: DeployFlags{ListenAddr: tc.addr}})
		gotWarn := false
		for _, f := range rep.Findings {
			if f.Code == "metrics.exposed-listen" && f.Level == LevelWarn {
				gotWarn = true
			}
		}
		if gotWarn != tc.warn {
			t.Fatalf("listen %q: got metrics.exposed-listen=%v, want %v", tc.addr, gotWarn, tc.warn)
		}
	}
}

func TestRenderSARIFStructure(t *testing.T) {
	rep := Report{Findings: []Finding{
		{Code: "a.pass", Level: LevelPass, Title: "ok"},
		{Code: "b.fail", Level: LevelFail, Title: "bad", Fix: "fix it"},
		{Code: "c.warn", Level: LevelWarn, Title: "warn", Detail: "detail"},
		{Code: "d.info", Level: LevelInfo, Title: "note"},
	}}
	data, err := RenderSARIF(rep, "policy.yaml")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("SARIF invalid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" || doc["$schema"] == nil {
		t.Fatalf("SARIF header fields wrong: %+v", doc)
	}
	runs := doc["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("SARIF results should exclude PASS findings, got %d", len(results))
	}
	body := string(data)
	if !strings.Contains(body, `"level": "error"`) || !strings.Contains(body, `"level": "warning"`) || !strings.Contains(body, `"level": "note"`) {
		t.Fatalf("SARIF level mapping wrong:\n%s", body)
	}
}

func writeProfileTestPolicy(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
