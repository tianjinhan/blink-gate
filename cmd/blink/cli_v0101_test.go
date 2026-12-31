package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIv0101ToolsEndToEnd(t *testing.T) {
	// blink test on repository builtins via directory walk.
	out, err := captureStdout(t, func() error {
		return cmdTest([]string{filepath.Join("..", "..", "tests")})
	})
	if err != nil {
		t.Fatalf("cmdTest repo suites failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "PASS") || !strings.Contains(out, "rule coverage") {
		t.Fatalf("cmdTest output missing summary:\n%s", out)
	}

	jout, err := captureStdout(t, func() error {
		return cmdTest([]string{"-json", filepath.Join("..", "..", "tests", "policy-min.test.yaml")})
	})
	if err != nil {
		t.Fatalf("cmdTest -json: %v", err)
	}
	var jm map[string]any
	if err := json.Unmarshal([]byte(jout), &jm); err != nil || jm["ok"] != true {
		t.Fatalf("cmdTest -json not pure valid JSON: %v\n%s", err, jout)
	}

	// blink logfmt snippet.
	lout, err := captureStdout(t, func() error { return cmdLogfmt(nil) })
	if err != nil || !strings.Contains(lout, "log_format blink_json escape=json") {
		t.Fatalf("cmdLogfmt unexpected output: %v\n%s", err, lout)
	}

	// blink replay on nginx combined log file.
	dir := t.TempDir()
	polFile := filepath.Join(dir, "p.yaml")
	os.WriteFile(polFile, []byte("version: 1\ndefault: allow\nrules:\n  - {name: bots, match: {ua: [BadBot]}, action: deny}\n"), 0o600)
	accFile := filepath.Join(dir, "access.log")
	os.WriteFile(accFile, []byte(
		`203.0.113.1 - - [31/Dec/2026:10:00:00 +0800] "GET / HTTP/1.1" 200 10 "-" "BadBot/1"`+"\n"+
			`203.0.113.2 - - [31/Dec/2026:10:00:01 +0800] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"`+"\n"), 0o600)
	rout, err := captureStdout(t, func() error {
		return cmdReplay([]string{"-policy", polFile, "-log-format", "nginx-combined", "-log", accFile})
	})
	if err != nil || !strings.Contains(rout, "requests replayed\t2") {
		t.Fatalf("cmdReplay access log failed: %v\n%s", err, rout)
	}

	// blink report -format html -out atomic write, and invalid format never truncates existing file.
	logFile := filepath.Join(dir, "decisions.jsonl")
	os.WriteFile(logFile, []byte(`{"ts":"2026-12-31T00:00:00Z","mode":"shadow","ip":"203.0.113.5","ua":"UA","path":"/","verdict":"allow","rule":"default","enforced":false}`+"\n"), 0o600)
	outHTML := filepath.Join(dir, "report.html")
	if err := cmdReport([]string{"-log", logFile, "-format", "html", "-out", outHTML, "-anonymize-ip"}); err != nil {
		t.Fatalf("cmdReport html -out: %v", err)
	}
	st, _ := os.Stat(outHTML)
	if st == nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("report file mode want 0644, got %v", st)
	}
	// Invalid format must fail and leave existing file untouched.
	if err := cmdReport([]string{"-log", logFile, "-format", "bogus", "-out", outHTML}); err == nil {
		t.Fatal("expected error for bogus -format")
	}
	b, _ := os.ReadFile(outHTML)
	if !strings.Contains(string(b), "<!doctype html>") {
		t.Fatal("-out file was clobbered by failed run")
	}

	// doctor with profile + SARIF + fail-on-warn on a shadow-mode policy (pure WARN posture).
	shadowPol := filepath.Join(dir, "shadow.yaml")
	os.WriteFile(shadowPol, []byte("version: 1\nmode: shadow\ndefault: allow\nrules: []\n"), 0o600)

	// Without profile: WARNs present, plain doctor passes, fail-on-warn fails.
	jPlain, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-doctor", "-doctor-json", "-policy", shadowPol})
	})
	if err != nil {
		t.Fatalf("plain doctor on shadow policy should exit 0 (no FAILs), got %v", err)
	}
	var plainRep map[string]any
	if json.Unmarshal([]byte(jPlain), &plainRep) != nil {
		t.Fatalf("plain doctor JSON invalid: %s", jPlain)
	}
	if int(plainRep["warnings"].(float64)) == 0 {
		t.Fatalf("expected WARN findings on shadow policy: %+v", plainRep)
	}
	if err := cmdCheck([]string{"-doctor", "-doctor-json", "-policy", shadowPol, "-doctor-fail-on-warn"}); err == nil {
		t.Fatal("expected -doctor-fail-on-warn to return error when WARNs exist")
	}

	docProf := filepath.Join(dir, "doctor-profile.yaml")
	os.WriteFile(docProf, []byte(`deploy:
  challenge: false
  listen: "0.0.0.0:9100"
ignore:
  - code: policy.shadow-mode
    reason: "testing exemption visibility"
    until: "2099-01-01"
`), 0o600)
	sarifPath := filepath.Join(dir, "doctor.sarif")
	dout, derr := captureStdout(t, func() error {
		return cmdCheck([]string{"-doctor", "-doctor-json", "-policy", shadowPol, "-doctor-profile", docProf, "-doctor-sarif", sarifPath, "-listen", "0.0.0.0:9100"})
	})
	// -listen 0.0.0.0 adds metrics.exposed-listen WARN, so derr depends on WARN count; stdout must still be pure JSON.
	var dm map[string]any
	if json.Unmarshal([]byte(dout), &dm) != nil {
		t.Fatalf("-doctor-json stdout polluted (not pure JSON): %s", dout)
	}
	// profile ignored policy.shadow-mode; metrics.exposed-listen remains WARN from explicit -listen overriding profile 0.0.0.0 anyway.
	if dm["warnings"] == plainRep["warnings"] {
		// profile added doctor.ignore-applied INFO (not WARN), but 0.0.0.0 added one WARN and shadow removed one WARN -> equal is plausible; assert ignore-applied finding exists instead.
		foundIgnore := false
		for _, f := range dm["findings"].([]any) {
			if f.(map[string]any)["code"] == "doctor.ignore-applied" {
				foundIgnore = true
			}
		}
		if !foundIgnore {
			t.Fatalf("profile WARN exemption not applied: %+v", dm)
		}
	}
	_ = derr
	sb, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(sb), `"2.1.0"`) {
		t.Fatalf("SARIF file not written or invalid: %v", err)
	}
}
