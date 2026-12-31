package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/doctor"
)

func TestCmdCheckDoctorTextAndJSON(t *testing.T) {
	good := filepath.Join("..", "..", "examples", "proxy", "policy.yaml")
	badDir := t.TempDir()
	bad := filepath.Join(badDir, "bad.yaml")
	os.WriteFile(bad, []byte("version: 1\ndefault: challenge\nmode: enforce\nrules:\n  - name: x\n    match: { ua: [Scrapy] }\n    action: deny\n"), 0o644)

	// Clean-ish good policy returns nil error (warnings allowed).
	if _, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-doctor", "-policy", good, "-proxy-upstream", "http://127.0.0.1:8080"})
	}); err != nil {
		t.Fatalf("good policy doctor run returned error: %v", err)
	}

	// Failing policy returns error and prints FAIL findings in text.
	out, err := captureStdout(t, func() error {
		return cmdCheck([]string{"-doctor", "-policy", bad})
	})
	if err == nil || !strings.Contains(out, "[FAIL] challenge.pass-cookie-loop") {
		t.Fatalf("expected FAIL finding and error, got err=%v out=%s", err, out)
	}

	// JSON output is machine-parseable and reflects OK=false.
	jout, jerr := captureStdout(t, func() error {
		return cmdCheck([]string{"-doctor", "-doctor-json", "-policy", bad})
	})
	if jerr == nil {
		t.Fatal("expected non-nil error for failing doctor JSON run")
	}
	var rep doctor.Report
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatalf("doctor JSON not parseable: %v (%s)", err, jout)
	}
	if rep.OK || rep.Failures == 0 {
		t.Fatalf("expected OK=false in JSON report, got %+v", rep)
	}
}
