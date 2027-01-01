package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrandLintValidPackAndJSON(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"brand.yaml":   "theme: clean\nlang: en\nstrings:\n  en:\n    heading: Hold on\n",
		"override.css": ":root { --bg1: #fff; }\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Built-in mascot copied out to a custom filename is unnecessary; reuse init
	// output so image sizes/magic bytes go through the real loader.
	fullDir := filepath.Join(t.TempDir(), "full")
	if err := cmdBrandInit([]string{fullDir}); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error { return cmdBrand([]string{"lint", fullDir, "-json"}) })
	if err != nil {
		t.Fatalf("lint valid pack: %v", err)
	}
	var rep brandLintReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("stdout is not pure JSON: %q (%v)", out, err)
	}
	if !rep.OK || rep.Theme != "capybara" || len(rep.Images) != 3 || rep.OverrideCSSBytes == 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	out, err = captureStdout(t, func() error { return cmdBrandLint([]string{dir}) })
	if err != nil {
		t.Fatalf("lint partial pack: %v", err)
	}
	if !strings.Contains(out, "brand pack OK:") || !strings.Contains(out, "en (1 keys)") {
		t.Fatalf("unexpected human output: %s", out)
	}
}

func TestBrandLintFailureAndUsageExitCodes(t *testing.T) {
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "brand.yaml"), []byte("theme: neon\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return cmdBrandLint([]string{bad, "-json"}) })
	if err == nil {
		t.Fatal("invalid pack must return an error")
	}
	var ee *exitError
	if errors.As(err, &ee) {
		t.Fatalf("validation failure should use exit code 1, got exitError %d", ee.code)
	}
	var rep brandLintReport
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil || rep.OK || rep.Error == "" {
		t.Fatalf("expected JSON error report on stdout, got %q (err=%v)", out, jerr)
	}

	for _, args := range [][]string{nil, {"lint"}, {"lint", bad, "extra"}, {"nope"}} {
		_, err := captureStdout(t, func() error { return cmdBrand(args) })
		if !errors.As(err, &ee) || ee.code != 2 {
			t.Fatalf("args %v: expected usage exitError code 2, got %v", args, err)
		}
	}
}
