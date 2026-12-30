package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const asnFixture = "../../internal/asn/testdata/GeoLite2-ASN-Test.mmdb"

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()

	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()

	runErr := fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out := <-done
	_ = r.Close()
	return out, runErr
}

func TestCheckASNFlags(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	pol := `version: 1
default: allow
mode: enforce
rules:
  - name: block-asn-1221
    match:
      asn: [1221]
    action: deny
`
	if err := os.WriteFile(polPath, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"with mmdb matching", []string{"-geoip-asn", asnFixture, "-ip", "1.128.0.1"}, "verdict=deny rule=block-asn-1221"},
		{"with mmdb other ip", []string{"-geoip-asn", asnFixture, "-ip", "8.8.8.8"}, "verdict=allow rule=default"},
		{"without mmdb unknown asn", []string{"-ip", "1.128.0.1"}, "verdict=allow rule=default"},
		{"simulate -asn", []string{"-asn", "1221", "-ip", "8.8.8.8"}, "verdict=deny rule=block-asn-1221"},
		{"simulate -asn other", []string{"-asn", "15169", "-ip", "1.128.0.1"}, "verdict=allow rule=default"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"-policy", polPath}, c.args...)
			out, err := captureStdout(t, func() error { return cmdCheck(args) })
			if err != nil {
				t.Fatalf("cmdCheck error: %v", err)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("output %q does not contain %q", out, c.want)
			}
		})
	}

	if err := cmdCheck([]string{"-policy", polPath, "-asn", "0"}); err == nil {
		t.Fatal("-asn 0 should be rejected")
	}
	if err := cmdCheck([]string{"-policy", polPath, "-asn", "-1"}); err == nil {
		t.Fatal("-asn -1 should be rejected")
	}
	if err := cmdCheck([]string{"-policy", polPath, "-validate", "-geoip-asn", filepath.Join(dir, "missing.mmdb")}); err == nil {
		t.Fatal("-validate -geoip-asn with missing database should fail")
	}
	if err := cmdCheck([]string{"-policy", polPath, "-validate", "-geoip-asn", asnFixture}); err != nil {
		t.Fatalf("-validate -geoip-asn with valid database failed: %v", err)
	}
}
