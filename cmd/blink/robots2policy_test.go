package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdRobots2PolicyFileAndURL(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "robots.txt")
	outPath := filepath.Join(dir, "out", "policy.yaml")
	os.MkdirAll(filepath.Dir(outPath), 0o755)
	os.WriteFile(inPath, []byte("User-agent: *\nDisallow: /secret\nAllow: /secret/open\n"), 0o644)

	// Default shadow + challenge into file.
	if err := cmdRobots2Policy([]string{"-input", inPath, "-out", outPath}); err != nil {
		t.Fatalf("cmdRobots2Policy file: %v", err)
	}
	b, _ := os.ReadFile(outPath)
	s := string(b)
	if !strings.Contains(s, "mode: shadow") || !strings.Contains(s, "action: challenge") || !strings.Contains(s, `^/secret`) {
		t.Fatalf("unexpected policy YAML:\n%s", s)
	}

	// Failure with a non-matching group leaves the existing output file untouched.
	before, _ := os.ReadFile(outPath)
	err := cmdRobots2Policy([]string{"-input", inPath, "-user-agent", "MissingBot", "-out", outPath})
	if err == nil {
		t.Fatal("expected error for missing user-agent group")
	}
	after, _ := os.ReadFile(outPath)
	if string(before) != string(after) {
		t.Fatal("failed conversion overwrote the existing output file")
	}

	// URL input via httptest server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			_, _ = w.Write([]byte("User-agent: Bad\nDisallow: /bad$\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	outURLPath := filepath.Join(dir, "from-url.yaml")
	if err := cmdRobots2Policy([]string{"-input", srv.URL + "/robots.txt", "-user-agent", "bad", "-action", "deny", "-mode", "enforce", "-o", outURLPath}); err != nil {
		t.Fatalf("URL input: %v", err)
	}
	bu, _ := os.ReadFile(outURLPath)
	if !strings.Contains(string(bu), "action: deny") || !strings.Contains(string(bu), "mode: enforce") {
		t.Fatalf("unexpected YAML from URL:\n%s", bu)
	}
	if err := cmdRobots2Policy([]string{"-input", srv.URL + "/missing.txt", "-out", filepath.Join(dir, "nope.yaml")}); err == nil {
		t.Fatal("expected non-200 URL fetch to fail")
	}

	// Stdin + stdout path.
	oldIn := os.Stdin
	r, w, _ := os.Pipe()
	os.Stdin = r
	_, _ = w.WriteString("User-agent: *\nDisallow: /stdin-only\n")
	w.Close()
	defer func() { os.Stdin = oldIn; r.Close() }()
	stdoutPath := filepath.Join(dir, "stdin.yaml")
	if err := cmdRobots2Policy([]string{"-out", stdoutPath}); err != nil {
		t.Fatalf("stdin conversion failed: %v", err)
	}
	bs, _ := os.ReadFile(stdoutPath)
	if !strings.Contains(string(bs), `\Q/stdin-only\E`) && !strings.Contains(string(bs), `^/stdin-only`) {
		// QuoteMeta only quotes metacharacters: /stdin-only has '-' (not regex meta in RE2? QuoteMeta escapes '-'? QuoteMeta escapes \.+*?()|[]{}^$ — hyphen unescaped) so ^/stdin-only expected.
		t.Fatalf("unexpected stdin policy:\n%s", bs)
	}
}
