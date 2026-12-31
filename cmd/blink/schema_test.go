package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCmdSchemaOutputsAndWritesAtomically(t *testing.T) {
	out, err := captureStdout(t, func() error { return cmdSchema(nil) })
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("stdout schema must be pure JSON: %v", err)
	}
	if m["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %v", m["$schema"])
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "policy-v1.schema.json")
	if err := cmdSchema([]string{"-out", target}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("written schema mode = %o, want 644", st.Mode().Perm())
	}
	b, _ := os.ReadFile(target)
	if string(b) != out {
		t.Fatal("written file content differs from stdout schema")
	}

	if err := cmdSchema([]string{"unexpected-positional"}); err == nil {
		t.Fatal("schema must reject positional args")
	}
}
