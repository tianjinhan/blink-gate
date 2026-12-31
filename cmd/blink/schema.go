package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

// cmdSchema implements `blink schema`: prints (or atomically writes with -out)
// the JSON Schema for policy.yaml (`version: 1`).
func cmdSchema(args []string) error {
	fs := flag.NewFlagSet("schema", flag.ContinueOnError)
	out := fs.String("out", "", "write schema atomically to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (schema takes flags only; use -out to write a file)", fs.Arg(0))
	}
	b, err := policy.JSONSchema()
	if err != nil {
		return err
	}
	if *out == "" || *out == "-" {
		_, err = os.Stdout.Write(b)
		return err
	}
	dir := filepath.Dir(*out)
	tmp, err := os.CreateTemp(dir, ".blink-schema-*.json")
	if err != nil {
		return fmt.Errorf("creating temporary output in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, *out)
}
