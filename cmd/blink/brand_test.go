package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/challenge"
)

func TestBrandInitWritesLoadablePack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "brand")
	if err := cmdBrandInit([]string{dir}); err != nil {
		t.Fatalf("brand init: %v", err)
	}
	for _, name := range []string{"brand.yaml", "override.css", "working.webp", "done.webp", "fail.webp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s should have been written: %v", name, err)
		}
	}
	b, err := challenge.LoadBrand(dir)
	if err != nil {
		t.Fatalf("the pack brand init writes must load: %v", err)
	}
	if len(b.Images) != 3 {
		t.Fatalf("expected three illustrations, got %d", len(b.Images))
	}
	if b.CSS == "" {
		t.Fatal("override.css should be non-empty")
	}

	// A second run refuses to clobber an edited pack, and -force opts in.
	if err := cmdBrandInit([]string{dir}); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("second init should refuse without -force, got %v", err)
	}
	if err := cmdBrandInit([]string{"-force", dir}); err != nil {
		t.Fatalf("brand init -force: %v", err)
	}
}

func TestBrandInitAndPreviewNeedADirectory(t *testing.T) {
	if err := cmdBrandInit(nil); err == nil {
		t.Fatal("brand init should require a directory")
	}
	if err := cmdBrandPreview(nil); err == nil {
		t.Fatal("brand preview should require a directory")
	}
	if err := cmdBrand([]string{"nope"}); err == nil {
		t.Fatal("an unknown brand subcommand should fail")
	}
}

func TestBrandPreviewRejectsUnknownPack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	err := cmdBrandPreview([]string{"-listen", "127.0.0.1:0", dir})
	if err == nil {
		t.Fatal("previewing a directory that does not exist should fail")
	}
	if !strings.Contains(err.Error(), "brand") {
		t.Fatalf("error should name the brand pack: %v", err)
	}
}

func TestPermuteArgsKeepsFlagsAfterDir(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:19140", "")
	force := fs.Bool("force", false, "")
	got := permuteArgs(fs, []string{"./pack", "-listen", "127.0.0.1:19141", "-force"})
	if err := fs.Parse(got); err != nil {
		t.Fatalf("parse permuted args: %v", err)
	}
	if *listen != "127.0.0.1:19141" || !*force {
		t.Fatalf("flags not parsed: listen=%q force=%v", *listen, *force)
	}
	if fs.NArg() != 1 || fs.Arg(0) != "./pack" {
		t.Fatalf("positional lost: n=%d arg=%q", fs.NArg(), fs.Arg(0))
	}
}
