package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadWithPacksMergesOrderAndDedupes(t *testing.T) {
	dir := t.TempDir()
	packs := filepath.Join(dir, "packs")
	if err := os.Mkdir(packs, 0o755); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(dir, "policy.yaml")
	writeTestFile(t, basePath, `version: 1
default: allow
mode: enforce
rules:
  - name: local-override
    match: { path: ["^/admin"] }
    action: allow
  - name: shared
    match: { ua: ["Bot"] }
    action: challenge
`)
	// b-pack comes after a-pack, and carries a rules-only doc with no version
	// and a conflicting global default/mode that must be ignored.
	writeTestFile(t, filepath.Join(packs, "b-pack.yaml"), `default: deny
mode: shadow
rules:
  - name: shared
    match: { ua: ["Bot"] }
    action: challenge
  - name: from-b
    match: { ua: ["OtherBot"] }
    action: deny
`)
	writeTestFile(t, filepath.Join(packs, "a-pack.yaml"), `version: 1
rules:
  - name: from-a
    match: { ua: ["Crawler"] }
    action: challenge
`)
	// Non-yaml files and dotfiles must be ignored.
	writeTestFile(t, filepath.Join(packs, "README.md"), "not yaml")
	writeTestFile(t, filepath.Join(packs, ".hidden.yaml"), "broken: [")

	p, err := LoadWithPacks(basePath, packs, verify.Default())
	if err != nil {
		t.Fatalf("LoadWithPacks: %v", err)
	}
	if len(p.Rules) != 4 {
		t.Fatalf("rules = %d, want 4 (base local-override + shared deduped + from-a + from-b)", len(p.Rules))
	}
	if p.Default != ActionAllow || p.Mode != ModeEnforce {
		t.Fatalf("pack default/mode leaked into base: default=%s mode=%s", p.Default, p.Mode)
	}
	// Base first, then a-pack before b-pack.
	wantOrder := []string{"local-override", "shared", "from-a", "from-b"}
	for i, name := range wantOrder {
		if p.Rules[i].name != name {
			t.Fatalf("rule[%d] = %s, want %s", i, p.Rules[i].name, name)
		}
	}
}

func TestLoadWithPacksConflictNamesFiles(t *testing.T) {
	dir := t.TempDir()
	packs := filepath.Join(dir, "packs")
	os.Mkdir(packs, 0o755)
	base := filepath.Join(dir, "policy.yaml")
	writeTestFile(t, base, `version: 1
default: allow
rules:
  - name: shared
    match: { ua: ["Bot"] }
    action: challenge
`)
	writeTestFile(t, filepath.Join(packs, "10-conflict.yaml"), `version: 1
rules:
  - name: shared
    match: { ua: ["Bot"] }
    action: deny
`)
	_, err := LoadWithPacks(base, packs, verify.Default())
	if err == nil || !strings.Contains(err.Error(), `"shared"`) || !strings.Contains(err.Error(), "10-conflict.yaml") {
		t.Fatalf("expected conflicting rule error naming file and rule, got %v", err)
	}
}

func TestLoadWithPacksCatchesTyposAndDuplicateWithinPack(t *testing.T) {
	dir := t.TempDir()
	packs := filepath.Join(dir, "packs")
	os.Mkdir(packs, 0o755)
	base := filepath.Join(dir, "policy.yaml")
	writeTestFile(t, base, "version: 1\ndefault: allow\n")
	writeTestFile(t, filepath.Join(packs, "typo.yaml"), `rules:
  - name: r1
    action: allow
    macth: { ua: ["X"] }
`)
	if _, err := LoadWithPacks(base, packs, verify.Default()); err == nil || !strings.Contains(err.Error(), "macth") {
		t.Fatalf("expected unknown field macth error, got %v", err)
	}

	writeTestFile(t, filepath.Join(packs, "typo.yaml"), `rules:
  - name: r1
    action: allow
  - name: r1
    action: deny
`)
	if _, err := LoadWithPacks(base, packs, verify.Default()); err == nil || !strings.Contains(err.Error(), "r1") {
		t.Fatalf("expected duplicate rule name error, got %v", err)
	}
}

func TestLoadWithPacksEmptyDirWarnsAndMissingDirFails(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "policy.yaml")
	writeTestFile(t, base, "version: 1\ndefault: allow\n")
	empty := filepath.Join(dir, "empty")
	os.Mkdir(empty, 0o755)
	p, err := LoadWithPacks(base, empty, verify.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings()) == 0 {
		t.Fatalf("empty packs dir should produce a warning")
	}
	if _, err := LoadWithPacks(base, filepath.Join(dir, "does-not-exist"), verify.Default()); err == nil {
		t.Fatalf("missing packs dir must fail")
	}
}
