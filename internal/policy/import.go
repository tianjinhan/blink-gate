package policy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tianjinhan/blink-gate/builtins"
	"gopkg.in/yaml.v3"
)

const (
	maxImportDepth = 16
	maxFragmentKiB = 1024 // 1 MiB per fragment file
)

type fragmentFile struct {
	Version *int   `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

func decodeStrictFragment(data []byte, label string) (*fragmentFile, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var frag fragmentFile
	if err := dec.Decode(&frag); err != nil {
		return nil, fmt.Errorf("%s: fragment must contain only version (1) and rules: %w", label, err)
	}
	if frag.Version != nil && *frag.Version != 1 {
		return nil, fmt.Errorf("%s: fragment version must be 1, got %d", label, *frag.Version)
	}
	return &frag, nil
}

type importContext struct {
	rootDir string
	stack   []string
	count   int
	byName  map[string]Rule
	sources map[string]string
}

func newImportContext(rootDir string) *importContext {
	return &importContext{
		rootDir: rootDir,
		byName:  make(map[string]Rule),
		sources: make(map[string]string),
	}
}

func (ctx *importContext) addRules(dst *[]Rule, add []Rule, fromLabel string) error {
	for _, r := range add {
		if prev, ok := ctx.byName[r.Name]; ok {
			if canonicalRule(prev) != canonicalRule(r) {
				return fmt.Errorf("rule %q in %s is defined differently in %s", r.Name, fromLabel, ctx.sources[r.Name])
			}
			continue
		}
		ctx.byName[r.Name] = r
		ctx.sources[r.Name] = fromLabel
		*dst = append(*dst, r)
	}
	return nil
}

// resolveImports expands import entries in order. Non-import rules are deduped
// by name against other imported/expanded rules (identical definitions merge).
func resolveImports(rules []Rule, originDir, originLabel string, ctx *importContext, allowLocal bool) ([]Rule, error) {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		ref := strings.TrimSpace(r.Import)
		if ref == "" {
			// A normal rule: reject mixed import-only fields and pass to ctx.addRules.
			if err := ctx.addRules(&out, []Rule{r}, originLabel); err != nil {
				return nil, err
			}
			continue
		}
		// Import entries may not mix with rule fields.
		if r.Name != "" || r.Action != "" || r.Weight != nil || r.Challenge != nil || r.Plugin != "" || r.Note != "" || !matchIsEmpty(r.Match) || r.Exclude != nil || r.Simulation != nil {
			return nil, fmt.Errorf("import entry %q cannot also set name, action, weight, challenge, plugin, note, match, exclude or simulation", ref)
		}
		if strings.HasPrefix(ref, "builtin:") {
			name := strings.TrimSpace(strings.TrimPrefix(ref, "builtin:"))
			marker := "builtin:" + name
			if err := pushStack(ctx, marker); err != nil {
				return nil, err
			}
			data, err := builtins.Read(name)
			if err != nil {
				ctx.stack = ctx.stack[:len(ctx.stack)-1]
				return nil, err
			}
			frag, err := decodeStrictFragment(data, marker)
			if err != nil {
				ctx.stack = ctx.stack[:len(ctx.stack)-1]
				return nil, err
			}
			sub, err := resolveImports(frag.Rules, "", marker, ctx, false)
			ctx.stack = ctx.stack[:len(ctx.stack)-1]
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			ctx.count++
			continue
		}

		if !allowLocal {
			return nil, fmt.Errorf("local import %q is only allowed in the base policy file loaded from disk; use builtin:%s or import local files from the base policy (in-memory policies and -packs-dir files may use builtin: imports)", ref, strings.TrimSuffix(ref, filepath.Ext(ref)))
		}
		fragRules, realPath, err := readLocalFragment(ref, originDir, ctx)
		if err != nil {
			return nil, err
		}
		if err := pushStack(ctx, realPath); err != nil {
			return nil, err
		}
		sub, err := resolveImports(fragRules, filepath.Dir(realPath), realPath, ctx, true)
		ctx.stack = ctx.stack[:len(ctx.stack)-1]
		if err != nil {
			return nil, err
		}
		out = append(out, sub...)
		ctx.count++
	}
	return out, nil
}

func pushStack(ctx *importContext, marker string) error {
	if len(ctx.stack) >= maxImportDepth {
		return fmt.Errorf("import chain exceeds maximum depth of %d (at %q)", maxImportDepth, marker)
	}
	for _, s := range ctx.stack {
		if s == marker {
			return fmt.Errorf("import cycle detected: %s", strings.Join(append(append([]string(nil), ctx.stack...), marker), " -> "))
		}
	}
	ctx.stack = append(ctx.stack, marker)
	return nil
}

func readLocalFragment(ref, originDir string, ctx *importContext) ([]Rule, string, error) {
	if strings.ContainsRune(ref, 0) {
		return nil, "", fmt.Errorf("local import path contains NUL byte")
	}
	if filepath.IsAbs(ref) || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, `\`) || strings.HasPrefix(ref, "~") || strings.Contains(ref[:min(3, len(ref))], ":") {
		return nil, "", fmt.Errorf("local import %q must be a relative path inside the policy directory, not an absolute path or URL", ref)
	}
	lower := strings.ToLower(ref)
	if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
		return nil, "", fmt.Errorf("local import %q must end in .yaml or .yml", ref)
	}
	clean := filepath.Clean(ref)
	joined := filepath.Clean(filepath.Join(originDir, clean))
	// Lexical containment check.
	if ctx.rootDir == "" || !withinRoot(ctx.rootDir, joined) {
		return nil, "", fmt.Errorf("local import %q escapes the policy directory", ref)
	}
	realPath, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return nil, "", fmt.Errorf("resolving local import %q: %w", ref, err)
	}
	realRoot, err := filepath.EvalSymlinks(ctx.rootDir)
	if err != nil {
		realRoot = ctx.rootDir
	}
	// Real path (after symlinks) containment check: catches symlinks pointing outside.
	if !withinRoot(realRoot, realPath) {
		return nil, "", fmt.Errorf("local import %q resolves through a symlink outside the policy directory", ref)
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return nil, "", fmt.Errorf("stat local import %q: %w", ref, err)
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("local import %q is not a regular file", ref)
	}
	if info.Size() > maxFragmentKiB*1024 {
		return nil, "", fmt.Errorf("local import %q is larger than 1 MiB (%d bytes)", ref, info.Size())
	}
	data, err := os.ReadFile(realPath)
	if err != nil {
		return nil, "", fmt.Errorf("reading local import %q: %w", ref, err)
	}
	frag, err := decodeStrictFragment(data, realPath)
	if err != nil {
		return nil, "", err
	}
	return frag.Rules, realPath, nil
}

func withinRoot(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
