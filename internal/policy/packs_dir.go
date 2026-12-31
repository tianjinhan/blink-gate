package policy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

func decodeStrict(data []byte) (File, error) {
	var f File
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("parsing YAML: %w", err)
	}
	return f, nil
}

func canonicalRule(r Rule) string {
	b, err := yaml.Marshal(r)
	if err != nil {
		return fmt.Sprintf("%+v", r)
	}
	return string(b)
}

// LoadWithPacks compiles the base policy at path followed by rules from every
// .yaml or .yml file in packsDir (sorted by file name; dotfiles and
// subdirectories are skipped).
//
// Order is priority, so base rules run first and can hold site-specific
// overrides. Pack files contribute only their `rules`; `default`, `mode` and
// `enforce_ratio` always come from the base policy. A pack may omit `version`
// when it is just a `rules:` list.
//
// A rule name repeated in two files is deduplicated only when both definitions
// are identical. The same name with different definitions is an error naming
// both files, rather than silently keeping the first one.
func LoadWithPacks(path, packsDir string, set *verify.Set) (*Policy, error) {
	if packsDir == "" {
		return LoadWith(path, set)
	}
	baseData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %s: %w", path, err)
	}
	base, err := decodeStrict(baseData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := checkDirectDuplicates(base.Rules); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	originDir, realPath, rootDir := resolveBaseDirs(path)
	importCount := 0
	if hasImportRule(base.Rules) {
		ctx := newImportContext(rootDir)
		expanded, err := resolveImports(base.Rules, originDir, realPath, ctx, true)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		base.Rules = expanded
		importCount = ctx.count
	}

	entries, err := os.ReadDir(packsDir)
	if err != nil {
		return nil, fmt.Errorf("reading packs dir %s: %w", packsDir, err)
	}

	rules := append([]Rule(nil), base.Rules...)
	byName := make(map[string]Rule, len(rules))
	origin := make(map[string]string, len(rules))
	for _, r := range base.Rules {
		if _, ok := byName[r.Name]; !ok {
			byName[r.Name] = r
			origin[r.Name] = filepath.Base(path)
		}
	}

	mergedPacks := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml")) {
			continue
		}
		full := filepath.Join(packsDir, name)
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("reading pack %s: %w", full, err)
		}
		pf, err := decodePackFragment(data)
		if err != nil {
			return nil, fmt.Errorf("pack %s: %w", full, err)
		}
		if pf.Version != nil && *pf.Version != 1 {
			return nil, fmt.Errorf("pack %s: version must be 1 (or omitted for a rules-only pack), got %d", full, *pf.Version)
		}
		packRules := pf.Rules
		if hasImportRule(packRules) {
			ctx := newImportContext("")
			expanded, err := resolveImports(packRules, "", full, ctx, false)
			if err != nil {
				return nil, fmt.Errorf("pack %s: %w", full, err)
			}
			packRules = expanded
			importCount += ctx.count
		}
		mergedPacks++
		for _, r := range packRules {
			if prev, ok := byName[r.Name]; ok {
				if canonicalRule(prev) != canonicalRule(r) {
					return nil, fmt.Errorf("packs: rule %q in %s is defined differently in %s", r.Name, full, origin[r.Name])
				}
				continue
			}
			byName[r.Name] = r
			origin[r.Name] = name
			rules = append(rules, r)
		}
	}

	base.Rules = rules
	mergedData, err := yaml.Marshal(base)
	if err != nil {
		return nil, fmt.Errorf("merging packs: %w", err)
	}
	p, err := compileFile(base, mergedData, set, rootDir, true)
	if err != nil {
		return nil, fmt.Errorf("%s + packs %s: %w", path, packsDir, err)
	}
	p.importCount = importCount
	if mergedPacks == 0 {
		p.warnings = append(p.warnings, fmt.Sprintf("packs-dir %s has no .yaml or .yml files; using %s alone", packsDir, path))
	}
	return p, nil
}

type packFragment struct {
	Version      *int     `yaml:"version"`
	Default      Action   `yaml:"default"`
	Mode         Mode     `yaml:"mode"`
	EnforceRatio *float64 `yaml:"enforce_ratio"`
	Rules        []Rule   `yaml:"rules"`
}

func decodePackFragment(data []byte) (packFragment, error) {
	var pf packFragment
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&pf); err != nil {
		return packFragment{}, fmt.Errorf("parsing YAML: %w", err)
	}
	return pf, nil
}
