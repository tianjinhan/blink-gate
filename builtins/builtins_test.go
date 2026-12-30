package builtins

import (
	"bytes"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCatalogueWhitelistAndYAML(t *testing.T) {
	names := Names()
	if len(names) != 6 {
		t.Fatalf("expected 6 built-in packs, got %d: %v", len(names), names)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("Names() not sorted: %v", names)
		}
	}
	infos := List()
	if len(infos) != len(names) {
		t.Fatalf("List() length %d != Names() %d", len(infos), len(names))
	}
	seenRules := map[string]bool{}
	for _, info := range infos {
		if info.Summary == "" || info.Filename == "" {
			t.Fatalf("incomplete Info for %s: %+v", info.Name, info)
		}
		data, err := Read(info.Name)
		if err != nil {
			t.Fatalf("Read(%s): %v", info.Name, err)
		}
		var doc struct {
			Version *int             `json:"version"`
			Rules   []map[string]any `json:"rules"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("%s strict YAML: %v", info.Name, err)
		}
		if len(doc.Rules) == 0 {
			t.Fatalf("%s has no rules", info.Name)
		}
		for _, r := range doc.Rules {
			rn, _ := r["name"].(string)
			if rn == "" {
				t.Fatalf("%s has unnamed rule: %v", info.Name, r)
			}
			if seenRules[rn] {
				t.Fatalf("duplicate rule name %q across builtin packs", rn)
			}
			seenRules[rn] = true
			if _, hasMode := r["mode"]; hasMode {
				t.Fatalf("rule in %s contains mode", info.Name)
			}
		}
		// Builtins never contain thresholds/limits/mode top-level keys (only rules, optional version).
		if strings.Contains(string(data), "\nmode:") || strings.Contains(string(data), "\ndefault:") {
			t.Fatalf("%s builtin contains top-level mode/default", info.Name)
		}
	}

	for _, bad := range []string{"", "unknown-pack", "../policy.yaml", "rules/test.yaml", "/etc/passwd", "AI-TRAINING-DENY"} {
		if _, err := Read(bad); err == nil {
			t.Fatalf("Read(%q) unexpectedly succeeded", bad)
		}
	}
	_, err := Read("bogus")
	if err == nil || !strings.Contains(err.Error(), names[0]) {
		t.Fatalf("unknown name error should list available names, got: %v", err)
	}
}
