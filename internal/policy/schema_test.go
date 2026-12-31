package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSchemaFileUpToDate(t *testing.T) {
	raw, err := JSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "schema", "policy-v1.schema.json")
	if os.Getenv("BLINK_UPDATE_SCHEMA") == "1" {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading committed schema: %v (run BLINK_UPDATE_SCHEMA=1 go test ./internal/policy -run TestSchemaFileUpToDate and commit the result)", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("schema/policy-v1.schema.json is out of date with policy.JSONSchema(); run BLINK_UPDATE_SCHEMA=1 go test ./internal/policy -run TestSchemaFileUpToDate and commit the result")
	}
}

func yamlTagFields(v any) map[string]bool {
	t := reflect.TypeOf(v)
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		tag := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
		if tag == "-" || tag == "" {
			continue
		}
		out[tag] = true
	}
	return out
}

func TestSchemaPropertiesMatchGoStructs(t *testing.T) {
	raw, err := JSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("schema must be valid JSON: %v", err)
	}
	defs := schema["$defs"].(map[string]any)
	cases := []struct {
		val  any
		node map[string]any
	}{
		{File{}, schema},
		{Rule{}, defs["rule"].(map[string]any)},
		{Match{}, defs["match"].(map[string]any)},
		{Thresholds{}, defs["thresholds"].(map[string]any)},
		{Tier{}, defs["tier"].(map[string]any)},
		{ChallengeSpec{}, defs["challengeSpec"].(map[string]any)},
		{Limits{}, defs["limits"].(map[string]any)},
		{PluginSpec{}, defs["pluginSpec"].(map[string]any)},
		{ListSpec{}, defs["listSpec"].(map[string]any)},
		{BehaviorSpec{}, defs["behaviorSpec"].(map[string]any)},
		{BehaviorPenalties{}, defs["behaviorPenalties"].(map[string]any)},
		{BehaviorThresholds{}, defs["behaviorThresholds"].(map[string]any)},
	}
	for _, c := range cases {
		want := yamlTagFields(c.val)
		props := c.node["properties"].(map[string]any)
		if c.node["additionalProperties"] != false {
			t.Errorf("%T: additionalProperties must be false (strict KnownFields parity)", c.val)
		}
		got := map[string]bool{}
		for k := range props {
			got[k] = true
		}
		if !reflect.DeepEqual(want, got) {
			t.Errorf("%T schema properties mismatch:\n only in schema: %v\n missing in schema: %v", c.val, diffKeys(got, want), diffKeys(want, got))
		}
	}
}

func diffKeys(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func TestJSONSchemaAcceptsRealPoliciesAndRejectsBadOnes(t *testing.T) {
	schema := loadSchemaForTest(t)

	validPaths, _ := filepath.Glob(filepath.Join("..", "..", "examples", "*", "policy.yaml"))
	rootYamls, _ := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	for _, rf := range rootYamls {
		b, _ := os.ReadFile(rf)
		var probe struct {
			Version int `yaml:"version"`
		}
		_ = yaml.Unmarshal(b, &probe)
		if probe.Version == 1 {
			validPaths = append(validPaths, rf)
		}
	}
	compatPaths, _ := filepath.Glob(filepath.Join("testdata", "compat", "*.yaml"))
	validPaths = append(validPaths, compatPaths...)

	extraValid := []string{
		// Score challenge=0 with positive deny (allowed by compiler).
		"version: 1\ndefault: allow\nthresholds: {challenge: 0, deny: 50}\nrules:\n  - name: w\n    match: {path: [\"^/\"]} \n    weight: 60\n",
		// Tier with only max_score and default action (challenge).
		"version: 1\ndefault: allow\nthresholds:\n  challenge: 20\n  tiers:\n    - {max_score: 19, method: metarefresh}\nrules:\n  - name: w\n    match: {ua: [bot]}\n    weight: 10\n",
		// Limits with only rate_per_min (burst optional), verified allow, css_load false, honeypot false.
		"version: 1\nlimits: {rate_per_min: 30}\nrules:\n  - name: css\n    match: {css_load: false, honeypot: false, method: [GET, POST]}\n    action: allow\n",
		// Rule matching plugin alone without match:.
		"version: 1\nrules:\n  - name: plug\n    plugin: guard\n",
	}
	// 09-plugins-wasm.yaml references p.wasm on disk, validate it via compat glob.

	for _, p := range append(validPaths, extraValid...) {
		var data []byte
		if strings.Contains(p, "\n") {
			data = []byte(p)
		} else {
			var err error
			data, err = os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
		}
		inst := yamlToJSONInstance(t, data)
		if errs := validateSchemaInstance(schema, schema, inst, "$"); len(errs) > 0 {
			t.Errorf("valid policy %s rejected by schema:\n  %s", shortLabel(p), strings.Join(errs, "\n  "))
		}
	}

	invalid := map[string]string{
		"wrong version":       "version: 2\n",
		"typo top field":      "version: 1\ndefualt: allow\n",
		"unknown rule key":    "version: 1\nrules:\n  - name: a\n    match: {ua: [bot]}\n    actoin: deny\n",
		"unknown match key":   "version: 1\nrules:\n  - name: a\n    match: {uua: [bot]}\n    action: deny\n",
		"import with match":   "version: 1\nrules:\n  - import: a.yaml\n    match: {ua: [bot]}\n",
		"import with name":    "version: 1\nrules:\n  - import: a.yaml\n    name: x\n",
		"challenge on deny":   "version: 1\nrules:\n  - name: a\n    action: deny\n    match: {ua: [bot]}\n    challenge: {method: pow}\n",
		"challenge on weight": "version: 1\nthresholds: {challenge: 10}\nrules:\n  - name: a\n    weight: 5\n    match: {ua: [bot]}\n    challenge: {method: pow}\n",
		"action and weight":   "version: 1\nthresholds: {challenge: 10}\nrules:\n  - name: a\n    action: deny\n    weight: 5\n    match: {ua: [bot]}\n",
		"tier no bounds":      "version: 1\nthresholds: {challenge: 10, tiers: [{action: deny}]}\nrules:\n  - name: a\n    weight: 5\n    match: {ua: [bot]}\n",
		"thresholds zeroes":   "version: 1\nthresholds: {challenge: 0, deny: 0}\nrules:\n  - name: a\n    weight: 5\n    match: {ua: [bot]}\n",
		"bad mode":            "version: 1\nmode: block\n",
	}
	for name, yml := range invalid {
		inst := yamlToJSONInstance(t, []byte(yml))
		if errs := validateSchemaInstance(schema, schema, inst, "$"); len(errs) == 0 {
			t.Errorf("invalid policy (%s) unexpectedly passed schema:\n%s", name, yml)
		}
	}
}

func jnum(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func shortLabel(s string) string {
	if len(s) > 70 {
		return s[:67] + "..."
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func loadSchemaForTest(t *testing.T) map[string]any {
	t.Helper()
	raw, err := JSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func yamlToJSONInstance(t *testing.T, data []byte) any {
	t.Helper()
	var y any
	if err := yaml.Unmarshal(data, &y); err != nil {
		t.Fatalf("YAML parse: %v", err)
	}
	jb, err := json.Marshal(normaliseYAML(y))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(jb))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func normaliseYAML(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, vv := range x {
			m[k] = normaliseYAML(vv)
		}
		return m
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, vv := range x {
			m[fmt.Sprint(k)] = normaliseYAML(vv)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, vv := range x {
			out[i] = normaliseYAML(vv)
		}
		return out
	default:
		return v
	}
}

// validateSchemaInstance implements the JSON Schema Draft 2020-12 keywords used
// by policy.JSONSchema() so tests validate real YAML files without adding any
// external dependency to go.mod.
func validateSchemaInstance(root, node map[string]any, inst any, path string) []string {
	var errs []string
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf("%s: %s", path, fmt.Sprintf(format, args...)))
	}

	if ref, ok := node["$ref"].(string); ok {
		var cur any = root
		for _, seg := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cm, ok := cur.(map[string]any)
			if !ok {
				return []string{"ref not an object: " + ref}
			}
			cur = cm[seg]
		}
		tm, ok := cur.(map[string]any)
		if !ok {
			return []string{"ref target not object: " + ref}
		}
		return validateSchemaInstance(root, tm, inst, path)
	}

	if all, ok := node["allOf"].([]any); ok {
		for _, sub := range all {
			errs = append(errs, validateSchemaInstance(root, sub.(map[string]any), inst, path)...)
		}
	}
	if anys, ok := node["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anys {
			if len(validateSchemaInstance(root, sub.(map[string]any), inst, path)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			fail("does not match any anyOf branch")
		}
	}
	if ones, ok := node["oneOf"].([]any); ok {
		count := 0
		var detail []string
		for i, sub := range ones {
			se := validateSchemaInstance(root, sub.(map[string]any), inst, path)
			if len(se) == 0 {
				count++
			} else {
				detail = append(detail, fmt.Sprintf("branch[%d] errs: %s", i, strings.Join(se, " ; ")))
			}
		}
		if count != 1 {
			fail("matches %d oneOf branches, want exactly 1 (%s)", count, strings.Join(detail, " || "))
		}
	}
	if n, ok := node["not"].(map[string]any); ok {
		if len(validateSchemaInstance(root, n, inst, path)) == 0 {
			fail("matched forbidden 'not' schema")
		}
	}
	if iff, ok := node["if"].(map[string]any); ok {
		if len(validateSchemaInstance(root, iff, inst, path)) == 0 {
			if then, ok := node["then"].(map[string]any); ok {
				errs = append(errs, validateSchemaInstance(root, then, inst, path)...)
			}
		}
	}

	if m, isObj := inst.(map[string]any); isObj {
		if req, ok := node["required"].([]any); ok {
			for _, r := range req {
				if _, present := m[r.(string)]; !present {
					fail("missing required key %q", r)
				}
			}
		}
		if props, ok := node["properties"].(map[string]any); ok {
			for k, v := range m {
				if sub, inProps := props[k].(map[string]any); inProps {
					errs = append(errs, validateSchemaInstance(root, sub, v, path+"."+k)...)
				} else if node["additionalProperties"] == false {
					fail("unknown property %q", k)
				}
			}
		} else if node["additionalProperties"] == false {
			for k := range m {
				fail("unknown property %q", k)
			}
		}
	}

	if nf, ok := jnum(inst); ok {
		if minv, ok := jnum(node["minimum"]); ok && nf < minv {
			fail("value %v < minimum %v", nf, minv)
		}
		if maxv, ok := jnum(node["maximum"]); ok && nf > maxv {
			fail("value %v > maximum %v", nf, maxv)
		}
	}

	if c, ok := node["const"]; ok && !reflect.DeepEqual(c, inst) {
		fail("value %v != const %v", inst, c)
	}
	if en, ok := node["enum"].([]any); ok {
		found := false
		for _, e := range en {
			if reflect.DeepEqual(e, inst) {
				found = true
				break
			}
		}
		if !found {
			fail("value %v not in enum %v", inst, en)
		}
	}

	if typ, ok := node["type"].(string); ok {
		switch typ {
		case "object":
			if _, isObj := inst.(map[string]any); !isObj {
				fail("expected object, got %T", inst)
				return errs
			}
		case "array":
			arr, isArr := inst.([]any)
			if !isArr {
				fail("expected array, got %T", inst)
				return errs
			}
			if items, ok := node["items"].(map[string]any); ok {
				for i, it := range arr {
					errs = append(errs, validateSchemaInstance(root, items, it, fmt.Sprintf("%s[%d]", path, i))...)
				}
			}
		case "string":
			s, ok := inst.(string)
			if !ok {
				fail("expected string, got %T", inst)
				return errs
			}
			if mln, ok := jnum(node["minLength"]); ok && float64(len(s)) < mln {
				fail("string shorter than minLength %v", node["minLength"])
			}
		case "integer":
			n, ok := inst.(json.Number)
			if !ok {
				fail("expected integer, got %T", inst)
				return errs
			}
			f, err := n.Float64()
			if err != nil || math.Trunc(f) != f {
				fail("expected integer, got %v", n)
				return errs
			}
		case "boolean":
			if _, ok := inst.(bool); !ok {
				fail("expected boolean, got %T", inst)
				return errs
			}
		case "number":
			n, ok := inst.(json.Number)
			if !ok {
				fail("expected number, got %T", inst)
				return errs
			}
			if _, err := n.Float64(); err != nil {
				fail("bad number %v", n)
				return errs
			}
		}
	}
	return errs
}
