package charts_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"gopkg.in/yaml.v3"
)

const (
	chartDir = "blink-gate"
	hexKey   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func render(t *testing.T, vals map[string]any) []map[string]any {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed; skipping Helm chart render tests")
	}
	args := []string{"template", "bg", chartDir}
	if vals != nil {
		data, err := yaml.Marshal(vals)
		if err != nil {
			t.Fatal(err)
		}
		vf := filepath.Join(t.TempDir(), "values.yaml")
		if err := os.WriteFile(vf, data, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", vf)
	}
	cmd := exec.Command(helm, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, out)
	}

	var docs []map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var d map[string]any
		err := dec.Decode(&d)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decoding rendered YAML: %v", err)
		}
		if len(d) > 0 {
			docs = append(docs, d)
		}
	}
	return docs
}

func renderExpectError(t *testing.T, vals map[string]any) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed; skipping Helm chart refusal tests")
	}
	data, _ := yaml.Marshal(vals)
	vf := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(vf, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(helm, "template", "bg", chartDir, "-f", vf).CombinedOutput(); err == nil {
		t.Fatalf("expected helm template to fail, succeeded:\n%s", out)
	}
}

func findKind(t *testing.T, docs []map[string]any, kind string) map[string]any {
	t.Helper()
	for _, d := range docs {
		if d["kind"] == kind {
			return d
		}
	}
	t.Fatalf("rendered resources do not include kind %s", kind)
	return nil
}

func countKind(docs []map[string]any, kind string) int {
	n := 0
	for _, d := range docs {
		if d["kind"] == kind {
			n++
		}
	}
	return n
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T (%v)", v, v)
	}
	return m
}

func asList(t *testing.T, v any) []any {
	t.Helper()
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("expected list, got %T (%v)", v, v)
	}
	return l
}

func asStr(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("expected string, got %T (%v)", v, v)
	}
	return s
}

func podSpec(t *testing.T, dep map[string]any) map[string]any {
	t.Helper()
	return asMap(t, asMap(t, asMap(t, dep["spec"])["template"])["spec"])
}

func mainContainer(t *testing.T, spec map[string]any) map[string]any {
	t.Helper()
	return asMap(t, asList(t, spec["containers"])[0])
}

func argsContain(args []any, want string) bool {
	for _, a := range args {
		if s, ok := a.(string); ok && s == want {
			return true
		}
	}
	return false
}

func TestDefaultChart(t *testing.T) {
	docs := render(t, nil)
	if len(docs) != 4 {
		t.Fatalf("default chart renders %d docs, want 4 (ConfigMap, Deployment, Service, ServiceAccount)", len(docs))
	}
	cm := findKind(t, docs, "ConfigMap")
	polText := asStr(t, asMap(t, cm["data"])["policy.yaml"])
	p, err := policy.Parse([]byte(polText))
	if err != nil {
		t.Fatalf("default chart policy.yaml is not a valid policy: %v", err)
	}
	if p.Mode != policy.ModeShadow {
		t.Fatalf("default chart policy must be shadow mode, got %s", p.Mode)
	}

	dep := findKind(t, docs, "Deployment")
	spec := podSpec(t, dep)
	if spec["automountServiceAccountToken"] != false {
		t.Fatal("service account token should not be mounted by default")
	}
	sec := asMap(t, spec["securityContext"])
	if sec["runAsNonRoot"] != true {
		t.Fatal("pod securityContext.runAsNonRoot must be true")
	}
	c := mainContainer(t, spec)
	csec := asMap(t, c["securityContext"])
	if csec["readOnlyRootFilesystem"] != true {
		t.Fatal("container securityContext.readOnlyRootFilesystem must be true")
	}
	args := asList(t, c["args"])
	if !argsContain(args, "-policy=/etc/blink/policy.yaml") || argsContain(args, "-challenge") {
		t.Fatalf("unexpected default args: %v", args)
	}
}

func TestChallengePacksAndNetworkPolicy(t *testing.T) {
	docs := render(t, map[string]any{
		"challenge": map[string]any{
			"enabled":   true,
			"key":       hexKey,
			"extraArgs": []any{"-challenge-bits=18"},
			"secretKey": "hmac",
		},
		"packs": map[string]any{
			"10-extra.yaml": "rules:\n  - name: pack-rule\n    action: challenge\n    match:\n      path: ['^/members/']\n",
		},
		"networkPolicy": map[string]any{
			"enabled":    true,
			"fromLabels": map[string]any{"app": "nginx"},
		},
	})

	sec := findKind(t, docs, "Secret")
	if got := asStr(t, asMap(t, sec["stringData"])["challenge-key"]); got != hexKey {
		t.Fatalf("secret challenge-key mismatch")
	}
	findKind(t, docs, "NetworkPolicy")

	dep := findKind(t, docs, "Deployment")
	spec := podSpec(t, dep)
	c := mainContainer(t, spec)
	args := asList(t, c["args"])
	for _, want := range []string{"-challenge", "-challenge-key-file=/var/run/secrets/blink/challenge-key", "-packs-dir=/etc/blink/packs", "-challenge-bits=18"} {
		if !argsContain(args, want) {
			t.Fatalf("args missing %s: %v", want, args)
		}
	}

	volumes := asList(t, spec["volumes"])
	for _, v := range volumes {
		vm := asMap(t, v)
		if vm["name"] == "packs" {
			items := asList(t, asMap(t, vm["configMap"])["items"])
			if len(items) != 1 || asStr(t, asMap(t, items[0])["key"]) != "10-extra.yaml" {
				t.Fatalf("packs volume must mount only pack files, got %v", items)
			}
		}
	}
}

func TestExternalConfigMapAndSecret(t *testing.T) {
	docs := render(t, map[string]any{
		"policyConfigMap": "external-policy",
		"challenge": map[string]any{
			"enabled":        true,
			"existingSecret": "external-secret",
			"secretKey":      "hmac-key",
		},
		"verifiers": map[string]any{
			"configMapName": "ranges",
			"poll":          "30s",
		},
	})
	if n := countKind(docs, "Secret"); n != 0 {
		t.Fatalf("expected no rendered Secret when existingSecret is set, got %d", n)
	}
	if n := countKind(docs, "ConfigMap"); n != 0 {
		t.Fatalf("expected no rendered ConfigMap when policyConfigMap set and packs empty, got %d", n)
	}

	spec := podSpec(t, findKind(t, docs, "Deployment"))
	args := asList(t, mainContainer(t, spec)["args"])
	for _, want := range []string{"-verifiers=/etc/blink/verifiers/verifiers.json", "-verifiers-poll=30s"} {
		if !argsContain(args, want) {
			t.Fatalf("args missing %s: %v", want, args)
		}
	}
	for _, v := range asList(t, spec["volumes"]) {
		vm := asMap(t, v)
		switch vm["name"] {
		case "policy":
			if got := asStr(t, asMap(t, vm["configMap"])["name"]); got != "external-policy" {
				t.Fatalf("policy volume references %s, want external-policy", got)
			}
		case "challenge-key":
			secRef := asMap(t, vm["secret"])
			if asStr(t, secRef["secretName"]) != "external-secret" {
				t.Fatalf("challenge volume secretName mismatch: %v", secRef)
			}
			item := asMap(t, asList(t, secRef["items"])[0])
			if asStr(t, item["key"]) != "hmac-key" || asStr(t, item["path"]) != "challenge-key" {
				t.Fatalf("challenge key item mapping wrong: %v", item)
			}
		}
	}
}

func TestChartRefusals(t *testing.T) {
	renderExpectError(t, map[string]any{"challenge": map[string]any{"enabled": true}})
	renderExpectError(t, map[string]any{"packs": map[string]any{"sub/dir.yaml": "rules: []"}})
	renderExpectError(t, map[string]any{"packs": map[string]any{"notes.txt": "hi"}})
}

func TestListsAndExtraArgs(t *testing.T) {
	docs := render(t, map[string]any{
		"extraArgs": []string{"-honeypot", "-honeypot-prefix=/trap/"},
		"lists": map[string]string{
			"tor.txt": "198.51.100.0/24\n",
		},
	})
	var foundCM, foundDep bool
	for _, d := range docs {
		switch d["kind"] {
		case "ConfigMap":
			data, _ := d["data"].(map[string]any)
			if s, _ := data["tor.txt"].(string); strings.Contains(s, "198.51.100.0/24") {
				foundCM = true
			}
		case "Deployment":
			spec := d["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
			containers := spec["containers"].([]any)
			c0 := containers[0].(map[string]any)
			argsRaw, _ := yaml.Marshal(c0["args"])
			argsStr := string(argsRaw)
			if !strings.Contains(argsStr, "-honeypot") || !strings.Contains(argsStr, "-honeypot-prefix=/trap/") {
				t.Fatalf("extraArgs missing from deployment args: %s", argsStr)
			}
			foundDep = true
		}
	}
	if !foundCM || !foundDep {
		t.Fatalf("expected lists ConfigMap and Deployment with extraArgs (cm=%v dep=%v)", foundCM, foundDep)
	}

	renderExpectError(t, map[string]any{"lists": map[string]string{"bad/name.txt": "10.0.0.0/8\n"}})
	renderExpectError(t, map[string]any{"lists": map[string]string{".hidden": "10.0.0.0/8\n"}})
}
