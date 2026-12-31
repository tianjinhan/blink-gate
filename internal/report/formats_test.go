package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportJSONHTMLAndAnonymize(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "d.jsonl")
	content := strings.Join([]string{
		`{"ts":"2026-12-31T10:00:00Z","mode":"shadow","ip":"203.0.113.5","ua":"BrowserA","path":"/novel/1","verdict":"challenge","rule":"r-ch","enforced":false}`,
		`{"ts":"2026-12-31T10:05:00Z","mode":"shadow","ip":"203.0.113.99","ua":"</script><script>alert(1)</script>","path":"/<img src=x onerror=alert(2)>","verdict":"deny","rule":"r-deny","enforced":false}`,
		`{"ts":"2026-12-31T11:00:00Z","mode":"enforce","ip":"2001:db8::1","ua":"BrowserB","path":"/ok","verdict":"allow","rule":"default","enforced":true}`,
		`{"ts":"2026-12-31T11:10:00Z","mode":"enforce","ip":"2001:db8::dead","ua":"BrowserB","path":"/ok2","verdict":"allow","rule":"default","enforced":true}`,
		`{broken json`,
	}, "\n")
	os.WriteFile(log, []byte(content), 0o600)

	// Default text report unchanged and mentions exact IPs.
	var txt bytes.Buffer
	if err := Run(&txt, log, Options{}); err != nil {
		t.Fatalf("text Run: %v", err)
	}
	if !strings.Contains(txt.String(), "203.0.113.5") || strings.Contains(txt.String(), "203.0.113.0/24") {
		t.Fatalf("default text output changed or unexpectedly anonymized:\n%s", txt.String())
	}

	// JSON report with anonymize-ip: valid JSON, prefixes merged, raw IPs absent.
	var jb bytes.Buffer
	if err := Run(&jb, log, Options{Format: "json", AnonymizeIP: true, Top: 10}); err != nil {
		t.Fatalf("json Run: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(jb.Bytes(), &m); err != nil {
		t.Fatalf("json output invalid: %v", err)
	}
	if m["anonymized_ip"] != true || int(m["total"].(float64)) != 4 || int(m["skipped"].(float64)) != 1 {
		t.Fatalf("json summary fields wrong: %+v", m)
	}
	raw := jb.String()
	if strings.Contains(raw, "203.0.113.5") || strings.Contains(raw, "2001:db8::dead") || strings.Contains(raw, "<script>alert(1)</script>\"") {
		// UA is preserved unmasked (anonymization masks IPs only), so check exact IP strings only.
		if strings.Contains(raw, "203.0.113.5") || strings.Contains(raw, "2001:db8::dead") {
			t.Fatalf("raw IP leaked in anonymized JSON report")
		}
	}
	if !strings.Contains(raw, `"203.0.113.0/24"`) || !strings.Contains(raw, `"2001:db8::/64"`) {
		t.Fatalf("expected /24 and /64 prefixes in JSON:\n%s", raw)
	}

	// HTML report: self-contained, CSP present, no external URLs, XSS escaped, no refresh by default.
	var hb bytes.Buffer
	if err := Run(&hb, log, Options{Format: "html", AnonymizeIP: true}); err != nil {
		t.Fatalf("html Run: %v", err)
	}
	h := hb.String()
	for _, bad := range []string{"<script>alert(1)</script>", "<img src=x onerror=alert(2)>", "<script src=", "<link href=", "https://", "http://"} {
		if strings.Contains(h, bad) {
			t.Fatalf("unsafe or external reference %q found in HTML report", bad)
		}
	}
	if strings.Contains(h, `http-equiv="refresh"`) {
		t.Fatal("meta refresh present when RefreshSec=0")
	}
	if !strings.Contains(h, "Content-Security-Policy") || !strings.Contains(h, "203.0.113.0/24") {
		t.Fatalf("HTML missing CSP or anonymized prefix:\n%s", h)
	}

	// Refresh interval inserts meta refresh only for HTML.
	hb.Reset()
	if err := Run(&hb, log, Options{Format: "html", RefreshSec: 60}); err != nil {
		t.Fatalf("html refresh Run: %v", err)
	}
	if !strings.Contains(hb.String(), `<meta http-equiv="refresh" content="60">`) {
		t.Fatal("expected meta refresh content=60")
	}
	if err := Run(&txt, log, Options{Format: "text", RefreshSec: 60}); err == nil {
		t.Fatal("expected error for -refresh with text format")
	}
	if err := Run(&txt, log, Options{Format: "pdf"}); err == nil {
		t.Fatal("expected error for unknown format pdf")
	}

	// Explain timeline also anonymizes.
	eb := bytes.Buffer{}
	if err := Run(&eb, log, Options{Format: "json", ExplainIP: "203.0.113.5", AnonymizeIP: true}); err != nil {
		t.Fatalf("explain json: %v", err)
	}
	if strings.Contains(eb.String(), "203.0.113.5") {
		t.Fatal("explain JSON leaked raw IP despite -anonymize-ip")
	}
}
