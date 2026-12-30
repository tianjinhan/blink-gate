package refresh

import (
	"bytes"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

func tableJSON(generated string, providers map[string]string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `{"generated": %q, "providers": {`, generated)
	first := true
	for name, cidr := range providers {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		fmt.Fprintf(&buf, "%q: {\"source\": \"https://example.com/%s.json\", \"fetched\": %q, \"prefixes\": [%q]}",
			name, name, generated, cidr)
	}
	buf.WriteString(`}}`)
	return buf.Bytes()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, policyYAML string, initial []byte) (*Verifiers, *policy.Store, string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "verifiers.json")
	writeFile(t, path, initial)

	set, err := verify.Parse(initial)
	if err != nil {
		t.Fatalf("initial table: %v", err)
	}
	p, err := policy.ParseWith([]byte(policyYAML), set)
	if err != nil {
		t.Fatalf("ParseWith: %v", err)
	}
	store := policy.NewStore(p)
	var results []string
	var logBuf bytes.Buffer
	vrel := &Verifiers{
		Path:     path,
		Store:    store,
		OnResult: func(r string) { results = append(results, r) },
		Logger:   log.New(&logBuf, "", 0),
	}
	vrel.Seed(initial)
	return vrel, store, path, &results
}

func TestVerifiersReloadHappyPathKeepsPolicy(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{"gptbot": "203.0.113.0/24"})
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: gptbot-allow
    match:
      ua: ["GPTBot"]
      verified: ["gptbot"]
    action: allow
`
	vrel, store, path, results := newFixture(t, yamlPolicy, initial)
	inForceBefore := store.Get()
	vBefore := store.Get().Verifiers()

	// Unchanged file: no swap, no metric, no noise.
	if vrel.Reload(false) {
		t.Fatalf("unchanged file should not reload")
	}
	if store.Get() != inForceBefore || store.Get().Verifiers() != vBefore {
		t.Fatalf("unchanged file replaced pointers")
	}
	if len(*results) != 0 {
		t.Fatalf("unchanged file emitted results: %v", *results)
	}

	updated := tableJSON("2026-12-30", map[string]string{
		"gptbot":     "203.0.113.0/24",
		"claude-bot": "198.51.100.0/24",
	})
	writeFile(t, path, updated)
	if !vrel.Reload(false) {
		t.Fatalf("changed valid file should reload")
	}
	if store.Get() != inForceBefore {
		t.Fatalf("swapping range table must not replace the Policy")
	}
	if store.Get().ShortHash() != inForceBefore.ShortHash() {
		t.Fatalf("policy hash changed during range table swap")
	}
	if len(*results) != 1 || (*results)[0] != "ok" {
		t.Fatalf("results = %v, want [ok]", *results)
	}
	if !store.Get().Verifiers().Has("claude-bot") {
		t.Fatalf("new table not visible via policy")
	}

	// Policy referencing claude-bot now compiles against the new table.
	p2, err := policy.LoadWith(writePolicyFile(t, yamlPolicy+`  - name: claude-allow
    match:
      ua: ["ClaudeBot"]
      verified: ["claude-bot"]
    action: allow
`), store.Get().Verifiers())
	if err != nil {
		t.Fatalf("policy using newly added provider failed to compile: %v", err)
	}
	store.Set(p2)

	// New range actually decides requests, old range still works.
	allowTableDecision(t, store, "203.0.113.9", "GPTBot", true)
	allowTableDecision(t, store, "198.51.100.9", "ClaudeBot", true)
	allowTableDecision(t, store, "192.0.2.9", "ClaudeBot", false)

	// Force reload (SIGHUP) re-applies unchanged content.
	if !vrel.Reload(true) {
		t.Fatalf("force reload should re-apply unchanged file")
	}
}

func TestVerifiersReloadRefusesMissingRequiredProvider(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{
		"gptbot":     "203.0.113.0/24",
		"claude-bot": "198.51.100.0/24",
	})
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: gptbot-allow
    match:
      ua: ["GPTBot"]
      verified: ["gptbot"]
    action: allow
`
	vrel, store, path, results := newFixture(t, yamlPolicy, initial)
	// Drop claude-bot: not referenced by policy, so allowed.
	writeFile(t, path, tableJSON("2026-12-30", map[string]string{"gptbot": "203.0.113.0/24"}))
	if !vrel.Reload(false) {
		t.Fatalf("table dropping an unused provider should be accepted")
	}

	// Now drop gptbot: referenced by a rule, must refuse.
	writeFile(t, path, tableJSON("2026-12-31", map[string]string{"claude-bot": "198.51.100.0/24"}))
	keptBefore := store.Get().Verifiers()
	if vrel.Reload(false) {
		t.Fatalf("table dropping required provider gptbot must be refused")
	}
	if store.Get().Verifiers() != keptBefore {
		t.Fatalf("refused table replaced the live one")
	}
	if !store.Get().Verifiers().Has("gptbot") {
		t.Fatalf("gptbot disappeared from live table")
	}
	if (*results)[len(*results)-1] != "refused" {
		t.Fatalf("last result = %v, want refused", *results)
	}

	// Restoring gptbot later succeeds even though it is a retry after refusal.
	writeFile(t, path, initial)
	if !vrel.Reload(false) {
		t.Fatalf("restored valid table should reload")
	}
}

func TestVerifiersReloadBadFilesNeverGoLive(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{"gptbot": "203.0.113.0/24"})
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: gptbot-allow
    match:
      ua: ["GPTBot"]
      verified: ["gptbot"]
    action: allow
`
	vrel, store, path, results := newFixture(t, yamlPolicy, initial)
	before := store.Get().Verifiers()

	writeFile(t, path, []byte(`{"generated": "not-json"`))
	if vrel.Reload(false) {
		t.Fatalf("corrupt JSON must not reload")
	}
	writeFile(t, path, []byte(`{"generated":"2026-12-30","providers":{"gptbot":{"prefixes":["999.0.0.0/8"]}}}`))
	if vrel.Reload(false) {
		t.Fatalf("invalid CIDR must not reload")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if vrel.Reload(false) {
		t.Fatalf("missing file must not reload")
	}
	if store.Get().Verifiers() != before {
		t.Fatalf("failed reload changed the live table")
	}
	if len(*results) != 3 {
		t.Fatalf("expected 3 failed results, got %v", *results)
	}
	for _, r := range *results {
		if r != "failed" {
			t.Fatalf("expected failed, got %v", *results)
		}
	}
}

func TestVerifiersReloadIgnoresRDNSAndChallengeProviders(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{"gptbot": "203.0.113.0/24"})
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: mixed
    match:
      verified: ["challenge", "baiduspider"]
    action: allow
`
	// A policy naming only challenge and baiduspider compiles even with an empty range table.
	vrel, _, path, results := newFixture(t, yamlPolicy, initial)
	empty := tableJSON("2026-12-30", map[string]string{})
	writeFile(t, path, empty)
	if !vrel.Reload(false) {
		t.Fatalf("table lacking challenge/baiduspider was refused: results=%v", *results)
	}
}

func TestVerifiersConcurrentReloadAndDecide(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{"gptbot": "203.0.113.0/24"})
	yamlPolicy := `version: 1
default: deny
mode: enforce
rules:
  - name: gptbot-allow
    match:
      ua: ["GPTBot"]
      verified: ["gptbot"]
    action: allow
`
	vrel, store, path, _ := newFixture(t, yamlPolicy, initial)
	writeFile(t, path, tableJSON("2026-12-30", map[string]string{"gptbot": "203.0.113.0/24"}))

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := netip.MustParseAddr("203.0.113.7")
			for {
				select {
				case <-stop:
					return
				default:
					_ = store.Get().Decide(policy.Request{IP: ip, UA: "GPTBot/1.0", Path: "/"})
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		writeFile(t, path, tableJSON(fmt.Sprintf("2026-12-%02d", (i%28)+1), map[string]string{"gptbot": "203.0.113.0/24"}))
		vrel.Reload(true)
	}
	close(stop)
	wg.Wait()
}

func parseTestTable(data []byte) (*verify.Set, error) { return verify.Parse(data) }

func writePolicyFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func allowTableDecision(t *testing.T, store *policy.Store, ip, ua string, wantAllow bool) {
	t.Helper()
	v := store.Get().Decide(policy.Request{IP: netip.MustParseAddr(ip), UA: ua, Path: "/"})
	if wantAllow && v.Action != policy.ActionAllow {
		t.Fatalf("decision for %s %s = %v, want allow", ip, ua, v.Action)
	}
	if !wantAllow && v.Action == policy.ActionAllow {
		t.Fatalf("decision for %s %s = allow, want non-allow", ip, ua)
	}
}

func TestSnapshotAgeAndStaleWarning(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	set, err := parseTestTable(tableJSON("2026-11-15", map[string]string{"gptbot": "203.0.113.0/24"}))
	if err != nil {
		t.Fatal(err)
	}
	age, ok := SnapshotAge(set, now)
	if !ok || int(age.Hours()/24) != 106 {
		t.Fatalf("age = %v, ok=%v; want 106 days", age, ok)
	}
	if w := StaleWarning(set, 90*24*time.Hour, now); w == "" {
		t.Fatalf("106-day-old snapshot should warn with 90-day limit")
	}
	if w := StaleWarning(set, 0, now); w != "" {
		t.Fatalf("maxAge=0 should disable staleness warnings, got %q", w)
	}

	fresh, err := parseTestTable(tableJSON("2027-02-20", map[string]string{"gptbot": "203.0.113.0/24"}))
	if err != nil {
		t.Fatal(err)
	}
	if w := StaleWarning(fresh, 90*24*time.Hour, now); w != "" {
		t.Fatalf("9-day-old snapshot should not warn, got %q", w)
	}

	undated, err := parseTestTable([]byte(`{"providers":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := SnapshotAge(undated, now); ok {
		t.Fatalf("undated table should report ok=false")
	}
	if w := StaleWarning(undated, 90*24*time.Hour, now); w == "" {
		t.Fatalf("undated table should warn")
	}
}

func TestBrokenContentReportedOnceUntilChangedOrForced(t *testing.T) {
	initial := tableJSON("2026-12-01", map[string]string{"gptbot": "203.0.113.0/24"})
	yamlPolicy := `version: 1
default: deny
rules:
  - name: gptbot-allow
    match: { ua: ["GPTBot"], verified: ["gptbot"] }
    action: allow
`
	vrel, _, path, results := newFixture(t, yamlPolicy, initial)
	// Drop gptbot -> refused once, then silent on repeated ticks.
	broken := tableJSON("2026-12-30", map[string]string{"other": "198.51.100.0/24"})
	writeFile(t, path, broken)
	for i := 0; i < 5; i++ {
		if vrel.Reload(false) {
			t.Fatal("refused table must not swap")
		}
	}
	if len(*results) != 1 || (*results)[0] != "refused" {
		t.Fatalf("expected one refused result, got %v", *results)
	}
	// Force (SIGHUP) re-checks the exact same bytes.
	if vrel.Reload(true) {
		t.Fatal("forced reload of refused table must still refuse")
	}
	if len(*results) != 2 {
		t.Fatalf("force reload should re-attempt, got %v", *results)
	}
}
