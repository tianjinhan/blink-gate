package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func testStore(t *testing.T) *policy.Store {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "p.yaml")
	body := `version: 1
default: allow
mode: enforce
behavior:
  penalties: {honeypot: 10, deny: 0, rate_limit: 0, challenge: 0, challenge_fail: 0}
  thresholds: {deny: 30}
rules:
  - name: shadow-deny
    action: deny
    simulation: true
    match: {path: ["^/sim"]}
  - name: deny-admin
    action: deny
    match: {path: ["^/admin"]}
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewStore(p)
}

func TestAPIBanUnbanResetAndRules(t *testing.T) {
	st := testStore(t)
	stats := NewStats()
	a := New(Config{Store: st, Version: "test", Stats: stats})
	h := a.Handler()

	type respInfo struct {
		code int
	}
	do := func(method, path string, body any) (respInfo, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, path, &buf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return respInfo{code: rec.Code}, m
	}

	// Simulate server decisions recording rule counters (including simulated matches).
	for i := 0; i < 3; i++ {
		vSim := st.Get().Decide(policy.Request{Path: "/sim"})
		stats.Record(st.Get(), vSim, false)
	}

	res, m := do("GET", "/v1/status", nil)
	if res.code != 200 || m["rules"].(float64) != 2 || m["version"] != "test" {
		t.Fatalf("status: %d %v", res.code, m)
	}
	res, m = do("POST", "/v1/ban", map[string]any{"target": "203.0.113.0/24", "ttl": "10m", "action": "deny", "reason": "bad"})
	if res.code != 200 || m["target"] != "203.0.113.0/24" {
		t.Fatalf("ban failed: %d %v", res.code, m)
	}
	// Ban shows up in decision verdicts through policy store
	v := st.Get().Decide(policy.Request{IP: mustIP("203.0.113.44")})
	if v.Rule != "admin-ban" || v.Action != policy.ActionDeny {
		t.Fatalf("manual ban not enforced by policy: %+v", v)
	}
	_, m = do("GET", "/v1/bans?limit=5", nil)
	if len(m["bans"].([]any)) != 1 {
		t.Fatalf("expected 1 ban in list: %v", m)
	}
	res, m = do("POST", "/v1/unban", map[string]any{"target": "203.0.113.0/24"})
	if res.code != 200 || m["removed"].(float64) != 1 {
		t.Fatalf("unban failed: %d %v", res.code, m)
	}
	// Behavior score reset
	p := st.Get()
	ip := mustIP("198.51.100.3")
	p.DecideAt(policy.Request{IP: ip, Events: []string{"honeypot"}}, time.Now())
	_, m = do("POST", "/v1/behavior/reset", map[string]any{"target": "198.51.100.3"})
	if m["reset"].(float64) != 1 {
		t.Fatalf("expected reset=1, got %v", m)
	}
	// Validation & error handling
	res, _ = do("POST", "/v1/ban", map[string]any{"target": "not-an-ip"})
	if res.code != 400 {
		t.Fatalf("bad IP should return 400, got %d", res.code)
	}
	res, _ = do("POST", "/v1/ban", map[string]any{"target": "1.2.3.4", "bogus": 1})
	if res.code != 400 {
		t.Fatalf("unknown field must be rejected with 400, got %d", res.code)
	}
	res, _ = do("GET", "/v1/ban", nil)
	if res.code != 405 {
		t.Fatalf("GET on POST endpoint should be 405, got %d", res.code)
	}
	res, _ = do("GET", "/v1/unknown", nil)
	if res.code != 404 {
		t.Fatalf("unknown endpoint should be 404, got %d", res.code)
	}
	res, m = do("GET", "/v1/rules", nil)
	if res.code != 200 {
		t.Fatalf("rules endpoint failed: %d", res.code)
	}
	foundSimCounter := false
	for _, r := range m["rules"].([]any) {
		rm := r.(map[string]any)
		if rm["name"] == "shadow-deny" && rm["simulated"].(float64) == 3 {
			foundSimCounter = true
		}
	}
	if !foundSimCounter {
		t.Fatalf("expected shadow-deny simulated counter == 3 in rules response: %v", m)
	}
}

func mustIP(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func TestListenUnixSafetyAndRealSocketServing(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bg-adm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sockPath := filepath.Join(dir, "sub", "admin.sock")

	// Refuses to delete a regular file placed at the socket path.
	regPath := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regPath, []byte("do not delete"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ListenUnix(regPath, 0); err == nil {
		t.Fatal("ListenUnix must refuse to overwrite a regular file")
	}
	if _, err := os.Stat(regPath); err != nil {
		t.Fatal("regular file must remain untouched")
	}
	// Relative path rejected.
	if _, _, err := ListenUnix("rel.sock", 0); err == nil {
		t.Fatal("relative socket path must be rejected")
	}

	ln, cleanup, err := ListenUnix(sockPath, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(sockPath)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected unix socket file, got %v %v", fi, err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode want 0660, got %o", fi.Mode().Perm())
	}

	st := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	api := New(Config{Store: st, Version: "sock-test"}).Handler()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, api) }()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}}
	resp, err := client.Get("http://unix/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status over unix socket = %d", resp.StatusCode)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("Serve did not shut down cleanly on context cancel")
	}
	cleanup()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("cleanup should remove socket file, err=%v", err)
	}

	// Stale socket file from a dead listener is cleaned up on next bind.
	ln2, cleanup2, err := ListenUnix(sockPath, 0o660)
	if err != nil {
		t.Fatalf("binding over stale socket should succeed: %v", err)
	}
	ln2.Close()
	_ = ln2 // closed; cleanup2 removes path
	cleanup2()
	_ = strings.TrimSpace("")
}

// A socket file with a live listener must not be taken over: the newcomer used
// to delete the path out from under the running server, and whichever process
// shut down first then removed the other one's socket file.
func TestListenUnixRefusesLiveSocketAndLeavesForeignSocketAlone(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bg-live")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sockPath := filepath.Join(dir, "admin.sock")

	ln1, cleanup1, err := ListenUnix(sockPath, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	if _, _, err := ListenUnix(sockPath, 0o660); err == nil || !strings.Contains(err.Error(), "already served") {
		t.Fatalf("second bind on a live socket must be refused, got %v", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("refused bind must leave the live socket in place: %v", err)
	}

	// Simulate a path that has been rebound by another process after ln1 lost it:
	// cleanup1 must not delete the new owner's file.
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	ln2, cleanup2, err := ListenUnix(sockPath, 0o660)
	if err != nil {
		t.Fatalf("rebinding a removed path: %v", err)
	}
	defer ln2.Close()
	cleanup1()
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("cleanup of the old listener deleted the new owner's socket: %v", err)
	}
	cleanup2()
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("cleanup of the owning listener must remove its socket, err=%v", err)
	}
}
