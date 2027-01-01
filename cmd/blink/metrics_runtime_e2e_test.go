package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRuntimeMetricsServeSubprocessHelper(t *testing.T) {
	if os.Getenv("BLINK_TEST_RTMETRICS_HELPER") != "1" {
		return
	}
	sep := -1
	for i, a := range os.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		os.Exit(3)
	}
	if err := cmdServe(os.Args[sep+1:]); err != nil {
		fmt.Fprintln(os.Stderr, "helper cmdServe error:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestServeRuntimeMetricsEndToEnd(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bgrt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	policyPath := filepath.Join(dir, "policy.yaml")
	pol := `version: 1
mode: enforce
default: challenge
rules:
  - name: never-match
    action: allow
    match: {path: ["^/never-match$"]}
behavior:
  penalties: {deny: 0, challenge: 20, honeypot: 0, rate_limit: 0, challenge_fail: 0}
  thresholds: {deny: 45}
`
	if err := os.WriteFile(policyPath, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "admin.sock")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeMetricsServeSubprocessHelper$", "--",
		"-policy", policyPath, "-listen", addr, "-admin-socket", sockPath, "-log", filepath.Join(dir, "decisions.jsonl"))
	cmd.Env = append(os.Environ(), "BLINK_TEST_RTMETRICS_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	baseURL := "http://" + addr
	client := &http.Client{Timeout: 2 * time.Second}
	waitFor(t, 8*time.Second, func() bool {
		resp, err := client.Get(baseURL + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	scrape := func() string {
		resp, err := client.Get(baseURL + "/metrics")
		if err != nil {
			t.Fatalf("scrape /metrics: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	mustHave := func(out string, wants ...string) {
		t.Helper()
		for _, w := range wants {
			if !strings.Contains(out, w+"\n") && !strings.HasSuffix(strings.TrimRight(out, "\n"), w) {
				t.Fatalf("/metrics missing %q\n--- output tail ---\n%s", w, out[max(0, len(out)-2500):])
			}
		}
	}

	mustHave(scrape(),
		"blink_behavior_entries 0",
		`blink_behavior_penalties_total{source="challenge"} 0`,
		`blink_behavior_escalations_total{to="deny"} 0`,
		`blink_manual_bans{action="deny"} 0`,
		`blink_manual_bans_total{event="reject"} 0`,
	)

	// Three hits: score 20 (plain challenge) -> 40 (plain challenge) -> 60 (behavior-deny).
	wantRules := []struct {
		code int
		rule string
	}{{http.StatusUnauthorized, "default"}, {http.StatusUnauthorized, "default"}, {http.StatusForbidden, "behavior-deny"}}
	for i, want := range wantRules {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/check", nil)
		req.Header.Set("X-Real-IP", "127.0.0.1")
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("hit %d: %v", i+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want.code || resp.Header.Get("X-Blink-Rule") != want.rule {
			t.Fatalf("hit %d: got status=%d rule=%q, want status=%d rule=%q", i+1, resp.StatusCode, resp.Header.Get("X-Blink-Rule"), want.code, want.rule)
		}
	}
	mustHave(scrape(),
		"blink_behavior_entries 1",
		`blink_behavior_penalties_total{source="challenge"} 3`,
		`blink_behavior_escalations_total{to="challenge"} 0`,
		`blink_behavior_escalations_total{to="deny"} 1`,
	)

	// Admin socket ban lifecycle reflected on /metrics.
	if _, err := callAdminSocket(sockPath, time.Second, http.MethodPost, "/v1/ban", map[string]string{"target": "10.99.0.0/24", "action": "deny", "ttl": "10m"}); err != nil {
		t.Fatalf("admin ban: %v", err)
	}
	if _, err := callAdminSocket(sockPath, time.Second, http.MethodPost, "/v1/ban", map[string]string{"target": "::ffff:0:0/64", "action": "deny", "ttl": "10m"}); err == nil {
		t.Fatal("expected ::ffff:0:0/64 ban to be rejected")
	}
	mustHave(scrape(),
		`blink_manual_bans{action="deny"} 1`,
		`blink_manual_bans_total{event="add"} 1`,
		`blink_manual_bans_total{event="reject"} 1`,
	)
	if _, err := callAdminSocket(sockPath, time.Second, http.MethodPost, "/v1/unban", map[string]string{"target": "10.99.0.0/24"}); err != nil {
		t.Fatalf("admin unban: %v", err)
	}
	mustHave(scrape(), `blink_manual_bans{action="deny"} 0`, `blink_manual_bans_total{event="remove"} 1`)

	// SIGHUP reload must not reset runtime counters (observer inherited).
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 8*time.Second, func() bool {
		return strings.Contains(scrape(), `blink_policy_reloads_total{result="ok"} 1`+"\n")
	})
	mustHave(scrape(),
		`blink_behavior_penalties_total{source="challenge"} 3`,
		`blink_behavior_escalations_total{to="deny"} 1`,
		`blink_manual_bans_total{event="add"} 1`,
	)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}
