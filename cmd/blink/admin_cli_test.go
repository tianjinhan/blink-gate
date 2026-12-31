package main

import (
	"encoding/json"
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

// TestAdminServeSubprocessHelper runs a real cmdServe inside a child test binary
// so signals (SIGHUP / SIGTERM) and process lifecycle are exercised for real.
func TestAdminServeSubprocessHelper(t *testing.T) {
	if os.Getenv("BLINK_TEST_ADMIN_HELPER") != "1" {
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
		os.Stderr.WriteString("helper cmdServe error: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(0)
}

func TestAdminCLIEndToEndWithServe(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bg-cli")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	policyPath := filepath.Join(dir, "policy.yaml")
	pol := `version: 1
default: allow
mode: enforce
behavior:
  penalties: {deny: 5, challenge: 0, honeypot: 0, rate_limit: 0, challenge_fail: 0}
  thresholds: {deny: 80}
rules:
  - name: deny-secret
    action: deny
    match: {path: ["^/secret"]}
  - name: shadow-novel
    action: challenge
    simulation: true
    match: {path: ["^/novel"]}
`
	if err := os.WriteFile(policyPath, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "admin.sock")
	portLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr := portLn.Addr().String()
	_ = portLn.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdminServeSubprocessHelper$", "--",
		"-policy", policyPath, "-listen", tcpAddr, "-admin-socket", sockPath, "-log", filepath.Join(dir, "decisions.jsonl"))
	cmd.Env = append(os.Environ(), "BLINK_TEST_ADMIN_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Wait until admin socket serves status.
	deadline := time.Now().Add(8 * time.Second)
	for {
		_, err := callAdminSocket(sockPath, time.Second, http.MethodGet, "/v1/status", nil)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin socket never became ready: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	checkClient := &http.Client{Timeout: 2 * time.Second}
	doCheck := func(path, clientIP string) (int, http.Header) {
		req, _ := http.NewRequest("GET", "http://"+tcpAddr+"/check", nil)
		req.Header.Set("X-Original-URI", path)
		req.Header.Set("X-Real-IP", clientIP)
		resp, err := checkClient.Do(req)
		if err != nil {
			return 0, nil
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	deadline2 := time.Now().Add(5 * time.Second)
	for {
		code, _ := doCheck("/", "203.0.113.10")
		if code != 0 {
			break
		}
		if time.Now().After(deadline2) {
			t.Fatal("public /check listener never became ready")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if code, hdr := doCheck("/novel/1", "203.0.113.10"); code != 200 || hdr.Get("X-Blink-Simulated") != "shadow-novel" {
		t.Fatalf("expected shadow simulation header on allowed request, got code=%d sim=%q", code, hdr.Get("X-Blink-Simulated"))
	}
	// Unbanned client is allowed.
	if code, _ := doCheck("/", "198.51.100.7"); code != 200 {
		t.Fatalf("expected unbanned IP allowed before ban, got %d", code)
	}

	// status and rules via cmdAdmin.
	out, err := captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "status"})
	})
	if err != nil || !strings.Contains(out, "behavior_enabled=true") {
		t.Fatalf("admin status failed: err=%v out=%s", err, out)
	}
	out, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "rules"})
	})
	if err != nil || !strings.Contains(out, "shadow-novel") {
		t.Fatalf("admin rules failed: err=%v out=%s", err, out)
	}

	// Find an available TCP port for /check requests? cmdServe listened on 127.0.0.1:0;
	// instead send policy decisions indirectly by calling ban and checking rules via bans.
	if out, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "ban", "198.51.100.7", "-ttl", "10m", "-reason", "cli-test"})
	}); err != nil || !strings.Contains(out, "banned target=198.51.100.7/32") {
		t.Fatalf("admin ban failed: err=%v out=%s", err, out)
	}
	out, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "bans"})
	})
	if err != nil || !strings.Contains(out, "198.51.100.7/32") {
		t.Fatalf("admin bans list missing entry: err=%v out=%s", err, out)
	}

	// Real TCP /check request for the banned IP must now be refused with 403 and rule=admin-ban.
	if code, hdr := doCheck("/", "198.51.100.7"); code != 403 || hdr.Get("X-Blink-Rule") != "admin-ban" {
		t.Fatalf("expected manual ban 403 admin-ban on wire, got code=%d rule=%q", code, hdr.Get("X-Blink-Rule"))
	}
	// Verify SIGHUP preserves manual bans (InheritRuntimeFrom wired in reloadOnce).
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	out, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "-json", "bans"})
	})
	if err != nil || !strings.Contains(out, "198.51.100.7/32") {
		t.Fatalf("manual ban did not survive SIGHUP: err=%v out=%s", err, out)
	}

	// Flags placed AFTER the IP argument must also take effect (TTL 45m rather than default 30m).
	if _, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "ban", "198.51.100.8", "-ttl", "45m", "-reason", "after-pos"})
	}); err != nil {
		t.Fatalf("admin ban 45m failed: err=%v", err)
	}
	rawBans, err := callAdminSocket(sockPath, time.Second, http.MethodGet, "/v1/bans", nil)
	if err != nil || !strings.Contains(string(rawBans), "198.51.100.8/32") {
		t.Fatalf("expected second ban present: err=%v body=%s", err, string(rawBans))
	}
	var banView struct {
		Bans []struct {
			Target       string `json:"target"`
			RemainingSec int64  `json:"remaining_sec"`
		} `json:"bans"`
	}
	if err := json.Unmarshal(rawBans, &banView); err != nil {
		t.Fatal(err)
	}
	found45 := false
	for _, b := range banView.Bans {
		if b.Target == "198.51.100.8/32" && b.RemainingSec >= 2650 && b.RemainingSec <= 2700 {
			found45 = true
		}
	}
	if !found45 {
		t.Fatalf("-ttl after target did not apply 45m duration: %+v", banView.Bans)
	}
	if err := cmdAdmin([]string{"-socket", sockPath, "status", "unexpected-pos"}); err == nil || !strings.Contains(err.Error(), "does not take a positional argument") {
		t.Fatalf("expected extra positional arg to be rejected, got %v", err)
	}

	// unban removes it and the next TCP /check is allowed again.
	if out, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "unban", "198.51.100.7"})
	}); err != nil || !strings.Contains(out, "removed=1") {
		t.Fatalf("admin unban failed: err=%v out=%s", err, out)
	}
	if code, _ := doCheck("/", "198.51.100.7"); code != 200 {
		t.Fatalf("after unban expected 200 on /check, got %d", code)
	}
	if _, err = captureStdout(t, func() error {
		return cmdAdmin([]string{"-socket", sockPath, "unban", "-all"})
	}); err != nil {
		t.Fatalf("unban -all failed: %v", err)
	}

	// Errors are surfaced cleanly when admin socket isn't there.
	err = cmdAdmin([]string{"-socket", filepath.Join(dir, "absent.sock"), "status"})
	if err == nil || !strings.Contains(err.Error(), "admin socket") {
		t.Fatalf("expected connection error for absent socket, got %v", err)
	}

	// Graceful SIGTERM removes socket file and exits cleanly.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("serve subprocess exited with error on SIGTERM: %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("serve subprocess did not exit on SIGTERM")
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("socket file should be removed on clean shutdown, stat err=%v", err)
	}
}
