package fetcher

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

const sampleJSON = `{"creationTime":"2026-12-30T00:00:00Z","prefixes":[{"ipv4Prefix":"203.0.113.0/24"},{"ipv6Prefix":"2001:db8::/32"},{"ipv4Prefix":"203.0.113.0/24"}]}`

func TestUpdateWritesLoadableTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); !strings.Contains(got, "blink-gate") {
			t.Errorf("unexpected User-Agent %q", got)
		}
		_, _ = w.Write([]byte(sampleJSON))
	}))
	defer srv.Close()

	sources := []Source{{"googlebot", srv.URL + "/a"}, {"bingbot", srv.URL + "/b"}}
	var logBuf bytes.Buffer
	data, doc, err := Update(context.Background(), srv.Client(), sources, false, &logBuf)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(doc.Providers) != 2 || CountRanges(doc) != 4 {
		t.Fatalf("unexpected doc summary: %+v", doc)
	}

	out := filepath.Join(t.TempDir(), "sub", "verifiers.json")
	if err := WriteFile(out, data); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	set, err := verify.Load(out)
	if err != nil {
		t.Fatalf("verify.Load on written file: %v", err)
	}
	if !set.Contains("googlebot", mustAddr(t, "203.0.113.7")) || !set.Contains("googlebot", mustAddr(t, "2001:db8::1")) {
		t.Fatal("loaded table did not match sample prefixes")
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode = %v, want 0644", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %d entries in dir", len(entries))
	}
}

func TestPartialFailurePreservesOldFile(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/bad") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		calls.Add(1)
		_, _ = w.Write([]byte(sampleJSON))
	}))
	defer srv.Close()

	sources := []Source{{"good", srv.URL + "/good"}, {"bad", srv.URL + "/bad"}}
	data, _, err := Update(context.Background(), srv.Client(), sources, false, nil)
	if err == nil || data != nil {
		t.Fatalf("expected error and nil data without allowMissing, got err=%v data-len=%d", err, len(data))
	}
	callsAfterAll := calls.Load() // bad returns 500 once per retry x3 (only good hits counter)
	if callsAfterAll != 1 {
		t.Fatalf("expected exactly 1 good-provider request when one fails, got %d", callsAfterAll)
	}

	dir := t.TempDir()
	out := filepath.Join(dir, "verifiers.json")
	sentinel := []byte(`{"old":"keep me"}`)
	if err := os.WriteFile(out, sentinel, 0o644); err != nil {
		t.Fatal(err)
	}
	// Mirror the CLI sequence: only call WriteFile when Update succeeded.
	if data != nil {
		_ = WriteFile(out, data)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("old output file was touched on failed update: %s", got)
	}

	// With allowMissing, the good provider is written.
	data2, doc2, err := Update(context.Background(), srv.Client(), sources, true, nil)
	if err != nil || len(data2) == 0 || len(doc2.Providers) != 1 {
		t.Fatalf("allowMissing update failed: err=%v providers=%d", err, len(doc2.Providers))
	}
	if err := WriteFile(out, data2); err != nil {
		t.Fatal(err)
	}
	set, err := verify.Load(out)
	if err != nil || !set.Has("good") || set.Has("bad") {
		t.Fatalf("written partial table wrong: err=%v providers=%v", err, set)
	}
}

func TestRetriesOn5xx(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(sampleJSON))
	}))
	defer srv.Close()

	data, _, err := Update(context.Background(), srv.Client(), []Source{{"flaky", srv.URL}}, false, nil)
	if err != nil || len(data) == 0 {
		t.Fatalf("expected retry to succeed on 3rd attempt, err=%v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
}

func TestEmptyAndInvalidResponsesRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/empty") {
			_, _ = w.Write([]byte(`{"prefixes":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"not-a-cidr"}]}`))
	}))
	defer srv.Close()

	for _, path := range []string{"/empty", "/invalid"} {
		_, _, err := Update(context.Background(), srv.Client(), []Source{{"p", srv.URL + path}}, true, nil)
		if err == nil {
			t.Fatalf("expected failure for %s", path)
		}
	}
}

func TestContextCancelStopsRetries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := Update(ctx, srv.Client(), []Source{{"p", srv.URL}}, false, nil)
	if err == nil {
		t.Fatal("expected context timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("context cancellation did not interrupt backoff sleep (took %s)", time.Since(start))
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
