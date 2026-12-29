package checklog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCutKeepsRunesWhole(t *testing.T) {
	cases := []struct {
		in    string
		max   int
		want  string
		wantN int
	}{
		{"short", 10, "short", 5},
		{strings.Repeat("A", 20), 8, "AAAAAAAA", 20},
		// 7 bytes of Chinese: cutting at 8 would split the third rune.
		{strings.Repeat("中", 3), 8, "中中", 9},
		{strings.Repeat("中", 10), 4, "中", 30},
	}
	for _, c := range cases {
		got, n := cut(c.in, c.max)
		if got != c.want || n != c.wantN {
			t.Fatalf("cut(%q, %d) = %q, %d; want %q, %d", c.in, c.max, got, n, c.want, c.wantN)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("cut(%q, %d) produced invalid UTF-8", c.in, c.max)
		}
	}
}

func TestEntryIsTruncatedButLengthKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer lg.Close()

	longUA := strings.Repeat("中", 4000/3) // 3999 bytes
	longPath := "/" + strings.Repeat("a", 5000)

	if err := lg.Log(Entry{Path: longPath, UA: longUA, IP: "20.1.2.3", Verdict: "deny", Rule: "x"}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	if err := lg.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading log: %v", err)
	}
	var e Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &e); err != nil {
		t.Fatalf("log line is not valid JSON: %v", err)
	}
	if e.UALen != len(longUA) {
		t.Fatalf("ua_len is %d, want %d", e.UALen, len(longUA))
	}
	if len(e.UA) > MaxUA || !utf8.ValidString(e.UA) {
		t.Fatalf("ua should be cut to <= %d valid bytes, got %d", MaxUA, len(e.UA))
	}
	if e.PathLen != len(longPath) {
		t.Fatalf("path_len is %d, want %d", e.PathLen, len(longPath))
	}
	if len(e.Path) != MaxPath {
		t.Fatalf("path should be cut to %d bytes, got %d", MaxPath, len(e.Path))
	}
	if e.Time == "" {
		t.Fatalf("timestamp should be stamped by the writer")
	}
}

func TestFlushMakesEntriesVisibleWithoutClosing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer lg.Close()

	for i := 0; i < 500; i++ {
		if err := lg.Log(Entry{Path: "/p", UA: "Mozilla/5.0", IP: "20.1.2.3"}); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	if err := lg.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading log: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 500 {
		t.Fatalf("want 500 lines after Flush, got %d", len(lines))
	}
	if lg.Written() != 500 {
		t.Fatalf("Written() is %d, want 500", lg.Written())
	}
}

// A writer that never returns, to stand in for a disk that has stopped moving.
type gateWriter struct{ gate chan struct{} }

func (w *gateWriter) Write(p []byte) (int, error) {
	<-w.gate
	return len(p), nil
}

func TestDropsAndCountsWhenTheQueueIsFull(t *testing.T) {
	w := &gateWriter{gate: make(chan struct{})}
	lg := newLogger(w, nil, 1)

	const total = 5000
	for i := 0; i < total; i++ {
		_ = lg.Log(Entry{Path: "/x", UA: "a"})
	}
	dropped := lg.Dropped()
	if dropped == 0 {
		t.Fatalf("a stuck writer with a queue of 1 should drop entries, got 0")
	}

	close(w.gate)
	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := lg.Written() + lg.Dropped(); got != total {
		t.Fatalf("written+dropped = %d, want %d", got, total)
	}
}

func TestCloseIsIdempotentAndRejectsLateEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := lg.Log(Entry{Path: "/x"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Log after Close should return ErrClosed, got %v", err)
	}
}
