// Package checklog writes the decision log: one JSON object per request the gate
// looked at.
//
// One object per line (JSONL), so it feeds jq, a report script or `tail -f`
// without extra tooling.
package checklog

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one decision record.
type Entry struct {
	Time      string `json:"ts"`
	Mode      string `json:"mode"`
	IP        string `json:"ip"`
	UA        string `json:"ua"`
	Path      string `json:"path"`
	Verdict   string `json:"verdict"`
	Rule      string `json:"rule"`
	Note      string `json:"note,omitempty"`
	LatencyUS int64  `json:"latency_us"`
}

// Logger is a concurrency-safe JSONL writer.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	cl  io.Closer // may be nil when writing to stdout
	enc *json.Encoder
}

// Open opens the log. An empty path or "-" writes to stdout, for local debugging.
func Open(path string) (*Logger, error) {
	if path == "" || path == "-" {
		return &Logger{w: os.Stdout, enc: json.NewEncoder(os.Stdout)}, nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("creating log directory %s: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("opening log %s: %w", path, err)
	}
	return &Logger{w: f, cl: f, enc: json.NewEncoder(f)}, nil
}

// Log appends one record. The timestamp is stamped here so callers need not
// care about its format.
func (l *Logger) Log(e Entry) error {
	if e.Time == "" {
		e.Time = time.Now().Format(time.RFC3339)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enc.Encode(e)
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cl != nil {
		return l.cl.Close()
	}
	return nil
}
