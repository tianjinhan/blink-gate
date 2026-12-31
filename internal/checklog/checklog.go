// Package checklog writes the decision log: one JSON object per request the gate
// looked at.
//
// One object per line (JSONL), so it feeds jq, a report script or `tail -f`
// without extra tooling.
//
// Writing happens on one background goroutine. /check never waits for the disk:
// an entry that cannot be queued is dropped and counted, because a slow or full
// disk must not turn into slow page loads.
package checklog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// What one line may carry. A visitor can send an 8 KB User-Agent and an 8 KB
// path with every request; copying both down verbatim turns a modest flood into
// a full disk. The first MaxUA bytes are kept and the true length recorded.
const (
	MaxUA   = 512
	MaxPath = 1024
	MaxHost = 255
)

// DefaultQueue is how many entries may wait for the writer before new ones are
// dropped.
const DefaultQueue = 4096

const (
	// flushEvery bounds how long an entry may sit in the queue while traffic is quiet.
	flushEvery = 200 * time.Millisecond
	// batch is how many queued entries are written before the buffer is flushed.
	batch = 256
)

// ErrQueueFull is returned when the queue is full and the entry was dropped.
var ErrQueueFull = errors.New("checklog: queue full, entry dropped")

// ErrClosed is returned when the logger has been closed.
var ErrClosed = errors.New("checklog: closed")

// Entry is one decision record.
type Entry struct {
	Time    string `json:"ts"`
	Mode    string `json:"mode"`
	Host    string `json:"host,omitempty"`
	IP      string `json:"ip"`
	Peer    string `json:"peer,omitempty"`
	UA      string `json:"ua"`
	UALen   int    `json:"ua_len"`
	Path    string `json:"path"`
	PathLen int    `json:"path_len"`
	Verdict string `json:"verdict"`
	// Enforced is false in shadow mode and false for visitors outside
	// enforce_ratio: the verdict was computed, but nothing was done with it.
	Enforced bool   `json:"enforced"`
	Rule     string `json:"rule"`
	Note     string `json:"note,omitempty"`
	// Policy is the short hash of the policy file that produced the verdict, so
	// a week of records can be attributed to the policy that was loaded then.
	Policy    string `json:"policy,omitempty"`
	LatencyUS int64  `json:"latency_us"`
	// Stage is empty on normal decisions. For built-in challenge pages it is
	// "issued" (a ticket was handed out), "verified" (a pass cookie was issued)
	// or "failed" (a bad answer, expired ticket or rate limit).
	Stage string `json:"stage,omitempty"`
	// Method names the challenge method: "pow", "quiz" or "metarefresh".
	// On /check entries it is set only when the request carried a valid pass
	// cookie earned by that method. The request's own HTTP method is in HTTPMethod.
	Method string `json:"method,omitempty"`
	// HTTPMethod is the visitor's HTTP method (GET, POST, ...), when known.
	HTTPMethod string `json:"http_method,omitempty"`
	// Honeypot is true when this request was flagged by the honeypot reputation
	// table (trap-path visit or flagged prefix within TTL, without a pass cookie).
	Honeypot bool `json:"honeypot,omitempty"`
	// CSSLoad is true when the request carried a valid CSS-probe cookie.
	CSSLoad bool `json:"css_load,omitempty"`
	// Score is the weight sum when the policy uses `thresholds` scoring.
	Score *int `json:"score,omitempty"`
	// Simulated lists rule names whose conditions matched but were held back by
	// `simulation` for this request.
	Simulated []string `json:"simulated,omitempty"`
	// BehaviorScore is the decayed behavior penalty score after this request
	// (present only when policy behavior: applies).
	BehaviorScore *float64 `json:"behavior_score,omitempty"`
}

// Logger is a concurrency-safe JSONL writer with a bounded queue.
type Logger struct {
	ch   chan Entry
	ctl  chan chan error
	done chan struct{}
	fin  chan struct{}

	bw  *bufio.Writer
	enc *json.Encoder
	cl  io.Closer // may be nil when writing to stdout

	closeOnce sync.Once
	closed    atomic.Bool

	dropped     atomic.Uint64
	written     atomic.Uint64
	writeErrors atomic.Uint64
}

// Open opens the log. An empty path or "-" writes to stdout, for local debugging.
func Open(path string) (*Logger, error) {
	if path == "" || path == "-" {
		return newLogger(os.Stdout, nil, DefaultQueue), nil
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
	return newLogger(f, f, DefaultQueue), nil
}

func newLogger(w io.Writer, cl io.Closer, queue int) *Logger {
	if queue < 1 {
		queue = 1
	}
	bw := bufio.NewWriterSize(w, 64*1024)
	l := &Logger{
		ch:   make(chan Entry, queue),
		ctl:  make(chan chan error),
		done: make(chan struct{}),
		fin:  make(chan struct{}),
		bw:   bw,
		enc:  json.NewEncoder(bw),
		cl:   cl,
	}
	go l.loop()
	return l
}

// Log queues one record. The timestamp is stamped at write time; truncation of
// long fields happens there too, so every caller gets the same guarantees.
func (l *Logger) Log(e Entry) error {
	if l.closed.Load() {
		return ErrClosed
	}
	select {
	case l.ch <- e:
		return nil
	case <-l.done:
		return ErrClosed
	default:
		l.dropped.Add(1)
		return ErrQueueFull
	}
}

// Flush waits until everything queued so far has reached the file. Callers that
// read the log right after writing (tests, scripts) need this; server code does
// not.
func (l *Logger) Flush() error {
	reply := make(chan error, 1)
	select {
	case l.ctl <- reply:
	case <-l.done:
		return nil
	}
	select {
	case err := <-reply:
		return err
	case <-l.done:
		return nil
	}
}

// Close drains the queue, flushes and closes the underlying file. It is safe to
// call more than once.
func (l *Logger) Close() error {
	var err error
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.done)
		<-l.fin
		if l.cl != nil {
			err = l.cl.Close()
		}
	})
	return err
}

// Dropped reports how many entries were discarded because the queue was full.
func (l *Logger) Dropped() uint64 { return l.dropped.Load() }

// Written reports how many entries reached the file.
func (l *Logger) Written() uint64 { return l.written.Load() }

// WriteErrors reports how many writes failed.
func (l *Logger) WriteErrors() uint64 { return l.writeErrors.Load() }

func (l *Logger) loop() {
	defer close(l.fin)
	t := time.NewTicker(flushEvery)
	defer t.Stop()

	for {
		select {
		case e := <-l.ch:
			l.write(e)
			l.drain(batch)
			l.flush()
		case <-t.C:
			l.flush()
		case reply := <-l.ctl:
			// Entries queued before Flush was called are already in l.ch.
			l.drain(-1)
			reply <- l.flush()
		case <-l.done:
			l.drain(-1)
			_ = l.flush()
			return
		}
	}
}

// drain writes queued entries without blocking. A negative limit drains all.
func (l *Logger) drain(limit int) {
	for i := 0; limit < 0 || i < limit; i++ {
		select {
		case e := <-l.ch:
			l.write(e)
		default:
			return
		}
	}
}

func (l *Logger) write(e Entry) {
	if e.Time == "" {
		e.Time = time.Now().Format(time.RFC3339)
	}
	e.UA, e.UALen = cut(e.UA, MaxUA)
	e.Path, e.PathLen = cut(e.Path, MaxPath)
	e.Host, _ = cut(e.Host, MaxHost)

	if err := l.enc.Encode(e); err != nil {
		l.writeErrors.Add(1)
		return
	}
	l.written.Add(1)
}

func (l *Logger) flush() error {
	if err := l.bw.Flush(); err != nil {
		l.writeErrors.Add(1)
		return err
	}
	return nil
}

// cut keeps at most max bytes of s, never splitting a UTF-8 rune, and returns
// the untouched byte length so the log records how much was thrown away.
func cut(s string, max int) (string, int) {
	n := len(s)
	if n <= max {
		return s, n
	}
	c := max
	for c > 0 && !utf8.RuneStart(s[c]) {
		c--
	}
	return s[:c], n
}
