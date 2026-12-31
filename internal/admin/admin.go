// Package admin implements the local-only Unix-socket management API for a
// running blink-gate instance. It is never mounted on the public -listen HTTP
// server, so exposure is controlled by filesystem socket permissions.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

// RuleStat aggregates counters for a rule name across the current process
// (counters survive policy reloads, keyed by rule name).
type RuleStat struct {
	Decided   uint64 `json:"decided"`   // verdict.Rule == name (before or after enforce gate, candidate verdict)
	Enforced  uint64 `json:"enforced"`  // decided while enforced=true (client actually gets this action)
	Simulated uint64 `json:"simulated"` // matched in simulation and was held back for that client
}

type ruleStatTotals struct {
	decided   uint64
	enforced  uint64
	simulated uint64
}

// Stats tracks per-rule decision counters safely across goroutines.
type Stats struct {
	mu          sync.Mutex
	rules       map[string]ruleStatTotals
	totalChecks uint64
}

func NewStats() *Stats { return &Stats{rules: make(map[string]ruleStatTotals)} }

// Record is safe to pass directly as server.Config.OnResult.
func (s *Stats) Record(p *policy.Policy, v policy.Verdict, enforced bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalChecks++
	if v.Rule != "" {
		t := s.rules[v.Rule]
		t.decided++
		if enforced {
			t.enforced++
		}
		s.rules[v.Rule] = t
	}
	for _, sm := range v.Simulated {
		t := s.rules[sm.Rule]
		t.simulated++
		s.rules[sm.Rule] = t
	}
}

func (s *Stats) snapshot() map[string]RuleStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]RuleStat, len(s.rules))
	for k, v := range s.rules {
		out[k] = RuleStat{Decided: v.decided, Enforced: v.enforced, Simulated: v.simulated}
	}
	return out
}

type Config struct {
	Store   *policy.Store
	Version string
	Start   time.Time
	Stats   *Stats
}

type API struct {
	cfg Config
}

func New(cfg Config) *API {
	if cfg.Start.IsZero() {
		cfg.Start = time.Now()
	}
	if cfg.Stats == nil {
		cfg.Stats = NewStats()
	}
	return &API{cfg: cfg}
}

type errorBody struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *API) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/status":
			if r.Method != http.MethodGet {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be GET"})
				return
			}
			a.handleStatus(w, r)
		case r.URL.Path == "/v1/rules":
			if r.Method != http.MethodGet {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be GET"})
				return
			}
			a.handleRules(w, r)
		case r.URL.Path == "/v1/bans":
			if r.Method != http.MethodGet {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be GET"})
				return
			}
			a.handleBans(w, r)
		case r.URL.Path == "/v1/ban":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be POST"})
				return
			}
			a.handleBan(w, r)
		case r.URL.Path == "/v1/unban":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be POST"})
				return
			}
			a.handleUnban(w, r)
		case r.URL.Path == "/v1/behavior/reset":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, errorBody{"method must be POST"})
				return
			}
			a.handleBehaviorReset(w, r)
		default:
			writeJSON(w, http.StatusNotFound, errorBody{"unknown admin endpoint " + r.URL.Path})
		}
	})
}

func (a *API) policy(w http.ResponseWriter) (*policy.Policy, bool) {
	if a.cfg.Store == nil || a.cfg.Store.Get() == nil {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{"no policy loaded"})
		return nil, false
	}
	return a.cfg.Store.Get(), true
}

func (a *API) handleStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	now := time.Now()
	out := map[string]any{
		"version":           a.cfg.Version,
		"started_at":        a.cfg.Start.UTC().Format(time.RFC3339),
		"uptime_sec":        int64(now.Sub(a.cfg.Start).Seconds()),
		"policy_hash":       p.Hash(),
		"policy_short_hash": p.ShortHash(),
		"mode":              string(p.Mode),
		"default":           string(p.Default),
		"enforce_ratio":     p.EnforceRatio,
		"rules":             len(p.Rules),
		"scoring":           p.ScoringEnabled(),
		"behavior_enabled":  p.BehaviorEnabled(),
		"behavior_tracked":  p.BehaviorTracked(),
		"manual_bans":       len(p.ManualBans()),
	}
	writeJSON(w, http.StatusOK, out)
}

type ruleEntry struct {
	Name       string  `json:"name"`
	Action     string  `json:"action,omitempty"`
	IsWeight   bool    `json:"is_weight"`
	Weight     int     `json:"weight,omitempty"`
	Plugin     string  `json:"plugin,omitempty"`
	HasExclude bool    `json:"has_exclude"`
	Simulation bool    `json:"simulation"`
	SimRatio   float64 `json:"simulation_ratio,omitempty"`
	Decided    uint64  `json:"decided"`
	Enforced   uint64  `json:"enforced"`
	Simulated  uint64  `json:"simulated"`
}

func (a *API) handleRules(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	stats := a.cfg.Stats.snapshot()
	sums := p.RuleSummaries()
	rules := make([]ruleEntry, 0, len(sums))
	for _, rs := range sums {
		st := stats[rs.Name]
		rules = append(rules, ruleEntry{
			Name: rs.Name, Action: string(rs.Action), IsWeight: rs.IsWeight, Weight: rs.Weight,
			Plugin: rs.Plugin, HasExclude: rs.HasExclude, Simulation: rs.Simulation, SimRatio: rs.SimRatio,
			Decided: st.Decided, Enforced: st.Enforced, Simulated: st.Simulated,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "note": "counters accumulate per rule name since process start (survive SIGHUP reloads)"})
}

func (a *API) handleBans(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeJSON(w, http.StatusBadRequest, errorBody{"limit must be an integer between 1 and 500"})
			return
		}
		limit = n
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bans":             p.ManualBans(),
		"behavior_enabled": p.BehaviorEnabled(),
		"behavior":         p.BehaviorSnapshot(limit),
	})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{"invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func (a *API) handleBan(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	var req struct {
		Target string `json:"target"`
		TTL    string `json:"ttl"`
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	mb, err := p.AddManualBan(req.Target, policy.Action(req.Action), req.Reason, req.TTL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, mb)
}

func (a *API) handleUnban(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	var req struct {
		Target string `json:"target"`
		All    bool   `json:"all"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.All {
		writeJSON(w, http.StatusOK, map[string]any{"removed": p.ClearManualBans()})
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{"target is required unless all=true"})
		return
	}
	removed, err := p.RemoveManualBan(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{err.Error()})
		return
	}
	n := 0
	if removed {
		n = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": n, "target": req.Target})
}

func (a *API) handleBehaviorReset(w http.ResponseWriter, r *http.Request) {
	p, ok := a.policy(w)
	if !ok {
		return
	}
	var req struct {
		Target string `json:"target"`
		All    bool   `json:"all"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	target := req.Target
	if req.All {
		target = ""
	} else if strings.TrimSpace(target) == "" {
		writeJSON(w, http.StatusBadRequest, errorBody{"target is required unless all=true"})
		return
	}
	n, err := p.ResetBehavior(target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reset": n})
}

// ListenUnix binds an admin Unix socket at an absolute path, refusing to touch
// non-socket files, creating parent directories 0750, and setting socket file
// permissions explicitly (default 0660). The returned cleanup closes and
// removes only this socket file.
func ListenUnix(path string, perm os.FileMode) (net.Listener, func(), error) {
	path = strings.TrimSpace(path)
	if path == "" || !filepath.IsAbs(path) {
		return nil, nil, fmt.Errorf("admin socket path must be an absolute filesystem path, got %q", path)
	}
	if len(path) > 100 {
		return nil, nil, fmt.Errorf("admin socket path too long (%d chars, max 100 for macOS/Linux sockaddr_un): %s", len(path), path)
	}
	if perm == 0 {
		perm = 0o660
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, nil, fmt.Errorf("creating admin socket directory %s: %w", dir, err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to remove existing non-socket file at admin socket path %s", path)
		}
		// A socket file that still has a live listener must never be replaced:
		// taking over the path silently orphans the running server's admin
		// channel, and whichever process shuts down first would then delete the
		// other one's socket. Only a socket left behind by a dead process is stale.
		if unixSocketAnswers(path) {
			return nil, nil, fmt.Errorf("admin socket %s is already served by another process; refusing to take it over", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, nil, fmt.Errorf("removing stale admin socket %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("checking admin socket path %s: %w", path, err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, fmt.Errorf("listening on admin unix socket %s: %w", path, err)
	}
	// net.UnixListener.Close unlinks whatever is at the path, which would delete
	// a socket another process rebound after ours went away. Manage the file here.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(path, perm); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, nil, fmt.Errorf("setting admin socket permissions: %w", err)
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ln.Close()
			// Only unlink a path nobody is serving: another process may have
			// rebound it after ours stopped answering.
			if unixSocketAnswers(path) {
				return
			}
			_ = os.Remove(path)
		})
	}
	return ln, cleanup, nil
}

// unixSocketAnswers dials path and reports whether a listener answers there. A
// stale socket file left by a killed process refuses connections immediately,
// so it is safe to replace; a probe that times out counts as "answering" so a
// busy but live server is never taken over or unlinked.
func unixSocketAnswers(path string) bool {
	conn, err := net.DialTimeout("unix", path, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return true
	}
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}

// Serve runs the management HTTP server on ln until ctx is cancelled or Serve fails.
func Serve(ctx context.Context, ln net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	err := srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
