// Package refresh reloads external data files while the service keeps running.
package refresh

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Verifiers keeps the policy store's range table in sync with a JSON file.
//
// Swapping the table calls Policy.UseVerifiers, which is an atomic pointer swap:
// in-flight requests finish on the table they started with, and the policy
// itself (rules, hash, mode) is never recompiled or replaced.
type Verifiers struct {
	Path string
	// Store holds the policy whose Verifiers() pointer is swapped.
	Store *policy.Store
	// OnResult, when set, is called with "ok", "refused" or "failed" for each
	// attempt to apply a changed (or explicitly forced) file.
	OnResult func(result string)
	Logger   *log.Logger

	mu              sync.Mutex
	lastHash        [32]byte
	seeded          bool
	readErrReported bool
}

func (v *Verifiers) logger() *log.Logger {
	if v.Logger != nil {
		return v.Logger
	}
	return log.Default()
}

func (v *Verifiers) report(result string) {
	if v.OnResult != nil {
		v.OnResult(result)
	}
}

// Seed records the content of the file loaded at startup so the first poll
// does not swap an identical table and log a change that did not happen.
func (v *Verifiers) Seed(data []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lastHash = sha256.Sum256(data)
	v.seeded = true
}

// Reload reads Path and swaps it into the live policy if it changed (or when
// force is set). It reports whether a new table was put in force.
//
// Each distinct file content is attempted once per polling cycle, whether it
// succeeds or fails: a broken file left on disk must not spam a failure log and
// inflate failure counters on every tick. Change the file to try again, or send
// SIGHUP (force) to re-attempt the exact same bytes. An unreadable file is also
// reported once until a successful read. Failures never touch the live table.
func (v *Verifiers) Reload(force bool) bool {
	if v == nil || v.Path == "" || v.Store == nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	data, err := os.ReadFile(v.Path)
	if err != nil {
		if force || !v.readErrReported {
			v.report("failed")
			v.logger().Printf("range table reload failed, keeping the table in force: %v", err)
			v.readErrReported = true
		}
		return false
	}
	v.readErrReported = false
	sum := sha256.Sum256(data)
	if !force && v.seeded && sum == v.lastHash {
		return false
	}
	// Mark this content as attempted before validating, so a refused or broken
	// document is not retried every tick until its bytes change.
	v.lastHash = sum
	v.seeded = true

	set, err := verify.Parse(data)
	if err != nil {
		v.report("failed")
		v.logger().Printf("range table reload failed, keeping the table in force: %v", err)
		return false
	}

	cur := v.Store.Get()
	if cur == nil {
		v.report("failed")
		v.logger().Printf("range table reload failed, keeping the table in force: no policy loaded")
		return false
	}
	// Swapping a range table does not recompile rules. If a provider the policy
	// references disappeared, rules naming it would still compile in memory
	// yet never match its crawlers. Refuse the table instead of going live.
	if missing := cur.MissingRangeProviders(set); len(missing) > 0 {
		v.report("refused")
		v.logger().Printf("range table reload refused, keeping the table in force: policy references provider(s) missing from the new table: %v",
			missing)
		return false
	}

	cur.UseVerifiers(set)
	v.report("ok")
	v.logger().Printf("range table reloaded: %d providers, snapshot %s",
		len(set.Providers()), formatSnapshotDate(set))
	return true
}

func formatSnapshotDate(set *verify.Set) string {
	if set == nil || set.Generated().IsZero() {
		return "undated"
	}
	return set.Generated().Format("2006-01-02")
}

// SnapshotAge returns how old a table's snapshot date is relative to now. The
// second return value is false when the table carries no usable date.
func SnapshotAge(set *verify.Set, now time.Time) (time.Duration, bool) {
	if set == nil || set.Generated().IsZero() {
		return 0, false
	}
	age := now.Sub(set.Generated())
	if age < 0 {
		// A file dated tomorrow is clock skew or a bad generated field, not a
		// stale snapshot.
		return 0, true
	}
	return age, true
}

// StaleWarning returns a warning message when the snapshot is older than maxAge
// or has no snapshot date. maxAge <= 0 disables the check and returns "".
func StaleWarning(set *verify.Set, maxAge time.Duration, now time.Time) string {
	if maxAge <= 0 {
		return ""
	}
	age, known := SnapshotAge(set, now)
	if !known {
		return "range table snapshot has no generated date, cannot tell if it is stale; refresh it with `make verifiers`"
	}
	if age > maxAge {
		return fmt.Sprintf("range table snapshot from %s is %d days old (limit %d days); refresh it with `make verifiers`",
			set.Generated().Format("2006-01-02"), int(age.Hours()/24), int(maxAge.Hours()/24))
	}
	return ""
}
