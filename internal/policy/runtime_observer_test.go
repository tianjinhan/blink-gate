package policy

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeRuntimeObserver struct {
	mu        sync.Mutex
	penalties map[string]uint64
	escalate  map[string]uint64
	bans      map[string]uint64
}

func (f *fakeRuntimeObserver) ObservePenalty(source string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.penalties[source]++
}

func (f *fakeRuntimeObserver) ObserveEscalation(to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.escalate[to]++
}

func (f *fakeRuntimeObserver) ObserveBanEvent(event string, count uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bans[event] += count
}

func (f *fakeRuntimeObserver) snapshot() (map[string]uint64, map[string]uint64, map[string]uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := func(m map[string]uint64) map[string]uint64 {
		out := make(map[string]uint64, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	return cp(f.penalties), cp(f.escalate), cp(f.bans)
}

func newObs() *fakeRuntimeObserver {
	return &fakeRuntimeObserver{penalties: map[string]uint64{}, escalate: map[string]uint64{}, bans: map[string]uint64{}}
}

func TestRuntimeObserverPenaltiesEscalationsAndExemptions(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
mode: enforce
default: allow
rules:
  - name: block-secret
    action: deny
    match: {path: ["^/secret"]}
  - name: challenge-login
    action: challenge
    match: {path: ["^/login"]}
behavior:
  half_life: 10m
  penalties: {deny: 5, challenge: 4, honeypot: 10, rate_limit: 7, challenge_fail: 8}
  thresholds: {challenge: 20, deny: 35}
  exempt_paths: ["^/healthz$"]
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	plainHash := p.Hash()
	obs := newObs()
	p.SetRuntimeObserver(obs)
	if p.Hash() != plainHash {
		t.Fatal("attaching a runtime observer must not change the policy hash")
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.10")

	// One penalty from each non-rate-limit source on separate clients.
	p.DecideAt(Request{IP: netip.MustParseAddr("203.0.113.1"), Path: "/secret"}, now)
	p.DecideAt(Request{IP: netip.MustParseAddr("203.0.113.2"), Path: "/login"}, now)
	p.DecideAt(Request{IP: netip.MustParseAddr("203.0.113.3"), Path: "/x", Events: []string{"honeypot", "honeypot"}}, now) // duplicate event deduped
	p.RecordExternalEvent(netip.MustParseAddr("203.0.113.4"), "challenge_fail", now)
	p.RecordExternalEvent(netip.MustParseAddr("203.0.113.4"), "unknown_event", now)

	// Exempt paths and pass-cookie holders neither accumulate nor escalate.
	if v := p.DecideAt(Request{IP: ip, Path: "/healthz", Events: []string{"honeypot"}}, now); v.BehaviorScore != nil {
		t.Fatalf("exempt path got a behavior score: %+v", v)
	}
	if v := p.DecideAt(Request{IP: ip, Path: "/secret", Passed: []string{"challenge"}}, now); v.BehaviorScore != nil {
		t.Fatalf("pass-cookie holder got a behavior score: %+v", v)
	}

	pen, _, _ := obs.snapshot()
	for src, want := range map[string]uint64{"deny": 1, "challenge": 1, "honeypot": 1, "challenge_fail": 1} {
		if pen[src] != want {
			t.Errorf("penalty %s = %d, want %d (all: %v)", src, pen[src], want, pen)
		}
	}
	if pen["rate_limit"] != 0 {
		t.Errorf("unexpected rate_limit penalty: %v", pen)
	}

	// Four honeypot hits of 10 points: 10 (allow) -> 20 (behavior-challenge)
	// -> 30 (behavior-challenge again because rules are stateless) -> 40 (behavior-deny).
	var last Verdict
	for i := 0; i < 4; i++ {
		last = p.DecideAt(Request{IP: ip, Path: "/", Events: []string{"honeypot"}}, now)
	}
	if last.Action != ActionDeny || last.Rule != "behavior-deny" {
		t.Fatalf("4th honeypot hit should escalate to behavior-deny, got %+v", last)
	}
	_, esc, _ := obs.snapshot()
	if esc["challenge"] != 2 || esc["deny"] != 1 {
		t.Fatalf("expected 2 challenge-threshold decisions and 1 deny-threshold decision, got %v", esc)
	}

	// Rate-limit penalty source on a dedicated policy (no limits bucket noise above).
	lp, err := Parse([]byte(`
version: 1
mode: enforce
default: allow
limits: {key: ip, rate_per_min: 60, burst: 1, action: challenge}
behavior:
  penalties: {rate_limit: 7}
  thresholds: {deny: 50}
`))
	if err != nil {
		t.Fatalf("Parse limits policy: %v", err)
	}
	lpObs := newObs()
	lp.SetRuntimeObserver(lpObs)
	rip := netip.MustParseAddr("198.51.100.7")
	lp.DecideAt(Request{IP: rip, Path: "/"}, now)
	lv := lp.DecideAt(Request{IP: rip, Path: "/"}, now)
	if lv.Rule != "rate-limit" {
		t.Fatalf("expected rate-limit verdict on second immediate request, got %+v", lv)
	}
	lpPen, _, _ := lpObs.snapshot()
	if lpPen["rate_limit"] != 1 {
		t.Fatalf("rate_limit penalties = %v, want 1", lpPen)
	}
}

func TestRuntimeObserverManualBansAndReloadInheritance(t *testing.T) {
	p, err := Parse([]byte("version: 1\ndefault: allow\n"))
	if err != nil {
		t.Fatal(err)
	}
	obs := newObs()
	p.SetRuntimeObserver(obs)

	if _, err := p.AddManualBan("10.1.2.3", ActionDeny, "bad bot", "10m"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AddManualBan("::ffff:0:0/64", ActionDeny, "", "10m"); err == nil {
		t.Fatal("short mapped prefix should be rejected")
	}
	if _, err := p.AddManualBan("10.1.2.4", ActionDeny, "", "not-a-duration"); err == nil {
		t.Fatal("bad ttl should be rejected")
	}
	if _, err := p.AddManualBan("10.1.2.5", Action("bogus"), "", "10m"); err == nil {
		t.Fatal("bad action should be rejected")
	}
	if ok, err := p.RemoveManualBan("10.9.9.9"); err != nil || ok {
		t.Fatalf("removing an absent ban should be a no-op, got ok=%v err=%v", ok, err)
	}
	if ok, err := p.RemoveManualBan("10.1.2.3"); err != nil || !ok {
		t.Fatalf("RemoveManualBan: ok=%v err=%v", ok, err)
	}
	for _, target := range []string{"10.1.2.10", "10.1.2.11"} {
		if _, err := p.AddManualBan(target, ActionChallenge, "", "10m"); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.ClearManualBans(); n != 2 {
		t.Fatalf("ClearManualBans = %d, want 2", n)
	}

	_, _, bans := obs.snapshot()
	if bans["add"] != 3 || bans["remove"] != 3 || bans["reject"] != 3 {
		t.Fatalf("ban events = %v, want add=3 remove=3 reject=3", bans)
	}

	// Reload onto a policy that newly enables behavior: observer carries over via InheritRuntimeFrom.
	next, err := Parse([]byte(`
version: 1
default: allow
behavior:
  penalties: {challenge_fail: 7}
  thresholds: {deny: 30}
`))
	if err != nil {
		t.Fatal(err)
	}
	next.InheritRuntimeFrom(p)
	_, beforeEsc, _ := obs.snapshot()
	now := time.Now()
	for i := 0; i < 5; i++ {
		next.RecordExternalEvent(netip.MustParseAddr("198.51.100.20"), "challenge_fail", now)
	}
	afterPen, _, _ := obs.snapshot()
	if afterPen["challenge_fail"] != 5 {
		t.Fatalf("observer not inherited on behavior-enabled reload: challenge_fail penalties = %v", afterPen)
	}
	// Escalation runs on the next policy decision: 5*7=35 >= deny threshold 30.
	v := next.DecideAt(Request{IP: netip.MustParseAddr("198.51.100.20"), Path: "/"}, now)
	if v.Rule != "behavior-deny" {
		t.Fatalf("expected behavior-deny on reloaded policy, got %+v", v)
	}
	_, afterEsc, _ := obs.snapshot()
	if afterEsc["deny"] != beforeEsc["deny"]+1 {
		t.Fatalf("expected 1 deny escalation on reloaded policy, before=%v after=%v", beforeEsc, afterEsc)
	}
}
