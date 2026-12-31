package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/doctor"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

// TestPassCookieLoopIsRealAndDoctorCatchesIt proves on a live gate with a
// freshly minted pass cookie that omitting a verified:[challenge] allow rule
// under `default: challenge` really does re-challenge a verified human (401),
// and that `doctor` flags this exact policy as FAIL.
func TestPassCookieLoopIsRealAndDoctorCatchesIt(t *testing.T) {
	kr, err := challenge.ParseKeys([]byte("k=" + strings.Repeat("4", 40)))
	if err != nil {
		t.Fatal(err)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	chal, err := challenge.New(challenge.Config{
		Keys: kr, Bits: 6, MobileBits: 6, Theme: "clean",
		ClientIP: func(r *http.Request) netip.Addr { return ClientIP(r, trusted) },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Earn a genuine pass cookie via the gate handler solving a 6-bit PoW ticket.
	gateForChallenge := Handler(Config{
		Policy: policy.NewStore(mustParse(t, goodBasePolicy)), TrustedProxies: trusted, Metrics: metrics.New(), Challenge: chal, AnyPath: true,
	})
	reqT := httptest.NewRequest("GET", "/challenge?format=json", nil)
	reqT.RemoteAddr = "127.0.0.1:41000"
	reqT.Header.Set("X-Real-IP", "203.0.113.77")
	reqT.Header.Set("X-Forwarded-Proto", "https")
	recT := httptest.NewRecorder()
	gateForChallenge.ServeHTTP(recT, reqT)
	var tj map[string]any
	if err := json.Unmarshal(recT.Body.Bytes(), &tj); err != nil {
		t.Fatalf("ticket endpoint status %d body %s: %v", recT.Code, recT.Body.String(), err)
	}
	ticket, _ := tj["ticket"].(string)
	nonce := ""
	for n := 0; n < 100000; n++ {
		c := strconv.Itoa(n)
		if powMeetsBits(ticket, c, 6) {
			nonce = c
			break
		}
	}
	if nonce == "" {
		t.Fatal("could not solve test PoW")
	}
	reqV := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(`{"ticket":"`+ticket+`","nonce":"`+nonce+`","next":"/"}`))
	reqV.RemoteAddr = "127.0.0.1:41001"
	reqV.Header.Set("Content-Type", "application/json")
	reqV.Header.Set("X-Real-IP", "203.0.113.77")
	reqV.Header.Set("X-Forwarded-Proto", "https")
	recV := httptest.NewRecorder()
	gateForChallenge.ServeHTTP(recV, reqV)
	if recV.Code != http.StatusOK || len(recV.Result().Cookies()) == 0 {
		t.Fatalf("verify failed: %d %s", recV.Code, recV.Body.String())
	}
	passCookie := recV.Result().Cookies()[0]

	probeWithPolicy := func(polYAML string) (int, *policy.Policy) {
		p, err := policy.ParseWith([]byte(polYAML), verify.Default())
		if err != nil {
			t.Fatal(err)
		}
		store := policy.NewStore(p)
		h := Handler(Config{Policy: store, TrustedProxies: trusted, Metrics: metrics.New(), Challenge: chal, AnyPath: true})
		r := httptest.NewRequest("GET", "/check", nil)
		r.RemoteAddr = "127.0.0.1:41002"
		r.Header.Set("X-Real-IP", "203.0.113.77")
		r.Header.Set("X-Original-URI", "/normal")
		r.AddCookie(passCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr.Code, p
	}

	goodYAML := `version: 1
default: challenge
mode: enforce
rules:
  - name: pass-first
    match: { verified: ["challenge"] }
    action: allow
`
	codeGood, _ := probeWithPolicy(goodYAML)
	if codeGood != http.StatusOK {
		t.Fatalf("with pass-first rule, pass cookie should return 200, got %d", codeGood)
	}

	badYAML := `version: 1
default: challenge
mode: enforce
rules:
  - name: bots-only
    match: { ua: ["Scrapy"] }
    action: deny
`
	codeBad, _ := probeWithPolicy(badYAML)
	if codeBad != http.StatusUnauthorized {
		t.Fatalf("expected verified human to get stuck in 401 loop without pass rule, got %d", codeBad)
	}

	dir := t.TempDir()
	badFile := filepath.Join(dir, "policy.yaml")
	os.WriteFile(badFile, []byte(badYAML), 0o644)
	rep := doctor.Run(doctor.Input{PolicyPath: badFile, Flags: doctor.DeployFlags{Challenge: true, EnvKeySet: true}})
	foundFail := false
	for _, f := range rep.Findings {
		if f.Code == "challenge.pass-cookie-loop" && f.Level == doctor.LevelFail {
			foundFail = true
		}
	}
	if !foundFail || rep.OK {
		t.Fatalf("doctor should flag badYAML with challenge.pass-cookie-loop FAIL, got %+v", rep)
	}

	goodFile := filepath.Join(dir, "good.yaml")
	os.WriteFile(goodFile, []byte(goodYAML), 0o644)
	repGood := doctor.Run(doctor.Input{PolicyPath: goodFile, Flags: doctor.DeployFlags{Challenge: true, EnvKeySet: true}})
	for _, f := range repGood.Findings {
		if f.Level == doctor.LevelFail {
			t.Fatalf("unexpected FAIL on good policy: %+v", f)
		}
	}
}

const goodBasePolicy = `version: 1
default: challenge
mode: enforce
rules:
  - name: pass-first
    match: { verified: ["challenge"] }
    action: allow
`

func mustParse(t *testing.T, y string) *policy.Policy {
	t.Helper()
	p, err := policy.ParseWith([]byte(y), verify.Default())
	if err != nil {
		t.Fatal(err)
	}
	return p
}
