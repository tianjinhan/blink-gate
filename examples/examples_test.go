package examples_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/server"
	"github.com/tianjinhan/blink-gate/internal/verify"
	"gopkg.in/yaml.v3"
)

func mustLoad(t *testing.T, path string) *policy.Policy {
	t.Helper()
	p, err := policy.LoadWith(path, verify.Default())
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	return p
}

func TestExamplePoliciesLoad(t *testing.T) {
	docker := mustLoad(t, "docker/policy.yaml")
	if docker.Mode != policy.ModeEnforce {
		t.Fatalf("docker demo policy mode = %q, want enforce (documented in README)", docker.Mode)
	}

	k8sYAML := mustK8sPolicyYAML(t)
	k8s, err := policy.ParseWith([]byte(k8sYAML), verify.Default())
	if err != nil {
		t.Fatalf("k8s ConfigMap policy: %v", err)
	}
	if k8s.Mode != policy.ModeShadow {
		t.Fatalf("k8s ConfigMap policy mode = %q, want shadow (documented in README)", k8s.Mode)
	}
}

func mustK8sPolicyYAML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("k8s/10-policy-configmap.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatalf("parse k8s ConfigMap: %v", err)
	}
	y := cm.Data["policy.yaml"]
	if y == "" {
		t.Fatal("k8s ConfigMap missing data.policy.yaml")
	}
	return y
}

func TestRulePacksDirectoryMerges(t *testing.T) {
	p, err := policy.LoadWithPacks("packs-base.yaml", "rule-packs", verify.Default())
	if err != nil {
		t.Fatalf("LoadWithPacks: %v", err)
	}
	if len(p.Rules) != 7 {
		t.Fatalf("merged rules = %d, want 7 (4 base + 3 pack)", len(p.Rules))
	}
	if p.Mode != policy.ModeShadow || p.Default != policy.ActionAllow {
		t.Fatalf("base mode/default overridden by packs: mode=%q default=%q", p.Mode, p.Default)
	}

	cases := []struct {
		name string
		req  policy.Request
		want policy.Action
	}{
		{"training crawler denied by pack", policy.Request{IP: netip.MustParseAddr("203.0.113.10"), UA: "Mozilla/5.0 GPTBot/1.2", Path: "/"}, policy.ActionDeny},
		{"user assistant allowed by pack", policy.Request{IP: netip.MustParseAddr("203.0.113.10"), UA: "ChatGPT-User/1.0", Path: "/"}, policy.ActionAllow},
		{"staging host challenged by pack", policy.Request{IP: netip.MustParseAddr("203.0.113.10"), UA: "Mozilla/5.0", Path: "/", Host: "staging.example.com"}, policy.ActionChallenge},
		{"base curl challenge still wins", policy.Request{IP: netip.MustParseAddr("203.0.113.10"), UA: "curl/8.0", Path: "/", Host: "staging.example.com"}, policy.ActionChallenge},
	}
	for _, tc := range cases {
		v := p.Decide(tc.req)
		if v.Action != tc.want {
			t.Errorf("%s: got %q (rule %q), want %q", tc.name, v.Action, v.Rule, tc.want)
		}
	}

	// examples/packs holds full alternative policies; passing that directory
	// to -packs-dir unions all three rule sets (hence our README steers users
	// to examples/rule-packs for composable fragments instead).
	unionP, err := policy.LoadWithPacks("packs-base.yaml", "packs", verify.Default())
	if err != nil {
		t.Fatalf("union load of examples/packs: %v", err)
	}
	if len(unionP.Rules) <= len(p.Rules) {
		t.Fatalf("expected union of examples/packs rules (%d) to exceed rule-packs size (%d)", len(unionP.Rules), len(p.Rules))
	}
}

func TestNginxAuthRequestContract(t *testing.T) {
	kr, err := challenge.ParseKeys([]byte(strings.Repeat("a", 48)))
	if err != nil {
		t.Fatal(err)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

	newHandler := func(p *policy.Policy) http.Handler {
		chal, err := challenge.New(challenge.Config{
			Keys:         kr,
			Bits:         8,
			Theme:        "clean",
			QuizMinDwell: 0,
			ClientIP:     func(r *http.Request) netip.Addr { return server.ClientIP(r, trusted) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return server.Handler(server.Config{
			Policy:         policy.NewStore(p),
			TrustedProxies: trusted,
			Challenge:      chal,
		})
	}

	check := func(h http.Handler, method, path, ua, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "127.0.0.1:54321"
		r.Header.Set("X-Real-IP", "203.0.113.77")
		r.Header.Set("X-Original-UA", ua)
		r.Header.Set("X-Original-URI", path)
		r.Header.Set("X-Original-Host", "demo.example.com")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	dockerH := newHandler(mustLoad(t, "docker/policy.yaml"))
	const browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

	if w := check(dockerH, "GET", "/check", browserUA, ""); w.Code != http.StatusOK {
		t.Errorf("browser /check = %d, want 200", w.Code)
	}
	if w := check(dockerH, "GET", "/check", "curl/8.7.1", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("curl /check = %d, want 401", w.Code)
	}
	if w := check(dockerH, "GET", "/check", "GPTBot/1.2", ""); w.Code != http.StatusForbidden {
		t.Errorf("GPTBot /check = %d, want 403", w.Code)
	}
	if w := check(dockerH, "GET", "/check", "curl/8.7.1", "blink_pass=invalid"); w.Code != http.StatusUnauthorized {
		t.Errorf("invalid pass cookie /check = %d, want 401", w.Code)
	}
	// /challenge is served directly (nginx location /challenge has auth_request off).
	if w := check(dockerH, "GET", "/challenge?next=/blog", "curl/8.7.1", ""); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("GET /challenge = %d content-type=%q, want 200 text/html", w.Code, w.Header().Get("Content-Type"))
	}
	if w := check(dockerH, "GET", "/healthz", "curl/8.7.1", ""); w.Code != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200 (used by K8s probes)", w.Code)
	}

	// K8s demo policy is shadow mode: same requests all return 200 on /check.
	k8sPol, err := policy.ParseWith([]byte(mustK8sPolicyYAML(t)), verify.Default())
	if err != nil {
		t.Fatal(err)
	}
	k8sH := newHandler(k8sPol)
	if w := check(k8sH, "GET", "/check", "GPTBot/1.2", ""); w.Code != http.StatusOK {
		t.Errorf("shadow-mode K8s policy returned %d on /check, want 200", w.Code)
	}
}

func TestDeploymentExampleFilesConsistent(t *testing.T) {
	composeRaw, err := os.ReadFile("docker/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal(composeRaw, &compose); err != nil {
		t.Fatal(err)
	}
	pc, ok := compose.Services["policy-check"]
	if !ok {
		t.Fatal("docker-compose missing policy-check service")
	}
	pcCmd := strings.Join(toStrings(pc["command"]), " ")
	if !strings.Contains(pcCmd, "check") || !strings.Contains(pcCmd, "-validate") {
		t.Errorf("policy-check command should run check -validate, got %q", pcCmd)
	}
	blinkSvc := compose.Services["blink"]
	blinkCmd := strings.Join(toStrings(blinkSvc["command"]), " ")
	for _, want := range []string{"-listen=0.0.0.0:9100", "-policy=/etc/blink/policy.yaml", "-challenge", "-challenge-key-file=/run/secrets/challenge-key"} {
		if !strings.Contains(blinkCmd, want) {
			t.Errorf("blink compose command missing %q: %q", want, blinkCmd)
		}
	}
	if blinkSvc["read_only"] != true {
		t.Error("blink compose service should set read_only: true")
	}

	nginxConf, _ := os.ReadFile("docker/nginx.conf")
	ksNginx, _ := os.ReadFile("k8s/20-nginx-configmap.yaml")
	for _, cfg := range []string{string(nginxConf), string(ksNginx)} {
		idx := strings.Index(cfg, "location /challenge")
		if idx < 0 || !strings.Contains(cfg[idx:idx+200], "auth_request off;") {
			t.Error("nginx config must set `auth_request off;` inside location /challenge")
		}
	}

	luaSrc, _ := os.ReadFile("haproxy/blink.lua")
	for _, want := range []string{"core.httpclient()", `core.register_action("blink_check", { "http-req" }`, "txn:set_var(\"txn.blink_status\""} {
		if !strings.Contains(string(luaSrc), want) {
			t.Errorf("haproxy blink.lua missing %q", want)
		}
	}
	if strings.Contains(string(luaSrc), "require(") {
		t.Error("haproxy blink.lua must not require external Lua modules")
	}

	hapCfg, _ := os.ReadFile("haproxy/haproxy.cfg")
	for _, want := range []string{"http-request lua.blink_check unless is_challenge", "var(txn.blink_status)", "use_backend blink_backend if is_challenge"} {
		if !strings.Contains(string(hapCfg), want) {
			t.Errorf("haproxy.cfg missing %q", want)
		}
	}
}

func TestRulePacksDirectoryOnlyLoadsTopLevelYAML(t *testing.T) {
	// Guard against accidental subdirectories or backup files being added with rules.
	entries, err := os.ReadDir("rule-packs")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yaml" || ext == ".yml" {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("rule-packs has %d YAML files, test expects 3 (update test if adding packs)", count)
	}
}

func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
