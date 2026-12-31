package robots2policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tianjinhan/blink-gate/internal/policy"
)

func TestPathToRegexExactWildcards(t *testing.T) {
	cases := []struct {
		pattern string
		want    string
		match   []string
		not     []string
	}{
		{"/admin", `^/admin`, []string{"/admin", "/admin/users", "/administrator"}, []string{"/public", "/x/admin"}},
		{"/admin$", `^/admin$`, []string{"/admin"}, []string{"/admin/", "/admin/users"}},
		{"/tmp/*/a", `^/tmp/.*/a`, []string{"/tmp/x/a", "/tmp/1/2/a", "/tmp//a"}, []string{"/tmp/x/b"}},
		{"/*/a$b", `^/.*/a\$b`, []string{"/x/a$b", "/deep/1/a$b"}, []string{"/x/a/b"}},
		{"/a**b", `^/a.*b`, []string{"/ab", "/a12b"}, nil},
		{"/file.txt$", `^/file\.txt$`, []string{"/file.txt"}, []string{"/file-txt", "/file.txt.bak"}},
		{"/a+b(c)[1]$", `^/a\+b\(c\)\[1\]$`, []string{"/a+b(c)[1]"}, []string{"/a+b(c)[1]x"}},
		{"/*$", `^/.*$`, []string{"/", "/anything"}, nil},
	}
	for _, c := range cases {
		got := PathToRegex(c.pattern)
		if got != c.want {
			t.Errorf("PathToRegex(%q) = %q, want %q", c.pattern, got, c.want)
			continue
		}
		re := regexp.MustCompile(got)
		for _, m := range c.match {
			if !re.MatchString(m) {
				t.Errorf("pattern %q (%s) should match %q", c.pattern, got, m)
			}
		}
		for _, m := range c.not {
			if re.MatchString(m) {
				t.Errorf("pattern %q (%s) should NOT match %q", c.pattern, got, m)
			}
		}
	}
}

func TestConvertAllowBeforeDisallowAndEmptyDisallowSkipped(t *testing.T) {
	in := []byte(`
# robots for everyone
User-agent: Googlebot
Disallow: /tmp/

User-agent: *
Disallow: /private
Disallow: /admin
Disallow: /tmp/$
Allow: /admin/public$
Allow: /private/open/
Sitemap: https://example.com/sitemap.xml
Crawl-delay: 2
`)
	out, st, err := Convert(in, Options{UserAgent: "*", Action: "challenge", Mode: "shadow", Default: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	if st.MatchedGroups != 1 || st.AllowRules != 2 || st.DisallowRules != 3 || st.SkippedEmpty != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	// Empty Disallow: (Googlebot group) is NOT in * group; test empty Disallow explicitly:
	out2, st2, err := Convert([]byte("User-agent: *\nDisallow:\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st2.SkippedEmpty != 1 || st2.DisallowRules != 0 {
		t.Fatalf("empty Disallow must be skipped, stats=%+v", st2)
	}
	p2, err := policy.Parse(out2)
	if err != nil {
		t.Fatal(err)
	}
	// Empty policy has default action allow, and MUST NOT block `/`.
	if v := p2.Decide(policy.Request{Path: "/anything"}); v.Action != policy.ActionAllow {
		t.Fatalf("empty Disallow produced blocking policy: %+v", v)
	}

	p, err := policy.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	// Allow: /admin/public$ beats Disallow: /admin
	if v := p.Decide(policy.Request{Path: "/admin/public"}); v.Action != policy.ActionAllow {
		t.Fatalf("expected /admin/public allow, got %+v", v)
	}
	// /admin/secret is challenged (Disallow /admin)
	if v := p.Decide(policy.Request{Path: "/admin/secret"}); v.Action != policy.ActionChallenge {
		t.Fatalf("expected /admin/secret challenge, got %+v", v)
	}
	// /tmp/ exact (Disallow /tmp/$) challenged; /tmp/something else not matched by that rule
	if v := p.Decide(policy.Request{Path: "/tmp/"}); v.Action != policy.ActionChallenge {
		t.Fatalf("expected /tmp/ challenged, got %+v", v)
	}
	if v := p.Decide(policy.Request{Path: "/tmp/other"}); v.Action != policy.ActionAllow {
		t.Fatalf("Disallow /tmp/$ must not match /tmp/other, got %+v", v)
	}
	_ = out
}

func TestConvertUserAgentSelectionAndErrors(t *testing.T) {
	in := "User-agent: BadBot1\nUser-agent: BadBot2\nDisallow: /bad1\nDisallow: /bad2\n\nUser-agent: *\nDisallow: /all\n"
	// Exact token match (case-insensitive): badbot2 matches group with two UA lines.
	out, st, err := Convert([]byte(in), Options{UserAgent: "BadBot2", Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	if st.DisallowRules != 2 || st.MatchedGroups != 1 {
		t.Fatalf("multi-UA group selection wrong: %+v", st)
	}
	p, err := policy.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if v := p.Decide(policy.Request{Path: "/bad2", UA: "BadBot2"}); v.Action != policy.ActionDeny {
		t.Fatalf("expected deny for /bad2: %+v", v)
	}
	if v := p.Decide(policy.Request{Path: "/all"}); v.Action != policy.ActionAllow {
		t.Fatalf("BadBot2 group must not inherit * group rules: %+v", v)
	}

	// Group not found lists available groups (with * first).
	_, _, err = Convert([]byte(in), Options{UserAgent: "GPTBot"})
	if err == nil || !strings.Contains(err.Error(), "no User-agent group matches") || !strings.Contains(strings.ToLower(err.Error()), "badbot1") {
		t.Fatalf("expected informative missing-group error, got %v", err)
	}

	// Invalid options rejected.
	for _, o := range []Options{{Action: "block"}, {Mode: "ban"}, {Default: "kill"}} {
		if _, _, err := Convert([]byte(in), o); err == nil {
			t.Fatalf("expected options %+v to fail", o)
		}
	}
}

func TestConvertNonSlashAndQuestionMarkWarnings(t *testing.T) {
	in := []byte("User-agent: *\nDisallow: *.pdf\nDisallow: /search?q=\nDisallow:\n")
	out, st, err := Convert(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st.SkippedNonPath != 1 || st.SkippedEmpty != 1 || st.DisallowRules != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	joined := strings.Join(st.Warnings, "\n")
	if !strings.Contains(joined, "*.pdf") || !strings.Contains(joined, "?") {
		t.Fatalf("expected warnings for non-slash and query-like pattern, got %v", st.Warnings)
	}
	if len(out) == 0 {
		t.Fatal("empty output")
	}
}

func TestFragmentOutputImportsDirectly(t *testing.T) {
	in := []byte("User-agent: *\nDisallow: /admin\nAllow: /admin/public$\n")
	frag, _, err := Convert(in, Options{Fragment: true, Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(frag), "mode:") || strings.Contains(string(frag), "default:") {
		t.Fatalf("fragment must not contain top-level mode/default keys:\n%s", frag)
	}
	dir := t.TempDir()
	fragPath := filepath.Join(dir, "robots-rules.yaml")
	os.WriteFile(fragPath, frag, 0o644)
	pPath := filepath.Join(dir, "main.yaml")
	os.WriteFile(pPath, []byte("version: 1\ndefault: allow\nmode: enforce\nrules:\n  - import: robots-rules.yaml\n"), 0o644)
	p, err := policy.Load(pPath)
	if err != nil {
		t.Fatalf("policy.Load importing generated fragment: %v", err)
	}
	if v := p.Decide(policy.Request{Path: "/admin/panel"}); v.Action != policy.ActionDeny {
		t.Fatalf("expected /admin/panel denied via fragment import, got %+v", v)
	}
	if v := p.Decide(policy.Request{Path: "/admin/public"}); v.Action != policy.ActionAllow {
		t.Fatalf("expected /admin/public allowed via fragment import, got %+v", v)
	}
}
