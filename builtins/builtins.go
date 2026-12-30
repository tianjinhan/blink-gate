// Package builtins embeds ready-to-import rule fragments into the binary so
// policies can reference `- import: builtin:<name>` without extra files on disk.
package builtins

import (
	"embed"
	"fmt"
	"sort"
	"strings"
)

//go:embed *.yaml
var files embed.FS

// Info describes one built-in rule fragment.
type Info struct {
	Name     string
	Summary  string
	Filename string
}

var catalogue = []Info{
	{"ai-assistants-challenge", "Challenge interactive AI assistant fetchers (ChatGPT-User, PerplexityBot, Claude-User, ...) by User-Agent", "ai-assistants-challenge.yaml"},
	{"ai-training-challenge", "Challenge AI training crawlers (GPTBot, ClaudeBot, CCBot, ...) by User-Agent instead of denying outright", "ai-training-challenge.yaml"},
	{"ai-training-deny", "Deny well-known AI training crawler User-Agents (GPTBot, ClaudeBot, CCBot, Bytespider, ...) without blocking search bots", "ai-training-deny.yaml"},
	{"keep-internet-working", "Always allow robots.txt, sitemap XML files and /.well-known/ before stricter rules run", "keep-internet-working.yaml"},
	{"search-verified-allow", "Allow verified search crawlers (Googlebot, Bingbot, DuckDuckBot via range table; Baidu/Yandex via reverse DNS)", "search-verified-allow.yaml"},
	{"sensitive-files-deny", "Deny probing for dotfiles and secrets (.env, .git, .aws, .ssh, .hg, .svn) without touching /.well-known/", "sensitive-files-deny.yaml"},
}

// Names returns the sorted list of built-in fragment names.
func Names() []string {
	out := make([]string, len(catalogue))
	for i, c := range catalogue {
		out[i] = c.Name
	}
	sort.Strings(out)
	return out
}

// List returns the catalogue sorted by name.
func List() []Info {
	out := append([]Info(nil), catalogue...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Read returns the YAML bytes of a named built-in fragment. Names are looked up
// only in the fixed catalogue — never joined into a file path.
func Read(name string) ([]byte, error) {
	for _, c := range catalogue {
		if c.Name == name {
			b, err := files.ReadFile(c.Filename)
			if err != nil {
				return nil, fmt.Errorf("built-in %q is missing from binary: %w", name, err)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("unknown builtin %q; available built-ins: %s", name, strings.Join(Names(), ", "))
}
