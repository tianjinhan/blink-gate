package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxPluginWasmBytes = 16 << 20 // 16 MiB per .wasm module

var pluginNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// PluginSpec declares one WebAssembly plugin module under `plugins:` in the
// main policy file. Rule packs only reference plugins by name via rule.plugin.
type PluginSpec struct {
	Name      string `yaml:"name"`
	Wasm      string `yaml:"wasm"`
	Config    string `yaml:"config,omitempty"`
	OnError   string `yaml:"on_error,omitempty"`   // skip (default), allow, challenge, deny
	TimeoutMS int    `yaml:"timeout_ms,omitempty"` // 1..1000, default 100

	// Path and SHA256 are filled by policy.Load from the policy directory; they
	// are never read from YAML directly.
	Path   string `yaml:"-"`
	SHA256 string `yaml:"-"`
}

// PluginEvaluator runs a named plugin against a request and returns its short
// verdict token (skip, match, allow, challenge, deny). On internal failure
// (timeout, trap, bad output) it should return the plugin's fallback verdict
// together with a non-nil error describing what happened.
type PluginEvaluator interface {
	EvaluatePlugin(name string, req Request, config string) (string, error)
}

// UsePluginEvaluator attaches the WASM engine. Like UseASN and UseRDNS it must
// be called before the policy is published through store.Set.
func (p *Policy) UsePluginEvaluator(ev PluginEvaluator) { p.plugins = ev }

// PluginSpecs returns a copy of the resolved plugin declarations, in file order.
func (p *Policy) PluginSpecs() []PluginSpec { return append([]PluginSpec(nil), p.pluginSpecs...) }

// UsesPlugins reports whether any plugin is declared under plugins:.
func (p *Policy) UsesPlugins() bool { return len(p.pluginSpecs) > 0 }

// ClosePlugins closes the attached plugin engine when it implements Close.
func (p *Policy) ClosePlugins(ctx context.Context) error {
	if p == nil || p.plugins == nil {
		return nil
	}
	if c, ok := p.plugins.(interface{ Close(context.Context) error }); ok {
		return c.Close(ctx)
	}
	return nil
}

func resolvePlugins(specs []PluginSpec, rootDir string, allowLocal bool) ([]PluginSpec, []byte, error) {
	if len(specs) == 0 {
		return nil, nil, nil
	}
	if !allowLocal {
		return nil, nil, fmt.Errorf("plugins: local .wasm files are only supported when loading a policy file from disk (use policy.Load)")
	}
	out := make([]PluginSpec, 0, len(specs))
	seen := make(map[string]bool, len(specs))
	var hashPart strings.Builder
	for i, ps := range specs {
		name := strings.TrimSpace(ps.Name)
		if !pluginNameRe.MatchString(name) {
			return nil, nil, fmt.Errorf("plugins: entry %d has invalid name %q (want 1-64 chars of letters, digits, _ or -, starting with letter or digit)", i+1, ps.Name)
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("plugins: duplicate plugin name %q", name)
		}
		seen[name] = true

		onErr := strings.TrimSpace(ps.OnError)
		if onErr == "" {
			onErr = "skip"
		}
		switch onErr {
		case "skip", "allow", "challenge", "deny":
		default:
			return nil, nil, fmt.Errorf("plugin %q has invalid on_error %q (want skip/allow/challenge/deny)", name, ps.OnError)
		}
		if ps.TimeoutMS < 0 || ps.TimeoutMS > 1000 {
			return nil, nil, fmt.Errorf("plugin %q has invalid timeout_ms %d (want 0 for default 100, or 1..1000)", name, ps.TimeoutMS)
		}
		timeoutMS := ps.TimeoutMS
		if timeoutMS == 0 {
			timeoutMS = 100
		}

		rel := strings.TrimSpace(ps.Wasm)
		if strings.ContainsRune(rel, 0) {
			return nil, nil, fmt.Errorf("plugin %q wasm path contains NUL byte", name)
		}
		if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) ||
			strings.HasPrefix(rel, "~") || strings.Contains(rel[:min(3, len(rel))], ":") {
			return nil, nil, fmt.Errorf("plugin %q wasm path %q must be a relative path inside the policy directory, not an absolute path or URL", name, ps.Wasm)
		}
		if !strings.HasSuffix(strings.ToLower(rel), ".wasm") {
			return nil, nil, fmt.Errorf("plugin %q wasm path %q must end in .wasm", name, ps.Wasm)
		}
		joined := filepath.Clean(filepath.Join(rootDir, filepath.Clean(rel)))
		if rootDir == "" || !withinRoot(rootDir, joined) {
			return nil, nil, fmt.Errorf("plugin %q wasm path %q escapes the policy directory", name, ps.Wasm)
		}
		realPath, err := filepath.EvalSymlinks(joined)
		if err != nil {
			return nil, nil, fmt.Errorf("resolving plugin %q wasm file: %w", name, err)
		}
		realRoot, err := filepath.EvalSymlinks(rootDir)
		if err != nil {
			realRoot = rootDir
		}
		if !withinRoot(realRoot, realPath) {
			return nil, nil, fmt.Errorf("plugin %q wasm path %q resolves through a symlink outside the policy directory", name, ps.Wasm)
		}
		info, err := os.Stat(realPath)
		if err != nil {
			return nil, nil, fmt.Errorf("stat plugin %q wasm file: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("plugin %q wasm path %q is not a regular file", name, ps.Wasm)
		}
		if info.Size() == 0 || info.Size() > maxPluginWasmBytes {
			return nil, nil, fmt.Errorf("plugin %q wasm file must be 1 byte to 16 MiB (got %d bytes)", name, info.Size())
		}
		data, err := os.ReadFile(realPath)
		if err != nil {
			return nil, nil, fmt.Errorf("reading plugin %q wasm file: %w", name, err)
		}
		sum := sha256.Sum256(data)
		shaHex := hex.EncodeToString(sum[:])

		out = append(out, PluginSpec{
			Name: name, Wasm: rel, Config: ps.Config, OnError: onErr, TimeoutMS: timeoutMS,
			Path: realPath, SHA256: shaHex,
		})
		// Include each plugin binary's digest in the policy hash so replacing a
		// .wasm file produces a different policy fingerprint.
		fmt.Fprintf(&hashPart, "\nwasm-plugin:%s:%s", name, shaHex)
	}
	return out, []byte(hashPart.String()), nil
}
