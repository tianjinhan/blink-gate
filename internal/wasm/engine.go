package wasm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tianjinhan/blink-gate/internal/policy"
)

const (
	defaultTimeout = 100 * time.Millisecond
	maxTimeout     = time.Second
	maxWasmBytes   = 16 << 20 // 16 MiB on disk
	// 256 pages * 64 KiB = 16 MiB linear memory ceiling per guest instance.
	memoryLimitPages = 256
	// Allow runtime to host 256 pages; initial memories are smaller.
)

// Spec configures one guest module for Engine. Specs are normally built from
// policy.Policy.PluginSpecs() after loading policy.yaml.
type Spec struct {
	Name    string
	Path    string
	OnError string        // skip (default), allow, challenge, deny
	Timeout time.Duration // default 10ms, max 1s
}

type compiledPlugin struct {
	spec Spec
	cm   wazero.CompiledModule
}

// Engine owns a wazero runtime and precompiled guest modules. Each evaluation
// instantiates a fresh anonymous module instance so guests never share mutable
// linear memory or globals across requests. Concurrent calls are safe.
type Engine struct {
	rt   wazero.Runtime
	mods map[string]*compiledPlugin

	mu     sync.RWMutex
	closed bool
}

// New compiles all modules up front and validates their ABI exports using a
// throwaway instance. A broken or wrong-ABI plugin fails policy load immediately
// instead of failing silently on traffic.
func New(ctx context.Context, specs []Spec) (*Engine, error) {
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(memoryLimitPages))
	// Provide WASI so TinyGo wasip1 binaries can run alongside freestanding C and Rust.
	if _, err := wasi_snapshot_preview1.NewBuilder(rt).Instantiate(ctx); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasm: initialize WASI: %w", err)
	}

	e := &Engine{rt: rt, mods: make(map[string]*compiledPlugin, len(specs))}
	for i, s := range specs {
		if s.Name == "" {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: spec %d has an empty name", i+1)
		}
		if _, dup := e.mods[s.Name]; dup {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: duplicate plugin name %q", s.Name)
		}
		if s.OnError == "" {
			s.OnError = VerdictSkip
		}
		switch s.OnError {
		case VerdictSkip, VerdictAllow, VerdictChallenge, VerdictDeny:
		default:
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: plugin %q invalid on_error %q", s.Name, s.OnError)
		}
		if s.Timeout == 0 {
			s.Timeout = defaultTimeout
		}
		if s.Timeout < time.Millisecond || s.Timeout > maxTimeout {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: plugin %q timeout %v out of range (1ms..1s)", s.Name, s.Timeout)
		}
		data, err := os.ReadFile(s.Path)
		if err != nil {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: reading plugin %q: %w", s.Name, err)
		}
		if len(data) == 0 || len(data) > maxWasmBytes {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: plugin %q binary size %d bytes outside 1B..16MiB", s.Name, len(data))
		}
		cm, err := rt.CompileModule(ctx, data)
		if err != nil {
			_ = rt.Close(ctx)
			return nil, fmt.Errorf("wasm: compiling plugin %q: %w", s.Name, err)
		}
		if err := checkExports(ctx, rt, cm, s.Name); err != nil {
			_ = rt.Close(ctx)
			return nil, err
		}
		e.mods[s.Name] = &compiledPlugin{spec: s, cm: cm}
	}
	return e, nil
}

func checkExports(ctx context.Context, rt wazero.Runtime, cm wazero.CompiledModule, name string) error {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	m, err := rt.InstantiateModule(pctx, cm, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return fmt.Errorf("wasm: plugin %q failed probe instantiation (ABI version %d): %w", name, ABIVersion, err)
	}
	defer m.Close(context.Background())

	if m.Memory() == nil {
		return fmt.Errorf("wasm: plugin %q does not export memory", name)
	}
	ver := m.ExportedFunction("blink_abi_version")
	alloc := m.ExportedFunction("blink_alloc")
	decide := m.ExportedFunction("blink_decide")
	if ver == nil || alloc == nil || decide == nil {
		return fmt.Errorf("wasm: plugin %q must export blink_abi_version, blink_alloc and blink_decide", name)
	}
	res, err := ver.Call(pctx)
	if err != nil || len(res) != 1 || uint32(res[0]) != ABIVersion {
		return fmt.Errorf("wasm: plugin %q blink_abi_version returned %v (err=%v), want %d", name, res, err, ABIVersion)
	}
	return nil
}

// EvaluatePlugin implements policy.PluginEvaluator. Per-evaluation work uses a
// fresh instance; on timeout, trap or invalid output it returns the plugin's
// configured on_error fallback verdict together with a non-nil error.
func (e *Engine) EvaluatePlugin(name string, req policy.Request, config string) (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return VerdictSkip, errors.New("wasm engine is closed")
	}
	p, ok := e.mods[name]
	if !ok {
		return VerdictSkip, fmt.Errorf("wasm plugin %q is not loaded", name)
	}
	fallback := p.spec.OnError

	ctx, cancel := context.WithTimeout(context.Background(), p.spec.Timeout)
	defer cancel()

	// Anonymous name ("") is critical: several concurrent instances of the same
	// guest module must not collide in wazero's module namespace.
	inst, err := e.rt.InstantiateModule(ctx, p.cm, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		if ctx.Err() != nil {
			return fallback, fmt.Errorf("plugin %s timed out after %s during init", name, p.spec.Timeout)
		}
		return fallback, fmt.Errorf("plugin %s instantiate failed: %w", name, err)
	}
	defer inst.Close(context.Background())

	if err := ctx.Err(); err != nil {
		return fallback, fmt.Errorf("plugin %s timed out after %s", name, p.spec.Timeout)
	}

	in := EncodeInput(req, config)
	mem := inst.Memory()
	allocFn := inst.ExportedFunction("blink_alloc")
	decFn := inst.ExportedFunction("blink_decide")
	if mem == nil || allocFn == nil || decFn == nil {
		return fallback, fmt.Errorf("plugin %s missing required exports", name)
	}

	ares, err := allocFn.Call(ctx, uint64(len(in)))
	if err != nil || len(ares) != 1 {
		if ctx.Err() != nil {
			return fallback, fmt.Errorf("plugin %s timed out after %s in blink_alloc", name, p.spec.Timeout)
		}
		return fallback, fmt.Errorf("plugin %s blink_alloc failed: %v", name, err)
	}
	ptr := uint32(ares[0])
	if uint64(ptr)+uint64(len(in)) > uint64(mem.Size()) {
		return fallback, fmt.Errorf("plugin %s blink_alloc returned out-of-bounds buffer (ptr=%d len=%d)", name, ptr, len(in))
	}
	if !mem.Write(ptr, in) {
		return fallback, fmt.Errorf("plugin %s failed writing input to guest memory", name)
	}

	rres, err := decFn.Call(ctx, uint64(ptr), uint64(len(in)))
	if err != nil || len(rres) != 1 {
		if ctx.Err() != nil {
			return fallback, fmt.Errorf("plugin %s timed out after %s", name, p.spec.Timeout)
		}
		return fallback, fmt.Errorf("plugin %s blink_decide trapped: %v", name, err)
	}
	packed := rres[0]
	outPtr := uint32(packed >> 32)
	outLen := uint32(packed & 0xffffffff)
	if outLen == 0 || outLen > MaxOutputLen || uint64(outPtr)+uint64(outLen) > uint64(mem.Size()) {
		return fallback, fmt.Errorf("plugin %s returned invalid output slice (ptr=%d len=%d)", name, outPtr, outLen)
	}
	buf, ok := mem.Read(outPtr, outLen)
	if !ok {
		return fallback, fmt.Errorf("plugin %s output slice not readable", name)
	}
	v := string(buf)
	for len(v) > 0 && (v[len(v)-1] == 0 || v[len(v)-1] == ' ' || v[len(v)-1] == '\n') {
		v = v[:len(v)-1]
	}
	if !validVerdict(v) {
		return fallback, fmt.Errorf("plugin %s returned unknown verdict token (len=%d)", name, len(v))
	}
	return v, nil
}

// Close shuts down the wazero runtime and all cached compiled modules. It is
// safe to call Close more than once.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	return e.rt.Close(ctx)
}
