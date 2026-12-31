# WebAssembly plugins (ABI v1)

blink-gate can run custom rule logic compiled to WebAssembly from **Rust, C or TinyGo**. Plugins run in-process in a pure-Go runtime ([wazero](https://github.com/tetratelabs/wazero)), so there is no cgo, no sidecar process and no shared library. They work in the official distroless container image.

Use a plugin when regexes on UA, path, headers and ASN are not expressive enough — for example checking a request signature, scoring query structure, or enforcing a custom header protocol — while keeping the gate's `allow` / `challenge` / `deny` verdict flow, shadow mode and rate limits.

## 1. Quick start

Declare modules under top-level `plugins:` and reference them by name in `plugin:` on a rule:

```yaml
version: 1
default: allow
mode: enforce            # start with shadow to observe before blocking

plugins:
  - name: query-guard
    wasm: plugins/c_query_guard.wasm   # relative to the policy file's directory
    on_error: skip                     # fallback on timeout/trap: skip (default), allow, challenge, deny
    timeout_ms: 100                    # wall-clock budget per call (default 100, range 1..1000)
  - name: webhook-guard
    wasm: plugins/tinygo_webhook_guard.wasm
    config: my-webhook-shared-secret   # passed verbatim to the plugin as input field `config`
  - name: browser-check
    wasm: plugins/rust_browser_check.wasm
    config: strict

rules:
  # You can narrow when the plugin is called with ordinary match conditions.
  - name: webhook-guard
    plugin: webhook-guard
    match:
      path: ["^/webhook/"]
    action: challenge

  # Or omit match: to run the plugin on every request reaching this rule.
  - name: query-guard
    plugin: query-guard
    action: deny

  - name: strict-browser
    plugin: browser-check
    action: challenge
```

Load the policy in `serve` as usual:

```bash
blink serve -policy /etc/blink/policy.yaml -listen 127.0.0.1:9100
```

`blink check -policy ...` and `blink replay -policy ...` also load and run configured plugins.

> **Replay caveat:** decision logs deliberately omit raw header and query values. Plugins (and rules) that inspect `header:` or `query:` input fields see empty values during `blink replay`. `blink replay` prints a note when a policy uses plugins.

## 2. Rule evaluation semantics

A rule may combine `plugin:` with ordinary `match:` conditions. Non-plugin `match` conditions run **first**; the plugin is only called when they all pass. If both are absent the rule is rejected at load time.

Every rule still sets `action` (or `weight`) as its default verdict for `match` results. A plugin returns a short ASCII token:

| Return token | Non-`weight` rule | `weight` rule (with `thresholds`) |
|---|---|---|
| `match` | Rule matches, verdict = rule's `action` | Rule matches, adds `weight` to the score |
| `skip` | Rule does not match, continue to next rule | Not counted |
| `allow` / `challenge` / `deny` | Direct verdict, overrides the rule's `action` | Ignored (treated as not matched) |

Because direct verdicts from plugins feed into the normal policy result, `mode: shadow`, `enforce_ratio` and `limits` still apply downstream as usual. When a plugin fails at runtime (timeout, trap, out-of-bounds memory pointer, or unknown return token) the host applies its `on_error` token instead and appends a short `fallback:` reason to the decision's `note` field (truncated, never containing header or query values). `on_error: skip` makes the failing rule not match, so traffic falls through to later rules.

Structural problems are **not** deferred to `on_error`: an unreadable `.wasm` file, invalid Wasm bytecode, missing exports or wrong `blink_abi_version` abort policy loading with an explicit error. During `SIGHUP` reload the broken new policy is refused and the previous policy keeps serving.

## 3. `plugins:` fields

| Field | Required | Default | Notes |
|---|---|---|---|
| `name` | yes | — | Unique, `1–64` characters of letters, digits, `_` or `-`, starting with a letter or digit |
| `wasm` | yes | — | Relative `.wasm` path inside the policy directory. Absolute paths, `..` escapes and symlinks pointing outside the policy directory are refused. Max 16 MiB |
| `config` | no | `""` | Opaque string passed to this plugin on every call as the `config` input field. Useful to reuse one binary with different parameters |
| `on_error` | no | `skip` | `skip`, `allow`, `challenge` or `deny` — what to do on timeout, trap or invalid plugin output |
| `timeout_ms` | no | `100` | Wall-clock timeout per call, `1..1000` ms (includes module instantiation and `blink_decide`) |

Rules in `-packs-dir` fragments can use `plugin: <name>` referencing plugins declared in the main policy file. The `plugins:` block itself is only allowed in the main policy file (not in pack fragments or `import` fragments), and only in disk-loaded policies (`policy.Load`), not in-memory `Parse`.

**Policy hash:** policies that do not declare `plugins:` keep their exact previous SHA-256 hash. Policies with `plugins:` include the SHA-256 digest of each plugin binary in their hash input, so replacing a `.wasm` file changes the policy fingerprint logged with decisions.

## 4. ABI v1 specification

If you want to write a plugin without the SDKs, these are the only requirements.

### Guest exports

| Export | Signature | Requirement |
|---|---|---|
| `memory` | linear memory | Must be exported |
| `blink_abi_version` | `() -> i32` | Must return `1` |
| `blink_alloc` | `(size: i32) -> i32` | Returns byte offset in guest linear memory for `size` bytes of host input (bump allocator is fine). Out-of-bounds offsets fail the call safely |
| `blink_decide` | `(ptr: i32, len: i32) -> i64` | Reads `len` bytes at `ptr`, returns `uint64(out_ptr << 32) \| uint64(out_len)` |

- `out_len` must be between `1` and `64` bytes; `out_ptr .. out_ptr+out_len` must lie inside `memory`. Trailing NUL, space or LF bytes are trimmed before checking the verdict token.
- WASI imports from `wasi_snapshot_preview1` are supported (TinyGo `wasip1` modules import `fd_write` and `random_get`). Freestanding C and Rust modules need no imports.
- **No `blink_dealloc` is required.** Every `blink_decide` call runs on a **fresh module instance** whose memory is destroyed immediately after return. Guest bump allocators and static buffers never accumulate state across requests, and guest globals never collide between concurrent requests.

### Input encoding

Input at `[ptr, ptr+len)` is UTF-8 text made of newline-terminated `key=value` lines (`\n` separators). Every value is percent-escaped with three escapes: `%` → `%25`, LF → `%0A`, CR → `%0D`. Decoders should also accept lowercase hex digits.

Fixed keys (values unescaped after splitting at the first `=`):

| Key | Meaning |
|---|---|
| `config` | The plugin's `config:` string from `policy.yaml` (unescaped) |
| `css_load` | `1` or `0` |
| `host` | Request Host header |
| `ip` | Client IP string (`""` when unknown) |
| `method` | HTTP method |
| `passed` | Comma-separated pass signals (e.g. `challenge`) |
| `path` | Request path without query string |
| `ua` | User-Agent string |

Repeated variable keys (sorted by key name for deterministic output):

- `header:<lowercase-header-name>` — comma-joined values for that header (values merged across differently-cased input header keys).
- `query:<key>` — comma-joined values for that exact query key.

Example input:

```text
config=strict
css_load=0
host=example.com
ip=203.0.113.7
method=GET
passed=
path=/search
ua=Mozilla/5.0%0ATest
header:accept-language=zh-CN,zh;q=0.9
query:q=union select
```

Note that commas are **not** percent-escaped by the host, so a header value containing a comma looks the same as multiple values joined by commas. Split on commas if you expect multiple values, or treat the value as an opaque string.

### Output buffer

`blink_decide` returns the offset and byte length packed into one `i64`: `(int64(uint64(out_ptr)) << 32) | int64(uint64(out_len))` — in Rust `(out_ptr as u64 as i64) << 32` (with low bits zeroed) plus `len`, or simply `((out_ptr as u64) << 32 | out_len as u64) as i64`. The SDKs already do this packing for you.

## 5. SDKs and example plugins

Three small, dependency-free SDKs and one working example per language live in the repository:

| Language | SDK | Example plugin | Built size |
|---|---|---|---|
| C (clang / `zig cc`, freestanding) | `sdks/c/blink_sdk.h` | `examples/plugins/c-query-guard` (denies traversal in query, challenges SQLi/XSS markers) | ~15 KB |
| Rust (`wasm32-unknown-unknown`) | `sdks/rust` | `examples/plugins/rust-browser-check` (denies headless Chrome UAs, strict mode challenges missing `Accept-Language`) | ~26 KB |
| TinyGo (`-target=wasip1`) | `sdks/tinygo` | `examples/plugins/tinygo-webhook-guard` (allows/challenges `/webhook/*` by `X-Webhook-Token` vs `config`) | ~17 KB |

### Build all examples

From the repository root:

```bash
bash scripts/build-wasm-plugins.sh --out /tmp/wasm-out
```

Toolchains needed: a wasm32 C compiler (`zig cc` or `clang` with `wasm-ld`), Rust with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`), and TinyGo 0.45+ (TinyGo 0.45 requires a Go 1.26 toolchain for stdlib source compilation; the script exports `GOROOT` from `go env GOROOT` for you). See `examples/plugins/README.md` for one-command manual builds per language.

### Write your own in 15 lines

C:

```c
#include "blink_sdk.h"

static const char *decide(const blink_request_t *r) {
    return blink_contains(r->ua, "gptbot") ? BLINK_DENY : BLINK_SKIP;
}
BLINK_PLUGIN(decide)
```

Compile (with `zig cc`, or `clang --target=wasm32-freestanding`):

```bash
zig cc -target wasm32-freestanding -fvisibility=default -O2 -nostdlib \
  -Wl,--no-entry -Wl,--export=blink_abi_version -Wl,--export=blink_alloc -Wl,--export=blink_decide \
  -I sdks/c my_plugin.c -o my_plugin.wasm
```

Rust (`Cargo.toml` with `blink-gate-sdk = { path = "sdks/rust" }` and `[lib] crate-type = ["cdylib"]`):

```rust
use blink_gate_sdk::{blink_plugin, verdict, Request};

fn decide(req: &Request) -> &'static str {
    if req.ua.contains("gptbot") { verdict::DENY } else { verdict::SKIP }
}
blink_plugin!(decide);
```

TinyGo (`main.go` importing `github.com/tianjinhan/blink-gate/sdks/tinygo`):

```go
package main

import blink "github.com/tianjinhan/blink-gate/sdks/tinygo"

func init() {
	blink.Handle(func(r *blink.Request) string {
		if r.UA == "bad-agent" {
			return blink.Deny
		}
		return blink.Skip
	})
}

func main() {}
```

Build with `tinygo build -target=wasip1 -gc=leaking -opt=z -no-debug -o my_plugin.wasm .` (`-no-debug` drops TinyGo's DWARF sections and shrinks the binary dramatically).

## 6. Runtime cost and limits

Measured on this repo's `go test -bench` (Linux amd64, 2 vCPU) on the example plugins without race instrumentation:

- C plugin: ~0.19–0.33 ms per call (instantiation + input encode + run).
- TinyGo `wasip1` plugin: ~0.45 ms per call.

Tips for keeping it fast:

- **Narrow with `match:` first.** A rule with `match: { path: ["^/webhook/"] }` only calls WASM for matching paths, so static pages pay 0 WASM cost.
- **Budget appropriately.** `timeout_ms` is a wall-clock safety limit to stop runaway code, not an SLO target. Default `100 ms` absorbs scheduler jitter while staying well inside typical nginx `auth_request` timeouts. Lower it (e.g. `30`) for C/Rust modules on small policies if you want tighter bounds.
- **Memory ceiling.** Each instance's linear memory is capped at 256 pages (16 MiB), and Wasm bytecode must be ≤ 16 MiB.
- **Timeouts don't kill the runtime.** The engine runs wazero with `WithCloseOnContextDone(true)`: a timed-out plugin only destroys its own module instance, and subsequent requests (and other plugins) continue running on the same engine. This behavior is covered by unit tests.
- **Fresh instances mean no cross-request caching in guest globals.** Pass per-plugin settings via `config:`, not via files or guest global state. If you need cross-request state, use blink-gate's built-in `limits` or an external service called from your app layer.

## 7. Security boundary

- Plugins run inside Wasm linear memory. They cannot read blink-gate's Go memory (cookies, signing keys, in-memory range tables) and have no host filesystem or network syscalls. WASI stdio output is discarded and `random_get` is provided only because TinyGo's runtime imports it.
- `wasm` paths in `plugins:` are confined to the policy directory with both lexical and `EvalSymlinks` checks, so a policy file cannot point at arbitrary host binaries or paths outside its directory.
- Only load `.wasm` plugins you trust and build yourself. Wasm sandboxing prevents memory corruption; a buggy or malicious plugin can still return `deny` or `allow` on traffic within its reach. Use `shadow` mode and small `enforce_ratio` first, and pick `on_error` deliberately (e.g. `skip` for enrichment-style rules, `challenge` for security gates).
