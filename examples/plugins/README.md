# WebAssembly plugin examples

Three self-contained plugins, one per language, using the matching blink-gate SDK.

| Plugin | Language | Source | Behavior |
|---|---|---|---|
| `c-query-guard` | C | `c-query-guard/main.c` + `sdks/c/blink_sdk.h` | Denies `../` / `/etc/passwd` in query values; challenges `union select` / `<script` markers; if `config` is non-empty, challenges requests whose UA contains that substring |
| `rust-browser-check` | Rust | `rust-browser-check/src/lib.rs` + `sdks/rust` | Denies headless Chrome/PhantomJS UAs; with `config: strict` challenges browser UAs missing `Accept-Language` |
| `tinygo-webhook-guard` | TinyGo | `tinygo-webhook-guard/main.go` + `sdks/tinygo` | On `/webhook/` paths: returns `allow` when `X-Webhook-Token` equals `config`, otherwise `challenge`; skips other paths |

## Build all at once

```bash
bash scripts/build-wasm-plugins.sh --out ./build-wasm
```

## Or build one at a time

C:

```bash
zig cc -target wasm32-freestanding -fvisibility=default -O2 -nostdlib   -Wl,--no-entry -Wl,--export=blink_abi_version -Wl,--export=blink_alloc -Wl,--export=blink_decide   -I sdks/c examples/plugins/c-query-guard/main.c -o c_query_guard.wasm
```

Rust:

```bash
(cd examples/plugins/rust-browser-check && cargo build --release --target wasm32-unknown-unknown)
cp examples/plugins/rust-browser-check/target/wasm32-unknown-unknown/release/rust_browser_check.wasm .
```

TinyGo (TinyGo 0.45+ and Go 1.26):

```bash
(cd examples/plugins/tinygo-webhook-guard &&   GOROOT="$(go env GOROOT)" tinygo build -target=wasip1 -gc=leaking -opt=z -no-debug -o ../tinygo_webhook_guard.wasm .)
```

## Try it

See `policy-wasm-plugins.yaml` in this directory. Place your compiled `.wasm` files next to a copy of that policy file and run:

```bash
blink serve -policy policy-wasm-plugins.yaml -listen 127.0.0.1:9100 -log -
# Or test one request:
blink check -policy policy-wasm-plugins.yaml -path /webhook/test -header 'X-Webhook-Token: demo-secret'
```
