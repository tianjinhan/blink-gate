# WebAssembly test fixtures

These prebuilt `.wasm` files let `go test ./...` exercise the real cross-language host engine without requiring Rust, TinyGo or a wasm32 C compiler on the Go test runner.

Provenance:

| File | Source | Language | Size (bytes) | SHA-256 |
|---|---|---|---|---|
| `c_query_guard.wasm` | `examples/plugins/c-query-guard/main.c` | C (`zig cc` / clang freestanding) | 15635 | `d500fdbe45874e750c3f879fa0dcec8124404a24d970133fe2c2e7c021490488` |
| `rust_browser_check.wasm` | `examples/plugins/rust-browser-check/src/lib.rs` (`blink-gate-sdk` crate) | Rust (`wasm32-unknown-unknown`, release `opt-level=z`) | 26281 | `f240ec86e60a4a32cf9103ad9a87ba768f40339a8bfa2b2c3d55c4010cdd2e0c` |
| `tinygo_webhook_guard.wasm` | `examples/plugins/tinygo-webhook-guard/main.go` (`sdks/tinygo` package) | TinyGo 0.45.0 (`-target=wasip1 -gc=leaking -opt=z -no-debug`) | 17151 | `7420b2bf051420ab06c5e4c5069d7a0eb25ac4b06831f7f75087de417fda7add` |
| `loop.wasm` | `fixture-src/loop.c` (infinite loop in `blink_decide` for timeout tests) | C | 1357 | `d5b1151242da02b4db1db76ac4d97fa8453781730c7bc5e6b56420b6e116104f` |
| `bad_abi.wasm` | `fixture-src/bad_abi.c` (`blink_abi_version` returns 99) | C | 1283 | `832c0a05a506e11ee70400ad13798a072c44d1c244be4e8bcd15c4cca7133411` |

Regenerate all five in place from source (requires C wasm compiler + cargo + TinyGo 0.45+):

```bash
bash scripts/build-wasm-plugins.sh
```

CI (`.github/workflows/wasm.yml`) builds these into a temporary directory and re-runs the conformance suite against the freshly compiled binaries via `BLINK_WASM_FIXTURE_DIR`.
