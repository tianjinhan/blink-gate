# Rust SDK (`blink-gate-sdk`)

Crate for writing blink-gate WebAssembly plugins in Rust (`wasm32-unknown-unknown` target).

## Usage

Add the dependency in your plugin's `Cargo.toml`:

```toml
[package]
name = "my-plugin"
version = "0.1.0"
edition = "2021"

[dependencies]
blink-gate-sdk = { path = "../sdks/rust" }

[lib]
crate-type = ["cdylib"]

[profile.release]
opt-level = "z"
lto = true
strip = "symbols"
panic = "abort"
```

Write `src/lib.rs`:

```rust
use blink_gate_sdk::{blink_plugin, verdict, Request};

fn decide(req: &Request) -> &'static str {
    if req.header("x-debug").is_some() { verdict::CHALLENGE } else { verdict::SKIP }
}

blink_plugin!(decide);
```

Build:

```bash
cargo build --release --target wasm32-unknown-unknown
# module: target/wasm32-unknown-unknown/release/my_plugin.wasm
```

`Request` fields: `ip`, `method`, `host`, `path`, `ua`, `css_load` (`bool`), `passed` (`Vec<String>`), `config` (`String`), plus helpers `.header("x-name")`, `.query("key")`, `.get(key)` and `.has_passed("challenge")`. Verdict constants live in `blink_gate_sdk::verdict`. ABI details: [docs/wasm-plugins.md](../../docs/wasm-plugins.md).
