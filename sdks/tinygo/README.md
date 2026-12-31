# TinyGo SDK (`blink`)

Go package for writing blink-gate WebAssembly plugins with [TinyGo](https://tinygo.org).

- Module path: `github.com/tianjinhan/blink-gate/sdks/tinygo` (its own `go.mod`, independent of the host Go module).
- Build target: `-target=wasip1` (exports clean symbol names and runs `main` via `_start` on every fresh instance).

## Quick start

Create a plugin module with `replace github.com/tianjinhan/blink-gate/sdks/tinygo => <path-to>/sdks/tinygo`:

```go
package main

import blink "github.com/tianjinhan/blink-gate/sdks/tinygo"

func init() {
	blink.Handle(func(r *blink.Request) string {
		if r.Header("x-deny") == "yes" {
			return blink.Deny
		}
		return blink.Skip
	})
}

func main() {}
```

Build (TinyGo 0.45+ with a Go 1.26 stdlib toolchain via `GOROOT`):

```bash
GOROOT="$(go env GOROOT)" tinygo build -target=wasip1 -gc=leaking -opt=z -no-debug -o plugin.wasm .
```

`blink.Request` fields and methods: `IP`, `Method`, `Host`, `Path`, `UA`, `Passed`, `Config`, `CSSLoad`, `Header("x-name")`, `Query("key")`, `HasPassed("challenge")`. Constants: `blink.Skip`, `blink.Match`, `blink.Allow`, `blink.Challenge`, `blink.Deny`. Full ABI: [docs/wasm-plugins.md](../../docs/wasm-plugins.md).
