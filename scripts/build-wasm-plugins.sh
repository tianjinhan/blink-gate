#!/usr/bin/env bash
# Build the example WASM plugins and the host test fixtures.
#
# Usage:
#   bash scripts/build-wasm-plugins.sh [--out DIR]
#
# Options:
#   --out DIR   Output directory for the six .wasm files (default: internal/wasm/testdata).
#
# Environment overrides:
#   BLINK_WASM_CC   C compiler command for freestanding wasm32. Default: auto-detect
#                   "zig cc" or "clang". Example: BLINK_WASM_CC="zig cc"
#   CARGO           cargo binary (default: cargo)
#   TINYGO          tinygo binary (default: tinygo)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT/internal/wasm/testdata"

while [ $# -gt 0 ]; do
    case "$1" in
        --out)
            [ $# -ge 2 ] || { echo "missing value for --out" >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# TinyGo compiles Go 1.26 sources; point it at the active Go toolchain's GOROOT.
if command -v go >/dev/null 2>&1; then
    export GOROOT="${GOROOT_OVERRIDE:-$(go env GOROOT)}"
fi

# Pick a freestanding wasm32 C compiler.
detect_cc() {
    if [ -n "${BLINK_WASM_CC:-}" ]; then
        echo "$BLINK_WASM_CC"
        return 0
    fi
    if command -v zig >/dev/null 2>&1; then
        echo "zig cc"
        return 0
    fi
    if command -v python-zig >/dev/null 2>&1; then
        echo "python-zig cc"
        return 0
    fi
    if python3 -c "import ziglang" 2>/dev/null; then
        echo "python3 -m ziglang cc"
        return 0
    fi
    if command -v clang >/dev/null 2>&1; then
        echo "clang --target=wasm32"
        return 0
    fi
    echo "no wasm32 C compiler found (install zig, clang with wasm-ld, or set BLINK_WASM_CC)" >&2
    return 1
}

CC="$(detect_cc)"
C_FLAGS=(-O2 -fvisibility=default -nostdlib -fno-sanitize=undefined
         -Wl,--no-entry -Wl,--export=blink_abi_version -Wl,--export=blink_alloc -Wl,--export=blink_decide)

build_c() {
    local src="$1" out="$2"
    # shellcheck disable=SC2086
    $CC -target wasm32-freestanding "${C_FLAGS[@]}" -I "$ROOT/sdks/c" "$src" -o "$out"
}

echo "C compiler: $CC"
build_c "$ROOT/examples/plugins/c-query-guard/main.c" "$OUT_DIR/c_query_guard.wasm"
build_c "$ROOT/internal/wasm/testdata/fixture-src/loop.c" "$OUT_DIR/loop.wasm"
build_c "$ROOT/internal/wasm/testdata/fixture-src/bad_abi.c" "$OUT_DIR/bad_abi.wasm"

CARGO="${CARGO:-cargo}"
RUST_TARGET_DIR="$(mktemp -d)"
trap 'rm -rf "$RUST_TARGET_DIR"' EXIT
(cd "$ROOT/examples/plugins/rust-browser-check" && \
    "$CARGO" build --release --quiet --target wasm32-unknown-unknown --target-dir "$RUST_TARGET_DIR")
cp "$RUST_TARGET_DIR/wasm32-unknown-unknown/release/rust_browser_check.wasm" "$OUT_DIR/rust_browser_check.wasm"

TINYGO="${TINYGO:-tinygo}"
(cd "$ROOT/examples/plugins/tinygo-webhook-guard" && \
    "$TINYGO" build -target=wasip1 -gc=leaking -opt=z -no-debug -o "$OUT_DIR/tinygo_webhook_guard.wasm" .)

ls -l "$OUT_DIR"/*.wasm
