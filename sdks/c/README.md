# C SDK (`blink_sdk.h`)

Single header, freestanding wasm32, no libc required.

## Quick start

Compile a function `static const char *decide(const blink_request_t *req)` returning one of `BLINK_SKIP`, `BLINK_MATCH`, `BLINK_ALLOW`, `BLINK_CHALLENGE`, `BLINK_DENY`, and register it with `BLINK_PLUGIN(decide)`.

```c
#include "blink_sdk.h"

static const char *decide(const blink_request_t *req) {
    if (blink_query(req, "debug")[0] != '\0') return BLINK_CHALLENGE;
    return BLINK_SKIP;
}
BLINK_PLUGIN(decide)
```

Build with `zig cc` (or `clang` with `wasm-ld`):

```bash
zig cc -target wasm32-freestanding -fvisibility=default -O2 -nostdlib   -Wl,--no-entry -Wl,--export=blink_abi_version -Wl,--export=blink_alloc -Wl,--export=blink_decide   -I sdks/c your_plugin.c -o plugin.wasm
```

## Helpers

- `blink_header(req, "x-token")` — case-insensitive lookup by lowercase header name (returns `""` when absent).
- `blink_query(req, "key")` — exact query key lookup (returns `""` when absent).
- `req->ip`, `req->method`, `req->host`, `req->path`, `req->ua`, `req->passed`, `req->config` — decoded string fields; `req->css_load` (`int`, `0` or `1`).
- `blink_contains(haystack, needle)` / `blink_contains_any(haystack, needles, n)` — case-insensitive ASCII substring search.

A fresh instance runs per call, so the default bump arena and output buffer reset every evaluation. ABI details: [docs/wasm-plugins.md](../../docs/wasm-plugins.md).
