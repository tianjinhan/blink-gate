#ifndef BLINK_SDK_H
#define BLINK_SDK_H

/*
 * C SDK for blink-gate WebAssembly plugins (ABI v1, freestanding wasm32).
 * No libc is needed: compile with clang --target=wasm32 -nostdlib (or zig cc).
 */

#include <stdint.h>
#include <stddef.h>

#define BLINK_ABI_VERSION 1
#define BLINK_MAX_PAIRS 512
#define BLINK_ARENA_SIZE (256 * 1024)

#define BLINK_SKIP "skip"
#define BLINK_MATCH "match"
#define BLINK_ALLOW "allow"
#define BLINK_CHALLENGE "challenge"
#define BLINK_DENY "deny"

typedef struct {
    const char *key;
    const char *val;
} blink_pair_t;

typedef struct {
    const char *config;
    const char *ip;
    const char *method;
    const char *host;
    const char *path;
    const char *ua;
    const char *passed;
    int css_load;
    blink_pair_t pairs[BLINK_MAX_PAIRS];
    int count;
    /* Storage holds the unescaped input block; string pointers above and in
     * pairs point into this buffer, which must stay alive while reading them. */
    char storage[32768];
} blink_request_t;

static int blink__hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Unescapes %XX in place and returns the length of the resulting string. */
static int blink__unescape(char *dst, const char *src, int len) {
    int w = 0;
    for (int i = 0; i < len; i++) {
        if (src[i] == '%' && i + 2 < len) {
            int h = blink__hex(src[i + 1]);
            int l = blink__hex(src[i + 2]);
            if (h >= 0 && l >= 0) {
                dst[w++] = (char)(h * 16 + l);
                i += 2;
                continue;
            }
        }
        dst[w++] = src[i];
    }
    dst[w] = '\0';
    return w;
}

static int blink__strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static int blink__starts(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static void blink__parse(const char *src, int len, blink_request_t *out) {
    out->config = ""; out->ip = ""; out->method = ""; out->host = "";
    out->path = ""; out->ua = ""; out->passed = ""; out->css_load = 0;
    out->count = 0;

    int cap = (int)sizeof(out->storage) - 1;
    int n = len < cap ? len : cap;
    int pos = 0, start = 0;
    for (int i = 0; i <= n; i++) {
        if (i < n && src[i] != '\n') continue;
        int line_end = i;
        if (line_end > start && src[line_end - 1] == '\r') line_end--;
        int eq = start;
        while (eq < line_end && src[eq] != '=') eq++;
        if (eq < line_end && pos < (int)sizeof(out->storage) - 2) {
            int klen = eq - start;
            if (pos + klen + 2 >= (int)sizeof(out->storage)) { start = i + 1; continue; }
            char *kdst = &out->storage[pos];
            int kn = blink__unescape(kdst, src + start, klen);
            pos += kn + 1;

            int vlen = line_end - (eq + 1);
            if (pos + vlen + 2 >= (int)sizeof(out->storage)) { start = i + 1; continue; }
            char *vdst = &out->storage[pos];
            int vn = blink__unescape(vdst, src + eq + 1, vlen);
            pos += vn + 1;

            if (blink__strcmp(kdst, "config") == 0) out->config = vdst;
            else if (blink__strcmp(kdst, "ip") == 0) out->ip = vdst;
            else if (blink__strcmp(kdst, "method") == 0) out->method = vdst;
            else if (blink__strcmp(kdst, "host") == 0) out->host = vdst;
            else if (blink__strcmp(kdst, "path") == 0) out->path = vdst;
            else if (blink__strcmp(kdst, "ua") == 0) out->ua = vdst;
            else if (blink__strcmp(kdst, "passed") == 0) out->passed = vdst;
            else if (blink__strcmp(kdst, "css_load") == 0) out->css_load = (vdst[0] == '1');
            else if (out->count < BLINK_MAX_PAIRS) {
                out->pairs[out->count].key = kdst;
                out->pairs[out->count].val = vdst;
                out->count++;
            }
        }
        start = i + 1;
    }
}

/* Case-insensitive header lookup: pass lowercase name such as "x-token". */
static const char *blink_header(const blink_request_t *r, const char *lower_name) {
    for (int i = 0; i < r->count; i++) {
        const char *k = r->pairs[i].key;
        if (blink__starts(k, "header:") && blink__strcmp(k + 7, lower_name) == 0) {
            return r->pairs[i].val;
        }
    }
    return "";
}

static const char *blink_query(const blink_request_t *r, const char *key) {
    for (int i = 0; i < r->count; i++) {
        const char *k = r->pairs[i].key;
        if (blink__starts(k, "query:") && blink__strcmp(k + 6, key) == 0) {
            return r->pairs[i].val;
        }
    }
    return "";
}

/* Case-insensitive ASCII substring check (needle must not contain '%'). */
static int blink_contains(const char *haystack, const char *needle) {
    for (const char *p = haystack; *p; p++) {
        const char *a = p, *b = needle;
        while (*a && *b) {
            char ca = *a, cb = *b;
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
            if (ca != cb) break;
            a++; b++;
        }
        if (!*b) return 1;
    }
    return 0;
}

static const char *blink_contains_any(const char *haystack, const char *const *needles, int n) {
    for (int i = 0; i < n; i++) {
        if (blink_contains(haystack, needles[i])) return needles[i];
    }
    return 0;
}

/* BLINK_PLUGIN(fn): exports blink_abi_version, blink_alloc, blink_decide.
 * A fresh instance is created per evaluation, so bump pointers start at zero. */
#define BLINK_PLUGIN(fn) \
static unsigned char __blink_arena[BLINK_ARENA_SIZE]; \
static int __blink_bump = 0; \
static char __blink_out[64]; \
int blink_abi_version(void) { return BLINK_ABI_VERSION; } \
int blink_alloc(int size) { \
    if (size < 0) return -1; \
    int p = __blink_bump; \
    int aligned = (size + 7) & ~7; \
    if (p + aligned > BLINK_ARENA_SIZE) return -1; \
    __blink_bump = p + aligned; \
    return (int)(uintptr_t)__blink_arena + p; \
} \
long long blink_decide(int ptr, int len) { \
    blink_request_t req; \
    blink__parse((const char *)(uintptr_t)ptr, len, &req); \
    const char *res = fn(&req); \
    int n = 0; \
    while (res[n] && n < 60) { __blink_out[n] = res[n]; n++; } \
    return ((long long)(uintptr_t)__blink_out << 32) | (long long)n; \
}

#endif /* BLINK_SDK_H */
