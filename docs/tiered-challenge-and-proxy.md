# Tiered challenges and one-click reverse-proxy mode (v0.9.0)

Two features that pair well together:

- **Tiered challenge difficulty/method** — a rule with `action: challenge` (or a `thresholds.tiers` score band) can specify *which* challenge to run (`method`) and *how hard* it is (`bits`), without splitting your site into different ports or writing a second challenge service.
- **Built-in reverse-proxy mode (`-proxy-upstream`)** — blink-gate itself sits in front of your app, serves the challenge page on `401`, and forwards allowed requests upstream. You get the full challenge loop from **one binary or one container**, with no nginx `auth_request` config required.

Policy schema details for `challenge:` and `tiers` live in [`policy-schema.md`](policy-schema.md) (§2.4 and §3). This document covers how hints travel, why they cannot be downgraded by hand-editing a URL, and how the proxy and `-deny-status` modes behave on the wire.

## 1. How a `challenge:` spec reaches the visitor without URL tampering

```
policy.yaml                         blink-gate                         visitor / proxy
─────────────────                   ──────────                         ───────────────
rule:
  action: challenge          /check (200/401/403, unchanged)
  challenge:                 on enforced 401 + spec:
    method: pow        ───►      X-Blink-Challenge-Hint: h1....   (HMAC-signed, 60s TTL,
    bits: 22                     bound to caller's /24 or /48)
                                                                    │
                              nginx (auth_request mode):            │
                                auth_request_set $blink_hint        │
                                  $upstream_http_x_blink_challenge_hint;
                                error_page 401 =                    │
                                  /challenge?next=$uri&hint=$blink_hint;
                                                                    │
                              /challenge:                           ▼
                                verifies HMAC + expiry + IP prefix   GET /challenge?next=…&hint=h1….
                                ├─ valid   → uses hint method/bits, issues ticket with those bits
                                └─ invalid → falls back to global defaults (-challenge-bits / mobile bits
                                             and -challenge-default-method); ALSO ignores ?method=
```

In **reverse-proxy mode** (`-proxy-upstream`), no nginx `auth_request_set` is needed: blink-gate renders `/challenge` inline at the original request URL itself and puts the signed `hint` straight into the internal query and the page's `#blink-config` JSON.

Details that keep it airtight:

- **Domain-separated HMAC.** Hint tokens use `blink-hint-v1|<kid>|<exp>|<method>|<bits>|<ipPrefix>` with the same keyring as tickets (`-challenge-key-file` / `BLINK_CHALLENGE_KEY`), so key rotation (`kid` stays in the token) and SIGHUP ticket validation rules behave identically. Default hint lifetime is **60 seconds** — long enough for nginx to redirect or blink-gate to render inline, far too short to sit around replaying.
- **Tickets carry their own bits.** `?format=json` ticket refreshes also verify the `hint` and embed the hint's bit count into the signed ticket. A client cannot solve a 4-bit puzzle on a page that displayed 22 bits, and retry attempts keep the hint (`config.hint` in `refreshTicket()`).
- **Tampered hint = default difficulty, never an easier backdoor.** If `hint` is present and non-empty but its signature, expiry or bit range fails, `/challenge` falls back to global defaults **and ignores `?method=` on that request**. Appending `?method=metarefresh` to a broken hint therefore cannot steer someone off a hard PoW onto an unscheduled redirect.
- **Empty `hint=` is not an error.** nginx's `$blink_hint` expands to an empty string for ordinary challenges (rules without `challenge:` or `tiers`). `hint=` (empty value) is treated as "no hint supplied", so global defaults and existing `?method=metarefresh` links keep working exactly as before.
- **`method: quiz` renders the quiz card directly.** It shows the no-JavaScript arithmetic/word form on load (PoW box hidden, background PoW does not run unless the visitor explicitly switches back to the puzzle tab) and still posts to `/challenge/verify`. A wrong/expired quiz re-render carries the hidden `hint` field so the quiz mode survives retries. Quiz pass cookies keep their own shorter lifetime (`-challenge-quiz-ttl`, 2h by default).
- **`/check` status codes never change.** With nginx `auth_request`, `/check` still answers only `200` (allow, shadow, or `enforce_ratio` bypass), `401` (challenge) and `403` (deny). `X-Blink-Challenge-Hint` is simply a response header on enforced `401`s for rules/tiers that define a spec.

nginx wiring is already updated in [`examples/nginx-builtin-challenge.conf`](../examples/nginx-builtin-challenge.conf) and [`examples/docker/nginx.conf`](../examples/docker/nginx.conf):

```nginx
location / {
    auth_request /_blink;
    auth_request_set $blink_hint $upstream_http_x_blink_challenge_hint;
    error_page 401 = /challenge?next=$uri&hint=$blink_hint;
    # ...
}
```

## 2. One-click reverse-proxy mode (`-proxy-upstream`)

```bash
# Minimal: fixed upstream on loopback. -challenge is implied.
blink serve -proxy-upstream http://127.0.0.1:8080 -policy policy.yaml -listen 0.0.0.0:9100
```

Flow:

- **Allow (or shadow/unenforced):** blink-gate reverse-proxies the request to the fixed upstream URL (`httputil.ReverseProxy`). Original `Host` header, query string, request body, `Cookie` and upstream `Set-Cookie` all pass through. WebSocket upgrades (`Upgrade: websocket` + `Connection: Upgrade`) are tunnelled bidirectionally.
- **Challenge (`401`):** served inline at the visitor's URL (browser URL does not change to `/challenge`), with the same brand packs, themes, three-state card and retries. After passing, `window.location.replace` returns to the original path and query string.
- **Deny:** returns `-deny-status` (`403` or `200`).

### Trust and safety boundaries

- **Upstream is fixed at startup, never per-request.** The URL must be `http://` or `https://` to a bare `host[:port]` (no userinfo `user:pass@`, no path prefix other than `/`, no query, no fragment). `Host` header from visitors never selects the upstream — this is not an open proxy and cannot be used for SSRF. On `https://` upstreams, normal system CA verification applies.
- **Gateway headers cannot be spoofed by direct visitors.** Proxy mode strips `X-Original-URI`, `X-Original-Host`, `X-Original-Method`, `X-Original-UA`, `X-Forwarded-Uri` and `X-Forwarded-Method` from incoming requests before evaluating policy or forwarding upstream, and strips client-supplied `X-Real-IP` before setting its own. Forwarded headers (`X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`) are only believed from peers inside `-trusted-proxies` (default loopback).
- **`X-Forwarded-For` chains:** ReverseProxy appends the direct peer IP. Untrusted inbound `X-Forwarded-For` values are dropped before proxying so a visitor cannot seed a fake chain; trusted-proxy chains accumulate normally.
- **Reserved gate paths:** `/challenge` and `/challenge/...` (plus `/healthz`, `/metrics` and diagnostic `/check`) belong to blink-gate on the proxy listener and are never forwarded upstream. If your app relies on `/healthz` or `/metrics` externally, reach it on a different port/path on the upstream side.
- **Timeouts and WebSockets:** `ResponseHeaderTimeout` to the upstream is 30s; `http.Server` sets no global `WriteTimeout` so long-lived WebSocket connections are not cut. Upstream connection failures return plain `502 Bad Gateway` (`Cache-Control: no-store`).
- **Signing keys in proxy mode:** `-proxy-upstream` implies `-challenge`. If no key file/flag/env key is supplied, blink-gate generates a random in-memory key and logs a notice — pass cookies simply reset on process restart. For real deployments (and any multi-replica setup behind a load balancer) pass `-challenge-key-file` or `BLINK_CHALLENGE_KEY` so cookies survive restarts.

### `-deny-status` (200 or 403, default 403)

Some aggressive scrapers and retrying HTTP clients back off or escalate on `401`/`403`, while treating a `200` response as "content fetched". `-deny-status 200` returns `200 OK` with a tiny plain-text body (`Request denied by site policy.`) and `Cache-Control: no-store` for requests whose policy verdict is **`deny`** — never any protected upstream content.

- Only `200` and `403` are accepted values; other status codes are refused at startup so you cannot accidentally break clients with `0` or `301`.
- **Only proxy mode (and nothing under `auth_request`) uses `deny_status` for policy denies.** `/check` itself always returns `200`/`401`/`403` regardless of `-deny-status`. This is deliberate: nginx `auth_request` interprets `401` and `403` specifically and treats unexpected codes (including `200` on `deny`) differently — returning `200` from an `auth_request` subrequest would *let a denied visitor straight into your site*. If you use `auth_request` and want a soft block, write it in policy as a rule or nginx `error_page` mapping, never by turning `/check` `deny` into `200`.
- It also never applies to `challenge` verdicts — a `challenge` in proxy mode is always a real challenge page, never a fake "deny".

### `-preserve-referrer` (optional, off by default)

Challenge pages carry `Referrer-Policy: no-referrer` so the puzzle URL never leaks to third parties — but after passing, the browser returns to the article with no `Referer` and your analytics lose how the reader found you (e.g. Google Search or a Mastodon post).

With `-preserve-referrer` enabled (requires `-challenge`, intended for proxy mode):

1. On HTML challenge page load, an external `http(s)` Referer whose host differs from the site host is stored as `scheme://host/path` (**query string and fragment stripped**, max 256 bytes, control characters rejected) inside a signed, HttpOnly cookie named `<pass-cookie>_ref` (`blink_pass_ref` by default). The cookie is signed with the same keyring (`blink-ref-v1` domain prefix), bound to the visitor's IP prefix and lasts **10 minutes**.
2. After passing, on the **first top-level document navigation** with no incoming `Referer` (`Sec-Fetch-Dest: document`, or a non-browser GET not to `/favicon.ico`), the proxy sets that stored value as `Referer` on the upstream request and expires the cookie. Concurrent favicon/asset requests never consume or receive it.

Privacy trade-off: this deliberately stores the referring site's origin and path on the visitor's own browser for a few minutes to improve attribution. It never includes query strings and never follows third-party requests. Leave it off (the default) if you want zero extra cookie state.

### Cookie-disabled pre-check (no infinite challenge loop)

A visitor whose browser refuses cookies cannot be remembered: solving PoW and setting `Set-Cookie` would simply redirect them back into another challenge forever.

Before starting PoW, the challenge page now writes and immediately removes a tiny test cookie (`<cookie-name>_test`, e.g. `blink_pass_test`). If `document.cookie` does not read it back (including when a JS exception blocks cookie access):

- It switches the card straight to `fail`, shows the dedicated `cookieBlocked` message (customisable in brand packs via `strings.<lang>.cookie_blocked`) explaining that cookies are off, and points the "Try again" button at reloading the page (so after turning cookies on, one click retries cleanly).
- **It never runs the PoW solver and never calls `/challenge/verify`**, hiding the quiz toggle and quiz box as well because quiz pass cookies would be dropped too.

## 3. Ready-to-run examples and tests

- **Zero-build Compose demo without nginx:** [`examples/proxy/`](../examples/proxy/) — `docker compose up -d` pulls the official GHCR image and exposes the stack on port `18080`. Override `BLINK_IMAGE` to test a locally built image.
- **No-Docker local script:** `examples/proxy/run-local.sh http://127.0.0.1:8080 127.0.0.1:9100` builds or locates `blink`, writes a temp key, and starts proxy mode against your existing web server.
- **Policy and deployment tests:** `internal/policy/tiers_test.go`, `internal/challenge/hint_test.go`, `internal/server/hint_header_test.go`, `internal/proxy/proxy_test.go` and `examples/proxy_test.go` run under `go test -race ./...`.
- **Real-browser E2E:** `.github/workflows/e2e.yml` starts both Compose stacks (`auth_request` on `:8080` and reverse-proxy on `:18080`) and runs `e2e/tiered-nginx.spec.js` and `e2e/proxy-tier.spec.js` in real Chromium — covering `auth_request_set` hint forwarding, forged-hint fallback, PoW pass with original query preserved, cookies-disabled profiles with zero verify calls, no-JS quiz under `method: quiz` and `thresholds.tiers` routing.
