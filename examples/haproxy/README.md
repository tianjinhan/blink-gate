# HAProxy example (Lua subrequest to blink-gate)

HAProxy has no built-in `auth_request` directive like nginx, and blink-gate does
not speak CrowdSec's SPOE protocol. Instead, this example uses HAProxy's built-in
Lua HTTP client (`core.httpclient()`, included in HAProxy since 2.1 when compiled
with Lua support) to make an asynchronous HTTP `GET /check` subrequest on each
request — no external `luarocks` package is required.

## Files

- `blink.lua` — registers `blink_check` as an HTTP request action. Calls blink's
  `/check`, forwards client IP, User-Agent, original URI, Host, scheme and Cookie,
  and stores the returned HTTP status into `txn.blink_status`.
- `haproxy.cfg` — full HAProxy configuration mapping `403 -> 403`,
  `401 -> 302 /challenge?next=<original path>`, proxying `/challenge` itself to
  blink (so visitors can solve the PoW quiz / puzzle and get the cookie), and a
  configurable fail-open / fail-closed choice on blink timeout.

## Prerequisites

- HAProxy built with Lua support (`haproxy -vv` shows `LUA` in build options).
- blink-gate running on loopback with `-challenge` and your policy:

  ```sh
  blink serve -listen 127.0.0.1:9100 -policy policy.yaml \
    -trusted-proxies 127.0.0.0/8,::1/128 \
    -challenge -challenge-key-file /etc/blink/challenge.key
  ```

  Keep the default `-cookie-bind ip` and `-cookie-secure auto`: Lua forwards
  `X-Forwarded-Proto: https` when the client connection is TLS or already carries
  `X-Forwarded-Proto: https` (from a trusted TLS-terminating proxy in front).

## Install and test

```sh
sudo install -m 0644 blink.lua /etc/haproxy/blink.lua
sudo install -m 0644 haproxy.cfg /etc/haproxy/haproxy.cfg
sudo haproxy -c -f /etc/haproxy/haproxy.cfg     # checks config + Lua script syntax
```

Adjust `backend app_backend` (`127.0.0.1:9000` placeholder) to your application
or static web server, then reload HAProxy. Test with curl (in `mode: enforce`):

```sh
curl -i -A "GPTBot/1.2" http://127.0.0.1:8080/           # 403 Forbidden
curl -i http://127.0.0.1:8080/some/page                 # 302 to /challenge?next=...
curl -i http://127.0.0.1:8080/challenge                 # 200 challenge page HTML (not gated)
```

## Design choices and limits

- **Why HTTP subrequest via Lua instead of SPOE?** blink-gate already exposes a
  fast HTTP `/check` API and HTTP-integrated proxies use it natively. Writing an
  SPOE agent would mean re-implementing a binary framing protocol for no extra
  decision quality.
- **Why `/challenge?next=%[path,url_encode]` redirect instead of serving inline?**
  nginx's `error_page 401 = /challenge?next=$uri;` can rewrite internally because
  nginx owns the upstream connection; in HAProxy a 302 redirect to the blink
  backend is simple, stateless and works for POST requests too (clients re-GET).
- **Latency and timeouts**: `core.httpclient()` yields the Lua coroutine so HAProxy
  does not block its event loop. Timeout defaults to 300 ms response time and
  200 ms connect time (`httpclient.timeout.connect`). Every subrequest opens a
  fresh connection (no shared keep-alive pool for `core.httpclient` outbound
  connections across requests — plan capacity accordingly under high RPS).
- **Cookie binding**: blink binds pass cookies to client IP by default; because
  HAProxy forwards the true client IP via `X-Real-IP` and blink trusts `127.0.0.1`,
  verification happens against the visitor's real IP, not `127.0.0.1`.
- **Real client IP**: `txn.sf:src()` reads the TCP peer address. If HAProxy itself
  sits behind a CDN or load balancer, configure HAProxy `option forwardfor` or a
  trusted `http-request set-src` (PROXY protocol / `src_ip` header policy) so
  `src` reflects the actual client — otherwise blink checks the CDN's IP.
- **Verification status**: `blink.lua` uses documented HAProxy Lua API signatures
  verified against the HAProxy source tree, and `haproxy.cfg` syntax follows the
  HAProxy configuration manual, but neither was run on a live `haproxy` binary in
  the author's environment. Run `haproxy -c -f ...` before deploying.
