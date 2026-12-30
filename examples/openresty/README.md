# OpenResty (Lua) connector

`integrations/openresty/blink_gate.lua` judges each request from inside nginx's
access phase with `ngx.location.capture` — no external Lua libraries needed.
Unlike `auth_request` (which always issues a `GET` subrequest), the Lua
connector explicitly passes `X-Original-Method` and `X-Original-URI` (including
the query string), so `match.method` and `match.query` rules see the real
request.

Run the demo:

```bash
mkdir -p secrets && openssl rand -hex 32 > secrets/challenge-key
chmod 644 secrets/challenge-key
docker compose up --build -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8081/          # 200
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  'http://127.0.0.1:8081/api/preview?preview=1' -H 'X-Preview-Key: partner-demo'  # 403
```

Options accepted by `require("blink_gate").access(opts)`:

- `location` — internal `ngx.location.capture` target that proxies to blink's `/check` (default `"/_blink_check"`). Must forward `X-Real-IP`, `X-Original-URI` (`$blink_original_uri`), `X-Original-Method` (`$blink_original_method`), `X-Original-UA`, and pass original client headers.
- `challenge_url` — where 401s redirect browsers (default `"/challenge"`), appending `?next=<escaped uri>`.
- `redirect_on_challenge` — set `false` to return plain `401` instead of a `302` redirect.
- `on_error` — `"pass"` (default, fail-open with `ngx.WARN` log) or `"deny"` (exit with `deny_status`, default 403) when blink-gate is unreachable or returns 5xx.
- `skip_uri_patterns` — Lua patterns of URIs that bypass the check (static assets).
