# Reverse-proxy one-click mode (`-proxy-upstream`)

Run blink-gate **without nginx `auth_request`** and without writing an nginx
config. One binary (or one container) sits directly in front of your app:

- On allow: forwards the request to the fixed upstream (`Cookie`, query string,
  original `Host` and WebSocket upgrades pass through; upstream `Set-Cookie`
  comes back untouched).
- On challenge: serves the built-in challenge page inline (URL stays on the
  page the visitor wanted). Rule-level `challenge:` and `thresholds.tiers`
  difficulty/method overrides are carried by an HMAC-signed `hint` that cannot
  be lowered by editing the URL. Passing mints the normal `blink_pass` cookie.
- On deny: returns `-deny-status` (`403` by default, or `200` for scrapers that
  keep retrying 4xx). `/check` itself is never affected by `-deny-status`.

## Option 1: Docker Compose, zero build, zero nginx

```sh
mkdir -p secrets
openssl rand -hex 32 > secrets/challenge-key
chmod 644 secrets/challenge-key
docker compose up -d
```

Open <http://localhost:18080/> (published port is `18080` in the demo so it can
run side by side with the `auth_request` demo on `8080`; change `ports:` to
`"80:9100"` for production). The Compose file pulls
`ghcr.io/tianjinhan/blink-gate:v0.9.0` — override with
`BLINK_IMAGE=ghcr.io/tianjinhan/blink-gate:edge` for latest `main`, or
`BLINK_IMAGE=blink-gate:local` after `docker build -t blink-gate:local -f examples/docker/Dockerfile .`.

## Option 2: Single binary, one command

```sh
./run-local.sh http://127.0.0.1:8080 127.0.0.1:9100
# or directly:
blink serve -proxy-upstream http://127.0.0.1:8080 -listen 127.0.0.1:9100 -policy policy.yaml -log=-
```

When `-proxy-upstream` is set, `-challenge` is implied. If you do not pass a
challenge key, blink-gate generates a random in-memory key at startup (pass
cookies reset on restart; set `BLINK_CHALLENGE_KEY` or `-challenge-key-file` to
keep them across restarts).

## Optional flags

- `-deny-status 200|403` (default `403`): status code for policy `deny`
  verdicts in proxy mode. Some aggressive scrapers treat `200` as "content read"
  and stop retrying, while `401`/`403` trigger backoff loops. `/check` still
  always answers `200`/`401`/`403` so `auth_request` users are unaffected.
- `-preserve-referrer` (off by default): when a visitor arrives from an external
  `http(s)` Referer, the challenge stores `scheme://host/path` (query stripped)
  in a signed, HttpOnly cookie (`<pass-cookie>_ref`, 10 min TTL, IP-prefix bound).
  After passing, the first upstream request with no Referer gets that value and
  the cookie is deleted. Turning it on trades a tiny bit of visitor state for
  accurate search/referral analytics — leave it off if you prefer zero storage.
