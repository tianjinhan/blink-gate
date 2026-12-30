# Docker Compose demo (nginx + blink-gate + built-in challenge)

A self-contained local stack: nginx checks every request with blink-gate over
`auth_request`, serves static pages from `html/` when allowed, challenges
scripted User-Agents with the built-in proof-of-work page, and denies listed AI
training crawlers.

Official multi-arch images (`ghcr.io/tianjinhan/blink-gate:edge` for `main`, or
release tags `vX.Y.Z` once published with the image workflow) are also available
so you can run without building locally; this Compose file builds locally by
default so it tests the checkout you are looking at.

## Run it

Prerequisites: Docker with Compose v2, `openssl` (or any 32-byte hex generator).

```sh
cd examples/docker
mkdir -p secrets
openssl rand -hex 32 > secrets/challenge-key
chmod 644 secrets/challenge-key  # container runs nonroot (uid 65532) and bind mount keeps host permissions

docker compose up --build -d
```

Then open <http://localhost:8080/> in a browser, or test from a terminal:

```sh
# 200: normal browser User-Agent passes
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" http://localhost:8080/

# 200 challenge HTML page (or 401 subrequest rendered as challenge page):
# plain curl UA matches the `challenge` rule, and the built-in page returns 200.
curl -i http://localhost:8080/

# 403: AI training crawler UA
curl -i -A "GPTBot/1.2" http://localhost:8080/

# Allowed without challenge: robots.txt
curl -i http://localhost:8080/robots.txt
```

Decision logs are JSONL on the `blink` service's stdout:

```sh
docker compose logs -f blink
```

## How it fits together

- `policy-check` runs `blink check -validate` before `blink` starts, so a broken
  policy stops the stack instead of silently running a half-configured gate.
- `blink` runs distroless non-root with a read-only root filesystem, all Linux
  capabilities dropped, and the signing key mounted from Docker `secrets`
  (never baked into an image layer or passed on the command line).
- nginx pins `blink` on `172.30.88.10` and passes `-trusted-proxies 172.30.88.0/24`
  to blink so `X-Real-IP` from this network is trusted. Adjust the subnet if you
  change Compose network settings.
- `location /challenge` has `auth_request off;` so visitors can actually load
  and verify challenges. `error_page 401 = /challenge?next=$uri;` renders the
  challenge inline and returns visitors to their original path afterwards.

## Notes and limits

- This demo policy uses `mode: enforce` for immediate feedback on localhost.
  For real sites start with `mode: shadow`, inspect `blink report`, then switch.
- Spoofing a search-bot UA (for example `curl -A "Googlebot..."`) does not get
  `verified: [googlebot]` — blink-gate checks reverse+forward DNS, and the demo
  policy's default is `allow`. Tighten `default: challenge` or `deny` for your
  own threat model.
- These files are validated by repository tests (YAML syntax, policy compilation,
  Dockerfile build command cross-compile, and HTTP contract against the Go
  handler), but were not run through a live Docker daemon in the author's
  environment. Report any rough edges.
