# Example matrix — pick your deployment shape

Every directory below is a runnable or ready-to-adapt configuration for a specific front-end or extension use case. Pick by **what sits in front of your app** and **how you want visitors challenged**, not by file name.

## Three fastest starts

```bash
# 1. One-command reverse proxy — NO nginx needed. Pulls the official GHCR image.
cd examples/proxy
docker compose up -d
# Open http://localhost:18080 (curl UA gets a challenge; GPTBot gets denied).
curl -i http://localhost:18080/

# 2. Classic nginx auth_request full stack (distroless image, key in Docker secret).
cd examples/docker
docker compose up --build -d
# Open http://localhost:8080 (plain curl UA is challenged on the built-in page).
curl -i http://localhost:8080/

# 3. Honeypot decoy links + local CIDR blocklist, enforced without nginx changes.
cd examples/honeypot
docker compose up -d
# Open http://127.0.0.1:18081/ — trap link lives under /trap/, robots.txt disallows it.
curl -i http://127.0.0.1:18081/trap/secret
```

Before starting any example on a machine with modified YAML, run `blink check -validate -policy <file>` (or `blink check -doctor -policy <file> ...`) to catch schema or wiring mistakes first.

## Deployment & proxy matrix

| Integration shape | Directory / config | Test port & start command | What it demonstrates | How it is tested in CI |
|---|---|---|---|---|
| One-click reverse proxy (no nginx) | [`proxy/`](proxy/) ([README](proxy/README.md)) | `http://localhost:18080` · `docker compose up -d` or `./run-local.sh` | `-proxy-upstream` proxying with cookies, WebSockets and upstream `Set-Cookie` pass-through; per-rule `challenge:` and `thresholds.tiers` | Playwright real-Chromium E2E in CI |
| nginx `auth_request` Docker stack | [`docker/`](docker/) ([README](docker/README.md)) | `http://localhost:8080` · `docker compose up --build -d` | Multi-stage distroless non-root image, pre-start `blink check -validate` gate, Docker secret key, `read_only` + `cap_drop: [ALL]`, built-in challenge | Playwright real-Chromium E2E in CI |
| Honeypot + local CIDR lists | [`honeypot/`](honeypot/) ([README](honeypot/README.md)) | `http://127.0.0.1:18081` · `docker compose up -d` | Hidden `/trap/` links injected into HTML, `robots.txt` disallow wiring, CIDR blocklist from `lists/`, pass-cookie exemption from rate limits | Playwright real-Chromium E2E + Go tests |
| Kubernetes sidecar | [`k8s/`](k8s/) ([README](k8s/README.md)) | Pod loopback `127.0.0.1:9100` · `kubectl apply -f examples/k8s/` | blink-gate sidecar next to nginx-unprivileged on loopback, ConfigMap policy, Secret key, read-only root FS, probes | Manifest compile + Go handler contract tests (no live K8s cluster in CI) |
| HAProxy Lua subrequest | [`haproxy/`](haproxy/) ([README](haproxy/README.md)) | `:8080` in README test curls | Pure `core.httpclient()` Lua (no luarocks), 403 deny + 302 challenge, `/challenge` proxied to blink, explicit fail-open/fail-closed switch | Lua/config static checks + Go handler contract tests (no HAProxy daemon in CI) |
| OpenResty (`ngx_lua`) | [`openresty/`](openresty/) ([README](openresty/README.md)) | `http://127.0.0.1:8081` · `docker compose up --build -d` | `ngx.location.capture` against internal `/check`, real `X-Original-Method` and query forwarding (so `match.method` / `match.query` work), `on_error` policy | Live OpenResty container smoke + `nginx -t` + Lua contract checks in CI |
| Forward-auth (Traefik / Caddy / Envoy) | [`forward-auth/`](forward-auth/) | Reverse proxy's own listener | `Caddyfile`, `traefik.yml`, `envoy.yaml` forward-auth wiring plus standalone `challenge.html` | Config fragments referenced by docs; covered indirectly by Go HTTP contract tests |
| Nginx snippet (hand-rolled) | [`nginx-auth-request.conf`](nginx-auth-request.conf) / [`nginx-builtin-challenge.conf`](nginx-builtin-challenge.conf) | Mount into your own nginx | Full `auth_request` + `try_files` + `real_ip` wiring notes; and external/self-hosted built-in challenge page proxying | Snippet syntax checked against documented nginx traps; handler covered by Go tests |

## Policy, pack and plugin examples

| Resource | Path | Use it when |
|---|---|---|
| Minimal starter policy | [`policy.min.yaml`](policy.min.yaml) | Starting from a small file you read line by line |
| Built-in challenge example policy | [`policy-builtin-challenge.yaml`](policy-builtin-challenge.yaml) | Wiring `action: challenge` to a `-challenge` server |
| Built-in rule packs source | [`packs/`](packs/) (`no-agents.yaml`, `no-training.yaml`, `search-only.yaml`) | Choosing one complete opinionated policy as `-policy` |
| `-packs-dir` overlay fragments | [`rule-packs/`](rule-packs/) ([README](rule-packs/README.md)) and base [`packs-base.yaml`](packs-base.yaml) | Keeping a shared base policy and overlaying versioned rule packs |
| Appearance / brand pack | [`brand/wink-sakura/`](brand/wink-sakura/) ([README](brand/wink-sakura/README.md)) | Customizing the challenge page with your own brand pack (`blink brand preview` to preview) |
| WASM plugins (Rust / C / TinyGo) | [`plugins/`](plugins/) ([README](plugins/README.md)) | Extending policy logic with WebAssembly guest modules (WASM ABI reference: [`../docs/wasm-plugins.md`](../docs/wasm-plugins.md)) |

Helm chart (not an `examples/` directory): see [`../charts/blink-gate/`](../charts/blink-gate/) for the official OCI Helm Chart (`oci://ghcr.io/tianjinhan/charts/blink-gate`).
