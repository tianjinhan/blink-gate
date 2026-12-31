# Changelog

Notable changes to blink-gate are recorded here. Entries follow the release tags on GitHub. Tag-triggered releases read their notes from `docs/releases/<tag>.md` when that file exists, and fall back to GitHub-generated notes otherwise.

## [0.7.0] - 2026-12-31

### Changed
- Minimum Go version to build blink-gate from source is now `go 1.25.0` (required by `wazero v1.12.0`); CI and container builds already use Go 1.26. Policies without `plugins:` are unaffected at runtime apart from binary size.

### Added
- Grafana dashboard (`integrations/grafana/blink-gate-overview.json`, `blink-gate Overview`) and Prometheus alert rules (`integrations/prometheus/blink-gate-alerts.yml`) plus `docs/observability.md` covering Prometheus scraping, Kubernetes `ServiceMonitor` setup, Grafana UI/provisioning import and alert thresholds. A test (`internal/metrics/observability_test.go`) verifies every dashboard PromQL query and alert rule against the exact metric names and labels `/metrics` renders.
- WebAssembly plugins (ABI v1): top-level `plugins:` declarations (`name`, relative `wasm` path confined to the policy directory, `config`, `on_error`, `timeout_ms`) and per-rule `plugin:` matching. Plugins run in-process via wazero (pure Go, `CGO_ENABLED=0` compatible, WASI preview1 available) on precompiled modules with a fresh instance per evaluation, a 16 MiB linear-memory cap and wall-clock timeouts that close only the offending instance. Plugin tokens: `match` (rule action / weight), `skip`, or direct `allow`/`challenge`/`deny` (non-weight rules). Invalid modules or wrong `blink_abi_version` fail load/reload cleanly; runtime errors use `on_error`. Policy hashes include plugin binary SHA-256 digests when `plugins:` is present and remain unchanged for policies without plugins. Loaded in `serve` (SIGHUP-safe with 30s old-engine grace retirement), `check` and `replay` (`replay` notes that header/query values are absent offline).
- `internal/wasm` engine and deterministic newline `key=value` input encoding (percent-escaped `%`, LF, CR), plus `sdks/c` (header-only C SDK), `sdks/rust` (`blink-gate-sdk` crate with `blink_plugin!` macro) and `sdks/tinygo` (`blink.Handle` SDK with `go.mod`). Three example plugins under `examples/plugins/` (C query guard, Rust browser header check, TinyGo webhook token guard), `scripts/build-wasm-plugins.sh`, `docs/wasm-plugins.md`, and `.github/workflows/wasm.yml` which rebuilds all plugins from source and runs the Go conformance suite against the fresh binaries.

## [0.6.0] - 2026-12-31

### Added
- Official multi-arch container images (`linux/amd64`, `linux/arm64`) on GHCR at `ghcr.io/tianjinhan/blink-gate`: `:edge` and `:sha-<short>` from `main`, and `:<tag>` / `:<version>` (plus `:latest` on non-prereleases) on release tags. Published by `.github/workflows/image.yml` with BuildKit SBOM and provenance attestations and keyless cosign signatures (verified in CI before publishing).
- Root `Dockerfile` for cross-compiled multi-arch builds (native build stage with `GOOS`/`GOARCH`, no QEMU required) and a `.dockerignore` keeping secrets and local build artifacts out of the build context.
- `darwin/arm64` prebuilt binary and per-binary SPDX JSON SBOMs (`sbom-*.spdx.json`) attached by the release workflow to release tags created after `v0.5.0`. The release workflow never commits to git.
- `match.asn` matching via MaxMind ASN `.mmdb` files (replaces the previous v0.1 placeholder where `asn` was accepted but inactive): `-geoip-asn` on `serve` (in-memory load, atomic `SIGHUP` reload, refuses a broken `.mmdb` on reload without interrupting service), `check` and `replay`, plus `blink check -asn <n>` to simulate an ASN without a file. ASN numbers are validated to `1..4294967295`; rules with `asn` conditions never match when the ASN is unknown (`0`, missing database or IP not in database), so partial tables never over-block by accident.
- `blink verifiers -update`: fetch fresh official crawler range JSON files into a new range-table document without rebuilding the binary (`-o <path>` atomic replace or `-o -` / default stdout JSON with progress on stderr; `-timeout` per request, `-allow-missing`). By default a single provider failure writes nothing, keeping an existing file untouched; output is round-trip checked with `verify.Parse` before writing. The build-time command behind `make verifiers` now shares the same fetcher implementation.
- Helm chart in `charts/blink-gate/` (`standalone` Deployment + ClusterIP Service for external nginx / Ingress `auth_request`): inline or external ConfigMap policy, `packs` fragments, challenge key via `existingSecret` or explicit key (never randomly generated per upgrade), range-table ConfigMap with `-verifiers-poll`, non-root read-only security contexts, optional `NetworkPolicy`. `.github/workflows/charts.yml` lints, runs render assertions and `kubeconform -strict` checks, and can publish the OCI chart to `oci://ghcr.io/tianjinhan/charts/blink-gate` on manual dispatch without committing to git.
- Playwright real-browser E2E suite in `e2e/` and `.github/workflows/e2e.yml` running the `examples/docker` Compose stack in GitHub Actions: normal browser 200, `GPTBot` 403, `robots.txt` reachable, PoW challenge solved in Chromium JS with cookie and reload verification, forged cookie rejected, no-JS quiz fallback, no-JS `metarefresh` dwell enforcement, CSS probe cookie separation, and `method`/`query`/`headers` rules.
- Rule matching conditions (all composable with `AND` across fields and `OR` within a field, and all failing closed when condition data is missing — e.g. an absent header never matches even `^$`):
  - `match.method` (`POST`, `PUT`, ... case-insensitive) read from `X-Original-Method`, `X-Forwarded-Method` (trusted peers only) or the incoming method. nginx examples pass `X-Original-Method` from a main-request `set $blink_method $request_method` variable.
  - `match.headers` and `match.query` regex maps (canonicalized header names; `url.ParseQuery`-decoded query values). Header values and query strings are **never** logged; `blink check` gains `-method`, `-header` and `-query` flags, and `blink replay` notes that `headers`/`query` and pre-v0.6.0 `http_method` are unavailable offline.
  - `match.css_load` (`css_load: true|false`) backed by the opt-in `-css-probe` stylesheet endpoint `/challenge/css-probe.css` and a separate, bound, HMAC-signed `blink_css` cookie that can never be used as a pass cookie (and pass cookies never satisfy it).
- `import:` rule composition: `blink builtins` lists and prints six compiled-in rule packs (`keep-internet-working`, `search-verified-allow`, `ai-training-deny`, `ai-training-challenge`, `ai-assistants-challenge`, `sensitive-files-deny` — training packs deliberately exclude `OAI-SearchBot`). `import: builtin:<name>` works in base policies, `-packs-dir` packs and memory; local relative `import:` works only in a disk-loaded base policy file, restricted to `.yaml`/`.yml` fragments with `rules:` (and optional `version`) inside the policy directory (lexical `..` checks, `filepath.EvalSymlinks` containment checks, 1 MiB file cap, depth limit 16, cycle detection, strict unknown-field rejection). Policies without `import` keep their exact raw-file SHA-256 policy hash; policies with `import` hash the expanded YAML.
- Optional score mode: top-level `thresholds: {challenge, deny}` enables `weight:` rules alongside hard `action:` rules (hard `action` rules still first-match win first; otherwise weights sum and produce `score-deny`/`score-challenge`/`score-default` rule names, `X-Blink-Score` header and `score` JSONL log field). Without `thresholds` evaluation remains the original first-match fast path.
- Bounded leaky-bucket rate limiting (`limits:`): `rate_per_min`, `burst`, `key: ip|ip_prefix` (`/24` and `/48`), `action: challenge|deny` (default `challenge`), `max_entries` (default 65536, hard-capped across 32 shards with expired and oldest-entry eviction), `ttl` (default `10m`) and `exempt_paths`. Runs after policy matching with `rate-limit` rule name, and never limits clients holding a valid pass cookie (`verified: [challenge]`) or invalid IPs, preventing challenge loops. `blink replay` simulates limiter state at each entry's `ts` via `Policy.DecideAt`.
- `metarefresh` no-JavaScript auto-redirect challenge: served at `/challenge/metarefresh`, selected by `-challenge-default-method metarefresh` or `/challenge?method=metarefresh`. Pure `<meta http-equiv="refresh">` page with no scripts and safe `next` handling; the server checks ticket issue time plus `MetaMinDwell` (`-challenge-meta-min-dwell`, default `4s`) and only then issues a pass cookie of method `metarefresh` with `-challenge-meta-ttl` (default `1h`). Premature requests re-render a fresh countdown without setting a cookie. `blink report` and metrics include `metarefresh`.
- OpenResty (ngx_lua) connector `integrations/openresty/blink_gate.lua` (using `ngx.location.capture` against an internal `/check` location, no luarocks dependencies) plus a runnable Compose example and policy in `examples/openresty/` and a live OpenResty job in `e2e.yml` (nginx `-t`, `resty` module load, method/query/header rules, built-in `import` and burst limiter checks).
- Decision log fields `http_method`, `css_load` and `score` (all `omitempty`); `blink replay` uses `http_method`, `css_load` and `metarefresh` cookie methods and replays timestamped `DecideAt`.

### Changed
- Helm chart `0.2.0` (released alongside `v0.6.0`, `appVersion: "v0.6.0"`) is published to `oci://ghcr.io/tianjinhan/charts/blink-gate`. Earlier chart `0.1.1` added an icon, keywords and Artifact Hub annotations and fixed the README install snippet to default to `appVersion` (`edge`) rather than an unpublishable tag.
- Built-in challenge `report` table and `blink_challenge_cookie_passes_total{method=...}` now include `metarefresh` alongside `pow` and `quiz`; `blink check -pass` accepts `pow|quiz|metarefresh`.
- Every workflow moved to the current GitHub Actions majors (`checkout@v7`, `setup-go@v7`, `setup-node@v7`, `upload-artifact@v7`, `setup-helm@v5`), all running on Node 24; the "Node.js 20 is deprecated" annotation no longer appears.

### Fixed
- The built-in challenge page shipped without its proof-of-work script: the `/*__BLINK_POW_JS__*/` marker was stripped by `html/template` before the post-render `strings.Replace` ran, so `window.BlinkPoW` was undefined and every JavaScript-enabled visitor stalled on "Working…" instead of solving the puzzle. The script is now inlined through the template itself (`{{.PowJS}}`), and `TestPoWEndToEndAndCookieAttributes` asserts it is present.
- The challenge mascot was encoded with URL-safe base64 (no `+` or `/`), which browsers rejected as `ERR_INVALID_URL`, so the capybara image never rendered. The data URI now uses standard base64, checked by `TestThemesAndRateLimit`.

## [0.5.0] - 2026-12-30

### Added
- Composable rule fragments via `-packs-dir` (`serve` and `check`):
  - Loads `.yaml`/`.yml` files in a directory in sorted filename order (skipping subdirectories and dotfiles) and appends their `rules` after the base `-policy` rules; base rules run first so local overrides win.
  - Only `rules` are taken from pack files: `default`, `mode` and `enforce_ratio` always come from the base policy file. `version` may be omitted on fragment files.
  - Identical duplicate rule names are deduplicated; the same name with a different definition fails to load with an error naming both files.
  - `SIGHUP` reloads the range table, base policy and packs together. Fragment examples live in `examples/rule-packs/` with `examples/packs-base.yaml` (the full standalone policies in `examples/packs/` remain separate).
- `blink replay`: offline policy replay against a JSONL decision log (or stdin with `-log -` / positional path) comparing logged verdicts with a candidate policy (`-policy`, `-packs-dir`, `-verifiers`, `-top`). Prints a verdict matrix, changed/newly-restricted/now-allowed counts and top rule transitions. Skips challenge lifecycle events (`stage`) and malformed lines; restores `verified: [challenge]` for entries logged with pass-cookie method `pow`/`quiz`; never issues DNS queries (reverse-DNS providers are treated as unverified offline).
- `blink check -validate`: compile-only policy validation (works with `-packs-dir` and `-verifiers`) with no `-ip` required and no DNS lookups, suitable for CI and container entrypoint gates.
- Deployment and composition examples in `examples/`:
  - `examples/docker/`: multi-stage Dockerfile to distroless nonroot and a Docker Compose stack (pre-start `check -validate` gate, nginx `auth_request` with built-in challenge, Docker secret key, read-only rootfs, `cap_drop: [ALL]`, pinned subnet).
  - `examples/k8s/`: sidecar manifests sharing pod loopback (`127.0.0.1:9100`) with non-root nginx, ConfigMap policy, Secret key, probes and Service.
  - `examples/haproxy/`: Lua action (`blink.lua`) using HAProxy's built-in `core.httpclient()` (no luarocks dependencies) and `haproxy.cfg` with `/challenge` pass-through, redirect on `401`, `403` deny and an explicit fail-open/fail-closed switch.
  - Go tests in `examples/examples_test.go` validate all example policies, pack merges and the HTTP contract.

### Changed
- Prometheus latency metric `blink_decision_duration_seconds` is now a `histogram` with 10 fixed cumulative buckets from `0.00001` to `0.01` seconds (plus `+Inf`) instead of a summary with quantiles, so `histogram_quantile()` works. `_count` and `_sum` series names are unchanged.


## [0.4.0] - 2026-12-30

### Added
- Range-table hot reload and freshness checks for `-verifiers`:
  - `-verifiers-poll` (default `1m`, `0` disables) polls the file for content changes and atomically swaps the table via `Policy.UseVerifiers` without recompiling or replacing the policy; `SIGHUP` reloads the range table before reloading `policy.yaml`.
  - A candidate table is refused unless it parses and still contains every range-table provider referenced by the policy's `verified` rules (reverse-DNS providers and `challenge` are exempt), so a broken table can never silently disable a rule. Identical broken or refused content is reported once instead of on every poll tick.
  - Staleness warnings at startup, after a swap and once a day when the snapshot is older than `-verifiers-max-age` (default `2160h` = 90 days, `0` disables); `blink verifiers` now prints `snapshot age`.
  - Prometheus metrics: `blink_verifiers_snapshot_timestamp_seconds`, `blink_verifiers_providers` and `blink_verifiers_reloads_total{result="ok|refused|failed"}`.
- Lint and vulnerability gates: `staticcheck` joins `make check` (now `make lint` + `go test -race`) and CI, plus a separate `govulncheck` CI job running on pushes to `main` and weekly (`make vuln` locally).
- Built-in challenge page (opt-in with `serve -challenge`), served from the same binary on `/challenge` and `/challenge/verify`:
  - Browser proof of work (`SHA-256(ticket + ":" + nonce)`) with pure-JS hashing that works on plain HTTP as well as HTTPS, chunked on `setTimeout` so the page stays responsive. Default difficulty is 19 leading zero bits, with 16 for mobile user agents (`-challenge-bits-mobile`, `0` disables the override).
  - Signed, expiring HMAC tickets (90s default) and pass cookies (`blink_pass`, 24h default) — the gate keeps no per-visitor state and scales horizontally by sharing a key file.
  - Cookie binding defaults to `ip` (`/24` for IPv4, `/48` for IPv6 so mobile prefix changes do not break a session); `-cookie-bind` also accepts `ip+ua` and `none`.
  - No-JavaScript verification that actually answers: the page also carries a server-graded question form. `<noscript>` displays it when JS is off, and a visible toggle on the page switches to it if JS is present but the script cannot finish. Quiz cookies default to 2h (`-challenge-quiz-ttl`) and answers require a minimum dwell time.
  - Two built-in themes via `-challenge-theme`: `capybara` (warm palette with the embedded capybara mark, default) and `clean`. UI text follows the visitor's `Accept-Language` (English and Simplified Chinese).
  - Per-response CSP nonces (`script-src`/`style-src` without `unsafe-inline`), `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`, `HttpOnly` + `SameSite=Lax` cookies with `Secure` on HTTPS, relative-path-only `next` validation, and per-IP token-bucket limits on ticket issue and verification.
  - Key rotation without logging everyone out: list several keys in `-challenge-key-file`; the first signs new tokens and all listed keys verify old ones.
- `verified: [challenge]` is accepted in policy rules to match visitors holding a valid pass cookie. Unlike the static-cookie nginx snippet, a visitor holding a pass cookie still walks your rule list from the top, so hard `deny` rules placed above the pass rule still win.
- `match.host` condition: regexes (case-insensitive) matched against the requested hostname, ignoring port, trailing dot and IPv6 brackets. Uses `X-Original-Host` or `Host`, and `X-Forwarded-Host` from trusted peers.
- CLI inspection helpers:
  - `blink check` gained `-host`, `-pass pow|quiz` (simulate a visitor holding a valid challenge cookie) and `-verifiers` (check against a range-table file).
  - `blink report` gained a challenge funnel (tickets issued, verified, failed and pass rates by method, plus `/check` cookie pass counts) that is kept separate from rule and verdict totals.
  - `blink report -explain <ip>` prints one address's chronological timeline of decisions and challenge stages (`-explain-limit`, default 300).
- Prometheus counters for the built-in challenge: `blink_challenge_events_total{stage="issued|verified|failed"}` and `blink_challenge_cookie_passes_total{method="pow|quiz"}`.
- Benchmarks in `internal/policy` and `internal/server` (`make bench`), plus measured memory and latency figures in the READMEs.
- Tag-triggered release workflow (`.github/workflows/release.yml`): pushing `v*.*.*` runs `make check`, builds static `linux/amd64` and `linux/arm64` binaries with the tag injected into `main.version`, writes `SHA256SUMS`, and publishes the GitHub Release using `docs/releases/<tag>.md` when present (falling back to GitHub-generated notes). The workflow never commits to git.

### Fixed
- `SIGHUP` policy reload now loads against the current verifier range table held by the policy store instead of the table captured at startup.
- Hex-encoded 64-character signing keys are decoded as hex before base64 is attempted (hex is also a subset of base64 and previously decoded into different bytes).

### Changed
- CI and release builds compile with Go `1.26` instead of the end-of-life Go `1.22` toolchain, so published binaries and `govulncheck` runs include current standard-library security fixes (`go.mod` keeps `go 1.22` as the minimum language version).

## [0.3.0] - 2026-12-30

### Added
- Forward-confirmed reverse DNS for `baiduspider` and `yandexbot`, cached with separate positive and negative TTLs so a lookup never blocks the request path.
- `-any-path` mode for proxies that append the original path to the auth URL (Envoy `ext_authz`), with `examples/forward-auth/envoy.yaml` and Traefik `forwardAuth` config.
- Reference challenge page and nginx wiring (`examples/forward-auth/challenge.html`, `examples/nginx-auth-request.conf`) closing the 401 → challenge → cookie loop.

## [0.2.0] - 2026-12-29

### Added
- `blink report` summarising a decision log: verdicts, rules, top addresses, hourly distribution and sanity checks (`robots.txt` blocked, untrusted proxy divergence, shadow-only policy).
- `enforce_ratio` for gradual rollout, pinned per address so a visitor stays inside or outside the sample.
- SIGHUP reload (`systemctl reload blink`) that keeps the previous policy when the new file fails to parse.
- Prometheus `/metrics` endpoint, policy packs in `examples/packs/`, and `verified` matching against official crawler range tables (`googlebot`, `bingbot`, `duckduckbot`, and others).

## [0.1.1] - 2026-12-29

### Changed
- Forwarded headers (`X-Real-IP`, `X-Forwarded-For`) are believed only from `-trusted-proxies`; requests from other peers are judged by their connection address.
- Decision log writes are queued asynchronously with a bounded queue and drop/write-error counters, so a slow disk cannot stall request handling.

### Added
- Policy SHA-256 hash (`X-Blink-Policy` and `policy` in the log) on every response and record.

## [0.1.0] - 2026-12-29

### Added
- YAML policy engine with `allow`/`challenge`/`deny` verdicts, ordered rules and `shadow`/`enforce` modes.
- `/check` and `/healthz` HTTP endpoints designed for nginx `auth_request`, returning `200`/`401`/`403` in enforce mode.
- JSONL decision log and single static Go binary with no runtime dependencies.

[0.7.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.7.0
[0.6.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.6.0
[0.5.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.5.0
[0.4.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.4.0
[0.3.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.3.0
[0.2.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.2.0
[0.1.1]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.1.1
[0.1.0]: https://github.com/tianjinhan/blink-gate/releases/tag/v0.1.0
