<img src="assets/brand/readme-header.png?v=2" alt="blink-gate — allow · challenge · refuse, once per request">

Reads a policy, and for every request decides one of three things before the request reaches your site: let it in, send it to a challenge, or turn it away.

[![CI](https://github.com/tianjinhan/blink-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/tianjinhan/blink-gate/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.22-00ADD8?logo=go)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

English | [中文](README.zh-CN.md)

## Why this exists

A personal site with long-form work on it attracts two kinds of machine traffic: search engines that bring readers, and training-crawler fleets that read everything and send nobody. A wall in front of the whole site stops both. This tool exists so the first group keeps getting in and the second group does not.

It started as the gate in front of my own site, where it has been running in `shadow` mode since 2026-12-29. That deployment is not part of this repository; everything here is generic.

## How a request is judged

nginx sends each page request to `GET /check` through `auth_request`, with the visitor's address, User-Agent and path. blink-gate walks the policy top-down and returns the first rule that matches.

```
visitor → nginx → /check → 200 allow | 401 challenge | 403 deny
                       ↓
           200: proxy to the site
           401: hand over to your challenge endpoint
           403: refused here, the page is never read
```

The service is a single static binary (about 13 MB stripped) with no runtime dependency and no database. Measured on an Apple Silicon MacBook Air (darwin/arm64, Go 1.22.12) against an 8-rule policy that mixes verified crawlers, AI-bot rules, host rules and a challenge default: `Policy.Decide` takes about 2.7 µs per call on one goroutine (~0.51 µs amortized per call across parallel goroutines, 0 allocs/op), and the `/check` HTTP handler takes about 1.5 µs per request in-process. Idle RSS measured about 10 MB. Run `make bench` to reproduce the numbers on your own hardware; nginx's loopback round trip adds to the figures above.

In `shadow` mode all three verdicts are returned as `200`, so nothing is blocked; the real decision is carried in the response headers and the log. That is the mode to start in.

## Install

Prebuilt static binaries for Linux (`amd64`, `arm64`) are attached to each [GitHub Release](https://github.com/tianjinhan/blink-gate/releases) with `SHA256SUMS` (`v0.6.0` and later also ship `darwin/arm64` binaries and per-binary SPDX SBOMs):

```bash
TAG=v0.7.0
ARCH=amd64   # or arm64
curl -LO "https://github.com/tianjinhan/blink-gate/releases/download/${TAG}/blink-gate-${TAG}-linux-${ARCH}"
curl -LO "https://github.com/tianjinhan/blink-gate/releases/download/${TAG}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 "blink-gate-${TAG}-linux-${ARCH}" /usr/local/bin/blink
```

Releases after v0.3.0 are built automatically when a `v*.*.*` tag is pushed; see [`CHANGELOG.md`](CHANGELOG.md) for what changed. Release workflows never commit to git.

Official multi-arch container images (`linux/amd64` and `linux/arm64`) are published to `ghcr.io/tianjinhan/blink-gate`: `:edge` tracks `main`, and release tags also get `:<tag>` (for example `:v0.7.0`), `:<version-without-v>` and `:latest` on non-prereleases:

```bash
docker run --rm ghcr.io/tianjinhan/blink-gate:edge version
```

Images carry SLSA provenance and SBOM attestations and a keyless cosign signature. To verify one locally (cosign v3):

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/tianjinhan/blink-gate/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/tianjinhan/blink-gate:edge
```

From source, with Go 1.22 or newer:

```bash
git clone https://github.com/tianjinhan/blink-gate
cd blink-gate
make build            # produces ./blink
sudo install -m 0755 blink /usr/local/bin/blink
```

A hardened systemd unit and a logrotate rule are in [`deploy/`](deploy/). The unit runs as a dedicated `blink` user with `ProtectSystem=strict`, an empty capability set and a 96 MB memory ceiling:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin blink
sudo install -d -m 0750 -o root -g blink /etc/blink
sudo install -d -m 0750 -o blink -g blink /var/log/blink
```

`blink serve` takes four flags worth knowing: `-policy`, `-listen` (loopback by default), `-log`, and `-trusted-proxies` (defaults to loopback; `none` believes no forwarding header at all). A fifth, `-any-path`, is only for proxies that append the original path to the auth address — Envoy, and anything else that cannot be told to call `/check` — and is covered under [wire it into nginx](#wire-it-into-nginx).

The policy file is read once at startup and again on `SIGHUP` (`systemctl reload blink`). A reload that fails to parse is refused and the policy in force stays in place, so a bad edit cannot take the gate down.

## Write a policy

```yaml
version: 1
default: allow          # pages nobody wrote a rule for just load
mode: shadow            # decide and log, block nothing

rules:
  - name: owner         # keep this first: rules below it cannot reach you
    match: { ip: ["203.0.113.10"] }
    action: allow

  - name: infrastructure    # robots.txt must stay readable, or search engines lose the rules
    match: { path: ["^/robots\\.txt$", "^/sitemap", "^/.well-known/", "^/(feed|rss|atom)"] }
    action: allow

  - name: ai-training-crawlers
    match: { ua: ["GPTBot", "CCBot", "ClaudeBot", "Bytespider"] }
    action: deny
    note: training crawlers

  - name: heavy-content
    match: { path: ["^/novel/", "^/essays/"] }
    action: challenge
```

Three complete policies are in [`examples/packs/`](examples/packs/), each one a file to copy rather than a snippet to merge:

- `no-training.yaml` — readers and search engines keep getting pages; the crawlers that feed training corpora get a 403. Nothing else changes.
- `search-only.yaml` — search engines in, training crawlers out, and anyone else has to solve the challenge first. Assistant fetchers are allowed only on the handful of pages that answer "what does this site say", so a citation still works without handing over the archive.
- `no-agents.yaml` — same as above, plus the assistant-side fetchers refused. A choice about attribution: a page that cannot be fetched cannot be quoted.

Every pack ships in `shadow` and every pack keeps `robots.txt`, sitemaps and feeds readable for the crawlers it refuses elsewhere — a test enforces both.

Those three files are complete alternatives: pass one at a time with `-policy`, not together. When you want to keep a shared base policy and layer extra rules on top, put small `rules:` fragments in a directory and pass `-packs-dir`:

```bash
blink serve -policy /etc/blink/policy.yaml -packs-dir /etc/blink/packs \
  -listen 127.0.0.1:9100 -log /var/log/blink/decisions.jsonl

# Validate the merged result without starting the server or doing DNS lookups:
blink check -validate -policy policy.yaml -packs-dir examples/rule-packs

# Offline deployment & policy audit (pass-cookie loop traps, key permissions,
# trusted-proxies, GeoIP/CIDR/plugin wiring); add -doctor-json for CI gates:
blink check -doctor -policy policy.yaml

# Draft 2020-12 JSON Schema for editor/CI validation (or write to schema/policy-v1.schema.json):
blink schema -out schema/policy-v1.schema.json
```

Test policies offline with declarative YAML suites — each case asserts an action (and optionally the exact rule name), and the runner prints per-policy rule coverage (`--fail-on-uncovered` or `-fail-on-uncovered` makes uncovered rules fail CI):

```bash
# Run every *.test.yaml under tests/ (file paths or directories also accepted):
blink test tests/

# Machine-readable JSON summary for CI:
blink test -json -fail-on-uncovered tests/
```

Test files set `policy:` (resolved relative to the test file), optional `packs_dir:`/`verifiers:`/`geoip_asn:`/`geoip_country:`, and `cases:` with `request:` (`ip`, `ua`, `path` with optional `?query`, `method`, `host`, `headers`, `query`, `pass: pow|quiz|metarefresh`, `country`, `asn`, `honeypot`, `css_load`) and `expect: { action: allow|challenge|deny, rule: optional-rule-name }`. `blink test` never queries DNS; WASM plugins are not executed. All 6 `builtins` packs and `examples/policy.min.yaml` ship tested suites under `tests/`, enforced by `go test ./...` on every commit.

Policy schema v1 and its golden-hash compatibility contract are documented in [`docs/v1-compatibility.md`](docs/v1-compatibility.md); see [`docs/migration-to-v1.md`](docs/migration-to-v1.md) for upgrading to v0.10.0 and preparing for v1.0.0.

How `-packs-dir` merges ([`examples/rule-packs/`](examples/rule-packs/) has ready-to-use fragments and a base policy in [`examples/packs-base.yaml`](examples/packs-base.yaml)):

- Base rules run **first**, then pack files in sorted filename order (`10-...` before `20-...`), so local exceptions in the base policy always win over a later pack.
- Only `rules:` is taken from pack files. `default`, `mode` and `enforce_ratio` always come from the base policy file.
- A rule `name` repeated with an identical definition is deduplicated; the same `name` with a different definition fails to load and names both source files, rather than silently picking one.
- `SIGHUP` reloads the base file, the pack directory and the `-verifiers` range table together, in that order (`default`/`mode` in packs never flip a live process out of `shadow` by accident).

Rules are matched top-down and the first match wins (unless `thresholds:` scoring is configured — see below), so the order is the priority. Inside one rule, several fields all have to match; inside one field, any value is enough. Alongside `ua`, `ip`, `path`, `host` and `verified`, `match` also supports:

- `match.method`: HTTP methods such as `["POST", "PUT"]` (case-insensitive). Make sure your proxy passes the real method — nginx `auth_request` subrequests are `GET`s, so the nginx examples set `X-Original-Method` from `$blink_method` captured in `location /`. The OpenResty connector passes it natively.
- `match.headers` and `match.query`: regexes on request header values and URL query parameters (`headers: { X-Client: ["^partner$"] }`, `query: { preview: ["^1$"] }`). Header values and query strings are **never** written to the decision log. If a header or query key is missing from the request, the condition never matches — not even for `^$`.
- `match.css_load`: `true`/`false` on whether the visitor holds a valid CSS-probe cookie (requires `-css-probe`; a separate signal from pass cookies, never sufficient by itself to pass a challenge).

Missing condition data never matches a rule (`asn` without a known ASN, `method` with empty method, absent header or query key). Field-by-field details are in [`docs/policy-schema.md`](docs/policy-schema.md).

**Built-in rule packs (`import:`) and local fragments.** Instead of pasting shared rules into every policy, import them in place with `blink builtins` to inspect what ships in the binary:

```bash
blink builtins                         # list built-in pack names and summaries
blink builtins ai-training-deny        # print the exact YAML fragment
```

```yaml
rules:
  - import: builtin:keep-internet-working
  - import: builtin:sensitive-files-deny
  - import: rules/my-local-overrides.yaml   # relative to the base policy file's directory
```

Built-ins also work inside `-packs-dir` fragments and in-memory strings. Local relative imports are allowed **only in the base policy file on disk**: absolute paths, `..` escaping the policy directory, symlinks pointing outside it, non-`.yaml`/`.yml` files, non-fragment keys (`mode`, `default`, etc.) and cycles are all rejected. Policies using `import:` are hashed over their fully expanded YAML, so editing an imported file changes the reported policy hash.

**Score mode (`thresholds` + `weight`) and rate limits (`limits`).** Set `thresholds:` to combine weak signals into a score while keeping explicit `action:` rules as hard, first-match verdicts:

```yaml
thresholds: { challenge: 20, deny: 50 }
rules:
  - { name: owner, match: { ip: ["203.0.113.10"] }, action: allow }  # hard allow still wins
  - { name: cloud-asn, match: { asn: [16509] }, weight: 25 }
  - { name: script-ua, match: { ua: ["curl", "python"] }, weight: 15 }

limits:                              # bounded leaky bucket per client key
  rate_per_min: 60
  burst: 20
  action: challenge                  # or deny; rule name reported as "rate-limit"
```

When no hard `action` rule matches, weights add up and produce `score-deny` / `score-challenge` / `score-default` (exposed in `X-Blink-Score` and the `score` log field). `limits` uses a fixed-shard, entry-capped leaky bucket (`max_entries` default 65536, `key: ip` or `ip_prefix`), skips paths in `exempt_paths` and **never rate-limits visitors who already hold a valid pass cookie**, so rate limiting cannot cause a challenge loop.

Unknown fields are a startup error, not a warning: a typo like `defualt` stops the service instead of quietly disabling a rule.

## Verify the claim

A User-Agent is a claim, and any client can type any claim. `verified` checks it against what the provider publishes about itself — official IP range files where they exist, forward-confirmed reverse DNS where they do not — so the allow-list stops being a suggestion:

```yaml
  - name: googlebot-real
    match: { ua: ["Googlebot"], verified: ["googlebot"] }
    action: allow

  - name: googlebot-fake        # same claim, no network to back it
    match: { ua: ["Googlebot"] }
    action: deny
```

The first rule wins, so the verified allow sits above the catch-all: a real Googlebot keeps its pages, a scraper wearing the name gets a 403, and a browser is untouched by either rule.

```
$ blink verifiers
snapshot      2026-12-29
snapshot age  1 day
providers     9

provider        ranges
applebot        24
bingbot         29
chatgpt-user    364
duckduckbot     486
google-special  272
google-user     1096
googlebot       317
gptbot          18
oai-searchbot   39

Reverse DNS (forward-confirmed, cached with a TTL in serve):
provider     suffixes                              source
baiduspider  .baidu.com, .baidu.jp                 https://ziyuan.baidu.com/college/articleinfo?id=1002
yandexbot    .yandex.ru, .yandex.net, .yandex.com  https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots

Use these names in a rule: match: { verified: ["googlebot"] } or verified: ["baiduspider"].
Refresh a range table file with `blink verifiers -update -o verifiers.json`, or rebuild the bundled snapshot with `make verifiers`.
```

The table is a snapshot compiled into the binary — a decision never waits on a DNS or HTTP call, and the binary still runs on a machine with no outbound network. `make verifiers` rebuilds it from the providers' own URLs, and a weekly workflow runs the same fetch and reports whether anything moved — it does not commit, because a snapshot only ships inside a release and a bot pushing it would leave a bot in the repository's contributor list. A provider that stops answering fails that run rather than quietly dropping out of the table. `-verifiers <file>` swaps in a table you maintain yourself.

#### Matching ASNs with `match.asn`

Rules can match the client's autonomous system number (`match: { asn: [16509] }`, or together with `ua`, `path`, `host` or `ip` — all fields in one rule must match) using a MaxMind ASN database in `.mmdb` format such as `GeoLite2-ASN.mmdb`. blink-gate does not bundle or download an ASN database; pass your own file with `-geoip-asn`:

```bash
blink serve -policy policy.yaml -geoip-asn /usr/share/GeoIP/GeoLite2-ASN.mmdb
# Try a rule without an .mmdb file (simulates a client from ASN 16509):
blink check -policy policy.yaml -asn 16509 -ip 203.0.113.1
```

An `asn` condition **never silently drops out**. If no database is attached, the client address is unknown, or the database has no ASN entry for it (lookup returns `0`), rules with `asn` conditions do not match and traffic falls through to later rules and `default` — pair with `default: allow` or `challenge` when rolling out, not blind `deny` on partial data. Valid ASNs are `1..4294967295`; `0` or out-of-range numbers fail policy validation. `serve` reads the `.mmdb` into memory (not mmap) and reloads it on `SIGHUP` along with the policy; a missing or corrupt `.mmdb` on reload keeps the previous policy and database serving. Full rules and offline replay notes are in [`docs/policy-schema.md`](docs/policy-schema.md).

#### Country matching, local CIDR lists and the honeypot (v0.10.0)

- **Country matching:** with `-geoip-country /path/GeoLite2-Country.mmdb`, rules can match `match: { country: [CN, US] }` (`country.iso_code`); missing database or unknown addresses never match. `blink check -country CN` simulates a country without a file.
- **Local CIDR lists:** declare top-level `lists:` (`file:` relative to the policy directory, ≤ 4 MiB, symlinks and `..` escapes refused) and match with `match: { ip_list: [name] }` via binary search. `SIGHUP` reloads them atomically — a bad list file refuses the reload and keeps the old policy and old lists serving.
- **Opt-in honeypot:** `-honeypot` puts a CSS-hidden decoy link **only on blink's challenge page** (never on upstream `200` pages) and serves a fixed, link-free ~195-byte static decoy page at `/trap/...` without touching your upstream. Visits flag the client IPv4 `/24` or IPv6 `/64` for `-honeypot-ttl` (default 30m) in a bounded table; feed `match.honeypot` into `thresholds` weights or rules. Pass-cookie holders are always exempt, and no recursive link/text farms are generated.
- **`blink robots2policy`:** converts a `robots.txt` user-agent group into a policy (`-out`) or `-fragment` for `import:`, with exact `*`/`$` translation and `Allow`-before-`Disallow` ordering.

Full flags, security boundaries and examples: [`docs/honeypot-and-lists.md`](docs/honeypot-and-lists.md) and [`examples/honeypot/`](examples/honeypot/). Also reloaded on `SIGHUP` now: the `-geoip-country` database and all CIDR `lists:` files.

#### Range table refresh

Point `-verifiers` at a JSON range-table file to replace the compiled-in snapshot, and update that file on your own schedule (cron, config management, or an init container). `blink` keeps a policy's `verified` rules working without a restart.

Build and refresh that file with `blink verifiers -update` — no binary rebuild or recompile needed:

```bash
blink verifiers -update -o /etc/blink/verifiers.json          # atomic file replace (temp file + rename)
blink verifiers -update -o - > verifiers.json                 # JSON to stdout; progress lines go to stderr
```

By default **all** providers must answer; if even one fails after retries, nothing is written and your existing file is left byte-for-byte intact. `-allow-missing` writes the providers that answered, and `serve` still refuses to swap in a table missing a provider referenced by a policy `verified` rule. Output is validated by `verify.Parse` before being written.

Example `/etc/cron.d/blink-verifiers` entry refreshing hourly, picked up by `serve -verifiers ... -verifiers-poll 5m` on its next poll:

```cron
17 * * * * root /usr/local/bin/blink verifiers -update -o /etc/blink/verifiers.json >/dev/null 2>&1
```

- **Hot reload.** `-verifiers-poll` (default `1m`, `0` disables polling) checks the file for content changes and swaps the table with one atomic pointer store. Requests already in flight finish on the table they started with; the policy itself is not recompiled, and no network call happens on the request path. `SIGHUP` (`systemctl reload blink`) also reloads the range table first and then `policy.yaml`.
- **Safe swaps only.** A candidate table replaces the live one only when it parses and still contains every range-table provider referenced by a policy `verified` rule. If a rule needs `gptbot` and the new file drops `gptbot`, the swap is **refused** and the old table stays in force — otherwise the rule would keep compiling in memory yet silently stop matching. Reverse-DNS providers and `challenge` are not range-table entries and never trigger a refusal. Unreadable or malformed JSON files are recorded as `failed` once per distinct content and keep the old table in force; fix the file to trigger a new attempt, or run `systemctl reload blink` to force a re-check.
- **Staleness warnings.** At startup, after a successful swap, and once a day after that, `blink` warns in the log when the snapshot's `generated` date is older than `-verifiers-max-age` (default `2160h`, 90 days; `0` disables). `blink verifiers` also prints the snapshot age and appends the same warning past 90 days.
- **Metrics.** `/metrics` exposes `blink_verifiers_snapshot_timestamp_seconds` (alert with `time() - blink_verifiers_snapshot_timestamp_seconds > 90 * 86400`), `blink_verifiers_providers`, and `blink_verifiers_reloads_total{result="ok|refused|failed"}`.

Example systemd override for a self-maintained table, kept under `/etc` so the unit's `ProtectSystem=strict` and `ProtectHome=yes` do not block reads:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/blink serve -policy /etc/blink/policy.yaml -listen 127.0.0.1:9100 -log /var/log/blink/decisions.jsonl -verifiers /etc/blink/verifiers.json -verifiers-poll 1m


What it proves is narrow, and worth stating plainly: the connection came from an address the provider says is theirs. It does not prove intent.

### Providers without a range file: reverse DNS

Baidu and Yandex publish no range JSON — Yandex states outright that its address list changes often. Both document the same two-step check instead, and `verified` uses it for `baiduspider` and `yandexbot`:

- `baiduspider`: the PTR name must end in `.baidu.com` or `.baidu.jp` ([Baidu's instructions](https://ziyuan.baidu.com/college/articleinfo?id=1002));
- `yandexbot`: it must end in `.yandex.ru`, `.yandex.net` or `.yandex.com` ([Yandex's instructions](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots));
- the hostname must then resolve forward back to the connecting address. The leading dot in each suffix is deliberate: `notbaidu.com` does not end in `.baidu.com`.

**A decision never waits on DNS.** `verified` only reads an in-memory cache, so a request that checks the range table still takes microseconds and an rDNS rule adds one cache read on top. When an address is not in the cache yet:

1. that one request is answered as *not yet verified* (so it falls through to your next rule, e.g. the `search-engine-fakers` rule in the packs);
2. one background lookup is queued for that address — concurrent requests from the same new address share a single lookup, and both queue size and worker count are bounded.

Once the lookup finishes, subsequent requests hit the cache. In shadow mode you will see the first request of a new crawler address marked with the fallback rule and later ones marked with the verified rule; that is the cache warming up, not flapping. `blink check` is a one-shot command, so it runs the check synchronously and gives the settled answer straight away.

The cache has separate lifetimes for separate outcomes, so neither fake names nor a flaky resolver cause a DNS storm:

| Outcome | Default TTL | Flag |
|---|---|---|
| Confirmed by forward-confirmed reverse DNS | 12h | `-rdns-ttl` |
| Answered, but suffix or forward address does not match | 1h | `-rdns-negative-ttl` |
| DNS error or timeout | 1m | fixed short TTL |

The cache holds at most 65,536 entries; when full and nothing has expired, new entries are dropped rather than evicting warm ones. `/metrics` exposes `blink_rdns_cache_entries`, `blink_rdns_answers_total{result="verified|mismatch|error|cold"}`, `blink_rdns_dropped_total` and `blink_rdns_refreshes_total`.

## Wire it into nginx

```nginx
location = /_blink {
    internal;
    if ($blink_solved) { return 204; }   # the cookie from the challenge page; see "a challenge page that ends the loop"
    proxy_pass http://127.0.0.1:9100/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Real-IP      $remote_addr;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-UA  $http_user_agent;
    proxy_set_header X-Original-Host $host;
    proxy_connect_timeout 200ms;
    proxy_read_timeout    1s;
}

location / {
    auth_request /_blink;
    error_page 401 = /_challenge?next=$uri;   # serves examples/forward-auth/challenge.html
    error_page 403 = @blink_denied;
    error_page 500 502 503 504 = @blink_down;   # keep the site up if the judge dies
    proxy_pass http://127.0.0.1:8081;
}

location @blink_down { proxy_pass http://127.0.0.1:8081; }   # same body, no auth_request
```

Caddy does the same job in a dozen lines with `forward_auth`: [`examples/forward-auth/Caddyfile`](examples/forward-auth/Caddyfile).

Traefik and Envoy are wired differently, and the difference is worth knowing before copying anything:

| Proxy | What the gate receives | What it needs |
|---|---|---|
| nginx `auth_request` | `GET /check`, page in `X-Original-URI` | nothing beyond the `proxy_set_header` lines above |
| Traefik `forwardAuth` | `GET /check` — the configured address verbatim, path never appended; page in `X-Forwarded-Uri` | trust Traefik as a peer, so those headers are believed |
| Envoy `ext_authz` | `GET /check<original path>` — `path_prefix` is prepended, page in the path itself | `-any-path`, which strips the prefix before path rules run |

[`examples/forward-auth/traefik.yml`](examples/forward-auth/traefik.yml) and [`examples/forward-auth/envoy.yaml`](examples/forward-auth/envoy.yaml) are complete, commented configurations. The parts that are easy to get wrong:

- **`-trusted-proxies` has to include the proxy.** Every one of these proxies reports the visitor in a header, and a header from an untrusted peer is ignored. On one host that is loopback and already the default; in containers it is the bridge address.
- **Traefik drops the 401 body.** The status code reaches the client, the body does not, so a challenge page needs Traefik's `errors` middleware (or Envoy's `local_reply_config`), not anything the gate writes.
- **Envoy sends very few headers by default.** `User-Agent` and `X-Forwarded-For` only reach the auth server if `allowed_headers` lists them; otherwise every request is judged by an empty UA and by Envoy's own address.
- **A gate error is not a verdict.** Envoy turns a 5xx from the auth server into `status_on_error` (403 by default) and `failure_mode_allow` defaults to false. Both defaults are right; the example sets them explicitly so they stay that way.

[`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf) has the full version, including the three wiring traps: `try_files` runs before `auth_request`, so the check belongs in the location that finally serves the content; a fallback location must not end `try_files` with a URI, or an outage turns into a redirect; and behind a CDN, `$remote_addr` has to be turned back into the visitor with `real_ip` first, or every verdict is a verdict about Cloudflare.

See [`examples/README.md`](examples/README.md) for the one-page example selection matrix across every proxy, honeypot, pack, brand and plugin example. For a full stack rather than an nginx snippet, there are several runnable example layouts in `examples/`, plus a Helm chart in `charts/`:

- [`examples/docker/`](examples/docker/) — Docker Compose with nginx, a pre-start `blink check -validate` gate, a distroless non-root image (root `Dockerfile` for official builds, or `examples/docker/Dockerfile`), a Docker secret for the challenge signing key, `read_only: true` and `cap_drop: [ALL]`, and the built-in challenge wired on a fixed bridge subnet.
- [`examples/k8s/`](examples/k8s/) — Kubernetes sidecar manifests: blink-gate (using the official GHCR image) listens on `127.0.0.1:9100` inside the pod next to an unprivileged nginx container, with ConfigMap policy, Secret key, read-only root filesystem and probes.
- [`examples/haproxy/`](examples/haproxy/) — HAProxy Lua subrequest using HAProxy's built-in `core.httpclient()` (no luarocks modules), mapping `403` and `401` and proxying `/challenge` straight to blink, with an explicit fail-open / fail-closed switch.
- [`examples/proxy/`](examples/proxy/) — **no-nginx** one-command reverse-proxy mode (`-proxy-upstream`): Compose stack pulling the official GHCR image on port `18080` (plus a Docker-free `run-local.sh`), demonstrating per-rule `challenge:` difficulty/method and `thresholds.tiers`.
- [`integrations/openresty/blink_gate.lua`](integrations/openresty/blink_gate.lua) and [`examples/openresty/`](examples/openresty/) — OpenResty (ngx_lua) connector using `ngx.location.capture` against an internal `/check` location (no external Lua libraries). Unlike `auth_request`, it passes `X-Original-Method` and full `X-Original-URI` directly, so `match.method` and `match.query` work natively. Supports `on_error: "pass"|"deny"`, `challenge_url` and `skip_uri_patterns`.
- [`charts/blink-gate/`](charts/blink-gate/) — Helm chart deploying blink-gate as a standalone Deployment + ClusterIP Service for an external nginx or Ingress controller (`auth_request` to the Service DNS name). Shadow-mode policy by default; supports `packs`, `existingSecret` or explicit challenge key (never random-generated per upgrade), range-table ConfigMap with `-verifiers-poll`, non-root read-only security contexts and optional `NetworkPolicy`. Published as an OCI chart on GHCR (`oci://ghcr.io/tianjinhan/charts/blink-gate`) when the `Charts` workflow is dispatched with `publish=true` (see the [chart README](charts/blink-gate/README.md)). CI lints, checks rendered manifests with `kubeconform -strict`, and runs render tests in `go test ./charts`.

Example policies and manifests are compiled and exercised against the Go HTTP handler in `go test ./examples/`, and CI runs three live stacks end to end (`.github/workflows/e2e.yml`): the nginx `auth_request` Docker Compose stack and the new no-nginx reverse-proxy Compose stack (`:18080`) both exercised in real Chromium via Playwright (`e2e/`, covering direct 200 access, 403 for `GPTBot`, JS proof-of-work pass and reload, forged cookie rejection, no-JS quiz fallback, no-JS `metarefresh` with dwell enforcement, CSS probe separation, method/query/header rules, signed hint forwarding, forged-hint fallback, tiered score bands, and the cookies-disabled pre-check), plus the OpenResty stack verifying Lua module loading, `nginx -t`, method/query/header rules, built-in `import:` rules and burst rate limiting. Kubernetes manifests and the HAProxy Lua config are validated statically and by Go handler tests here, not against a live cluster or HAProxy daemon in CI.

**Forwarded headers are only believed from a trusted peer.** `-trusted-proxies` defaults to loopback, which covers nginx calling the gate on the same host. From anywhere else, the visitor is judged by the address that opened the connection: sending `X-Real-IP: <an allowlisted address>` buys nothing. The same correctness applies to the address you cannot see — do not widen `-trusted-proxies` to `0.0.0.0/0` to "make Cloudflare work"; terminate the real IP in nginx instead.

## A challenge page that ends the loop

The gate answers `401` and forgets the request. What happens next is the edge's job, and the one thing that must not happen is a visitor clearing a challenge and then being challenged again on the way back.

[`examples/forward-auth/challenge.html`](examples/forward-auth/challenge.html) closes that loop:

1. nginx asks the gate, gets `401`, and serves the page instead.
2. The page solves a proof of work — `2^19` SHA-256 hashes, a fraction of a second on a laptop — and sets a cookie.
3. It sends the visitor back to the page they asked for.
4. nginx sees the cookie and answers `204` itself, without asking the gate.

Step 4 is one `map` and one `if` in [`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf). The `if` contains nothing but `return`, which is the only shape of `if` nginx takes without surprises. A theme is the `--blink-*` CSS variables at the top of the page and nothing else.

> Looking for Anubis-style built-in pages inside the binary — per-visitor signed cookies, PoW checked by the gate and a working no-JavaScript form? Jump to [Built-in challenge page (opt-in)](#built-in-challenge-page-opt-in).

Read these three before shipping it:

- **The cookie is a shared secret, not a statement about a visitor.** Solving once yields it, and it can be replayed or handed to someone else for its `Max-Age`. That raises the price of volume; it does not identify anyone.
- **A solved visitor is not checked at all, deny rules included.** Anything that must never be reachable goes earlier, where nginx's own modules run before `auth_request` — `deny`, `geo`, a per-IP limit.
- **The cookie's lifetime is the staleness window for your policy.** Seven days by default, so a rule added today reaches a visitor who solved yesterday only after the cookie expires. Shorten `Max-Age` if the policy moves often.

If you need proof about a particular visitor, that belongs on a server you control: issue a signed, expiring token, verify it in nginx with `secure_link`, and leave the cookie as a coarse "this one paid the work" signal.

The page and the nginx wiring were run against nginx 1.18: `401` becomes the page, allow and deny still behave, a cookie answers without the gate being called, a wrong cookie is challenged again, and a gate that is down leaves the site up.

## Built-in challenge page (opt-in)

Turn on `-challenge` and the same binary serves its own challenge pages, verifies what visitors submit, and signs its own cookies — nothing extra to install and no database. It is off by default; without `-challenge` blink-gate behaves exactly as above.

```bash
# 32-byte base64 key, written once by you and readable only by the service user
openssl rand -base64 32 | sudo tee /etc/blink/challenge.key >/dev/null
sudo chown root:blink /etc/blink/challenge.key
sudo chmod 0640 /etc/blink/challenge.key

blink serve -policy /etc/blink/policy.yaml -listen 127.0.0.1:9100 \
  -log /var/log/blink/decisions.jsonl \
  -challenge -challenge-key-file /etc/blink/challenge.key
```

How the loop closes, on nginx:

1. A rule (or `default: challenge`) returns `challenge`; nginx turns the `401` into an internal redirect to `/challenge?next=$uri`.
2. `/challenge` is proxied straight to blink-gate (`auth_request off` on that location). The visitor gets a short-lived HMAC-signed **ticket** (90s by default) and a page that solves `SHA-256(ticket + ":" + nonce)` with a target number of leading zero bits.
3. The browser posts the nonce to `/challenge/verify`. The server checks the ticket signature, expiry, client address prefix and PoW hash, then sets a signed cookie (`blink_pass`, `HttpOnly`, `SameSite=Lax`, `Secure` when the original request was HTTPS).
4. The page navigates back to `next`. nginx asks `/check` as usual; blink-gate verifies the cookie itself and treats `challenge` as satisfied wherever a rule says `verified: [challenge]`.

Put `verified: [challenge]` into a rule to let solved visitors past:

```yaml
rules:
  - name: ai-training-bots       # deny rules above the pass rule STILL win for cookie holders
    match: { ua: ["GPTBot", "ClaudeBot"] }
    action: deny
  - name: challenge-pass
    match: { verified: ["challenge"] }
    action: allow
```

Ready-to-copy files: [`examples/policy-builtin-challenge.yaml`](examples/policy-builtin-challenge.yaml) and [`examples/nginx-builtin-challenge.conf`](examples/nginx-builtin-challenge.conf). The policy and handler chain (page → ticket → PoW/quiz/metarefresh → cookie → `/check` allow) are covered by Go integration tests (`go test -race ./...`), and the full `examples/docker` nginx + challenge stack is exercised in a real Chromium browser by Playwright in CI (`.github/workflows/e2e.yml`).

The defaults and knobs worth knowing:

- **PoW difficulty is 19 bits on desktop and 16 on mobile.** 19 bits averages ~524k hashes — a fraction of a second on a laptop (measured at ~0.2s in our JS solver under Node) and roughly a couple of seconds on a phone, which is why phones get `-challenge-bits-mobile` (16 bits by default; set it to `0` to use 19 bits everywhere, or pass `-challenge-bits` to change desktop). Tickets carry the bits they were issued with, so a client cannot lower its own difficulty.
- **No-JavaScript visitors actually get through, not a "turn JS on" wall.** Every page embeds a second form: a server-generated arithmetic or word puzzle derived from the ticket seed. `<noscript>` hides the PoW card and shows the quiz automatically; if JS is enabled but something goes wrong (or the visitor just prefers the question), a visible "JavaScript off? Answer a quick question instead" button switches to the same form. Quiz submissions must be at least 2 seconds old, are rate-limited per address, and earn a shorter-lived cookie (2h by default via `-challenge-quiz-ttl`, versus 24h for PoW) because integer answers are cheaper to guess than PoW.
- **Cookie binding is `ip` by default.** Cookies bind to an address prefix — `/24` for IPv4 and `/48` for IPv6 — so mobile networks that reshuffle the bottom bits mid-session do not kick a reader out. `-cookie-bind ip+ua` also binds the exact User-Agent; `-cookie-bind none` binds nothing. Binding never happens by accepting headers from untrusted peers: `-trusted-proxies` applies to the challenge endpoints just like `/check`.
- **Keys fail closed, and rotate cleanly.** Without `-challenge-key-file`, `-challenge-key` or `BLINK_CHALLENGE_KEY` of at least 32 bytes, `-challenge` refuses to start — it never falls back to an embedded shared key. Key files list one key per line (bare value or `name=value`, base64 or hex, `#` comments allowed). The **first** key signs new tickets and cookies; **every** key in the file verifies old ones. To rotate, prepend the new key, run `sudo systemctl restart blink` (challenge keys are read at process start; `SIGHUP` reloads `policy.yaml`, `-packs-dir`, the `-verifiers` file, the `-geoip-asn` and `-geoip-country` databases, local CIDR `lists:` files and the challenge appearance pack), and remove the old line after one cookie lifetime — nobody gets logged out mid-day. Prefer `-challenge-key-file` over `-challenge-key` on a shared host so the key does not show up in `ps`.
- **Three states, one card.** The illustration, the accent colour and the status line follow the check: a full-body capybara working out the puzzle (with a live `19 bits · 412 kH/s` meter), the same capybara with a check mark once the visitor is through, and a slightly resigned one when it gives up — at which point a retry button appears, and automatic retries stop after three attempts with exponential backoff instead of looping forever. Art is served from `/challenge/art/<state>.webp?v=<content hash>` rather than inlined, so the page stays small and repeat visits cost nothing. `-challenge-theme capybara` (default, warm cream) or `-challenge-theme clean` (no illustration, light/dark system colors).
- **Appearance packs (`-challenge-brand-dir`).** A directory holding `brand.yaml` (theme, site name, footer, `https:`/`mailto:` contact link, per-language copy), `override.css` (layered over the theme) and any of `working.webp` / `done.webp` / `fail.webp` (PNG also accepted). `lang:` pins the page language for the pack, `footer_text` + `footer_by` + `footer_by_url` give the two-line footer with a plain credit or an `https:` link, and everything is optional. Everything is validated: magic bytes, 16–1024 px per side, 512 KiB per image, paths that resolve outside the pack refused, `</style>` in the CSS refused. `SIGHUP` swaps the whole pack atomically and keeps the old one if the new one does not load. `blink brand init <dir>` writes a pack that already works, `blink brand preview <dir>` serves it on loopback with the three states and a real-run button. Full reference: [`docs/challenge-brand.md`](docs/challenge-brand.md); a worked example: [`examples/brand/wink-sakura/`](examples/brand/wink-sakura/).
- **Language.** Copy and quiz text switch to Simplified Chinese when the browser asks for it and stay English otherwise, honouring `Accept-Language` q values (`en;q=0.9, zh-CN;q=0.8` gets English; `zh;q=0` is a refusal). `-challenge-lang zh-CN|en|auto` forces one language, and a brand pack can override any line in either. `-challenge-site-name` overrides the site label in the header.
- **Per-rule and per-score-band difficulty (`challenge:` and `thresholds.tiers`).** A `action: challenge` rule can carry `challenge: {method: pow|quiz|metarefresh, bits: 4..30}` and `thresholds.tiers` maps integer score bands to their own method/bits. `/check` passes this spec to `/challenge` as an HMAC-signed, IP-prefix-bound `X-Blink-Challenge-Hint` (60s TTL) — wire `auth_request_set $blink_hint $upstream_http_x_blink_challenge_hint;` and `error_page 401 = /challenge?next=$uri&hint=$blink_hint;` into `location /` (already in `examples/`). Tickets and refresh tickets sign the hint's bits, forged hints fall back to global default difficulty and ignore `?method=`, and `thresholds.deny` always beats `tiers`. Full guide: [`docs/tiered-challenge-and-proxy.md`](docs/tiered-challenge-and-proxy.md) and [`docs/policy-schema.md`](docs/policy-schema.md).
- **Cookies turned off? Fails fast, never loops.** Before starting PoW the page writes and removes a tiny test cookie. If the browser refuses cookies, it switches straight to `fail` with a dedicated explanation (customisable as `cookie_blocked` in brand packs) and a reload button — without running the solver or calling `/challenge/verify`, instead of trapping the visitor in an endless re-challenge loop.
- **Browser security headers and safe redirects.** Pages carry a per-response `Content-Security-Policy` using nonces for its inline script and styles (`default-src 'none'`, `img-src 'self' data:`, `connect-src 'self'`, `form-action 'self'`, no `unsafe-inline`), `Cache-Control: no-store` and `X-Robots-Tag: noindex, nofollow`. `next` accepts only same-origin relative paths starting with `/` (rejecting `//host`, `/\\host`, `/challenge` itself and absolute URLs), which blocks open-redirect phishing off your domain. Ticket issue and verify endpoints each have their own per-IP token-bucket rate limits; hitting them returns `429` with `Retry-After`.
- **Already-passed visitors skip the page.** Visiting `/challenge` with a still-valid pass cookie redirects straight to `next` instead of making a reader solve twice (`?force=1` overrides this if you ever want to re-test).
- **Trade-off versus the static reference page.** A pass cookie in built-in mode is checked by blink-gate on every request, so an `enforce` rule change takes effect immediately and `deny` rules above `challenge-pass` keep applying. In exchange, nginx sends `/check` subrequests even for returning cookie holders — the built-in page never replaces a rule, it feeds one.
- **Meta-refresh challenge (no JS, no arithmetic).** Set `-challenge-default-method metarefresh` to make `/challenge` redirect visitors straight to a plain `<meta http-equiv="refresh">` page, or let them pick it via `/challenge?method=metarefresh&next=/...`. The page contains no scripts and no quiz: the browser refreshes to `/challenge/metarefresh?ticket=...` after `-challenge-meta-min-dwell` (default `4s`), and only the server verifies that `MetaMinDwell` has actually elapsed before setting a pass cookie (default lifetime `-challenge-meta-ttl`, `1h`, and adding `metarefresh` to `blink report` and `blink_challenge_cookie_passes_total`). A bot script that fetches the page and immediately requests the refresh URL gets another countdown and never a cookie; dwell is measured against the ticket's issue timestamp on the server. This is a low-friction filter for naive non-browser clients, not a proof of work — pair it with `limits` and keep hard `deny` rules above `challenge-pass`.
- **Optional CSS probe (`-css-probe`).** With `-css-probe` on, the challenge page links `/challenge/css-probe.css` (CSP `style-src` adds `'self'` alongside the nonce; when off, `style-src` stays nonce-only and the CSS endpoint returns `404`). Serving the CSS sets a separate `HttpOnly` cookie `blink_css` (`-css-cookie-name` renames it) that refreshes on every fetch (`Cache-Control: no-store`). `match.css_load: true/false` reads it, while `blink_css` never satisfies `VerifyCookie` and a real pass cookie never satisfies `VerifyCSSCookie`. `blink_css` is a weak signal (scripts can fetch CSS too), so combine it with other conditions rather than treating it as proof.
- **Watching it work.** `blink report` prints a `challenge` table (tickets issued, verified, failed and pass rate by `pow`/`quiz`/`metarefresh`, plus how many `/check` requests carried a pass cookie) that is kept out of rule and verdict totals. To trace one visitor's experience: `blink report -explain 203.0.113.5 decisions.jsonl` lists their challenge stages and decisions in time order (`-explain-limit` caps rows, newest kept). Prometheus metrics add `blink_challenge_events_total{stage="issued|verified|failed"}` and `blink_challenge_cookie_passes_total{method="pow|quiz|metarefresh"}`.

## One-click reverse-proxy mode (no nginx, `-proxy-upstream`)

If you do not already run nginx in front of your app — or just want to try blink-gate on a local service in one command — blink-gate can be the reverse proxy itself:

```bash
# Checks every request against policy.yaml, serves the challenge page inline at the
# original URL on 401, and forwards allowed traffic (with cookies and WebSockets)
# to the fixed upstream at http://127.0.0.1:8080:
blink serve -proxy-upstream http://127.0.0.1:8080 -listen 0.0.0.0:9100 \
  -policy policy.yaml -challenge-key-file /etc/blink/challenge.key

# Without a challenge key, proxy mode auto-generates a random in-memory key and logs a notice.
```

- **`-proxy-upstream`** accepts only `http://` or `https://` to a bare `host[:port]` (no credentials in URL, no path prefix, no query) and is fixed at startup, so visitors' `Host` headers cannot turn it into an open proxy or an SSRF tool. Spoofed `X-Original-*` / `X-Forwarded-Uri` headers are stripped; `X-Real-IP` and `X-Forwarded-Proto` come from the connection (or trusted proxies from `-trusted-proxies`). `/challenge`, `/healthz`, `/metrics` and `/check` are reserved for blink-gate on that listener.
- **`-deny-status` (`200` or `403`, default `403`):** answers policy `deny` verdicts with a tiny plain-text body (never your site's content). Some retry-happy scrapers back off on `200` faster than on `403`. **`/check` always keeps returning `200`/`401`/`403`** — `-deny-status` never changes what nginx `auth_request` sees.
- **`-preserve-referrer`:** challenge pages use `Referrer-Policy: no-referrer`, which normally erases where your reader came from (search engine, forum, newsletter). With `-preserve-referrer`, the original external origin + path (query/fragment stripped) is kept in a signed HttpOnly cookie for 10 minutes and replayed as `Referer` on the first document navigation after passing — racing `/favicon.ico` requests never consume it. Off by default.

One-command Compose demo without any nginx config: [`examples/proxy/`](examples/proxy/) (`docker compose up -d`, open `http://localhost:18080`). Reference: [`docs/tiered-challenge-and-proxy.md`](docs/tiered-challenge-and-proxy.md).

## Decide without starting the service

```bash
$ blink check -policy policy.yaml -ip 20.171.1.2 -ua "GPTBot/1.1" -path /novel/1
verdict=deny rule=ai-training-crawlers mode=shadow
```

`-host` tests `match.host` rules and `-pass pow|quiz|metarefresh` simulates a visitor who already holds a valid challenge cookie, which makes testing `verified: [challenge]` and rule order a one-liner. `-method` (default `GET`), `-css-load`, repeatable `-header "Name: value"` and repeatable `-query key=value` test the v0.6.0 match fields (`-path "/api/x?preview=1"` also works). When a `thresholds` policy scored the request, `check` also prints `score=N`.

For pre-deploy and CI gates, `blink check -validate -policy policy.yaml` only compiles the policy (plus `-packs-dir`, `-verifiers`, `-geoip-asn`, `-geoip-country` and `lists:` files if given), prints warnings and a summary line, and exits non-zero on any error. It does not need `-ip`, never queries DNS and never touches the network.

## Log

One JSON object per line, so `jq`, `tail -f` or a report generator can read it:

```json
{"ts":"2026-12-29T21:32:13+08:00","mode":"enforce","host":"example.com","ip":"20.171.1.2","peer":"127.0.0.1","ua":"GPTBot/1.2","ua_len":10,"path":"/writing/x","path_len":10,"verdict":"deny","enforced":true,"rule":"ai-training-crawlers","note":"training crawlers","policy":"3f9a1c0b7d24","latency_us":150}
```

Four things about that line:

- `ip` is the address that was judged, `peer` the one that connected; they differ only when a forwarded header was trusted. A report that sees them diverge is looking at a misconfigured proxy or a forgery.
- `ua` and `path` are capped at 512 and 1024 bytes, with the true length kept in `ua_len` / `path_len`: a visitor cannot fill the disk with an 8 KB header on every request.
- `policy` is the short hash of the policy file. It is also returned as `X-Blink-Policy`, so `access.log` and the decision log can be tied to the exact policy that answered.
- `verdict` is what the policy said; `enforced` is whether that verdict was actually applied to this request. During a rollout the two differ on purpose, and `X-Blink-Enforced` says the same thing to nginx.

Writes happen on a background goroutine, so `/check` never waits for the disk. If the writer falls behind, entries are dropped and counted rather than delaying page loads, and the service prints a line when the drop counter moves. The field-by-field list is in [`docs/policy-schema.md`](docs/policy-schema.md#9-what-lands-in-the-decision-log).

## Read the log

`blink report` summarises a decision log without a database or a dashboard:

```
$ blink report /var/log/blink/decisions.jsonl | head -20
decisions.jsonl  41882 records
span             2026-12-23 00:01 → 2026-12-29 23:59
mode             41882 shadow, 0 enforce  0 enforced

verdict
  verdict    records  share
  allow      41205    98.4%
  challenge  512      1.2%
  deny       165      0.4%

rules
  rule                  verdict    records  share  most common UA
  ai-training-crawlers  deny       165      0.4%   GPTBot/1.2 (94)
  heavy-content         challenge  512      1.2%   Mozilla/5.0 (512)
  default               allow      41205    98.4%  Mozilla/5.0 (38871)

top addresses
  20.171.1.2  118  0.3%
  ...

hours
  00–23  ▁▂▁▁▁▁▁▁▂▃▄▅▆▇█▇▆▅▄▃▂▂▁▁  peak 15:00 (3120)
  busiest   15:00 3120  ·  14:00 2988  ·  16:00 2901

checks
  ! 165 request(s) for robots.txt, sitemaps, feeds or /.well-known/ were not allowed (ai-training-crawlers 165). ...
  · All 41882 records came through 127.0.0.1, so the forwarded header was believed every time. ...
  · This log is shadow-only: nothing was blocked. ...
```

`blink report -explain <ip>` prints a single address's chronological timeline — each decision and each challenge issue/pass/fail event on one row per event, ending with how many pass cookies it earned and how many attempts failed. That is usually the first question when someone says "the challenge keeps coming back": you can see in one second whether their IP changed /24 or their cookie never landed.

To share or archive a report, `-format json` and `-format html` write machine-readable JSON or a **single self-contained HTML page** (inline CSS and class-based bars, strict `Content-Security-Policy` meta, no external scripts, fonts or trackers). `-out report.html` writes atomically with mode `0644` and never truncates an existing file when flags or the log fail. `-anonymize-ip` aggregates client and peer IPs into IPv4 `/24` and IPv6 `/64` prefixes (including `-explain` headers) before output, and `-refresh <seconds>` adds an auto-reload meta tag to HTML reports for shadow-mode live watching.

`blink report -` reads standard input, so a log can also be piped over ssh. The checks are the part worth reading: they are the mistakes that look like working deployments — a deny rule that swallowed `robots.txt`, a proxy that is not actually in front, an empty User-Agent doing all the crawling.

## Test a policy change on recorded logs

Replay notes and limits on newer fields: entries logged by v0.6.0+ carry `http_method` and `css_load`, so `match.method` and `match.css_load` replay accurately; pass-cookie log lines with `method` `pow`/`quiz`/`metarefresh` restore `verified: [challenge]`. `blink replay` uses each line's `ts` timestamp (`DecideAt`) to simulate `limits` buckets, and states in its `notes:` section that header/query values and pre-v0.6.0 `http_method` are absent (so `headers`/`query` conditions never match during replay (plugins reading `header:`/`query:` see empty values for the same reason), and older log lines never match `method` rules).

`blink check` answers for one request; `blink replay` runs a candidate policy over your existing decision log and compares what visitors' requests actually hit then with what the candidate policy would decide on them now:

```bash
blink replay -policy candidate.yaml -packs-dir /etc/blink/packs \
  -log /var/log/blink/decisions.jsonl -top 15

# Or stream a log over ssh:
ssh web1 tail -n 200000 /var/log/blink/decisions.jsonl | blink replay -policy candidate.yaml -log -
```

It prints a verdict matrix (`allow` / `challenge` / `deny` rows against candidate verdicts), counts of changed verdicts — split into newly restricted (`allow -> challenge/deny`) and now allowed — and the top rule transitions that changed. Challenge lifecycle events (`stage` set on issue/verify/fail records) and malformed lines are counted separately and never treated as page requests. Requests that carried a valid pass cookie (`method` is `pow` or `quiz` in the log) are replayed with `verified: [challenge]` satisfied, so the `challenge-pass` rule sees what it saw in production.

What replay deliberately does not do:

- **No DNS lookups.** Offline replay never queries reverse DNS, so `verified` conditions for reverse-DNS providers (`baiduspider`, `yandexbot`) are treated as not verified. Range-table providers use the compiled-in snapshot unless you pass `-verifiers <file>`.
- **No enforcement-ratio simulation.** Candidate actions are policy decisions (`action`), not what a live proxy would return. If the candidate policy is in `shadow` mode, the report says so in its notes instead of hiding that fact.

### Replaying nginx access logs (v0.10.1)

`blink replay` also replays raw web-server access logs — before you have any `decisions.jsonl` at all — so you can evaluate a candidate policy against real traffic recorded by nginx:

```bash
# Stock nginx combined/main access log (plain text or .gz, or - for stdin):
blink replay -policy candidate.yaml -log-format nginx-combined -log /var/log/nginx/access.log

# Recommended: log structured JSON with blink's snippet, then replay it:
blink logfmt   # prints log_format blink_json escape=json ... to paste inside nginx http{}
blink replay -policy candidate.yaml -log-format nginx-json -log /var/log/nginx/blink-access.json

# Custom nginx log_format template ($remote_addr, $request_uri, $http_user_agent, ...):
blink replay -policy candidate.yaml -log-format-string '$remote_addr $request_method $request_uri "$http_user_agent"' -log access.log

# Behind a proxy that logs proxy IP in remote_addr and real client in XFF (only if your edge overwrites XFF):
blink replay -policy candidate.yaml -log-format nginx-combined -xff -log access.log
```

Access-log replay prints candidate verdict shares, a cross-table of nginx `$status` against candidate action (spot false challenges on genuine `200` pages), and top rules behind candidate challenge/deny. Unlike `decisions.jsonl` replay, the **query string from the URI participates in `match.query`**, and `http_*` variables in a custom format or `nginx-json` participate in `match.headers`. Malformed lines are counted as skipped and never abort the run; gzip is auto-detected from magic bytes. Limits: raw access logs do not record blink pass cookies, `css_load`, honeypot flags or blink's own verdicts, so those fields replay as false/absent, and reverse-DNS checks still never query DNS.

### Doctor profiles, SARIF and stricter CI gates (v0.10.1)

`blink check -doctor` adds four CI-friendly switches:

- **`-doctor-profile <profile.yaml>`**: preset server flags under `deploy:` (explicit CLI flags always override profile values) plus `ignore:` rules for `WARN` codes. Every ignore entry **must** give `code` (no wildcards), a non-empty `reason` and an expiry date `until` (`YYYY-MM-DD`, inclusive that UTC day). Only `WARN` findings can be ignored — trying to ignore a `FAIL` code leaves the `FAIL` in place and adds a `doctor.ignore-blocked-fail` warning. Expired exemptions stop suppressing and add `doctor.ignore-expired`; applied exemptions are listed as an `INFO` finding (`doctor.ignore-applied`) so reports never silently hide context. Relative key/database paths inside `deploy:` resolve relative to the profile file.
- **`-doctor-fail-on-warn`**: exits non-zero when any `WARN` remains after profile filtering (note: JSON `ok` still means `failures == 0`, so use `warnings` or this flag in scripts).
- **`-doctor-sarif <file>`**: also writes findings as SARIF 2.1.0 JSON (`FAIL` → `error`, `WARN` → `warning`, `INFO` → `note`; atomic 0644 file) for code-scanning uploaders.
- **`-listen <addr>` (with `-doctor`)**: checks the server `-listen` address and emits `metrics.exposed-listen` (`WARN`) when blink's listener binds `0.0.0.0`, `::` or a non-loopback IP, which exposes `/metrics` and `/check` off-host.

Example profile:

```yaml
deploy:
  challenge: true
  proxy_upstream: "http://127.0.0.1:8080"
  challenge_key_file: "./challenge.key"
  trusted_proxies: "127.0.0.1/32"
  listen: "127.0.0.1:9100"
ignore:
  - code: policy.partial-rollout
    reason: "gradual rollout during first week"
    until: "2027-01-07"
```

## Turn it on gradually

Nothing in the log changes when you move to enforce, so the first honest answer is: start with a small share.

```yaml
mode: enforce
enforce_ratio: 0.05     # enforce for a stable 5% of addresses; log the rest
```

The sample is a hash of the visitor's address, so a visitor is always inside or always outside the sample — no reader gets a page on one request and a wall on the next — and adding rules later does not reshuffle who is in it. `enforce_ratio: 0` is a dry run that keeps writing `enforced: false`; `1` is the default.

Raise the number, `systemctl reload blink`, watch `blink report` and `/metrics`:

```
$ curl -s localhost:9100/metrics | grep blink_
blink_decisions_total{enforced="true",rule="ai-training-crawlers",verdict="deny"} 812
blink_decisions_total{enforced="false",rule="ai-training-crawlers",verdict="deny"} 15471
blink_policy_reloads_total{result="ok"} 3
blink_policy_mode{mode="enforce"} 1
```

`/metrics` is Prometheus text on the same listener as `/check`. Request decision latency is exported as `blink_decision_duration_seconds` — a histogram with fixed buckets from `0.00001` (10µs) to `0.01` (10ms) so you can compute `histogram_quantile()` SLOs. (`v0.5.0` changed it from a summary with quantiles to a histogram; `_sum` and `_count` are unchanged. If you alert on summary quantiles, switch to `histogram_quantile()`.) Keep the location internal in nginx, or scrape it from localhost: it reports what the gate decided, and that is reconnaissance for whoever is being decided about.

A ready-to-import Grafana dashboard (`integrations/grafana/blink-gate-overview.json`) and Prometheus alert rules (`integrations/prometheus/blink-gate-alerts.yml`) cover all of these metrics, including challenge funnel, reload failures, range-table staleness and log drops. Import and setup steps are in [`docs/observability.md`](docs/observability.md).

Before enforcing anything, one last check that the challenge endpoint is real: a `401` that lands on a 404 is a wall with a hole in it. The reference page is there to be that endpoint, and [the section above](#a-challenge-page-that-ends-the-loop) is what it costs.

### Safety tuning, single-rule canary rollout and active penalties

All four fields below are optional additions to `version: 1` — policies that omit them keep the exact same compiled hash and verdicts. Full reference: [`docs/policy-schema.md`](docs/policy-schema.md#28-ignore_rules--disable-named-rules-without-editing-fragments) (§2.8, §2.9, §3) and [`examples/policy-tuning-behavior.yaml`](examples/policy-tuning-behavior.yaml).

- **`exclude:` on a rule** — same fields as `match:`. A rule fires only when `match` matches **and** `exclude` does not (per-rule exception list without a separate allow rule that shadows everything else).
- **`ignore_rules:` at top level** — drops named rules *after* `import:` expansion and `-packs-dir` merging (works on inline, imported and pack rules). Unknown names only emit a warning, never block reloads. Base policy file only.
- **`simulation:` on a rule** — `true` (or `0`) runs the rule as **shadow**: matches are recorded in `Verdict.Simulated`, the `/check` header `X-Blink-Simulated: ruleA,ruleB`, the `simulated` array in `decisions.jsonl`, `blink admin rules` counters and `blink test` coverage, without changing the request's verdict. `simulation: 0.2` or `simulation: {ratio: 0.2}` is a **single-rule canary**: a deterministic hash of `<rule, IP>` enforces the rule for a stable 20% of client IPs while the other 80% fall through to later rules with the candidate match logged as simulated. Same IP and rule always stay in or out of the sample.

```yaml
rules:
  - name: challenge-new-scrapers
    action: challenge
    simulation: 0.1              # canary: enforce for 10% of IPs, shadow-report for the rest
    match: { ua: ["(?i)scrapy"] }
    exclude: { verified: [googlebot, bingbot], path: ["^/public/"] }
```

**`behavior:` — active decaying penalties.** Optional per-client score that adds points for `honeypot` (default 10, counted once per fresh trap visit), `challenge_fail` (default 10, fed from the built-in challenge server with `-challenge`), `rate_limit` (default 5) and policy `deny` (default 5; `challenge` default 0). Every `half_life` (default `10m`) the score halves. Above `thresholds.challenge` non-deny verdicts escalate to `challenge` (rule `behavior-challenge`); above `thresholds.deny` they escalate to `deny` (rule `behavior-deny`). Existing `deny` verdicts are never downgraded, score gains are computed *before* escalation (no self-reinforcing feedback loop on behavior-banned clients), pass-cookie holders and `exempt_paths` are never scored, and the 32-shard table never evicts live entries to make room for random-IP floods. Penalties and scores survive `SIGHUP` reloads, and live in memory (cleared on process restart). Scores are visible in `X-Blink-Behavior-Score` and `behavior_score` in JSONL logs, and `blink check -event honeypot -event challenge_fail ...` simulates external events offline.

**`blink test` additions:** `request.events: [honeypot, ...]` injects behavior events, `request.advance: 5m` advances the test clock (to test half-life decay), and `expect.simulated_rule: <name>` asserts that a rule matched in simulation — plus simulated matches count toward rule coverage. A repository suite lives in `tests/tuning-behavior.test.yaml` (`blink test tests/tuning-behavior.test.yaml`).

### Local administration socket and `blink admin` (never exposed on the network)

Pass `-admin-socket /run/blink/admin.sock` to `blink serve` to enable a management HTTP API bound **only to a Unix domain socket** (directory `0750`, socket mode `0660`, refuses to overwrite a non-socket file; never mounted on `-listen`). In `blink serve` logs and status it is off by default unless `-admin-socket` is set.

```bash
blink admin -socket /run/blink/admin.sock status
blink admin -socket /run/blink/admin.sock rules      # name, action, decided, enforced, simulated, ratio
blink admin -socket /run/blink/admin.sock ban 198.51.100.23 -ttl 30m -reason "probing .env"   # also CIDR and -action challenge
blink admin -socket /run/blink/admin.sock bans       # manual bans + top active behavior scores
blink admin -socket /run/blink/admin.sock unban 198.51.100.23    # or -all
blink admin -socket /run/blink/admin.sock reset 198.51.100.23    # clear behavior score(s), or -all
# Add -json to any command for raw JSON (script-friendly).
```

Security and semantics notes: `admin-ban` verdicts (`action: deny` or `challenge`) are evaluated before all policy rules (so a manual ban also applies to pass-cookie holders), but on-wire blocking still obeys server `mode` and `enforce_ratio` (in `shadow` mode a ban is logged, not enforced). Manual bans are temporary (default `30m`, max `720h`, at most 4,096 active entries) and both bans and behavior scores survive `SIGHUP` reloads and reset on restart. Overlapping bans resolve **most-specific-first** (a `198.51.100.23/32` inside `198.51.100.0/24` wins, so one host can be narrowed to `deny` inside a wider `challenge` ban), and an IPv4-mapped IPv6 target shorter than `/96` is rejected instead of being stored as a ban that can never match. Starting a second `blink serve` on the same `-admin-socket` is refused while the first is listening, instead of taking over the path. Unix socket peer permissions (`chmod` / group ownership on `/run/blink` via systemd `RuntimeDirectory` and `Group=`) are the access control — only local processes allowed to open that socket can administer the gate.

## WebAssembly plugins (Rust, C, TinyGo)

When regex rules are not expressive enough, compile a plugin to `.wasm` in Rust, C or TinyGo and attach it to a rule. Plugins run in-process on an embedded wazero runtime (pure Go, no cgo — the static binary and distroless image stay self-contained).

```yaml
plugins:
  - name: webhook-guard
    wasm: plugins/tinygo_webhook_guard.wasm
    config: my-shared-secret
    on_error: skip            # fallback on timeout or trap: skip (default) / allow / challenge / deny
rules:
  - name: webhook-guard
    plugin: webhook-guard
    match: { path: ["^/webhook/"] }   # optional: omit match to run on every request reaching the rule
    action: challenge
```

Each plugin returns `skip`, `match` (use the rule's `action` or `weight`), or a direct `allow`/`challenge`/`deny` verdict. Modules are compiled once, every call runs on a fresh isolated instance with a 16 MiB memory ceiling and a timeout budget, and `SIGHUP` hot-reload refuses broken plugins without interrupting the running policy. Policies without `plugins:` keep their exact policy hash.

SDKs and example plugins for C (`sdks/c`), Rust (`sdks/rust`) and TinyGo (`sdks/tinygo`) live under `examples/plugins/`; build them with `bash scripts/build-wasm-plugins.sh`. Full ABI and usage reference: [docs/wasm-plugins.md](docs/wasm-plugins.md).

## Limits

- Challenge serving is optional, and off by default. Without `-challenge`, `401` goes to whatever endpoint you already run (the reference page in `examples/forward-auth/` works as-is). With `-challenge`, the gate serves `/challenge` itself on the same listener; you still point `error_page 401` there in your proxy config.
- ASN matching (`match.asn`) needs a MaxMind ASN `.mmdb` file supplied via `-geoip-asn` (not bundled or auto-downloaded). Without a database, or for addresses missing from it, `asn` conditions never match; Country-level matching (`match.country`) is also available with a separate Country database via `-geoip-country` (see below); city-level matching is not built in.
- No server-side session database. Built-in pass cookies are self-contained HMAC tokens that the gate verifies from its keyring and cookie attributes on each `/check`. Revoking an individual cookie before its expiry (2h or 24h by default) means rotating keys (which revokes all outstanding cookies) or tightening rules; there is no per-cookie revocation list to grow in memory. Because challenge endpoints are served by the same HTTP server on `/challenge`, they are also subject to nginx/proxy timeouts and the process's normal connection limits.
- Image and asset requests are normally left out of the check on purpose: a page pulls dozens of them and each one would cost a subrequest. Protect pages, not pixels.
- `limits` state and `css_load` cookies are per-process memory (like the rest of the gate): multiple replicas sharing a policy each keep their own bucket counters, and a client hitting two replicas gets the bucket allowance twice. `blink_css` is a coarse browser signal, not an authentication factor.
- `behavior` scores and manual admin bans also live in bounded per-process memory (not shared between replicas, cleared on process restart, preserved across `SIGHUP` reloads). Behaviour thresholds only escalate verdicts for non-exempt clients; pass-cookie holders are exempt.
- Most verdicts still rest on what the request claims. Two exceptions: the connecting address is checked against `-trusted-proxies`, and `verified` checks the claim against the provider's published ranges. A crawler that sends a browser User-Agent is still treated as a browser; network checks cover the nine range-table providers (including `applebot` and `duckduckbot`) plus reverse DNS for `baiduspider` and `yandexbot`.

## Roadmap

- `v0.1` — policy engine, `/check`, JSONL decision log, shadow mode
- `v0.1.1` — trusted-proxy boundary for forwarded headers, log backpressure, policy hash in every record, default rules that keep `robots.txt` reachable
- `v0.2` — `blink report`, `enforce_ratio` rollout, SIGHUP reload, `/metrics`, policy packs, Caddy `forward_auth`, `verified` matcher on official ranges
- `v0.3` — reverse DNS for providers without published ranges, `-any-path` with Traefik and Envoy configs, a reference challenge page
- `v0.4` — built-in challenge page (`-challenge`) with PoW, no-JS question fallback, key rotation, two themes and cookie binding; `match.host`; benchmark suite and measured README figures; tag-triggered GitHub Releases; `report` challenge funnel and `-explain`; range-table hot reload (`-verifiers-poll`) and staleness warnings
- `v0.5` — composable rule packs (`-packs-dir`), `blink replay` policy replay against logs, `blink check -validate` compile-only mode, Docker Compose / Kubernetes sidecar / HAProxy Lua examples (`examples/rule-packs/`, `examples/docker/`, `examples/k8s/`, `examples/haproxy/`), and `blink_decision_duration_seconds` as a histogram with fixed buckets
- `v0.6` — official multi-arch GHCR images with cosign signatures and SBOMs, Helm chart (`charts/blink-gate`) and `verifiers -update`; `match.asn` with `-geoip-asn`; `match.method` / `headers` / `query` / `css_load`; `import:` built-in packs (`blink builtins`) and safe local fragments; `thresholds`/`weight` scoring and bounded `limits` leaky-bucket rate limiting; `metarefresh` no-JS auto-redirect challenge and optional `-css-probe`; OpenResty Lua connector (`integrations/openresty/blink_gate.lua`); Playwright real-browser E2E including no-JS `metarefresh` and method/query/header cases
- `v0.7` — WebAssembly plugins (ABI v1, wazero): `plugins:` + rule `plugin:` matching with per-plugin `config`, `timeout_ms` and `on_error`, C / Rust / TinyGo SDKs and examples (`sdks/`, `examples/plugins/`), verified in CI from source builds; Grafana dashboard (`integrations/grafana/blink-gate-overview.json`) and Prometheus alert rules (`integrations/prometheus/blink-gate-alerts.yml`)
- `v0.8` — a three-state challenge page (working / passed / gave up, with a live hash-rate meter, a retry button and a bounded retry chain), appearance packs via `-challenge-brand-dir` with atomic `SIGHUP` reload and content-hashed asset URLs, `blink brand init` / `blink brand preview`, `-challenge-lang`, and `Accept-Language` q-value negotiation; `examples/brand/wink-sakura` is the first pack
- `v0.9` — tiered challenge difficulty/method (rule `challenge:` and integer `thresholds.tiers` bands with HMAC-signed `X-Blink-Challenge-Hint` anti-downgrade), one-click reverse-proxy mode (`-proxy-upstream`, fixed upstream, `-deny-status 200|403` on deny only, optional `-preserve-referrer`), cookie-disabled pre-check, `examples/proxy/` no-nginx example and two-stack Playwright E2E
- `v0.10` — lightweight honeypot signal (challenge-page-only nonce-CSS decoy link, link-free non-recursive static decoy page, TTL-bounded `/24` & `/64` reputation table, `match.honeypot`, pass-cookie exemption, Grafana/report/metrics); `blink robots2policy` with exact `*`/`$` conversion and `-fragment` output; `lists:` local CIDR lists with `SIGHUP` atomic reload (`match.ip_list`); `match.country` with `-geoip-country`; policy schema v1 freeze with `schema/policy-v1.schema.json`, `blink schema` and golden-hash compatibility tests; `blink check -doctor` offline deployment/policy audit; migration guide and `examples/README.md` matrix; Helm `0.6.0` (`lists:`, `extraArgs`)

## Development

```bash
make build      # ./blink with version stamped from git describe
make test       # go test ./...
make check      # gofmt + go vet + staticcheck + go test -race ./... (what CI runs)
make lint       # gofmt + go vet + staticcheck (install: go install honnef.co/go/tools/cmd/staticcheck@v0.8.2)
make vuln       # govulncheck ./... (needs network; CI runs it on main and weekly)
make bench      # run benchmarks (internal/policy and internal/server)
```

```
Dockerfile          root multi-arch container build (distroless nonroot)
charts/blink-gate/  Helm chart (linted and rendered in CI, published to GHCR OCI)
e2e/                Playwright browser tests against the Docker Compose demo
cmd/blink/          CLI: serve, check, replay, report, verifiers, version
internal/policy/    policy parsing, validation, matching, sampling, hot swap
internal/server/    /check, /healthz, /metrics
internal/refresh/   range-table hot reload and staleness checks
internal/checklog/  JSONL writer
internal/metrics/   Prometheus text
internal/verify/    official crawler ranges, compiled in
internal/report/    decision-log summary
internal/replay/    offline policy replay against a decision log
docs/               policy reference
examples/           policy, nginx, Docker, Kubernetes and HAProxy examples
deploy/             systemd unit, logrotate rule
```

Three rules the code holds to:

- **Fail closed on configuration, open on traffic.** A broken policy refuses to start; an unparseable request falls back to `default` and never crashes.
- **Strict fields.** Unknown YAML keys are an error, so a typo cannot silently deactivate a rule.
- **Trust the connection, not the header.** Forwarded addresses count only from a trusted peer; every other request is judged by the address that opened the connection.
- **Shadow first.** Any new deployment runs in shadow mode until its log has been read.

## Contributing

Bug reports and policy ideas are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For anything security-related, use [SECURITY.md](SECURITY.md) instead of a public issue.

## License

MIT. See [LICENSE](LICENSE).
