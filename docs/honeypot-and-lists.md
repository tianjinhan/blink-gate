# Honeypots, local CIDR lists, country matching and `robots2policy` (v0.10.0)

Four rule-ecosystem features land together:

1. **Lightweight honeypot signal** — opt-in trap URLs, a hidden decoy link on the *challenge page only*, a bounded TTL in-memory reputation table, `match.honeypot`, `blink_honeypot_hits_total` and a `blink report` section.
2. **`blink robots2policy`** — convert a `robots.txt` `User-agent` group's `Disallow` / `Allow` lines into a blink-gate policy or `import:` fragment with exact `*` / `$` translation.
3. **`lists:` local CIDR lists + `match.ip_list`** — hot-reloadable prefix files loaded safely from inside the policy directory, queried with a binary search.
4. **`match.country`** — ISO country matching from a MaxMind GeoLite2-Country `.mmdb` database via `-geoip-country`.

Every feature is **off by default** when its flag or policy field is omitted, and `go.mod` gains zero new dependencies.

---

## 1. Honeypot signal

### What it does — and deliberately never does

- **Upstream `200` pages are never modified.** blink-gate never rewrites upstream HTML bodies. Real visitors, Googlebot rendering pages, and social-share previews see byte-identical upstream pages with zero honeypot markup — no SEO collateral damage.
- **The decoy link appears only on blink's built-in challenge page**, and only when `-honeypot` is enabled. It is rendered as:
  ```html
  <div class="blink-hp" aria-hidden="true"><a href="/trap/" rel="nofollow noreferrer" tabindex="-1">Site archive</a></div>
  ```
  Hiding comes from a rule appended to the page's **nonce-authorised `<style>` block** (`position:absolute;left:-10000px;top:-10000px;width:1px;height:1px;overflow:hidden`), **not** an inline `style="..."` attribute (which strict `style-src 'nonce-...'` CSP would block, exposing the link).
- **Trap responses are a tiny, fixed, non-recursive decoy page** (~195 bytes of HTML, status `200`) served by blink-gate itself and **never proxied upstream**:
  - No `<a>` links, no scripts, no external images or fonts — **zero link graph to crawl recursively**. We deliberately do *not* copy Anubis-style generated text/link forests.
  - Headers: `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`.
- **Pass-cookie holders are never penalised.** Two independent layers protect humans:
  1. In `server.Evaluate`, a request presenting a valid `blink_pass` cookie is **not recorded** into the reputation table and has `req.Honeypot = false`.
  2. In policy evaluation, `match.honeypot` additionally refuses to match any request whose `Passed` list already contains `challenge` — so even if another client on the same NAT `/24` triggered a trap, a visitor with a valid pass cookie is exempt.

### Reputation table rules

- Keys are **IP prefixes**: IPv4 **`/24`** (matches the same cookie-binding granularity so visitors behind a home or carrier NAT share a reputation bucket) and IPv6 **`/64`** (a single subscriber's typical prefix).
- **TTL** (`-honeypot-ttl`, default `30m`, minimum `10s`): each new trap visit refreshes the expiry. Once the TTL lapses, `Flagged` returns `false` and `match.honeypot: true` stops matching — **no permanent IP bans**.
- **Bounded memory**: 32 lock-striped shards, `MaxEntries` total prefixes (`-honeypot-max-entries`, default `65536`, minimum `256`). When a shard is full of unexpired entries it first reclaims expired slots and otherwise **refuses the new entry rather than evicting a live one**. A flood of random spoofed IPs therefore cannot cause memory growth or flush genuine trap hits out of the table. One shared table per process (not sharded across workers) keeps reputation consistent across connections.
- **What `match.honeypot: true` feeds into**: a signal for your policy — recommended as `weight` under `thresholds` (e.g. `weight: 25` against `thresholds.challenge: 25`), or a hard `action: challenge` rule placed after `challenge-pass`. You choose the penalty; merely enabling `-honeypot` without a `match.honeypot` rule only records logs and metrics.

### `robots.txt` handling

By default `-honeypot` **leaves the upstream `/robots.txt` completely untouched** so it cannot break your site's existing crawl directives. You have two choices:

- **Recommended when you already have a `/robots.txt`:** add `Disallow: /trap/` (or your custom `-honeypot-prefix`) to your site's existing `robots.txt` yourself.
- **`-honeypot-robots` flag:** blink-gate answers `/robots.txt` itself with a minimal file (`User-agent: *\nDisallow: /trap/\nAllow: /`) and never asks upstream. Only enable this when your upstream has no important crawl rules of its own.

Well-behaved crawlers (Googlebot, Bingbot) obey `Disallow` and never visit the trap — which is the point: **anyone who fetches `/trap/...` anyway is ignoring `robots.txt` or crawling raw HTML links without reading them.** Malicious bots that specifically read `robots.txt` looking for traps to avoid are a known blind spot of every honeypot; combine with UA/rDNS/rate signals rather than relying on it alone.

### Flags (`blink serve`)

| Flag | Default | Meaning |
|---|---|---|
| `-honeypot` | `false` | Enable the trap route, decoy link on challenge pages (requires `-challenge` or `-proxy-upstream`), TTL reputation table and `match.honeypot` evaluation |
| `-honeypot-prefix` | `/trap/` | URL path prefix (normalised to end in `/`; `/` and overlaps with `/challenge`, `/check`, `/healthz`, `/metrics`, `/robots.txt` are refused) |
| `-honeypot-ttl` | `30m` | How long a trap visit keeps an IP prefix flagged (`>= 10s`) |
| `-honeypot-max-entries` | `65536` | Upper bound on flagged prefixes held in memory (`>= 256`) |
| `-honeypot-robots` | `false` | Serve a minimal built-in `/robots.txt` with `Disallow` for the trap prefix instead of proxying `/robots.txt` |

In reverse-proxy mode (`-proxy-upstream`), trap and built-in `robots.txt` paths are intercepted **before** `Evaluate` proxy forwarding. In nginx `auth_request` mode, point a `location` block for your trap prefix to blink-gate (`proxy_pass http://127.0.0.1:9100` with `auth_request off` or route through `-proxy-upstream`), or simply let `-proxy-upstream` serve the whole site. For `-any-path` deployments behind an ingress that calls `/check`, traffic to trap URLs is also evaluated inside `Evaluate` so hits are still recorded (serving the decoy page body itself requires routing the trap prefix to the blink-gate HTTP listener).

### Observability

- **Decision log (`checklog`):** entries that matched honeypot state carry `"honeypot": true` (omitted otherwise). `blink replay` restores `Honeypot` from the log into `policy.Request` so candidate policies replay accurately.
- **Prometheus metric:** `blink_honeypot_hits_total` counts trap visits recorded *without* a valid pass cookie. The bundled Grafana dashboard (`integrations/grafana/blink-gate-overview.json`) includes a **Honeypot trap visits/s** panel.
- **`blink report`:** when honeypot-flagged requests exist in the log, a `honeypot` section prints flagged request count, distinct address count and top trap/request paths.

### Kubernetes / Helm (Chart `0.6.0+`)

```yaml
# values.yaml
extraArgs:
  - "-honeypot"
  - "-honeypot-prefix=/trap/"
  - "-honeypot-robots"
lists:
  tor.txt: |
    185.220.100.0/24
```

`lists:` files are written into the policy ConfigMap and mounted at `/etc/blink/lists/`, and changes to them update the `checksum/policy` pod annotation so the Deployment rolls automatically.

### Runnable example

- Docker Compose stack on `:18081`: `examples/honeypot/` (policy + CIDR list + upstream nginx + honeypot flags).
- Playwright real-browser E2E: `e2e/honeypot.spec.js` (verifies offscreen computed position, absence of inline styles, zero-link decoy page and inline challenge rendering on the original URL after a trap visit).

---

## 2. Local CIDR lists (`lists:` + `match.ip_list`)

```yaml
version: 1
default: allow
mode: enforce

lists:
  tor-exit:
    file: lists/tor-exit.txt   # relative to the directory containing policy.yaml
    format: cidr               # optional; only "cidr" (default) is supported

rules:
  - name: tor-challenge
    match:
      ip_list: [tor-exit]      # OR across multiple names in ip_list
    action: challenge
```

### File format and path safety

- **Plain text, one entry per line**: IPv4/IPv6 CIDR (`203.0.113.0/24`, `2001:db8::/32`) or bare IP (`203.0.113.9` → `/32`, `2001:db8::1` → `/128`). Blank lines and `# ...` comments (full-line or trailing after an entry) are ignored.
- **Any invalid line refuses the whole policy load** with an error naming the list, line number and offending text — a typo never silently empties a blocklist.
- **Path sandboxing (same rules as `import:`)**:
  - Only a relative path inside the base policy's directory (`rootDir` — resolved relative to the main `policy.yaml` directory, not relative to the sub-directory of an importing fragment or pack).
  - Absolute paths, `~`, Windows drive colons, NUL bytes, `..` lexical escapes, and symlinks whose `EvalSymlinks` target lands outside the real policy directory are all refused.
  - Target must be a regular file of **≤ 4 MiB** and contain no NUL bytes.
  - `policy.Parse` (in-memory, e.g. `blink` configmaps parsed directly in Go) refuses `lists:`; load from a policy file on disk with `policy.Load` / `blink serve -policy`.
- **Compact prefix table, binary search**: entries are masked and deduplicated; nested subnets contained inside an already kept larger prefix are removed (CIDR blocks are laminar: any two blocks are disjoint or nested). The resulting non-overlapping prefix slice is sorted by network address and queried by `sort.Search` (`O(log N)`) instead of regexes or linear scans.
- **Hash linkage**: the canonical merged prefix lists (sorted names, sorted prefixes) are folded into the policy SHA-256 hash. Semantically equivalent edits (reordering lines, adding a redundant subset, changing comments) keep the same hash; adding/removing a real network changes it.
- **Atomic `SIGHUP` reload**: `SIGHUP` re-reads `policy.yaml`, `import:` fragments, `-packs-dir`, every `lists:` file, and `-geoip-asn` / `-geoip-country` databases. If **any** CIDR list fails to load or references an undeclared list name, the whole reload is refused (`blink_policy_reloads_failed_total` incremented), and the **old policy plus its old CIDR lists stay in force** — the list never gets half-updated or emptied.

### Helm note

In the Helm chart (`0.6.0+`), put CIDR text under `values.yaml` `lists:` keys like `tor.txt`; the chart mounts them under `/etc/blink/lists/` so `policy.yaml` references `lists/tor.txt`.

---

## 3. Country matching (`match.country` + `-geoip-country`)

```yaml
rules:
  - name: high-risk-country-challenge
    match:
      country: [KP, IR]   # 2-letter ISO 3166-1 alpha-2 codes (case-insensitive in YAML, uppercased)
    action: challenge
```

- Load a **MaxMind Country `.mmdb`** (e.g. `GeoLite2-Country.mmdb` from MaxMind under their licence; blink-gate neither bundles nor auto-downloads it) via `-geoip-country <path>` on `blink serve`, `blink check` or `blink replay`.
- Reads `country.iso_code` (not `registered_country`), unwrapping IPv4-mapped IPv6 addresses. Like `internal/asn`, the file is read fully into memory (`maxminddb.FromBytes`) to avoid SIGBUS on file replacement.
- **Fails to "unknown" (`""`), never a match**: no database loaded, invalid client IP, address absent from the database (e.g. private ranges) or lookup error all yield `""`, which never equals a 2-letter rule code. If a policy uses `country` without a database attached, `serve`, `check` and `replay` print an explicit warning.
- **Validation and `SIGHUP`**: YAML codes must be exactly 2 ASCII letters (`A–Z` after uppercasing); duplicates are removed. `country.Open` verifies `DatabaseType` contains `country` — passing an ASN `.mmdb` fails startup (or refuses `SIGHUP` reload, keeping the previous policy and country DB running).
- **Simulate in CLI without an `.mmdb`**:
  ```bash
  blink check -policy policy.yaml -country CN -ua "Mozilla/5.0" -path /
  # With real database file:
  blink check -policy policy.yaml -geoip-country /usr/share/GeoIP/GeoLite2-Country.mmdb -ip 203.0.113.9
  # Replay historical logs with country lookup (re-evaluated from logged client IPs against this database):
  blink replay -policy candidate.yaml -geoip-country /usr/share/GeoIP/GeoLite2-Country.mmdb -log decisions.jsonl
  ```

---

## 4. `blink robots2policy`

Converts a `robots.txt` group into blink-gate rules. Only converts rules to `match.path` regexes; blink-gate rules match on **path without the query string**.

### Usage

```bash
# From a URL or local file or stdin ('-'), into a file or stdout ('-'):
blink robots2policy -input https://example.com/robots.txt -user-agent '*' -action challenge -out policy.yaml
blink robots2policy -input ./robots.txt -user-agent Googlebot -action deny -mode shadow > gbot.yaml
curl -s https://example.com/robots.txt | blink robots2policy -action deny -out policy.yaml

# Emit a fragment usable directly with `import:` in your main policy.yaml:
blink robots2policy -input robots.txt -user-agent '*' -action challenge -fragment -out fragments/robots.yaml
```

```yaml
# main policy.yaml importing the generated fragment:
version: 1
default: allow
mode: enforce
rules:
  - name: pass-first
    match: { verified: [challenge] }
    action: allow
  - import: fragments/robots.yaml
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `-input` | `-` (stdin) | Local file path, `http(s)://` URL (15s timeout, HTTP `200` required, ≤ 16 MiB body) or `-` |
| `-user-agent` | `*` | `User-agent` group token, exact match case-insensitively (a group with multiple `User-agent:` lines matches any of its tokens) |
| `-action` | `challenge` | Action applied to `Disallow` entries (`allow`, `challenge` or `deny`) |
| `-mode` | `shadow` | Policy mode for full-policy output (`shadow` or `enforce`; `shadow` default so converting a robots file cannot suddenly block real users before you review it) |
| `-default` | `allow` | Default action for full-policy output |
| `-fragment` | `false` | Emit only `version: 1` + `rules:` so output loads directly via `import:` (ignores `-mode` and `-default`) |
| `-out` / `-o` | `-` (stdout) | Output path; written atomically via temp file + rename, so a failed conversion **never truncates or half-writes an existing file** |

Progress, warnings and stats go to **stderr**, so stdout is always pure YAML.

### Exact pattern translation (`*` and `$`)

robots.txt patterns are **prefix matches** on the path with two special tokens: `*` (any sequence of characters, including empty) and a trailing `$` (end-of-string anchor). Our converter uses `regexp.QuoteMeta` on every literal segment between `*`, joins with `.*`, prepends `^`, and appends `$` **only** when the pattern's final character is `$`:

| robots.txt line | Generated regex | Matches | Does not match |
|---|---|---|---|
| `Disallow: /admin` | `^/admin` | `/admin`, `/admin/x`, `/administrator` | `/public/admin` |
| `Disallow: /admin$` | `^/admin$` | `/admin` only | `/admin/`, `/admin/x` |
| `Disallow: /tmp/*/a` | `^/tmp/.*/a` | `/tmp/x/a`, `/tmp/1/2/a` | `/tmp/x/b` |
| `Disallow: /*/a$b` | `^/.*/a\$b` (middle `$` is literal) | `/x/a$b` | `/x/ab` |
| `Disallow: /a+b(c).pdf$` | `^/a\+b\(c\)\.pdf$` | `/a+b(c).pdf` | `/a+b(c)Xpdf` |
| `Disallow: /file.txt` | `^/file\.txt` | `/file.txt` | `/fileXtxt` |
| `Disallow:` (empty) | *(skipped, never emitted)* | nothing — empty `Disallow` means "allow everything" | never becomes `^` |
| `Disallow: *.pdf` (no leading `/`) | *(skipped with a stderr warning)* | — | — |

Also note: patterns containing a literal `?` are converted faithfully (`\?`), but blink-gate `match.path` deliberately excludes the query string, so such a rule will usually never match — `robots2policy` emits a stderr warning whenever it sees `?`.

### Group selection, ordering and edge cases

- **Group selection is exact-token only**: `-user-agent Googlebot` converts groups whose `User-agent:` lines include `googlebot` (case-insensitive). It does **not** silently merge `User-agent: *` rules into Google's group — matching real crawler behaviour differs by engine, so choose explicitly (`-user-agent '*'` is the common default). If the requested UA is absent, the command errors and lists every UA group found in the file.
- **Comment stripping, CRLF and BOM**: UTF-8 BOM, `\r\n` line endings and `#` comments are handled. `Sitemap:`, `Crawl-delay:` and unknown directives are ignored.
- **Ordering**: `Allow:` rules become `action: allow` hard rules placed **first**, then `Disallow:` rules, each sorted from most specific (longest literal portion) to broadest (with `$`-anchored ties first, then original order). In blink-gate's first-match hard-rule order, `Allow: /admin/public$` therefore beats `Disallow: /admin`.
- **Compilation check before write**: every output is run through `policy.Parse` before it is written anywhere, guaranteeing it loads.

---

## What is intentionally not in v0.10.0

- **No recursive "data-poisoning" text forests or endless link graphs.** Trap pages are tiny, fixed and link-free by design — we do not want to burn upstream bandwidth, pollute real search indexes or risk accidentally trapping a human who follows a link.
- **No lightweight automation probes (e.g. `navigator.webdriver` beacon) in this release.** The original plan left that step conditional on runtime data from the honeypot and scoring rollout. Enabling client-side probes can misclassify privacy-hardened browsers and Selenium users on shared corporate browsers; we defer it to the v1.0.0 review and only consider non-blocking weight signals (never hard `deny`) if data justifies it.
- **No JA3/JA4 or external IP reputation DB.** Reputation is strictly in-memory, per-process, prefix-scoped and TTL-limited.
