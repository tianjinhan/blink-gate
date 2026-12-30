# policy.yaml reference (v1)

## 1. Shape

`policy.yaml` is the only input blink-gate takes. It answers one question per request: **let it in, send it to a challenge, or turn it away.**

```yaml
version: 1
default: challenge
mode: shadow
enforce_ratio: 1            # share of addresses the verdict is applied to
rules:
  - name: <unique rule name, required>
    action: allow | challenge | deny
    note: <optional, copied into the log>
    match:
      ua:       [<regex>, ...]
      ip:       [<address or CIDR>, ...]
      asn:      [<number>, ...]        # autonomous system numbers, requires -geoip-asn (§4)
      path:     [<regex>, ...]
      host:     [<regex>, ...]         # hostname (port, trailing dot stripped), see §4
      verified: [<provider>, ...]      # official ranges, reverse DNS or "challenge", see §4
```

## 2. Top-level fields

| Field | Required | Values | Default | Notes |
|---|---|---|---|---|
| `version` | yes | `1` | — | Rejected if it does not match, so an old file is never misread silently |
| `default` | no | `allow`/`challenge`/`deny` | `challenge` | Action for requests that match no rule |
| `mode` | no | `shadow`/`enforce` | `shadow` | Decide and log, or act on the decision |
| `enforce_ratio` | no | `0`–`1` | `1` | In `enforce` mode, the share of addresses whose verdict is applied; the rest are decided and logged as `enforced: false`. `0` is a dry run, `0.05` a cautious rollout. See §2.1 |
| `rules` | no | list | `[]` | See §3 |

The defaults are deliberately cautious: leaving `mode` out gives you `shadow` (nothing is blocked), leaving `default` out gives you `challenge` (unknown requests are not let through). A half-written file under-blocks rather than over-blocks.

### 2.1 `enforce_ratio`

A number between 0 and 1, only meaningful in `enforce` mode. It limits how much of the traffic the verdict is actually applied to, which is the difference between reading a log and changing what visitors see.

```yaml
mode: enforce
enforce_ratio: 0.05    # 5% of addresses get the verdict; 95% are logged as enforced: false
```

The decision is a hash of the visitor's address, not a random draw: an address is always inside the sample or always outside it, so no reader gets a page on one request and a wall on the next, and editing rules does not reshuffle the sample. An address that cannot be parsed never falls inside it, which errs towards letting people through.

Raise the number and reload (`systemctl reload blink`, or `kill -HUP`) rather than restarting: the policy is swapped atomically, in-flight requests keep the policy they started with.

### 2.2 Merging fragments from `-packs-dir`

`-policy` always points at the base file, which supplies `default`, `mode`, `enforce_ratio` and the leading rules. Passing `-packs-dir <dir>` appends rules from every top-level `.yaml`/`.yml` file in that directory (sorted by filename; subdirectories and dotfiles skipped):

- Pack files only contribute `rules`; their `default`, `mode` and `enforce_ratio` are ignored in favour of the base file's settings. A fragment may omit `version`, or set `version: 1`.
- Order is priority: base rules run first, then packs in filename order. Put local exceptions in the base file or in an earlier pack.
- Reusing a rule `name` is allowed only when the rule definitions are identical (the duplicate is dropped); a conflicting definition is a validation error that names both files.
- `SIGHUP` reloads the range table, then the base policy plus pack directory as one unit. `blink check -validate` and `blink replay` accept `-packs-dir` with the exact same merge semantics.

## 3. Rules

| Field | Required | Notes |
|---|---|---|
| `name` | yes | Unique. It appears as `rule` in the log, so make it describe the visitor group: `ai-training-crawlers` beats `rule1` |
| `action` | yes | `allow` / `challenge` / `deny` |
| `note` | no | One line, copied into the log |
| `match` | yes | At least one condition; an empty rule is rejected, since it would swallow all traffic |

### Matching semantics

- **Between rules:** top-down, **first match wins**. Order is priority; an `allow` above a `deny` wins.
- **Within a rule:** different fields are **AND**.
- **Within a field:** multiple values are **OR**.

A rule with both `ip` and `path` matches only when the address is in range **and** the path matches.

The most common mistake is putting your own allow rule below the content rules: with `path: ^/novel/` above `owner`, your own visits to the novel pages get challenged. Keep the owner rule first.

## 4. Condition fields

### `ua` — User-Agent regex

- Case-insensitive (the pattern is compiled with `(?i)`), so `gptbot` and `GPTBot` are the same.
- Matching is "contains", so `GPTBot` matches `Mozilla/5.0 (compatible; GPTBot/1.1)`.
- Add `^` / `$` yourself if you need an exact match.

```yaml
match:
  ua: ["GPTBot", "^curl/", "python-requests"]
```

### `ip` — address or CIDR

- Accepts `1.2.3.4`, `1.2.3.0/24`, `2001:db8::1`, `2001:db8::/32`.
- IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is normalised to IPv4.
- If the request address is unknown, the condition does not match.

### `path` — path regex

- Matched against the path **without** the query string: `/novel/1?utm=x` is matched as `/novel/1`.
- Case-sensitive, as paths are.

### `host` — the requested hostname

- Case-insensitive regex (compiled with `(?i)`).
- Matched against the hostname after dropping the port (`:443`), a trailing root dot and square brackets around IPv6 addresses, so `^example\.com$` matches both `example.com` and `example.com:8080`.
- Read from `X-Original-Host` (set by nginx), then `X-Forwarded-Host` when the peer is in `-trusted-proxies`, then the request's `Host` header.
- Useful when one gate serves several virtual hosts on different policies: match `^docs\.example\.com$` and combine with `path`, `ua` or `verified: ["challenge"]` to keep one host protected and another open.

### `verified` — the address is inside the crawler's own network, or a passed challenge

A User-Agent is a claim, and any client can make it. `verified` checks the claim
against the range file the provider publishes about itself:

```yaml
  - name: googlebot-real
    match:
      ua: ["Googlebot"]
      verified: ["googlebot"]
    action: allow

  - name: googlebot-fake          # same claim, later in the list, no range check
    match:
      ua: ["Googlebot"]
    action: deny
```

Order matters in the usual way: the first rule wins, so the verified allow rule
has to sit above the catch-all deny. A rule with only `verified` is valid, and
matches any address in that provider's ranges whatever it claims to be.

Providers come from two sources, and `blink verifiers` lists both:

- **Range table** (compiled into the binary): `googlebot`, `google-special`,
  `google-user`, `bingbot`, `gptbot`, `oai-searchbot`, `chatgpt-user`, `applebot`,
  `duckduckbot`. `-verifiers <file>` points the gate at a table you build
  yourself, and `make verifiers` refreshes the bundled one from the providers'
  own URLs. When `-verifiers` is set, the file is reloaded on `SIGHUP` and polled
  for content changes every `-verifiers-poll` (default `1m`, `0` disables).
  A candidate table is refused if it fails to parse or drops a range-table
  provider referenced by any policy `verified` rule, leaving the previous table
  in force. `-verifiers-max-age` (default `2160h`, 90 days, `0` disables) controls
  staleness warnings in the log and on `blink verifiers`.
- **Reverse DNS** (forward-confirmed, cached): `baiduspider` (`.baidu.com`,
  `.baidu.jp`) and `yandexbot` (`.yandex.ru`, `.yandex.net`, `.yandex.com`).
  These operators publish no range file and document reverse DNS plus a forward
  lookup as the check. The PTR name must end in one of the dotted suffixes and
  resolve back to the connecting address.
- **Built-in challenge pass** (`challenge`): matches when the request carries a
  valid `blink_pass` cookie issued by blink-gate itself after a proof of work or
  quiz answer (`serve -challenge`). It checks the cookie's HMAC signature,
  expiry and binding (`ip` by default). Combine with `host`, `path` or `ua` as
  usual, and place hard `deny` rules *above* the `challenge` pass rule so a bot
  that solves a challenge still cannot reach refused paths. With `serve -challenge`
  off, `verified: [challenge]` simply matches nothing.

A name that belongs to neither group (other than the built-in `challenge`
keyword) is a load error, so a typo cannot silently disable the rule.

**Reverse DNS never blocks a request.** In `serve`, `verified` reads a TTL cache
in memory. A cold or expired address is treated as not verified for that single
request (it falls through to later rules) and queued for one background lookup;
concurrent misses for the same address share that lookup. Confirmed answers are
cached for `-rdns-ttl` (default 12h), non-matching answers for
`-rdns-negative-ttl` (default 1h), and DNS errors or timeouts for 1m so a resolver
hiccup is not mistaken for a fake crawler. The cache caps at 65,536 entries and
drops new entries when full rather than evicting warm ones. `blink check` runs
the lookups synchronously for the providers the policy uses.

What it proves, and what it does not: the connection came from an address the
provider says is theirs (by published ranges or their own DNS zones). It does not
prove intent, and a rule that relies only on `verified` still lets an unverified
first request fall through to whatever rule sits below it.

### `asn` — autonomous system number

`asn` matches the autonomous system number of the client address against a MaxMind ASN database in `.mmdb` format (for example `GeoLite2-ASN.mmdb`, which you download from MaxMind under their license; blink-gate does not bundle an ASN database). Supply it with `-geoip-asn <file.mmdb>` on `blink serve`, `blink check` or `blink replay`.

- **All fields in a rule are AND.** `match: { asn: [16509], ua: ["GPTBot"] }` matches only when the client's ASN is `16509` *and* its User-Agent matches `GPTBot`. Values inside `asn` are OR.
- **Never silently ignored.** If no database is loaded, the address is invalid, or the database has no ASN record for it (lookup result `0`), the `asn` condition does not match and the rule falls through to later rules or `default`. An unknown address is never treated as matching an ASN rule. `serve` and `check` print a warning when a policy uses `asn` without a database attached.
- **Validation and reload.** ASNs must be integers in `1..4294967295` (`0`, negatives and values above `2^32-1` fail to compile). `serve` reads the `.mmdb` file into memory (no mmap, so replacing the file on disk cannot fault in-flight readers) and reloads it on `SIGHUP` together with the policy. If the `.mmdb` file is missing, corrupt or not an ASN database, the reload is refused and the previous policy and database keep serving.
- **Try an ASN without a file.** `blink check -policy policy.yaml -asn 16509 -ip 203.0.113.1` simulates a client from ASN `16509` (`-asn` overrides `-geoip-asn`). `blink check -validate -geoip-asn /path/GeoLite2-ASN.mmdb` also validates the database file and exits non-zero if it cannot be opened.
- **Offline replay.** `blink replay -geoip-asn <file>` evaluates `match.asn` against the given database and states this in its `notes:` section; without `-geoip-asn`, replay leaves `asn` conditions unmatched and says so in `notes:`.

## 5. Actions

| action | Status | Effect |
|---|---|---|
| `allow` | 200 | Request goes through |
| `challenge` | 401 | nginx hands it to the challenge endpoint you configured |
| `deny` | 403 | Refused here; the request never reaches the site and the content is never read |

In `shadow` mode all three become a 200, and the real decision is reported through the `X-Blink-Verdict` response header, so the log shows what *would* have happened.

`/check` also returns these headers on every response, which makes them usable for logging in nginx:

```
X-Blink-Verdict: allow | challenge | deny
X-Blink-Rule:    name of the rule that matched, or "default"
X-Blink-Mode:    shadow | enforce
X-Blink-Policy:  first 12 hex characters of the policy file's SHA-256
```

## 6. Validation

These stop the service at startup:

1. `version` is not `1`;
2. `default`, `mode` or `action` holds an invalid value;
3. a rule has no `name`, or two rules share one;
4. a rule has no `match` condition;
5. a regex or an address does not parse, or an `asn` number is outside `1..4294967295`;
6. **an unknown field appears** (for example `defualt` instead of `default`).

Item 6 is on purpose: a failed start is better than a typo that quietly disables a rule.

Warnings only: no `mode` (falls back to shadow), no `default` (falls back to challenge), `enforce_ratio` set while in `shadow` mode. At runtime, `serve` and `check` also warn when a policy uses `asn` without an ASN database loaded.

To run only this validation without starting the server, issuing DNS queries or needing `-ip`, use `blink check -validate -policy policy.yaml` (add `-packs-dir`, `-verifiers` and `-geoip-asn` if your deployment uses them; `-geoip-asn` is checked too).

## 7. A fuller example

```yaml
version: 1
default: challenge
mode: enforce

rules:
  - name: owner
    match:
      ip: ["203.0.113.10"]
    action: allow

  # Must sit above every deny: robots.txt is what tells crawlers your rules.
  - name: infrastructure
    match:
      path: ["^/robots\\.txt$", "^/sitemap", "^/.well-known/", "^/(feed|rss|atom)"]
    action: allow

  - name: search-engines
    match:
      ua: ["Googlebot", "Bingbot", "Baiduspider"]
    action: allow
    note: indexing

  - name: ai-training-crawlers
    match:
      ua: ["GPTBot", "CCBot", "ClaudeBot", "Bytespider", "PerplexityBot"]
    action: deny
    note: training crawlers

  - name: bulk-scraping-with-scripts
    match:
      path: ["^/novel/"]
      ua: ["curl", "python", "Go-http-client", "Wget"]
    action: deny
    note: scripted reading of long-form pages

  - name: heavy-content
    match:
      path: ["^/novel/", "^/essays/"]
    action: challenge
```

Note the absence of an `assets` rule. Images, CSS and JS are normally left out of the check in nginx (see the nginx example), so a rule for them would only be reached if that wiring is wrong.

## 8. Versioning

- `version: 1` is the only version today. If the semantics ever change, it becomes 2 and v1 files keep loading.
- Adding fields (say `country` or `method`) is backward compatible and does not change the version.
- `asn` going from "reserved" to "active" does not change the version either; existing files need no edits.

## 9. What lands in the decision log

One JSON object per request the gate judged.

| Field | Meaning |
|---|---|
| `ts` | RFC 3339 time, stamped when the line is written |
| `mode` | `shadow` or `enforce` |
| `host` | `X-Original-Host`, else the Host header, so several vhosts stay apart |
| `ip` | the address that was judged |
| `peer` | the address that actually connected; the two differ when a forwarded header was trusted |
| `ua`, `ua_len` | the first 512 bytes of the User-Agent, and its true length |
| `path`, `path_len` | the path without query string, its first 1024 bytes, and its true length |
| `verdict`, `rule`, `note` | what was decided, by which rule |
| `enforced` | whether that verdict was applied to this request: `false` in shadow mode, and in enforce mode for addresses outside `enforce_ratio` |
| `policy` | the short hash of the policy document that answered |
| `latency_us` | time spent deciding, in microseconds |

Two properties matter during a shadow week:

- **A record has a ceiling.** User-Agent, path and Host are cut at the limits above, so a visitor cannot fill the disk by sending an 8 KB header with every request. `ua_len` still tells you how big the original was.
- **The log never slows the check.** Writes happen on a background goroutine; when the queue is full, records are dropped and counted, and `blink serve` prints a line when the drop counter moves.
