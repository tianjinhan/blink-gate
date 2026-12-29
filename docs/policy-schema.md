# policy.yaml reference (v1)

## 1. Shape

`policy.yaml` is the only input blink-gate takes. It answers one question per request: **let it in, send it to a challenge, or turn it away.**

```yaml
version: 1
default: challenge
mode: shadow
rules:
  - name: <unique rule name, required>
    action: allow | challenge | deny
    note: <optional, copied into the log>
    match:
      ua:   [<regex>, ...]
      ip:   [<address or CIDR>, ...]
      asn:  [<number>, ...]        # reserved in v0.1, see §6
      path: [<regex>, ...]
```

## 2. Top-level fields

| Field | Required | Values | Default | Notes |
|---|---|---|---|---|
| `version` | yes | `1` | — | Rejected if it does not match, so an old file is never misread silently |
| `default` | no | `allow`/`challenge`/`deny` | `challenge` | Action for requests that match no rule |
| `mode` | no | `shadow`/`enforce` | `shadow` | Decide and log, or act on the decision |
| `rules` | no | list | `[]` | See §3 |

The defaults are deliberately cautious: leaving `mode` out gives you `shadow` (nothing is blocked), leaving `default` out gives you `challenge` (unknown requests are not let through). A half-written file under-blocks rather than over-blocks.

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

### `asn` — autonomous system number (reserved in v0.1)

`asn` is parsed, validated and reported as a warning, but **does not take part in matching**, because v0.1 does not load an ASN database.

- A rule that uses only `asn` is marked inactive and skipped — it will not over-block.
- A rule that uses `asn` together with other conditions keeps working on those other conditions.

When the ASN database lands in v0.3, the same file starts working with no edits.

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
5. a regex or an address does not parse;
6. **an unknown field appears** (for example `defualt` instead of `default`).

Item 6 is on purpose: a failed start is better than a typo that quietly disables a rule.

Warnings only: no `mode` (falls back to shadow), no `default` (falls back to challenge), `asn` present but inactive.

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
| `policy` | the short hash of the policy document that answered |
| `latency_us` | time spent deciding, in microseconds |

Two properties matter during a shadow week:

- **A record has a ceiling.** User-Agent, path and Host are cut at the limits above, so a visitor cannot fill the disk by sending an 8 KB header with every request. `ua_len` still tells you how big the original was.
- **The log never slows the check.** Writes happen on a background goroutine; when the queue is full, records are dropped and counted, and `blink serve` prints a line when the drop counter moves.
