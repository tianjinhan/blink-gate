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
    action: allow | challenge | deny  # OR use weight: <int> with top-level thresholds (§2.4)
    challenge: {method: pow, bits: 22}  # optional, only with action: challenge (§3)
    note: <optional, copied into the log>
    match:                             # conditions to match (see §4)
      ua:       [<regex>, ...]
      ip:       [<address or CIDR>, ...]
      asn:      [<number>, ...]        # autonomous system numbers, requires -geoip-asn (§4)
      path:     [<regex>, ...]
      host:     [<regex>, ...]         # hostname (port, trailing dot stripped), see §4
      method:   [<HTTP method>, ...]   # e.g. POST, PUT — case-insensitive in policy (§4)
      headers:  {<header name>: [<regex>, ...], ...}
      query:    {<query key>: [<regex>, ...], ...}
      css_load: true | false           # CSS-probe cookie seen, requires -css-probe (§4)
      verified: [<provider>, ...]      # official ranges, reverse DNS or "challenge", see §4
    exclude:                           # optional: same fields as match; when exclude ALSO matches, this rule is skipped (§3)
    simulation: true                   # optional: shadow simulate (true) or canary ratio 0..1 / {ratio: 0.2} (§3)

plugins:                     # optional WebAssembly plugins (§2.6)
  - name: <plugin name>
    wasm: <relative path to .wasm>
    config: <optional string passed to plugin>
    on_error: skip            # skip | allow | challenge | deny

  # Instead of an inline rule, pull in a built-in or local fragment (§2.3):
  - import: builtin:keep-internet-working

# Optional rule-name filter applied after imports and -packs-dir merging (§2.8, base policy only):
# ignore_rules: [bi-dotenv-deny]

# Optional active behavior scoring with decay (§2.9, base policy only):
# behavior:
#   half_life: 5m
#   penalties: {honeypot: 15, challenge_fail: 10, rate_limit: 5, deny: 5, challenge: 0}
#   thresholds: {challenge: 30, deny: 60}

# Optional score bands on top of thresholds (§2.4):
# thresholds:
#   challenge: 20
#   deny: 80
#   tiers:
#     - {min_score: 20, max_score: 49, action: challenge, method: pow, bits: 14}
#     - {min_score: 50, action: challenge, method: quiz}
```

## 2. Top-level fields

| Field | Required | Values | Default | Notes |
|---|---|---|---|---|
| `version` | yes | `1` | — | Rejected if it does not match, so an old file is never misread silently |
| `default` | no | `allow`/`challenge`/`deny` | `challenge` | Action for requests that match no rule |
| `mode` | no | `shadow`/`enforce` | `shadow` | Decide and log, or act on the decision |
| `enforce_ratio` | no | `0`–`1` | `1` | In `enforce` mode, the share of addresses whose verdict is applied; the rest are decided and logged as `enforced: false`. `0` is a dry run, `0.05` a cautious rollout. See §2.1 |
| `rules` | no | list | `[]` | Inline rules and/or `- import:` entries (§3, §2.3) |
| `thresholds` | no | mapping `{challenge: <int>, deny: <int>}` | unset | Enables score mode with `weight` rules (§2.4) |
| `limits` | no | mapping | unset | Bounded per-client request rate limit (§2.5) |
| `plugins` | no | list | `[]` | Declares WebAssembly plugin modules referenced by rule `plugin` (§2.6) |
| `lists` | no | mapping `{name: {file: <rel path>, format: cidr}}` | `{}` | Local CIDR list files for `match.ip_list` (§2.7). Only allowed when loading a policy from a file on disk |
| `ignore_rules` | no | list of rule names | `[]` | Removes rules by name after `import:` expansion and `-packs-dir` merging, before compilation (§2.8). Base policy file only; unknown names log a warning. `null` is rejected (only `ignore_rules: []` means empty) |
| `behavior` | no | mapping | unset | Active per-client decaying penalty score and `challenge`/`deny` escalation thresholds (§2.9). Base policy file only |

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
- Pack files (and rules inside them) may use `import: builtin:<name>` only — local relative `import:` paths are accepted **only inside the base policy file** loaded from disk, never inside pack fragments or in-memory strings.

### 2.3 `import:` — built-in rule packs and local fragments

A rule-list entry with `import:` pulls in another fragment's `rules` and expands them **in place**, keeping their exact order relative to surrounding rules:

```yaml
rules:
  - name: owner
    match: { ip: ["203.0.113.10"] }
    action: allow
  - import: builtin:keep-internet-working
  - import: packs/local-training-deny.yaml   # relative to the base policy file
```

An entry with `import:` must set **nothing else** (`name`, `action`, `weight`, `challenge`, `plugin`, `note`, `match`, `exclude` and `simulation` must all be omitted). Fragments on disk may contain only `version` (optional, must be `1` if present) and `rules:` — a fragment that tries to set `default`, `mode`, `enforce_ratio`, `thresholds`, `limits`, `ignore_rules` or `behavior` is rejected, so an imported file can never flip your site out of `shadow` mode.

Two kinds of import source exist:

1. **`builtin:<name>`** — compiled into the binary. Works everywhere (`policy.yaml` on disk, `-packs-dir` fragments, `blink check -validate`, and in-memory policy strings). Run `blink builtins` to list names and summaries, and `blink builtins <name>` to print the exact YAML fragment so you can read (or copy) what it does before importing it.
2. **Relative local path** — e.g. `rules/ai-deny.yaml`, relative to the directory of the **base policy file** only. Paths are rejected if they are absolute, start with `~`, `\\` or contain `:` in the first segment, end in anything other than `.yaml`/`.yml`, contain NUL bytes, or resolve (lexically or through symlinks, via `filepath.EvalSymlinks`) outside the base policy file's directory. Symlinks *within* that directory are fine. Files must be regular files of at most 1 MiB; `import` chains are limited to 16 levels and cycles are detected and rejected.

Duplicate rule names across imported and inline rules follow the same rule as `-packs-dir`: an identical definition is deduplicated; a conflicting definition fails to load with an error naming both source locations.

Built-in pack names (`blink builtins` is authoritative):

| Name | What its rules do |
|---|---|
| `keep-internet-working` | `allow` for `robots.txt`, sitemaps and `/.well-known/` |
| `search-verified-allow` | `allow` verified `googlebot`, `bingbot`, `duckduckbot` (range table) and `baiduspider`, `yandexbot` (reverse DNS) |
| `ai-training-deny` | `deny` training-crawler User-Agents (`GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider`, etc.; `OAI-SearchBot` is deliberately excluded) |
| `ai-training-challenge` | Same training-crawler list, `challenge` instead of `deny` |
| `ai-assistants-challenge` | `challenge` assistant/user fetchers (`ChatGPT-User`, `Claude-User`, `Perplexity-User`, etc.) |
| `sensitive-files-deny` | `deny` paths probing `.env`, `.git`, `.aws`, `.ssh`, `.hg`, `.svn` |

**Policy hash and `import`:** a policy with no `import:` keeps its exact historical hash — the SHA-256 of the raw file bytes. Once a policy uses `import:`, the hash is computed over the fully expanded YAML document (`yaml.Marshal` of the parsed file), so changing an imported fragment changes the policy hash reported in `policy` and `X-Blink-Policy` (and therefore triggers a clean reload fingerprint change on `SIGHUP`).

### 2.4 `thresholds` and `weight` — optional scoring mode

Without `thresholds`, blink-gate uses pure **first-match** evaluation. When top-level `thresholds` is present, evaluation works in two passes:

1. **Hard `action` rules run first**, in list order. The first matching rule with an explicit `action:` wins immediately — its verdict is final and unweighted.
2. If no `action` rule matched, blink-gate sums the `weight:` of **every** matching `weight` rule (weights are integers, positive or negative), then compares the total:
   - `thresholds.deny > 0` and `score >= deny` → `deny` with rule name `score-deny` (the hard deny ceiling always wins — a tier can never downgrade it into a solvable challenge);
   - otherwise, if the score falls inside a `tiers` interval → that tier's verdict with rule name `score-tier` (and tier `method`/`bits` on challenges);
   - otherwise `thresholds.challenge > 0` and `score >= challenge` → `challenge` with rule name `score-challenge` (using server default method/bits);
   - otherwise the policy's `default` action with rule name `score-default`

```yaml
version: 1
default: allow
mode: shadow
thresholds:
  challenge: 20
  deny: 50
rules:
  - name: owner
    match: { ip: ["203.0.113.10"] }
    action: allow            # hard allow: checked in pass 1, score never overrides it
  - name: datacenter-asn
    match: { asn: [16509] }
    weight: 25
  - name: automation-ua
    match: { ua: ["curl", "python-requests"] }
    weight: 15
  - name: sensitive-page
    match: { path: ["^/admin"] }
    weight: 20
```

Thresholds must be non-negative integers with at least one `> 0`; when both are `> 0`, `deny` must be greater than `challenge`. A rule must set either `action` **or** `weight`, never both; `weight` without `thresholds` is a validation error, and when `thresholds` is set every non-import rule must carry one of the two. Scored responses include the `X-Blink-Score` header on `/check` and a `score` field in the decision log (and the score breakdown in `note`).

#### `tiers` — integer score bands inside `thresholds`

`thresholds.tiers` is an optional list of intervals `{min_score, max_score, action, method, bits}` — plain integers, never CEL or expressions:

- `min_score` and `max_score` are **inclusive** bounds (`min_score <= score <= max_score`); either side may be omitted to leave that end open (`min_score: 50` with no `max_score` means `score >= 50`). Each tier must set at least one bound. Bounds must be within `-1000000..1000000`, and `min_score <= max_score`.
- Intervals must **not overlap**. Scores outside every tier fall through to the ordinary `thresholds.challenge` / `thresholds.deny` checks above, so `tiers` refines selected score bands rather than requiring you to cover the whole integer line.
- `action` defaults to `challenge` and may be `allow`, `challenge` or `deny`. `method` (`pow`, `quiz` or `metarefresh`, default `pow` for challenges with no default override) and `bits` (`4..30` for `pow`, or omitted to use server default / mobile bits) follow the same rules as rule-level `challenge:` below and are only allowed when the tier's action is `challenge`.

Example: scores `10..24` get a light 14-bit puzzle, `25..39` get an arithmetic quiz, `40..59` get a 22-bit puzzle, and `score >= 60` is still denied hard by `thresholds.deny`.

```yaml
thresholds:
  challenge: 20
  deny: 60
  tiers:
    - {min_score: 10, max_score: 24, action: challenge, method: pow, bits: 14}
    - {min_score: 25, max_score: 39, action: challenge, method: quiz}
    - {min_score: 40, max_score: 59, action: challenge, method: pow, bits: 22}
```

Full flow and proxy/nginx behaviour: [`docs/tiered-challenge-and-proxy.md`](tiered-challenge-and-proxy.md).

### 2.5 `limits` — bounded per-client leaky bucket

`limits:` adds a stateless-looking-but-bounded rate limiter on top of policy verdicts. It uses an in-memory leaky bucket per client key (refilled continuously at `rate_per_min` tokens per minute, holding up to `burst` tokens), sharded into 32 mutex-guarded maps with a hard memory cap so unauthenticated traffic cannot exhaust RAM.

```yaml
limits:
  rate_per_min: 60        # required: tokens per minute (>= 1)
  burst: 20               # optional, default = rate_per_min (>= 1)
  key: ip                 # optional: ip (default) or ip_prefix (IPv4 /24, IPv6 /48)
  action: challenge       # optional: challenge (default) or deny — never allow
  max_entries: 65536      # optional, default 65536 (minimum 256)
  ttl: 10m                # optional idle expiry (default 10m, >= 1s)
  exempt_paths: ["^/robots\\.txt$"]  # optional regexes excluded from limiting
```

Semantics and guardrails:

- The limiter runs **after** normal policy matching: if a rule returns `deny`, `deny` stays `deny`; otherwise when the bucket is empty the verdict is overridden by `limits.action` with rule name `rate-limit`.
- **Never a challenge loop:** requests that already carry a valid pass cookie (`verified: [challenge]` satisfied) are exempt from `limits`, as are invalid client IPs and paths matching `exempt_paths`. Pass-cookie visitors never get trapped re-challenging on the endpoint that verifies challenges.
- **Bounded memory:** each of the 32 shards caps its entry count. When a shard is full it first evicts expired entries, then drops the oldest sampled entry — memory use stays within `max_entries` buckets regardless of how many spoofed addresses hit the gate.
- **Clock safety:** negative elapsed time (clock step backwards) is clamped to zero; `SIGHUP` rebuilds limiter state atomically with the rest of the policy.
- **Offline replay:** `blink replay` simulates the limiter using each log line's `ts` timestamp (and says so in `notes:`). `blink check` does not simulate limiter state.

### 2.6 `plugins` — WebAssembly plugins (ABI v1)

`plugins` lets rules delegate custom logic to a sandboxed WebAssembly module written in C, Rust or TinyGo and executed in-process by wazero.

Each entry under `plugins:` supports:

- `name` (required, unique): `1–64` characters of letters, digits, `_` or `-`, starting with a letter or digit.
- `wasm` (required): relative `.wasm` path inside the policy directory. Lexical `..` checks and `filepath.EvalSymlinks` containment checks prevent escapes and symlinks pointing outside. Files must be regular files of 1 B to 16 MiB.
- `config` (optional): string passed verbatim to the plugin as its `config` input field.
- `on_error` (optional): `skip` (default), `allow`, `challenge` or `deny` — fallback verdict when the plugin times out, traps or returns an invalid token.
- `timeout_ms` (optional): wall-clock timeout per call in milliseconds, `1..1000`; default `100`.

Only rules with `plugin: <declared-name>` may reference declared plugins; referencing an undeclared name fails compilation. Rules packs from `-packs-dir` may reference main-file plugins by name, but pack fragments themselves cannot declare `plugins`. Local `.wasm` paths require loading policy from disk (`Load`), so `Parse` (in-memory) refuses `plugins:`.

Plugin verdict tokens: `match` uses the rule's `action` (or `weight` in score mode); `skip` leaves the request to subsequent rules; `allow`/`challenge`/`deny` return that verdict directly on rules without `weight`. Plugin binary SHA-256 digests are mixed into the policy hash when `plugins:` is present; policies without `plugins:` keep their exact previous hash.

Full ABI specification, input encoding, SDKs and examples: [wasm-plugins.md](wasm-plugins.md).

### 2.7 `lists:` — local CIDR list files

`lists:` declares named CIDR files (relative paths inside the policy file's directory, no `..` escape, symlinks must stay inside the real policy directory, regular files ≤ 4 MiB, format `cidr` or omitted). Each file holds one CIDR or bare IP per line with optional `#` comments. Nested prefixes are merged and stored in a sorted, non-overlapping array queried by binary search.

- Referenced in rules via `match: { ip_list: [name1, name2] }` (OR across names). Naming an undeclared list fails policy compilation and names the available lists in the error.
- CIDR list contents are folded into the policy hash after canonical merging. Policies without `lists:` keep their historical hash.
- Reloaded atomically on `SIGHUP`: a missing, unreadable, oversized or syntactically invalid list file (or a path escaping the policy directory) **refuses the whole policy reload**, keeping the previous policy and its previous CIDR lists serving.

### 2.8 `ignore_rules` — disable named rules without editing fragments

`ignore_rules: [<rule name>, ...]` filters out rules by their final compiled name **after** `import:` fragments and `-packs-dir` files are merged into `rules:`, and before duplicate-name checks and compilation. It works on inline rules, rules expanded from `builtin:` or local `import:` fragments, and rules merged from `-packs-dir`. Inline-only and offline tools (`blink check -validate`, `blink test`, `blink replay`, doctor) use the exact same filter.

- Every entry must be a non-empty string. An explicit YAML `ignore_rules:` with `null` value is rejected (write `ignore_rules: []` to clear it).
- Names that match no rule do **not** fail loading; blink emits a warning (`ignore_rules names rule "<name>" which is not present after imports/packs; nothing to ignore`) so a typo or a rule renamed in an upstream pack is visible in logs without taking the gate down. When rules are removed, a warning lists them (`ignore_rules disabled N rule(s): ...`).
- Filtering changes the active rule set (so omitted `ignore_rules` never changes policy hash, while an effective filter removes those rules from compilation). Use it to drop one rule from a built-in or shared pack instead of forking the pack.

### 2.9 `behavior` — decaying active penalties and escalation

`behavior:` adds a bounded, in-memory penalty ledger per client key on top of stateless policy rules (fail2ban/CrowdSec-style short-term memory without an external daemon):

```yaml
behavior:
  half_life: 5m            # duration >= 1s (default 10m): score halves after this interval
  key: ip                  # ip (default, per IP) | ip_prefix (IPv4 /24, IPv6 /64)
  max_entries: 65536       # >= 256; sharded 32 ways (>= 8 buckets per shard); full shards drop only dead entries (score < 0.05)
  penalties:
    honeypot: 10           # added only on a request that ACTUALLY hits a trap (not from cached honeypot flag)
    challenge_fail: 10     # added from the built-in challenge endpoint when a solve fails (needs -challenge)
    rate_limit: 5          # added on a request rejected by limits:
    deny: 5                # added on a policy deny verdict (admin-ban returns before scoring)
    challenge: 0           # added on a policy challenge verdict (explicit 0 disables)
  thresholds:
    challenge: 30          # score >= 30 escalates allow -> challenge
    deny: 60               # score >= 60 escalates allow/challenge -> deny (thresholds block is REQUIRED, >=1 entry)
  exempt_paths:
    - "^/healthz$"
```

Semantics and anti-poisoning guarantees:

- **Feedback-loop safe**: the score delta added by this request is computed from the verdict produced by `rules` + `limits` **before** behavior escalation is applied — behavior-denied requests never pile more `deny` penalties onto themselves on every retry. A policy `deny` is never downgraded by behavior; only `allow` (and `challenge` when reaching `thresholds.deny`) is escalated. Escalated verdicts carry rule name `behavior-challenge` or `behavior-deny` in `Verdict.Rule` / `X-Blink-Rule` and logs.
- **Exemptions**: clients presenting a valid challenge pass cookie (`verified: [challenge]` present, or exempt via `exempt_paths`) are **neither scored nor penalised** and never get behavior-escalated (`BehaviorScore` left unset).
- **Penalties optional pointers**: omitting a key in `penalties:` uses the defaults shown above (`deny: 5`, `challenge: 0`, `honeypot: 10`, `rate_limit: 5`, `challenge_fail: 10`); setting a key explicitly to `0` disables that source. All values must be `0..1000000` integers. `challenge_fail` events only fire from the live challenge server (`-challenge`) and are ignored for pass-cookie holders.
- **Decay & bounds**: entries decay exponentially by `half_life` (`exp(-ln2 * dt / half_life)`), so a quiet client naturally drops below thresholds without timers or cleanup goroutines. Each of 32 shards holds up to `max(8, ceil(max_entries/32))` buckets; when a shard is full and an unseen key arrives, blink only evicts entries already decayed below `0.05` — never a live entry — so random-IP floods cannot flush real penalties. Unexpired manual bans are bounded separately (`4096` max, live entries never evicted by floods).
- **Lifetime & concurrency**: scores and manual bans live in process memory. They survive `SIGHUP` policy reloads (inherited into the next compiled policy before atomic swap) and are cleared on process restart. Full per-shard mutexes make concurrent updates race-free. `thresholds` is required and must set `challenge` or `deny` to a positive integer; when both are > 0, `deny` must be greater than `challenge`. Pass-cookie holders and manual admin bans short-circuit earlier (a manual ban overrides every other verdict, including pass cookies).
- **Manual ban resolution**: targets are canonicalised to a masked prefix — a bare address becomes `/32` or `/128`, and an IPv4-mapped IPv6 target (`::ffff:a.b.c.d`) is shifted into IPv4 space, which requires `/96` or longer; anything shorter is **rejected** instead of stored as a ban that can never match. When several manual bans cover the same client the **longest prefix wins**, so `blink admin ban 10.0.0.7` narrows a single host inside a `10.0.0.0/16` ban, and removing that host ban falls back to the wider one. Equal-length hits resolve by key order, so the reported `action`/`reason` never depends on map iteration order.

## 3. Rules

| Field | Required | Notes |
|---|---|---|
| `name` | yes | Unique. It appears as `rule` in the log, so make it describe the visitor group: `ai-training-crawlers` beats `rule1` |
| `action` | yes, unless `weight` or `import` is set | `allow` / `challenge` / `deny`. Mutually exclusive with `weight` |
| `note` | no | One line, copied into the log |
| `match` | yes unless `plugin` is set | At least one condition when `plugin` is not set; an empty rule with no plugin is rejected, since it would swallow all traffic |
| `weight` | no | Integer score delta (positive or negative); requires top-level `thresholds` (§2.4) |
| `challenge` | no | Mapping `{method: pow\|quiz\|metarefresh, bits: 4..30}` customising how this challenge is run; only valid with `action: challenge` |
| `import` | no | `builtin:<name>` or a relative fragment path; must be the only key on the entry (§2.3) |
| `plugin` | no | Name of a plugin declared under top-level `plugins:`. Runs after non-plugin `match` conditions pass; without `match:` it runs on every request reaching the rule |
| `exclude` | no | Same condition fields as `match` (§4), must be non-empty. If `match` (or `plugin`) matches **and** `exclude` matches, this rule does not fire (it acts as a per-rule allowlist exception). `verified` inside `exclude` also supports `challenge` |
| `simulation` | no | `true` / `false`, a number `0..1` (ratio), or `{ratio: <0..1>}`. Runs the rule as shadow/canary (see below) |

### Matching semantics

### `challenge:` on a rule — per-rule method and difficulty

Only allowed when `action: challenge` (rejected on `allow`, `deny` and `weight` rules — use `tiers` for weights):

```yaml
- name: aggressive-scrapers
  match: { ua: ["python-requests", "Scrapy"] }
  action: challenge
  challenge:
    method: pow       # pow (default) | quiz | metarefresh
    bits: 22          # optional 4..30 leading-zero bits for pow; omit for server/mobile default
```

- `method` defaults to the server default method when omitted (in hints, an empty method resolves to `-challenge-default-method`). `quiz` renders the arithmetic/word quiz form straight away with the PoW card hidden; `metarefresh` sends the visitor to the no-JS meta-refresh flow.
- `bits` is only valid with `method: pow`; omit it for quiz/metarefresh. Unknown keys inside `challenge:` are refused (`KnownFields`).
- The difficulty hint travels from `/check` to `/challenge` in an **HMAC-signed, IP-prefix-bound `X-Blink-Challenge-Hint` token** (60s TTL), not as plain URL numbers. In nginx `auth_request` setups forward it with `auth_request_set $blink_hint $upstream_http_x_blink_challenge_hint;` and `error_page 401 = /challenge?next=$uri&hint=$blink_hint;` (already wired in the built-in challenge nginx examples). Editing `bits` in the URL invalidates the signature, and `/challenge` then serves the **global default difficulty** (and ignores `?method=`) instead of your custom setting. With `-proxy-upstream` blink-gate does this hand-off internally. See [`docs/tiered-challenge-and-proxy.md`](tiered-challenge-and-proxy.md).

- **Between rules:** by default top-down, **first match wins**. Order is priority; an `allow` above a `deny` wins. With `thresholds:` configured, explicit `action` rules still win first-match in pass 1, and `weight` rules accumulate in pass 2 (§2.4).
- **Within a rule:** different fields are **AND**.
- **Within a field:** multiple values are **OR**.
- **`exclude` veto:** a rule matches its base condition only when `match` (and `plugin`, if set) matches AND (`exclude` is absent OR `exclude` does not match). `exclude` is never a separate rule or action.

#### `simulation:` on a rule — shadow logging and single-rule canary rollout

- `simulation: true` (or `0`): the rule still **evaluates and records** matches (`Verdict.Simulated` — up to 8 per request, exposed via `X-Blink-Simulated: <comma-separated rule names>` on `/check`, `simulated` array in JSONL decision logs, `blink admin rules` counters, and `blink test` rule coverage via `expect.simulated_rule`), but its `action`/`weight` is **not** applied to the request's verdict — evaluation continues to later rules / `default`.
- `simulation: <r>` or `simulation: {ratio: <r>}` with `0 < r < 1`: a deterministic hash of `"blink.rule-sim.v1/<rule>/<ip>"` decides whether this client IP is in the rule's sample. **Sampled** clients get the real rule effect (like an ordinary rule); **unsampled** clients skip the rule (continuing to later rules/default) and see the candidate match in `simulated` / `X-Blink-Simulated`. The sample never flips over time for the same IP and rule name.
- `simulation: false` (or omitted) disables simulation; unknown keys in `{ratio: ...}` or out-of-range ratios outside `0..1` fail compilation. `simulation` works on `action` rules and `weight` rules alike. Because simulated matches are recorded on non-enforcing verdicts even when `mode: enforce` and `enforce_ratio` sample the client in, you can measure a new deny/challenge rule's blast radius before enforcing it.
- Note: simulation changes enforcement of the simulated rule only; if `behavior:` is enabled, an unsampled/hard rule that did not fire produces no policy verdict for behavior scoring either (weight penalties are also skipped for unsampled matches).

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

### `ip_list` — named CIDR lists

Matches when the client address belongs to at least one of the CIDR files named in `ip_list` (declared under top-level `lists:`, §2.7). Bare IPs in a list file become `/32` (or `/128`) prefixes. If `r.IP` is invalid or no listed network contains it, the condition does not match.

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

### `country` — ISO country code from a MaxMind Country database

Matches `country.iso_code` (uppercase 2-letter codes such as `CN`, `US`, `DE`, case-insensitive in YAML) from a MaxMind `.mmdb` country database loaded with `-geoip-country` (e.g. `GeoLite2-Country.mmdb`). Values inside `country` are OR.

- **Never matches unknowns:** when no country database is attached, or the database returns no `country` record for an IP (including private ranges and private/unallocated addresses), the `country` condition does not match. `serve`, `check` and `replay` print a warning when a policy uses `country` without a database.
- **Validation and reload:** codes must be 2 letters after trimming and uppercasing (`USA`, `*` or `12` fail compilation). The `.mmdb` file is read fully into memory (no mmap), verified to have a database type containing `country` (an ASN `.mmdb` is refused), and reloaded on `SIGHUP` — a bad file refuses the reload and keeps the old policy and old database serving.
- **Simulate or replay:** `blink check -country CN` simulates a country without an `.mmdb` (works even without `-ip`); `blink check -geoip-country <file>` and `blink replay -geoip-country <file>` use the real database (replay looks up country from each logged client IP at replay time).

### `method` — HTTP request method

`method: ["POST", "PUT"]` matches the HTTP method case-insensitively (values are uppercased and validated as HTTP tokens of at most 64 characters at compile time).

- **Where it comes from:** `X-Original-Method` first (set by your proxy with `proxy_set_header`, which overwrites any client-supplied value — exactly like `X-Original-URI`), else `X-Forwarded-Method` from a `-trusted-proxies` peer (sent by Caddy/Traefik forward-auth), else the subrequest's own HTTP method. Because nginx `auth_request` subrequests are always `GET`, the nginx examples pass `set $blink_method $request_method;` in `location /` and `proxy_set_header X-Original-Method $blink_method;` in `/_blink` so `method` sees the real client method. The OpenResty Lua connector sets `X-Original-Method` explicitly.
- **Missing method never matches:** during `blink replay` of older log files that predate `http_method`, `req.Method` is empty for those lines and a `method` condition never matches them (the replay report counts them as `missing http_method` and notes this in `notes:`).

### `headers` — request header regexes

`headers: { X-Client: ["^partner$"], User-Agent: ["Mobile"] }` matches request headers. Header names are canonicalized (`X-Client` and `x-client` are the same header; using both spellings in one rule is a validation error). Within one header key, values are OR; across different header keys, all listed keys must match (AND). Regexes are case-sensitive, like `ua` and `path`.

- **Missing header never matches:** a header absent from the request never matches its condition — **not even `^$`** (an empty regex list is a compile error). This avoids the classic trap where a "only match empty header" rule silently matches every bot that omitted the header.
- **How values arrive:** `/check` reads the incoming subrequest headers (`X-Client` etc. forwarded by nginx `auth_request`, OpenResty capture or forward-auth). For `User-Agent` prefer `match.ua` (`X-Original-UA` handling); `headers` is meant for custom client headers you forward.
- **Privacy:** header **values are never written to the decision log**. Consequently `blink replay` cannot evaluate `headers` conditions offline — it treats them as unmatched and states this in `notes:`.

### `query` — URL query parameters

`query: { preview: ["^1$"], token: ["^[0-9]+$"] }` matches query parameters of the request URI (`X-Original-URI` or the request URL, sharing the exact same URI source as `match.path`). Keys and values are URL-decoded (`application/x-www-form-urlencoded` rules). Parameter names must be non-empty, at most 128 characters, and contain no `=`, `&`, CR, LF or NUL. Multiple values for the same key are OR'd, and values must be a non-empty list of regexes.

- **Missing key never matches:** a query parameter absent from the URL never matches its condition (again, even a regex that could match an empty string does not match a missing key).
- **Privacy:** query **strings are never written to the decision log** (`path` in the log has the query string stripped, as before). `blink replay` treats `query` conditions as unmatched and says so in `notes:`. `blink check` can simulate them with `-query "preview=1"` (repeatable) or a `?query` suffix on `-path`.

### `css_load` — stylesheet probe signal

`css_load: true` (or `false`) matches whether the visitor carries a valid `blink_css` cookie issued by blink-gate's optional CSS probe.

- Requires `-css-probe` on `blink serve` (off by default). When enabled, the challenge page links `/challenge/css-probe.css`, and blink-gate serves that tiny stylesheet with `Cache-Control: no-store` plus a separate, HMAC-signed, HttpOnly cookie (`blink_css` by default, `-css-cookie-name` to rename). A browser that loads stylesheets gets the cookie; a script that fetches HTML without fetching linked CSS does not. Reloading `/challenge` refreshes the cookie.
- **Strictly separate from pass cookies:** `blink_css` uses token method `"css"`, which is **not** accepted by `VerifyCookie` — holding `blink_css` never grants pass-cookie access, and holding a real `blink_pass` cookie does not satisfy `VerifyCSSCookie`. It is also cookie-bound (`ip` prefix by default) and refused if longer than 300 bytes.
- **CSP change when enabled:** with `-css-probe`, `style-src` in the challenge page's CSP additionally allows `'self'` (so the same-origin stylesheet loads); when disabled, `style-src` stays strictly nonce-only, `/challenge/css-probe.css` returns `404`, and `css_load` is always `false` (so a `css_load: false` rule can match visitors without a CSS cookie, while `css_load: true` never matches).
- **Threat model and replay:** `css_load` is a *signal*, not proof of personhood — a scripted client can fetch the CSS too. Treat it as a weight or combined factor (`css_load: true` with `method`, `path`, etc.), not as your only line of defence. In the decision log it appears as `css_load` (`true` or omitted when false). Its lifetime defaults to the main pass-cookie lifetime (`-challenge-ttl`, overridable in `challenge.Config` via `CSSCookieTTL`) and its name to `blink_css` (`-css-cookie-name` renames it; it must differ from `blink_pass`).

### `honeypot` — honeypot reputation signal

`honeypot: true` matches requests flagged by blink-gate's honeypot reputation table (either this request visited the trap prefix without a pass cookie, or its IPv4 `/24` / IPv6 `/64` prefix visited a trap within `-honeypot-ttl`). `honeypot: false` matches requests that are not currently flagged.

- **Requires `-honeypot` on `blink serve`** to ever be true in production; with `-honeypot` off (the default), the signal is always `false` (so `honeypot: true` never matches while `honeypot: false` matches everyone else).
- **Pass-cookie exemption is built in:** a request holding a valid challenge pass cookie never matches `honeypot: true`, even on a shared `/24` prefix where another client triggered a trap.
- **Action is yours to choose:** pair with `weight` + `thresholds` (e.g. `weight: 25`) for graded challenge scoring, or a hard `action: challenge` after a `challenge-pass` rule. Flagged entries carry `"honeypot": true` in the decision log and are replayed by `blink replay` with the flag intact. Full flags and threat model: [`docs/honeypot-and-lists.md`](honeypot-and-lists.md).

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
X-Blink-Score:   numeric score — present only when thresholds scoring produced the verdict
X-Blink-Challenge-Hint: signed difficulty/method hint — present only on enforced 401 responses from rules or tiers with a `challenge:` spec
```

## 6. Validation

These stop the service at startup:

1. `version` is not `1`;
2. `default`, `mode` or `action` holds an invalid value;
3. a rule has no `name`, or two rules share one;
4. a rule has no `match` condition;
5. a regex or an address does not parse, an `asn` number is outside `1..4294967295`, `method` is not a valid HTTP token, or a header/query key or list is invalid;
   - also rejected: a `lists:` entry on an in-memory policy (`policy.Parse`), an absolute or escaping/symlink-escaping list path, list files > 4 MiB, non-CIDR lines in a list file, an `ip_list` reference to an undeclared list name, a non-2-letter `country` code, or invalid `-geoip-country` / `-honeypot-*` flag values;
   - also rejected: `action` together with `weight`, `weight` without `thresholds`, invalid `thresholds` (`deny <= challenge` when both > 0, negative values, or both zero), a rule without `action` when `thresholds` is set, a `challenge` block on a non-`challenge` rule or with invalid `method`/`bits`, overlapping or invalid `thresholds.tiers` intervals, an entry with `import` that has other keys or a non-existent/conflicting import, `limits` with `rate_per_min < 1`, `burst < 1`, an unknown `key`/`action`, `max_entries < 256` or `ttl < 1s`;
6. **an unknown field appears** (for example `defualt` instead of `default`).

Item 6 is on purpose: a failed start is better than a typo that quietly disables a rule.

Warnings only: no `mode` (falls back to shadow), no `default` (falls back to challenge), `enforce_ratio` set while in `shadow` mode. At runtime, `serve`, `check` and `replay` also warn when a policy uses `asn` without an ASN database loaded or `country` without a country database loaded.

To run only this validation without starting the server, issuing DNS queries or needing `-ip`, use `blink check -validate -policy policy.yaml` (add `-packs-dir`, `-verifiers`, `-geoip-asn` and `-geoip-country` if your deployment uses them; both database files and all `lists:` files are checked too).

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
- Adding fields (say `country` or `weight`) is backward compatible and does not change the version.
- `asn` going from "reserved" to "active" does not change the version either; existing files need no edits.
- A machine-readable Draft 2020-12 JSON Schema is published at `schema/policy-v1.schema.json` (or via `blink schema -out schema/policy-v1.schema.json`).
- The full compatibility contract, hash rules, defaults and golden-hash test matrix are documented in [`v1-compatibility.md`](v1-compatibility.md).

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
| `http_method` | the request's HTTP method (present on entries logged by v0.6.0+); older logs omit it |
| `css_load` | `true` when the visitor's CSS-probe cookie verified (omitted when false); requires `-css-probe` |
| `honeypot` | `true` when the request was flagged by the honeypot table (trap visit or TTL window, with no pass cookie); omitted when false |
| `score` | the numeric score when a `thresholds` policy scored the request (omitted otherwise) |
| `verdict`, `rule`, `note` | what was decided, by which rule (or `rate-limit`, `score-deny`, `score-challenge`, `score-default` for those overrides) |
| `method` | the pass-cookie method (`pow`, `quiz` or `metarefresh`) on cookie-pass entries — not the HTTP method |
| `enforced` | whether that verdict was applied to this request: `false` in shadow mode, and in enforce mode for addresses outside `enforce_ratio` |
| `policy` | the short hash of the policy document that answered |
| `latency_us` | time spent deciding, in microseconds |

Two properties matter during a shadow week:

- **A record has a ceiling.** User-Agent, path and Host are cut at the limits above, so a visitor cannot fill the disk by sending an 8 KB header with every request. `ua_len` still tells you how big the original was.
- **The log never slows the check.** Writes happen on a background goroutine; when the queue is full, records are dropped and counted, and `blink serve` prints a line when the drop counter moves.
