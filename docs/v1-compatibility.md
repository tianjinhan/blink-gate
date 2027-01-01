# Policy schema v1 and the compatibility promise

A policy with `version: 1` compiles against one contract. This page says what that contract freezes, how the compiled hash is computed, and how CI proves compatibility on every release.

## What v1 freezes

Once a release promises v1 compatibility, a policy that loads and compiles on blink-gate v1.x has to keep working on every later v1.y release with the **same compiled hash and the same verdicts**. That holds as long as the external inputs stay put: range tables, GeoIP databases, CIDR list contents, plugin `.wasm` bytes, and wall-clock TTL behavior.

The frozen surface:

- **Top-level fields:** `version`, `mode`, `default`, `enforce_ratio`, `thresholds` (`challenge`, `deny`, `tiers`), `limits` (`key`, `rate_per_min`, `burst`, `window_min`, `action`, `exempt_paths`, `max_entries`), `plugins` (`name`, `wasm`, `config`, `on_error`, `timeout_ms`), `lists` (`file`, `format`), `import`, `rules`. Also frozen: the optional `ignore_rules` and `behavior` (`half_life`, `key`, `max_entries`, `penalties`, `thresholds`, `exempt_paths`) that arrived in `v0.10.2`. Both live in the base policy file only.
- **Rule fields:** `name`, `action` (`allow` / `challenge` / `deny`), `weight`, `challenge` (`method`, `bits`), `plugin`, `note`, `match`, `import`. The optional `exclude` and `simulation` from `v0.10.2` are part of the surface too.
- **All four v0.10.2 additions are optional.** A policy that leaves them out compiles to the **exact same hash and verdicts** it produced before `v0.10.2`; golden hash tests hold that line.
- **Match conditions:** `ua`, `ua_regex`, `ip`, `ip_cidr`, `ip_list`, `asn`, `country`, `honeypot`, `verified`, `method`, `host`, `path_prefix`, `path_regex`, `query`, `header`, `css_load`, `ratio` (used with `verified`). Missing input data means *the condition does not match*. It never means *policy error*. That covers a GeoIP database nobody loaded and a request header nobody sent.
- **Default values** when a key is omitted:
  - `mode: shadow`, which evaluates and logs but never blocks on the wire
  - `default: challenge`
  - `enforce_ratio: 1`
  - `tiers.action: challenge`, when a tier entry leaves `action` out
  - `limits.burst` falls back to `rate_per_min`; `limits.max_entries: 0` selects the default 65536 buckets
  - WASM plugin `on_error` falls back to `skip`, so a plugin error leaves other rules and the score untouched
  - `behavior.half_life` falls back to `10m` (minimum `1s`), `behavior.key` to `ip`, `behavior.max_entries` to `65536` (minimum `256`), and `behavior.penalties` to `{deny: 5, challenge: 0, honeypot: 10, rate_limit: 5, challenge_fail: 10}`. An explicit `0` disables that penalty.
- **Evaluation order:**
  - Without `thresholds`: hard rules (`action:` with no `weight:`) run top to bottom and the first match wins. Unmatched requests fall back to `default`.
  - With `thresholds`: hard non-weight rules are evaluated first, in order, and the first hit decides immediately. Only when no hard rule matched do the `weight` values get summed. The score is then compared against `thresholds.deny` (when > 0, score ≥ deny), `thresholds.tiers` (score bands, highest match wins), `thresholds.challenge` (when > 0, score ≥ challenge), and finally `default`.
  - `limits` rate buckets run after rules, on the verdict those rules produced. They first exempt anyone holding a verified challenge pass cookie, requests with an invalid or absent client IP, and `limits.exempt_paths` matches. A rate-limit hit never turns an `allow` into a `deny`: it applies `limits.action` (default `challenge`, or `deny` when configured), and `deny` verdicts stay `deny`.
  - With the v0.10.2 features enabled: manual admin bans (`admin-ban`) are checked before rules, and when several bans cover one client the longest prefix wins deterministically. Rule `simulation` skips unsampled or fully simulated rules without changing the verdict, recording `Verdict.Simulated` instead. After rules and `limits`, `behavior` thresholds (`behavior-challenge` / `behavior-deny`) may **only escalate** a non-deny verdict, and only for a non-exempt client. Leave all three features off and evaluation is identical to pre-`v0.10.2`.
- **Pass-cookie semantics:** a valid `blink_pass` cookie is verified against the HMAC signing keys, the client binding in force, its TTL and the method that issued it. A cookie that passes appends `"challenge"` to `verified` on the request. **Policy rules still have to allow `verified: [challenge]` explicitly** before a cookie holder gets through a `default: challenge` or a scoring policy. The compiler never bypasses rules for cookie holders.

## Machine-readable JSON Schema

The repository ships a Draft 2020-12 JSON Schema at [`schema/policy-v1.schema.json`](../schema/policy-v1.schema.json).

- `$id`: `https://raw.githubusercontent.com/tianjinhan/blink-gate/main/schema/policy-v1.schema.json`
- It mirrors the compiler's field whitelist (`additionalProperties: false`) and the cross-field rules: action/weight exclusivity, a `challenge:` block only on `action: challenge` rules that carry no `weight:`, `import:` fragments that do not mix inline conditions, and `version: 1`.

Generate it from the binary:

```bash
# Print the JSON Schema to stdout
blink schema

# Write schema/policy-v1.schema.json atomically (mode 0644)
blink schema -out schema/policy-v1.schema.json
```

Editor use is one line at the top of the policy file, picked up by `yaml-language-server`:

```yaml
# yaml-language-server: $schema=./schema/policy-v1.schema.json
```

VS Code's `yaml.schemas` setting does the same job. In CI, point the schema at JSON-converted policies.

The schema checks structure and allowed values. `blink check -validate` stays the authoritative check, because it also compiles regexes, resolves `import:` fragments and packs, loads CIDR list files and checks WASM file hashes.

`internal/policy/schema_test.go` uses reflection to confirm that every YAML field on `File`, `Rule`, `Match`, `Thresholds`, `Tier`, `ChallengeSpec`, `Limits`, `PluginSpec`, `ListSpec`, `BehaviorSpec`, `BehaviorPenalties` and `BehaviorThresholds` appears in the schema, with zero drift. (`simulation` is validated as a bool/number/object `oneOf` and exercised by compile tests.) Add a compiler field without updating the schema and `go test` fails. The same test compiles every example policy in the repository against the schema, plus 12 malformed policies that must be rejected.

## How the policy hash is computed

`Policy.Hash()` is deterministic per policy content. It is the `sha256=` you see in decision logs, metrics and doctor output.

- **No `import:` in the main file:** the hash input is the **raw file bytes**. Re-indent a plain policy, or edit a `# comment`, and the hash changes. That is useful for spotting accidental edits.
- **With `import:` (or `-packs-dir`):** the input is the **canonical normalized YAML of the fully expanded policy**, with sorted keys and merged rules. Re-indenting a source file without changing its meaning leaves the hash alone. Fragment contents are part of the expanded rules, so editing an imported fragment does change it.
- **With `plugins:`:** plugin metadata goes in, plus the SHA-256 of every referenced `.wasm` file and its `config`. Recompiling a plugin changes the policy hash even when the YAML text is byte-identical.
- **With `lists:`:** each CIDR list is normalized to a sorted, deduplicated, minimal prefix set before hashing. Reordering lines, or adding an entry a larger subnet already covers, leaves the hash alone. Adding a genuinely new network changes it.

## Compatibility test matrix

`internal/policy/compat_test.go` loads every fixture in `internal/policy/testdata/compat/` and checks it against hardcoded SHA-256 baselines, so any behavior-affecting change fails CI at once. It also verifies the defaults and a set of sample verdicts.

| Fixture | What it locks down |
|---|---|
| `01-core-minimal.yaml` | basic UA action rules, explicit allow default |
| `02-defaults-omitted.yaml` | omitted `default` → `challenge`, `mode` → `shadow`, `enforce_ratio` → 1 |
| `03-ratio-verified.yaml` | `ratio` + `verified` provider range matching |
| `04-import-main.yaml` | external `import:` fragment loading and merged-document hashing |
| `05-thresholds-weights.yaml` | weight accumulation, hard-rule precedence, `thresholds` challenge/deny bands |
| `06-limits-bucket.yaml` | leaky-bucket rate limiting, burst defaults, pass-cookie and `exempt_paths` exemptions |
| `07-headers-method-query-css.yaml` | `method`, `query`, `header`, `host` and `css_load` condition matching |
| `08-tiers-challenge-specs.yaml` | score `tiers` bands and per-rule `challenge:` method/bits |
| `09-lists-country-honeypot.yaml` | `lists:` CIDR matching, `match.country` and `match.honeypot` signals |
| `10-plugins-wasm.yaml` | WASM plugin loading, config hash inclusion and `on_error` handling |

## Rules for v1.x maintainers

- You may add fields to schema v1 only when they are optional and have a safe default when omitted.
- Never rename a field, remove one, narrow a previously accepted value, or change an omitted default in a v1.x release.
- A breaking schema needs `version: 2` and a new `schema/policy-v2.schema.json`. blink-gate v1 keeps loading `version: 1`.
- When you add an optional field, add a compat fixture or assertion showing that older fixtures keep their exact hash and verdicts.
