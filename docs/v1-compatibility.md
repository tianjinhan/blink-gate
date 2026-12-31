# Policy schema v1 and compatibility promise

Policy schema v1 is the contract `version: 1` YAML files compile against. This page defines what is frozen, how hashes are computed, and how compatibility is tested in CI on every release.

## What v1 freezes

Once a release guarantees v1 compatibility, a policy that loads and compiles on blink-gate v1.x must keep working on every later v1.y release with the **same compiled hash and the same verdicts** (given the same external inputs: range tables, GeoIP databases, CIDR list contents, plugin `.wasm` bytes and wall-clock/TTL behavior).

Frozen surface:

- **Top-level fields**: `version`, `mode`, `default`, `enforce_ratio`, `thresholds` (`challenge`, `deny`, `tiers`), `limits` (`key`, `rate_per_min`, `burst`, `window_min`, `action`, `exempt_paths`, `max_entries`), `plugins` (`name`, `wasm`, `config`, `on_error`, `timeout_ms`), `lists` (`file`, `format`), `import`, `rules`, plus additive optional `ignore_rules` and `behavior` (`half_life`, `key`, `max_entries`, `penalties`, `thresholds`, `exempt_paths`) added in `v0.10.2` (base policy file only).
- **Rule fields**: `name`, `action` (`allow` / `challenge` / `deny`), `weight`, `challenge` (`method`, `bits`), `plugin`, `note`, `match`, `import`, plus additive optional `exclude` and `simulation` added in `v0.10.2`. All four v0.10.2 additions are strictly optional: policies omitting them compile to the **exact same hash and verdicts** as before `v0.10.2` (guarded by golden hash tests).
- **Match conditions**: `ua`, `ua_regex`, `ip`, `ip_cidr`, `ip_list`, `asn`, `country`, `honeypot`, `verified`, `method`, `host`, `path_prefix`, `path_regex`, `query`, `header`, `css_load`, `ratio` (with `verified`). Missing input data (e.g. no GeoIP DB loaded, missing request header) means *condition does not match* — never *policy error*.
- **Default values** when omitted:
  - `mode: shadow` (logs and evaluates, never blocks on the wire)
  - `default: challenge`
  - `enforce_ratio: 1`
  - `tiers.action: challenge` when a tier entry omits `action`
  - `limits.burst` defaults to `rate_per_min`; `limits.max_entries: 0` selects the default 65536 buckets
  - WASM plugin `on_error` omitted selects `skip` (plugin error leaves other rules and score unaffected)
  - `behavior.half_life` defaults to `10m` (min `1s`), `behavior.key` to `ip`, `behavior.max_entries` to `65536` (min `256`); `behavior.penalties` defaults to `{deny: 5, challenge: 0, honeypot: 10, rate_limit: 5, challenge_fail: 10}` (an explicit `0` disables that penalty)
- **Evaluation order**:
  - Non-scoring policies (no `thresholds`): hard rules (`action:` without `weight:`) run top-to-bottom, first match wins; unmatched requests fall back to `default`.
  - Scoring policies (with `thresholds`): non-weight hard rules are evaluated first in order (first hit decides immediately). Only if no hard rule matched are `weight` values summed, then compared against `thresholds.deny` (>0, score ≥ deny), `thresholds.tiers` (score bands, highest matching band), `thresholds.challenge` (>0, score ≥ challenge), and finally `default`.
  - `limits` rate buckets run after rules on the resulting verdict, and only after exempting: visitors holding a verified challenge pass cookie, requests with invalid/absent client IP, and `limits.exempt_paths` matches. A rate-limit hit never upgrades an `allow` to `deny` — it applies `limits.action` (default `challenge`, or `deny` when configured; `deny` verdicts stay `deny`).
  - With v0.10.2 additions enabled: manual admin bans (`admin-ban`) are checked before rules and, when several bans cover one client, the longest prefix wins deterministically; rule `simulation` skips unsampled/fully-simulated rules without changing the verdict (recording `Verdict.Simulated`); and after rules and `limits`, `behavior` thresholds (`behavior-challenge` / `behavior-deny`) may **only escalate** non-deny verdicts for non-exempt clients. Omitting these features leaves evaluation identical to pre-v0.10.2.
- **Pass-cookie semantics**: a valid `blink_pass` cookie is verified against HMAC signing keys, client binding (per cookie settings), TTL and original challenge method. Passing verification appends `"challenge"` to `verified` on the request — **policy rules must explicitly allow `verified: [challenge]`** to let pass-cookie holders through a `default: challenge` or scoring policy. The compiler never silently bypasses policy rules for cookie holders.

## Machine-readable JSON Schema

The repository ships a Draft 2020-12 JSON Schema at [`schema/policy-v1.schema.json`](../schema/policy-v1.schema.json):

- `$id`: `https://raw.githubusercontent.com/tianjinhan/blink-gate/main/schema/policy-v1.schema.json`
- Mirrors the compiler's field whitelist (`additionalProperties: false`) and cross-field rules (action/weight exclusivity, `challenge:` block only on `action: challenge` rules without `weight:`, `import:` fragments not mixing inline conditions, `version: 1`).

Generate or write it from the `blink` binary:

```bash
# Print the JSON Schema to stdout
blink schema

# Write schema/policy-v1.schema.json atomically (mode 0644)
blink schema -out schema/policy-v1.schema.json
```

Use it in an editor with `yaml-language-server` (`# yaml-language-server: $schema=./schema/policy-v1.schema.json` at the top of your policy YAML, or via VS Code `yaml.schemas` settings) or in CI to check JSON-converted policies. JSON Schema validates structure and allowed values; `blink check -validate` remains the authoritative check because it also compiles regexes, resolves `import:` fragments and packs, loads CIDR list files and checks WASM file hashes.

`internal/policy/schema_test.go` verifies via reflection that every YAML field on `File`, `Rule`, `Match`, `Thresholds`, `Tier`, `ChallengeSpec`, `Limits`, `PluginSpec`, `ListSpec`, `BehaviorSpec`, `BehaviorPenalties` and `BehaviorThresholds` exists in the schema with zero drift (`simulation` is validated as a bool/number/object `oneOf` and exercised by compile tests) — adding a compiler field without updating the schema breaks `go test`. The same test compiles all repository example policies against the schema (positive cases) and 12 malformed policies that must be rejected (negative cases).

## How policy hashes are computed

`Policy.Hash()` (and `sha256=` in decision logs, metrics and doctor output) is deterministic per policy content:

- **No `import:` in the main file**: hash input is the **raw file bytes**. Changing indentation or a `# comment` on a plain policy changes its hash (you can use that to detect accidental file edits).
- **With `import:` (or `-packs-dir`)**: hash input is the **canonical normalized YAML of the fully expanded policy** (sorted keys, merged rules), so re-indenting a source file without changing its meaning produces the same hash. External fragment file contents are part of the expanded rules, so editing an imported fragment changes the hash.
- **With `plugins:`**: plugin metadata and the SHA-256 of each referenced `.wasm` file plus its `config` are appended — recompiling a plugin binary changes the policy hash even if the YAML text is identical.
- **With `lists:`**: each CIDR list is normalized to a sorted, deduplicated, minimal prefix set and hashed. Reordering CIDR lines or adding an entry already covered by a larger subnet does **not** change the hash; adding a genuinely new network **does**.

## Compatibility test matrix

`internal/policy/compat_test.go` loads every fixture in `internal/policy/testdata/compat/`, checks it against hardcoded SHA-256 baselines (any behavior-affecting change fails CI immediately), and verifies defaults and sample verdicts:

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

- Only **additive, optional fields with safe omitted defaults** may be added to schema v1.
- Never rename an existing field, remove a field, narrow a previously accepted value or change an omitted default in a v1.x release.
- New breaking schemas require `version: 2` and a new `schema/policy-v2.schema.json`; blink-gate v1 continues to load `version: 1`.
- When an optional field is added, add a new compat fixture or assertion proving older fixtures keep their exact hash and verdicts.
