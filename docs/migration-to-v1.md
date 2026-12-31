# Upgrading to v0.10.0 and preparing for v1.0.0

This guide covers upgrading existing deployments to **blink-gate v0.10.0** (Helm Chart `0.6.x`, latest `0.6.1`) and preparing policy and deployment habits for the v1.0.0 stability line.

## 1. Will existing v0.8–v0.9 policies break?

No policy rewrite is required. Policies from v0.6–v0.9 compile unchanged on v0.10.0, and their hashes and decisions stay the same. v0.10.0 only **adds** optional features:

- `lists:` CIDR allow/block lists and `match.ip_list`
- `match.country` (with `-geoip-country`) and `match.honeypot` (with `-honeypot`)
- `blink robots2policy` (converts `robots.txt` `Disallow` paths into a starter policy fragment)
- `blink schema` + `schema/policy-v1.schema.json` (editor/CI JSON Schema)
- `blink check -doctor` (offline deployment and policy audit)

Upgrade prerequisites for new features: nothing new is required in `go.mod` (no new runtime services), and new GeoIP/mmdb files are only needed if you use `match.country` or `match.asn`.

## 2. Pre-flight checks before restarting

Run these on the new binary against your existing policy **before** rolling traffic to it:

```bash
# 1. Compile, expand import:/packs, validate regexes, CIDR files and challenge spec.
#    No server starts and no DNS lookups are made.
blink check -validate -policy policy.yaml

# 2. Audit deployment and policy traps (shadow mode, infinite challenge loops,
#    trusted-proxies 0.0.0.0/0, key file permissions, missing GeoIP DBs, WASM on_error).
#    -honeypot here means "the server is started with -honeypot".
blink check -doctor \
  -policy policy.yaml \
  -proxy-upstream http://127.0.0.1:8080 \
  -challenge-key-file /etc/blink-gate/challenge.key \
  -trusted-proxies 127.0.0.0/8,::1/128

# Optional CI gate: emit JSON and fail the pipeline on any FAIL finding.
blink check -doctor -doctor-json -policy policy.yaml > doctor-report.json

# 3. Replay yesterday's real decision log through your candidate policy and compare transitions.
blink replay -policy policy.new.yaml -log decisions.jsonl

# 4. Verify policy hash stability if you pinned it in monitoring or ConfigMaps.
blink check -policy policy.yaml -validate   # prints the policy hash
```

`blink check -doctor` returns exit code `0` when there are zero `FAIL` findings (warnings are advisory and still return `0`). Use `-doctor-json` to ingest findings into scripts.

## 3. Explicit is better than omitted: `mode`, `default` and pass rules

Two compiler defaults surprise operators if omitted from a file:

- `mode` omitted defaults to **`shadow`**. Shadow mode never blocks or challenges anyone — decisions are logged only. If you copied a minimal policy without `mode: enforce`, you are observing, not enforcing.
- `default` omitted defaults to **`challenge`**. With `default: challenge` and **no** unconditional `verified: [challenge]` allow rule, visitors who solve a challenge and receive a pass cookie get sent back to the challenge page on their next request. Doctor flags this exact combination as a `FAIL` (`challenge.pass-cookie-loop`).

Recommended pass-first skeleton for any policy that challenges:

```yaml
version: 1
mode: enforce          # write explicitly; never rely on the shadow default
default: challenge     # or allow — write it on purpose
rules:
  - name: pass-first
    match: { verified: ["challenge"] }
    action: allow
  # ... your deny / weight / challenge rules below pass-first ...
```

Note: pass-cookie holders are automatically exempt from `limits` rate buckets, and pass cookies are signed with your challenge signing key. In one-click proxy mode (`-proxy-upstream`) without a configured key, blink generates a random in-memory key — every restart logs all verified visitors out. Doctor warns on that with `keys.ephemeral-random`.

## 4. Rolling out `enforce` safely (`shadow` → `enforce_ratio` → full)

1. Run in `mode: shadow` for a week. Read shadow outcomes with `blink report` and Grafana (including the v0.10.0 honeypot panel).
2. Switch to `mode: enforce` with `enforce_ratio: 0.05` (5% of client prefixes enforced), watching 401/403 rates and false-positive reports. `enforce_ratio` hashes client prefixes deterministically, so the same visitor stays consistently inside or outside the rollout bucket as you raise the number.
3. Raise `enforce_ratio` to `0.25`, then `1.0`. Doctor reports `WARN` on `mode: shadow` and on partial `enforce_ratio` as reminders that enforcement is incomplete.
4. Signal hot reload with `SIGHUP` (or rollout-restart the process) after editing policy or CIDR list files. On `SIGHUP`, blink hot-reloads the policy, `import:` fragments, `-packs-dir`, all `lists:` files, the `-geoip-country` database and challenge brand packs. If the new policy or list fails validation, blink keeps serving the **previous** valid version and logs the rejection — verify with `doctor` or `blink check -validate` before sending `SIGHUP`.

## 5. Key hygiene

- Prefer `-challenge-key-file` (mode `0600`, owned by the blink service user) or `BLINK_CHALLENGE_KEY` over `-challenge-key` on the command line — inline keys show up in `ps` and shell history. Doctor warns on `keys.inline-cli-key` and group/world-readable key files (`keys.file-permissions`).
- Key file format (`ParseKeys`): one `kid=<base64>` line per key (≥ 32 bytes after decoding, base64 or hex or raw; bare base64 lines are also accepted and get `k1`, `k2` ids). Newly issued cookies are signed with the **first** non-comment line (`kid=<base64>`) of `-challenge-key-file`; all lines in the file are accepted when verifying existing cookies. To rotate: prepend a new line for the new key, restart the service, keep the old key line in the file until the cookie TTL has elapsed (so existing visitors stay logged in), then remove the old line and restart again.

## 6. Helm Chart `0.5.0` → `0.6.x`

Chart `0.6.0` pairs with image `ghcr.io/tianjinhan/blink-gate:v0.10.0` (`appVersion: "v0.10.0"`). `0.6.1` is a patch release with the same image, values and templates: it only fixes a dead documentation link in the install NOTES. There is no reason to upgrade from `0.6.0` for cluster behavior, but new installs can pin `0.6.1`.

- All `0.5.0` values remain compatible.
- New values in `0.6.0`: `lists` (mount CIDR allow/block list ConfigMaps or files for `lists:` policies) and `extraArgs` (pass additional `blink serve` flags such as `-geoip-country`, `-honeypot`, `-honeypot-robots` or `-css-probe`).

```bash
helm upgrade blink-gate oci://ghcr.io/tianjinhan/charts/blink-gate \
  --version 0.6.1 --namespace blink-gate --reuse-values
```

After rollout, check `blink_policy_reloads_total{result="ok"}` increases on `SIGHUP` (and `result="failed"` stays flat) and verify the policy hash in `blink check -validate` matches the `policy` column in new decision-log lines.

## 7. What v1.0.0 will promise

The v1.0.0 milestone freezes schema v1 and the verdict semantics documented in [`v1-compatibility.md`](v1-compatibility.md): existing `version: 1` policies keep compiling, keep their golden hashes and keep their decision behavior across all v1.x releases. Any future breaking schema change will be introduced as `version: 2`, not by mutating `version: 1`.
