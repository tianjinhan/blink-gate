# Observability: Grafana dashboard and Prometheus alerts

blink-gate exposes Prometheus text metrics on `/metrics` on the same listener as `/check` (default `127.0.0.1:9100` via `-listen`). Keep this endpoint on loopback or an internal network — it reveals how your policy treats different clients.

This repository ships two ready-to-use files, both checked in CI against the exact metric names and labels that `/metrics` renders:

- [`integrations/grafana/blink-gate-overview.json`](../integrations/grafana/blink-gate-overview.json) — Grafana dashboard (`blink-gate Overview`)
- [`integrations/prometheus/blink-gate-alerts.yml`](../integrations/prometheus/blink-gate-alerts.yml) — Prometheus alerting rules

## 1. Scrape `/metrics` with Prometheus

Bare-metal / nginx sidecar (`blink-gate.service` listening on `127.0.0.1:9100`):

```yaml
scrape_configs:
  - job_name: blink-gate
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ['127.0.0.1:9100']
```

The alert rules in `blink-gate-alerts.yml` match job names matching `.*blink-gate.*` (or `job_name: blink-gate` above); edit the `job` matcher if your job has a different name.

### Kubernetes with the Helm chart

When installing via `oci://ghcr.io/tianjinhan/charts/blink-gate` with release name `blink-gate` in namespace `blink-gate`, the chart creates a ClusterIP `Service` named `blink-gate` with port `http` and labels `app.kubernetes.io/name: blink-gate`, `app.kubernetes.io/instance: blink-gate`. With Prometheus Operator (`kube-prometheus-stack`), add a `ServiceMonitor` in the namespace Prometheus watches (adjust namespace label and release name to your setup):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: blink-gate
  namespace: monitoring
  labels:
    release: kube-prometheus-stack   # must match your Prometheus resource's serviceMonitorSelector labels
spec:
  namespaceSelector:
    matchNames: [blink-gate]
  selector:
    matchLabels:
      app.kubernetes.io/name: blink-gate
      app.kubernetes.io/instance: blink-gate
  endpoints:
    - port: http
      path: /metrics
      interval: 15s
```

## 2. Import the Grafana dashboard

### Through the Grafana UI

1. In Grafana go to **Dashboards → New → Import**.
2. Upload `integrations/grafana/blink-gate-overview.json` (or paste its JSON).
3. Pick your Prometheus datasource in the **Prometheus** dropdown (bound to the dashboard's `DS_PROMETHEUS` variable) and click **Import**.

All panels bind to `${DS_PROMETHEUS}` and filter on the `job` and `instance` dropdowns at the top. `job` and `instance` both default to **All** (`.*`).

### Provisioning from disk

Mount the JSON into Grafana and add a file provider:

```yaml
apiVersion: 1
providers:
  - name: blink-gate
    orgId: 1
    folder: Security
    type: file
    disableDeletion: false
    updateIntervalSeconds: 30
    options:
      path: /var/lib/grafana/dashboards/blink-gate
```

Grafana's `DS_PROMETHEUS` datasource variable resolves to your default Prometheus datasource automatically on load.

## 3. What is on the dashboard

| Section | Panels and questions answered |
| --- | --- |
| Overview | Decision rate (`reqps`), enforced deny and challenge rates, whether enforce mode is active, policy rule count, pass-cookie presentations per second |
| Decisions and enforcement | Decisions per second by `verdict` (`allow`, `challenge`, `deny`); top 10 rules by traffic (including `default`, `score-*` and `rate-limit`); `enforced=true` vs `enforced=false` (shadow mode) so you can see exactly how many requests enforcement would touch; load per instance |
| Decision latency | `p50` / `p95` / `p99` from the `blink_decision_duration_seconds` histogram (10µs–10ms buckets) and per-instance `p99` to spot one overloaded replica |
| Built-in challenge funnel | Challenge lifecycle rates (`stage` = `issued`, `verified`, `failed`), pass-cookie checks by method (`pow`, `quiz`, `metarefresh`), and verified-to-issued ratio |
| Range table, reloads and logging | Range-table snapshot age in days (thresholds at 60 and 85 days) and provider count, policy `SIGHUP` reload outcomes (`ok` vs `failed`), and decision-log dropped records and write errors (should stay at zero) |
| Range-table reloads and reverse DNS | Range-table reload outcomes (`ok`, `refused`, `failed`), reverse-DNS answers by result, rDNS cache entries, rDNS drops and refreshes |
| Behavior penalties and manual bans | Active clients in the penalty ledger, behavior penalties by source (`deny`, `challenge`, `honeypot`, `rate_limit`, `challenge_fail`), behavior-escalated verdicts by target action (`challenge`, `deny`), active manual bans by action (`deny`, `challenge`) and manual-ban admin events (`add`, `remove`, `reject`) |

`blink_challenge_events_total` is only emitted after the first built-in challenge event; before that its panel shows no data.

The five runtime families added in `v0.10.4` are always exported, with their label values set to `0` until used:

| Metric | Type and labels | Meaning |
| --- | --- | --- |
| `blink_behavior_entries` | gauge | Clients currently tracked in the behavior penalty ledger with a non-decayed score (`0` when `behavior:` is disabled). |
| `blink_behavior_penalties_total` | counter, `source` | Penalty events actually written to the ledger by source. Pass-cookie holders and `exempt_paths` never increment it. |
| `blink_behavior_escalations_total` | counter, `to` | Decisions whose verdict a behavior threshold escalated (`to="challenge"` or `to="deny"`). Counted per decision: a client held above a threshold is counted on every escalated decision. |
| `blink_manual_bans` | gauge, `action` | Unexpired manual bans in force at scrape time (`deny` or `challenge`), read from the live admin ban table. |
| `blink_manual_bans_total` | counter, `event` | Manual-ban administration outcomes: `add` (ban stored, including overwriting a target), `remove` (bans actually removed; `unban -all` adds the number removed), `reject` (rejected add/unban target or parameters). |

All counters live in process memory, survive `SIGHUP` policy reloads (`InheritRuntimeFrom` carries the observer over before the atomic policy swap) and reset on process restart.

## 4. Install the Prometheus alert rules

```bash
promtool check rules integrations/prometheus/blink-gate-alerts.yml
cp integrations/prometheus/blink-gate-alerts.yml /etc/prometheus/rules/blink-gate-alerts.yml
# in prometheus.yml:
# rule_files:
#   - /etc/prometheus/rules/*.yml
```

With Prometheus Operator, create a `PrometheusRule` from the `groups:` contents and label it for your Prometheus `ruleSelector`.

| Alert | Condition (default `for`) | Severity | What to do |
| --- | --- | --- | --- |
| `BlinkGateTargetDown` | `up` for job matching `.*blink-gate.*` is `0` (5m) | critical | Check the process and upstream. |
| `BlinkGateDecisionLogDropping` | Log queue drops > 0 over 5m (5m) | warning | Check log volume, disk and log shipper throughput. |
| `BlinkGateDecisionLogWriteErrors` | Log write errors > 0 over 5m (5m) | critical | Check disk space and log directory permissions. |
| `BlinkGatePolicyReloadFailed` | Any `result="failed"` policy reload in 15m (5m) | warning | Old policy is still serving; run `blink check -validate` on the candidate file. |
| `BlinkGateRangeTableReloadFailing` | Range-table `refused` or `failed` reload in 30m (5m) | warning | Inspect range-table JSON and required providers; old table stays in force. |
| `BlinkGateRangeTableStale` | Range-table snapshot older than 90 days (1h) | warning | Run `blink verifiers -update` (default `-verifiers-max-age` is 90d). |
| `BlinkGateDecisionLatencyHighP99` | Aggregate decision p99 > 5ms over 5m (15m) | warning | Check CPU throttling; histogram top bucket is 10ms. |
| `BlinkGateEnforcedDenyShareHigh` | Enforced denies > 80% of enforced verdicts over 10m (15m) | info | Confirm expected bot wave vs rule false positive; tune to your baseline or remove. |
| `BlinkGateRDNSDropping` | Reverse-DNS drops > 0 in 10m (10m) | warning | Check resolver reachability and rDNS queue pressure. |
| `BlinkGateBehaviorEscalationStorm` | Behavior-escalated verdict rate > 1/s on an instance (10m) | warning | Inspect `behavior-challenge` / `behavior-deny` entries in the decision log; check `thresholds`, `half_life` and `penalties`. |
| `BlinkGateManualBanRejected` | More than 5 rejected manual ban/unban operations in 10m (5m) | warning | Check scripts for invalid targets, IPv4-mapped prefixes shorter than `/96`, bad TTL/action values, or a full 4096-entry ban table. |
