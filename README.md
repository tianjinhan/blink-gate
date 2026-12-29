<img src="assets/brand/readme-header.png" alt="blink-gate — allow, challenge or refuse, once per request">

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

The service is a single static binary with no runtime dependency and no database. On a 1.6 GB VPS it holds about 5 MB of memory, and a decision takes 5–200 µs (median 13 µs).

In `shadow` mode all three verdicts are returned as `200`, so nothing is blocked; the real decision is carried in the response headers and the log. That is the mode to start in.

## Install

Go 1.22 or newer:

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

`blink serve` takes four flags worth knowing: `-policy`, `-listen` (loopback by default), `-log`, and `-trusted-proxies` (defaults to loopback; `none` believes no forwarding header at all).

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

Rules are matched top-down and the first match wins, so the order is the priority. Inside one rule, several fields all have to match; inside one field, any value is enough. A fuller starting point is [`examples/policy.min.yaml`](examples/policy.min.yaml), and the field-by-field reference is [`docs/policy-schema.md`](docs/policy-schema.md).

Unknown fields are a startup error, not a warning: a typo like `defualt` stops the service instead of quietly disabling a rule.

## Verify the claim

A User-Agent is a claim, and any client can type any claim. `verified` checks it against the range file the provider publishes about itself, so the allow-list stops being a suggestion:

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
snapshot   2026-12-29
providers  7

provider        ranges
bingbot         29
chatgpt-user    364
google-special  272
google-user     1096
googlebot       317
gptbot          18
oai-searchbot   39
```

The table is a snapshot compiled into the binary — a decision never waits on a DNS or HTTP call, and the binary still runs on a machine with no outbound network. `make verifiers` rebuilds it from the providers' own URLs, a weekly workflow does the same and commits the result, and a provider that stops answering fails that run rather than quietly dropping out of the table. `-verifiers <file>` swaps in a table you maintain yourself.

What it proves is narrow, and worth stating plainly: the connection came from an address the provider says is theirs. It does not prove intent, and providers that publish no machine-readable ranges (DuckDuckGo, Baidu, Yandex today) stay name-only until reverse DNS lands.

## Wire it into nginx

```nginx
location = /_blink {
    internal;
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
    error_page 401 = @blink_challenge;
    error_page 403 = @blink_denied;
    error_page 500 502 503 504 = @blink_down;   # keep the site up if the judge dies
    proxy_pass http://127.0.0.1:8081;
}

location @blink_down { proxy_pass http://127.0.0.1:8081; }   # same body, no auth_request
```

Caddy does the same job in a dozen lines with `forward_auth`: [`examples/forward-auth/Caddyfile`](examples/forward-auth/Caddyfile). Traefik and Envoy are not shipped yet — both append the original path to the auth address, which needs a mode this gate does not have.

[`examples/nginx-auth-request.conf`](examples/nginx-auth-request.conf) has the full version, including the three wiring traps: `try_files` runs before `auth_request`, so the check belongs in the location that finally serves the content; a fallback location must not end `try_files` with a URI, or an outage turns into a redirect; and behind a CDN, `$remote_addr` has to be turned back into the visitor with `real_ip` first, or every verdict is a verdict about Cloudflare.

**Forwarded headers are only believed from a trusted peer.** `-trusted-proxies` defaults to loopback, which covers nginx calling the gate on the same host. From anywhere else, the visitor is judged by the address that opened the connection: sending `X-Real-IP: <an allowlisted address>` buys nothing. The same correctness applies to the address you cannot see — do not widen `-trusted-proxies` to `0.0.0.0/0` to "make Cloudflare work"; terminate the real IP in nginx instead.

## Decide without starting the service

```bash
$ blink check -policy policy.yaml -ip 20.171.1.2 -ua "GPTBot/1.1" -path /novel/1
verdict=deny rule=ai-training-crawlers mode=shadow
```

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

`blink report -` reads standard input, so a log can also be piped over ssh. The checks are the part worth reading: they are the mistakes that look like working deployments — a deny rule that swallowed `robots.txt`, a proxy that is not actually in front, an empty User-Agent doing all the crawling.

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

`/metrics` is Prometheus text on the same listener as `/check`. Keep the location internal in nginx, or scrape it from localhost: it reports what the gate decided, and that is reconnaissance for whoever is being decided about.

Before enforcing anything, one last check that the challenge endpoint is real: a `401` that lands on a 404 is a wall with a hole in it.

## Limits

- The gate only decides. It does not serve a challenge page; `401` goes to whatever endpoint you already run; blink-gate does not answer it.
- No ASN or GeoIP matching yet. `asn` is accepted in the policy and reported as inactive, so files written today keep working later.
- No cookies or per-visitor state, so a challenge cannot yet be remembered.
- Image and asset requests are normally left out of the check on purpose: a page pulls dozens of them and each one would cost a subrequest. Protect pages, not pixels.
- Most verdicts still rest on what the request claims. Two exceptions: the connecting address is checked against `-trusted-proxies`, and `verified` checks the claim against the provider's published ranges. A crawler that sends a browser User-Agent is still treated as a browser; only the seven providers in the range table can be checked by network today, and reverse DNS — for the ones that publish no ranges — is the next step.

## Roadmap

- `v0.1` — policy engine, `/check`, JSONL decision log, shadow mode
- `v0.1.1` — trusted-proxy boundary for forwarded headers, log backpressure, policy hash in every record, default rules that keep `robots.txt` reachable
- `v0.2` — `blink report`, `enforce_ratio` rollout, SIGHUP reload, `/metrics`, policy packs, Caddy `forward_auth`, `verified` matcher on official ranges *(current)*
- `v0.3` — reverse DNS for providers without published ranges, Traefik and Envoy configs, a reference challenge page
- `wink-sakura` — a theme pack for the challenge page: a few CSS variables and three images, applied over an existing challenge rather than replacing it

## Development

```bash
make build      # ./blink
make test       # go test ./...
make vet        # go vet ./...
make fmt        # gofmt -l -w .
```

```
cmd/blink/          CLI: serve, check, report, version
internal/policy/    policy parsing, validation, matching, sampling, hot swap
internal/server/    /check, /healthz, /metrics
internal/checklog/  JSONL writer
internal/metrics/   Prometheus text
internal/verify/    official crawler ranges, compiled in
internal/report/    decision-log summary
docs/               policy reference
examples/           policy and nginx examples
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
