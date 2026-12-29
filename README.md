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

Rules are matched top-down and the first match wins, so the order is the priority. Inside one rule, several fields all have to match; inside one field, any value is enough. A fuller starting point is [`examples/policy.min.yaml`](examples/policy.min.yaml), and the field-by-field reference is [`docs/policy-schema.md`](docs/policy-schema.md).

Unknown fields are a startup error, not a warning: a typo like `defualt` stops the service instead of quietly disabling a rule.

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
{"ts":"2026-12-29T21:32:13+08:00","mode":"shadow","host":"example.com","ip":"20.171.1.2","peer":"127.0.0.1","ua":"GPTBot/1.2","ua_len":10,"path":"/writing/x","path_len":10,"verdict":"deny","rule":"ai-training-crawlers","note":"training crawlers","policy":"3f9a1c0b7d24","latency_us":150}
```

Three things about that line:

- `ip` is the address that was judged, `peer` the one that connected; they differ only when a forwarded header was trusted. A report that sees them diverge is looking at a misconfigured proxy or a forgery.
- `ua` and `path` are capped at 512 and 1024 bytes, with the true length kept in `ua_len` / `path_len`: a visitor cannot fill the disk with an 8 KB header on every request.
- `policy` is the short hash of the policy file. It is also returned as `X-Blink-Policy`, so `access.log` and the decision log can be tied to the exact policy that answered.

Writes happen on a background goroutine, so `/check` never waits for the disk. If the writer falls behind, entries are dropped and counted rather than delaying page loads, and the service prints a line when the drop counter moves. The field-by-field list is in [`docs/policy-schema.md`](docs/policy-schema.md#9-what-lands-in-the-decision-log).

After a week in shadow, two questions are usually enough to decide whether to enforce:

```bash
# who would have been refused
grep '"verdict":"deny"' decisions.jsonl | grep -o '"ip":"[^"]*"' | sort | uniq -c | sort -rn | head

# which pages would have been challenged
grep '"verdict":"challenge"' decisions.jsonl | grep -o '"path":"[^"]*"' | sort | uniq -c | sort -rn | head
```

## Limits

- v0.1 only decides. It does not serve a challenge page; `401` goes to whatever endpoint you already run. A built-in proof-of-work challenge is the v0.2 work.
- No ASN or GeoIP matching yet. `asn` is accepted in the policy and reported as inactive, so files written today keep working later.
- No cookies or per-visitor state, so a challenge cannot yet be remembered.
- Image and asset requests are normally left out of the check on purpose: a page pulls dozens of them and each one would cost a subrequest. Protect pages, not pixels.
- Verdicts rest on what the request claims, with one exception: the connecting address is now verified against `-trusted-proxies`. A crawler that sends a browser User-Agent is still treated as a browser, and a crawler that writes `Googlebot` into its User-Agent is still treated as Googlebot — official IP ranges and reverse DNS are the v0.3 work.

## Roadmap

- `v0.1` — policy engine, `/check`, JSONL decision log, shadow mode
- `v0.1.1` — trusted-proxy boundary for forwarded headers, log backpressure, policy hash in every record, default rules that keep `robots.txt` reachable *(current)*
- `v0.2` — built-in proof-of-work challenge, signed cookie, `blink stats`
- `v0.3` — ASN matching, `blink doctor`, nginx config generator
- `wink-sakura` — a theme pack for the challenge page: a few CSS variables and three images, applied over an existing challenge rather than replacing it

## Development

```bash
make build      # ./blink
make test       # go test ./...
make vet        # go vet ./...
make fmt        # gofmt -l -w .
```

```
cmd/blink/          CLI: serve, check, version
internal/policy/    policy parsing, validation, matching
internal/server/    /check and /healthz
internal/checklog/  JSONL writer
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
