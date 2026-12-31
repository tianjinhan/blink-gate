# Honeypot + local CIDR lists demo

Runs blink-gate in built-in reverse-proxy mode with a honeypot on `/trap/` and a
local CIDR list in `lists/example-cidrs.txt` (RFC 5737 reserved documentation IPs).
In reverse-proxy mode blink-gate generates a random in-memory challenge key when
none is supplied; set `-challenge-key-file` if you want pass cookies to survive restarts.
Requires the blink-gate `v0.10.0` (or newer) image (default in Compose; override with `BLINK_IMAGE`).

```sh
docker compose up -d
# Normal visitors get the upstream 200 page with NO honeypot markup:
curl -s http://127.0.0.1:18081/ | grep trap || echo "no trap link in 200 page (expected)"
# robots.txt served by blink-gate when -honeypot-robots is set:
curl -s http://127.0.0.1:18081/robots.txt
# Trap URLs return a tiny, link-free static decoy page and never hit upstream:
curl -i http://127.0.0.1:18081/trap/secret
```

Full explanation and security notes: see `docs/honeypot-and-lists.md` in the repository root.
