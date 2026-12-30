# Contributing

Bug reports, crawler signatures and policy ideas are all useful. A few things to know before opening a PR.

## Build and test

```bash
make build      # ./blink
make test       # go test ./...
make check      # gofmt + vet + staticcheck + test, what CI runs
make vuln       # govulncheck ./... (needs network; CI runs it on main and weekly)
```

Run `make check` before pushing; the CI job runs the same `make check` (with `staticcheck@v0.8.2` installed) and will fail on unformatted code or staticcheck findings.

## What a good change looks like

- **Policy behaviour** — matching semantics, validation, defaults — needs a test in `internal/policy`. The matching rules are the part people depend on, so a change without a test will be asked for one.
- **New policy fields** belong in `docs/policy-schema.md` in the same PR, including whether the field is active or reserved.
- **Crawler lists** in `examples/` are examples, not a blocklist to win an arms race. Adding a name is fine; a rule that denies every unknown UA is not.
- **Scope** stays narrow: this is a decision layer, not a WAF, not a rate limiter, not a challenge implementation.

## Reporting a bug

Include the policy snippet (redact addresses), the request headers nginx passed on, and the verdict you got versus the one you expected. `blink check` reproduces most of this without a running service.

## Security

Do not open a public issue for a security problem — see [SECURITY.md](SECURITY.md).
