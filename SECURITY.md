# Security policy

## Supported versions

The latest release on `main` is supported. There are no maintained older branches yet (the project is at `v0.1`).

## Reporting

Use GitHub's private reporting: **Security → Advisories → Report a vulnerability** on this repository. Please do not open a public issue, and do not include working exploits against other people's sites.

Useful in a report:

- the policy file or request that triggers the problem;
- what you expected the verdict to be, and what it was;
- whether nginx was in `shadow` or `enforce` mode.

Expect a first reply within about a week. This is a side project, not a product with an on-call rotation.

## In scope

- A crafted policy or request that makes the service crash, hang, or leak memory.
- A decision that contradicts the documented matching rules.
- Log injection: request data that breaks the one-JSON-object-per-line format.
- Anything that lets a request reach a protected path while the verdict says `deny`.

## Out of scope

- A crawler that lies about its User-Agent and is therefore treated as a browser. Policy matching cannot see through that; that is what a challenge is for.
- The service being reached from the network. It listens on `127.0.0.1` by design and is not meant to be exposed.
- Denial of service through sheer request volume. That belongs to nginx, fail2ban, or whatever sits in front of it.
