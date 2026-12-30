# End-to-end browser tests (Playwright)

Runs Chromium against the real stack in `examples/docker` (nginx `auth_request` -> `blink-gate` -> challenge page) and checks the security properties end to end:

1. A regular browser gets the site with HTTP 200.
2. A `GPTBot` User-Agent gets 403 and never receives the page body.
3. `robots.txt` stays reachable for clients that would otherwise be challenged.
4. A browser matching the challenge rule solves the proof-of-work challenge in JavaScript, receives a `blink_pass` cookie, lands on `/`, and reloads without being challenged again.
5. A forged `blink_pass` cookie is rejected and still gets the challenge page.
6. With JavaScript disabled, the quiz form renders, a correct answer submitted after the minimum dwell time passes, and a `blink_pass` cookie is issued.

## Run locally

Requires Docker with Compose v2, Node.js 22+, and `openssl`.

```bash
mkdir -p examples/docker/secrets
openssl rand -hex 32 > examples/docker/secrets/challenge-key
chmod 600 examples/docker/secrets/challenge-key

docker compose -f examples/docker/docker-compose.yml up --build -d
# wait until curl http://127.0.0.1:8080/healthz returns 200

cd e2e
npm ci
npx playwright install chromium
npm test

cd .. && docker compose -f examples/docker/docker-compose.yml down -v
```

Set `BLINK_BASE_URL` to point at a non-default base URL. CI runs the same stack in `.github/workflows/e2e.yml` and uploads traces/screenshots when a test fails.
