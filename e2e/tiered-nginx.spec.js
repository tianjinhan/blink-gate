const { test, expect } = require('@playwright/test');

const SITE_HEADING = 'blink-gate is working';
const TIER_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 TieredBot/1.0 Safari/537.36';

function parseBlinkConfig(html) {
  const m = html.match(/<script type="application\/json" id="blink-config"[^>]*>([\s\S]*?)<\/script>/);
  expect(m, 'challenge page should embed #blink-config JSON').toBeTruthy();
  return JSON.parse(m[1]);
}

test.describe('nginx auth_request + signed challenge hint', () => {
  test('rule-level challenge bits reach the inline challenge page via auth_request_set', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: TIER_UA,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const res = await context.request.get(baseURL);
      expect(res.status()).toBe(200);
      const html = await res.text();
      expect(html).toContain('Checking your browser');
      const cfg = parseBlinkConfig(html);
      expect(cfg.bits).toBe(12);
      expect(typeof cfg.hint).toBe('string');
      expect(cfg.hint.startsWith('h1.')).toBe(true);

      // Real Chromium solves the 12-bit puzzle and reaches the protected page.
      const page = await context.newPage();
      await page.goto(baseURL);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible({ timeout: 75 * 1000 });
    } finally {
      await context.close();
    }
  });

  test('tampered or forged hint on nginx falls back to default difficulty (no metarefresh bypass)', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: TIER_UA,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const res = await context.request.get(`${baseURL}/challenge?hint=forged-bits&method=metarefresh`);
      expect(res.status()).toBe(200);
      expect(res.headers()['content-type']).toContain('text/html');
      const cfg = parseBlinkConfig(await res.text());
      expect(cfg.bits).toBe(19); // compose default -challenge-bits=19
      expect(cfg.quizOnly).toBe(false);
    } finally {
      await context.close();
    }
  });
});
