// Playwright E2E for the honeypot + local CIDR lists stack (port 18081).
// Requires examples/honeypot/docker-compose.yml running (CI e2e.yml starts it
// before running Playwright). Skips cleanly when the stack is not running.
const { test, expect } = require('@playwright/test');

const honeypotBase = process.env.BLINK_HONEYPOT_URL || 'http://127.0.0.1:18081';

test.describe('Honeypot and decoy links', () => {
  test.beforeEach(async ({ request }) => {
    let up = false;
    try {
      const res = await request.get(honeypotBase + '/healthz', { timeout: 3000 });
      up = res.ok();
    } catch {
      up = false;
    }
    test.skip(!up, `honeypot stack not running on ${honeypotBase}`);
  });

  test('normal upstream 200 pages never contain honeypot markup', async ({ page }) => {
    const resp = await page.goto(honeypotBase + '/');
    expect(resp.status()).toBe(200);
    const html = await page.content();
    expect(html).not.toContain('blink-hp');
    expect(html).not.toContain('Site archive');
    await expect(page.locator('a[href^="/trap"]')).toHaveCount(0);
  });

  test('robots.txt disallows trap prefix when -honeypot-robots enabled', async ({ request }) => {
    const res = await request.get(honeypotBase + '/robots.txt');
    expect(res.ok()).toBeTruthy();
    const text = await res.text();
    expect(text).toContain('Disallow: /trap/');
  });

  test('challenge page carries offscreen decoy link; fresh visitor hitting trap gets link-free decoy and TTL penalty', async ({ browser }) => {
    // Fresh context with no pass cookie.
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await page.goto(honeypotBase + '/challenge?next=/');

    const link = page.locator('a[href^="/trap/"]');
    await expect(link).toHaveCount(1);
    // Offscreen via stylesheet class, not inline style attribute.
    await expect(link).not.toHaveAttribute('style', /.*/);
    const parentLeft = await link.evaluate((el) => {
      const div = el.parentElement;
      return { cls: div.className, left: parseFloat(getComputedStyle(div).left) };
    });
    expect(parentLeft.cls).toBe('blink-hp');
    expect(parentLeft.left).toBeLessThan(-1000);

    // Follow the trap URL without following challenge redirects.
    const trapRes = await page.goto(honeypotBase + '/trap/archive-index');
    expect(trapRes.status()).toBe(200);
    expect(trapRes.headers()['x-robots-tag']).toContain('noindex');
    await expect(page.locator('a')).toHaveCount(0);
    expect(await page.locator('script').count()).toBe(0);

    // Subsequent normal navigation from the same client now meets the honeypot
    // reputation weight and is shown a challenge instead of the raw upstream page.
    await page.goto(honeypotBase + '/some-article');
    // Reverse-proxy mode renders the challenge page inline on the original URL
    // (it does not redirect to /challenge), never serving upstream HTML.
    await expect(page.locator('body')).toHaveAttribute('data-phase', /working|done|fail/);
    await expect(page.locator('#pow-box h1, #quiz-box h1').first()).toBeVisible();
    await ctx.close();
  });
});
