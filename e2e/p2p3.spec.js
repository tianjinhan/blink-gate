const { test, expect } = require('@playwright/test');

const DESKTOP_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const CHALLENGE_UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36';

test.describe('v0.6.0 policy and challenge features (E2E)', () => {
  test('method + query + header conditions compose on real requests', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ userAgent: DESKTOP_UA });
    try {
      const url = `${baseURL}/api/preview.html?preview=1`;
      const headers = { 'X-Demo-Client': 'partner' };

      // GET does not satisfy method: [POST] -> served as a normal page.
      const getRes = await context.request.get(url, { headers });
      expect(getRes.status()).toBe(200);

      // Full match (POST + path + query + header) -> deny 403.
      const postRes = await context.request.post(url, { headers });
      expect(postRes.status()).toBe(403);

      // Same POST but query preview=2 -> query condition does not match.
      const wrongQuery = await context.request.post(`${baseURL}/api/preview.html?preview=2`, { headers });
      expect(wrongQuery.status()).not.toBe(403);

      // Same POST but missing the header condition -> condition does not match.
      const wrongHeader = await context.request.post(url, { headers: { 'X-Demo-Client': 'other' } });
      expect(wrongHeader.status()).not.toBe(403);
    } finally {
      await context.close();
    }
  });

  test('metarefresh passes a visitor with JavaScript disabled after minimum dwell', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: DESKTOP_UA,
      javaScriptEnabled: false,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const targetPath = '/metarefresh-area.html';
      const plain = await context.request.get(`${baseURL}${targetPath}`);
      // nginx error_page 401 internally serves /challenge with status 200;
      // assert we got the challenge page, not the protected content.
      expect(plain.status()).toBe(200);
      const plainBody = await plain.text();
      expect(plainBody).not.toContain('metarefresh area reached');
      expect(plainBody).toContain('Checking your browser');

      const page = await context.newPage();
      await page.goto(`${baseURL}/challenge?method=metarefresh&next=${encodeURIComponent(targetPath)}`);
      expect(new URL(page.url()).pathname).toBe('/challenge/metarefresh');

      const meta = page.locator('meta[http-equiv="refresh"]');
      await expect(meta).toBeAttached();
      const content = await meta.getAttribute('content');
      const href = content.replace(/^\d+;\s*url=/i, '');

      // A script fetching the refresh target immediately gets no pass cookie.
      await context.request.get(new URL(href, baseURL).toString());
      let cookies = await context.cookies(baseURL);
      expect(cookies.some((c) => c.name === 'blink_pass')).toBe(false);

      // Browser-native meta refresh waits the full dwell, then navigates.
      await page.waitForURL(`**${targetPath}`, { timeout: 20 * 1000 });
      await expect(page.getByRole('heading', { name: 'metarefresh area reached' })).toBeVisible();

      cookies = await context.cookies(baseURL);
      expect(cookies.some((c) => c.name === 'blink_pass')).toBe(true);

      // Reloading the protected page with the pass cookie succeeds.
      const again = await page.goto(`${baseURL}${targetPath}`);
      expect(again.status()).toBe(200);
    } finally {
      await context.close();
    }
  });

  test('CSS probe cookie is set separately and never satisfies pass checks', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ userAgent: DESKTOP_UA });
    try {
      const pageRes = await context.request.get(`${baseURL}/challenge?next=/`);
      const html = await pageRes.text();
      expect(html).toContain('/challenge/css-probe.css');

      const cssRes = await context.request.get(`${baseURL}/challenge/css-probe.css`);
      expect(cssRes.status()).toBe(200);
      expect(cssRes.headers()['content-type']).toContain('text/css');
      expect(cssRes.headers()['cache-control']).toContain('no-store');

      const cookies = await context.cookies(baseURL);
      const cssCookie = cookies.find((c) => c.name === 'blink_css');
      expect(cssCookie && cssCookie.value.length > 0).toBe(true);
      expect(cookies.some((c) => c.name === 'blink_pass')).toBe(false);

      // Visiting a challenged UA with ONLY blink_css still gets the challenge.
      const uaCtx = await browser.newContext({ userAgent: CHALLENGE_UA });
      try {
        await uaCtx.addCookies([
          { name: 'blink_css', value: cssCookie.value, url: baseURL },
        ]);
        const res = await uaCtx.request.get(baseURL);
        expect(await res.text()).toContain('Checking your browser');
      } finally {
        await uaCtx.close();
      }
    } finally {
      await context.close();
    }
  });
});
