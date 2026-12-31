const { test, expect } = require('@playwright/test');
const { solveEnglishQuiz } = require('./quiz-helper');

const SITE_HEADING = 'blink-gate is working';
const proxyURL = process.env.BLINK_PROXY_URL || 'http://127.0.0.1:18080';
const POW_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 PowHardBot/1.0 Safari/537.36';

function parseBlinkConfig(html) {
  const m = html.match(/<script type="application\/json" id="blink-config"[^>]*>([\s\S]*?)<\/script>/);
  expect(m, 'challenge page should embed #blink-config JSON').toBeTruthy();
  return JSON.parse(m[1]);
}

test.describe('built-in reverse-proxy mode (-proxy-upstream)', () => {
  test('normal browser passes straight through to the upstream app', async ({ browser }) => {
    const context = await browser.newContext({
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
    });
    try {
      const page = await context.newPage();
      const res = await page.goto(proxyURL);
      expect(res.status()).toBe(200);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test('deny rule returns 403 from proxy without upstream content', async ({ request }) => {
    const res = await request.get(proxyURL, { headers: { 'User-Agent': 'GPTBot/1.2' } });
    expect(res.status()).toBe(403);
    expect(await res.text()).not.toContain(SITE_HEADING);
  });

  test('per-rule pow hint survives challenge and preserves original URL query after pass', async ({ browser }) => {
    const context = await browser.newContext({
      userAgent: POW_UA,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const plain = await context.request.get(`${proxyURL}/?tier=hello`);
      expect(plain.status()).toBe(200);
      const html = await plain.text();
      expect(html).toContain('Checking your browser');
      expect(html).not.toContain(SITE_HEADING);
      const cfg = parseBlinkConfig(html);
      expect(cfg.bits).toBe(12);
      expect(cfg.hint).toContain('h1.');

      const page = await context.newPage();
      await page.goto(`${proxyURL}/?tier=hello`);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible({ timeout: 75 * 1000 });
      expect(new URL(page.url()).searchParams.get('tier')).toBe('hello');
      const cookies = await context.cookies(proxyURL);
      expect(cookies.some((c) => c.name === 'blink_pass' && c.value.length > 0)).toBe(true);
    } finally {
      await context.close();
    }
  });

  test('forged hint in proxy mode falls back to global default bits, never metarefresh', async ({ browser }) => {
    const context = await browser.newContext({ userAgent: POW_UA });
    try {
      const res = await context.request.get(`${proxyURL}/challenge?hint=not-a-valid-hint&method=metarefresh`);
      expect(res.status()).toBe(200);
      const cfg = parseBlinkConfig(await res.text());
      expect(cfg.bits).toBe(19);
      expect(cfg.quizOnly).toBe(false);
    } finally {
      await context.close();
    }
  });

  test('cookies-disabled visitor gets a clear fail message and never runs PoW or verify', async ({ browser }) => {
    const context = await browser.newContext({
      userAgent: POW_UA,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      await context.addInitScript(() => {
        // Simulate a browser profile with all cookies blocked.
        Object.defineProperty(document, 'cookie', {
          configurable: true,
          get() { return ''; },
          set(_v) { /* dropped */ },
        });
      });
      let verifyPosts = 0;
      const page = await context.newPage();
      page.on('request', (req) => {
        if (req.url().includes('/challenge/verify')) verifyPosts += 1;
      });
      await page.goto(proxyURL);
      await expect(page.locator('#status')).toContainText('Cookies are turned off');
      await expect(page.locator('body')).toHaveAttribute('data-phase', 'fail');
      // Give a PoW round ample time to (wrongly) fire if the precheck failed.
      await page.waitForTimeout(2500);
      expect(verifyPosts).toBe(0);
    } finally {
      await context.close();
    }
  });

  test('quiz rule renders quiz-only page and passes with JavaScript disabled', async ({ browser }) => {
    const context = await browser.newContext({
      userAgent: 'Mozilla/5.0 QuizBot/1.0',
      javaScriptEnabled: false,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const page = await context.newPage();
      await page.goto(proxyURL);
      await expect(page.locator('#quiz-box')).toBeVisible();
      await expect(page.locator('#pow-box')).toBeHidden();

      const question = await page.locator('#quiz-form .question').innerText();
      const answer = solveEnglishQuiz(question);
      await page.locator('#answer').fill(String(answer));
      await page.waitForTimeout(2500); // respect QuizMinDwell (2s default)
      await Promise.all([
        page.waitForNavigation({ timeout: 20 * 1000 }),
        page.getByRole('button', { name: 'Submit and continue' }).click(),
      ]);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test('score tier routes Scrapy band to easy pow and BulkCrawler band to quiz', async ({ request }) => {
    const easy = await request.get(proxyURL, { headers: { 'User-Agent': 'Scrapy/2.11' } });
    expect(easy.status()).toBe(200);
    const easyCfg = parseBlinkConfig(await easy.text());
    expect(easyCfg.bits).toBe(12);

    const quiz = await request.get(proxyURL, { headers: { 'User-Agent': 'BulkCrawler/1.0' } });
    expect(quiz.status()).toBe(200);
    const quizCfg = parseBlinkConfig(await quiz.text());
    expect(quizCfg.quizOnly).toBe(true);
  });
});
