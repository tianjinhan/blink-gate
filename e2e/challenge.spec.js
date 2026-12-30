const { test, expect } = require('@playwright/test');

const DESKTOP_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
// Matches the demo policy's `scripted-clients` challenge rule (contains
// HeadlessChrome) while staying a real Chromium browser so page scripts run.
const CHALLENGE_UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36';
const SITE_HEADING = 'blink-gate is working';

const NUM_WORDS = {
  one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16,
  seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20,
};

// Mirrors the six English templates in internal/challenge/quiz.go.
function solveEnglishQuiz(question) {
  const q = question.trim();
  let m;
  if ((m = q.match(/^What is (\d+) plus (\d+)\?$/))) return Number(m[1]) + Number(m[2]);
  if ((m = q.match(/^What is (\d+) minus (\d+)\?$/))) return Number(m[1]) - Number(m[2]);
  if ((m = q.match(/^A basket holds (\d+) apples and you put (\d+) more in\./))) return Number(m[1]) + Number(m[2]);
  if ((m = q.match(/^How many letters are in the word "([a-z]+)"\? Add (\d+) to that number\.$/))) {
    return m[1].length + Number(m[2]);
  }
  if ((m = q.match(/^What is ([a-z]+) plus (\d+)\?$/)) && NUM_WORDS[m[1]]) return NUM_WORDS[m[1]] + Number(m[2]);
  if ((m = q.match(/^What is (\d+) minus ([a-z]+)\?$/)) && NUM_WORDS[m[2]]) return Number(m[1]) - NUM_WORDS[m[2]];
  throw new Error(`unrecognised quiz question: ${JSON.stringify(q)}`);
}

test.describe('Docker Compose end-to-end security net', () => {
  test('a regular browser reaches the page directly', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ userAgent: DESKTOP_UA });
    try {
      const page = await context.newPage();
      const res = await page.goto(baseURL);
      expect(res.status()).toBe(200);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test('GPTBot User-Agent is denied with 403', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)',
    });
    try {
      const res = await context.request.get(baseURL);
      expect(res.status()).toBe(403);
      const body = await res.text();
      expect(body).not.toContain(SITE_HEADING);
    } finally {
      await context.close();
    }
  });

  test('robots.txt is reachable even for user agents sent to challenge', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ userAgent: CHALLENGE_UA });
    try {
      const res = await context.request.get(`${baseURL}/robots.txt`);
      expect(res.status()).toBe(200);
    } finally {
      await context.close();
    }
  });

  test('PoW challenge solves itself in a real browser and sets a valid pass cookie', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: CHALLENGE_UA,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      // Without running JS, this client gets the challenge page, not the site.
      const plain = await context.request.get(baseURL);
      expect(await plain.text()).toContain('Checking your browser');

      const page = await context.newPage();
      const visited = [];
      page.on('framenavigated', (frame) => {
        if (frame === page.mainFrame()) visited.push(frame.url());
      });

      await page.goto(baseURL);
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible({ timeout: 75 * 1000 });
      expect(new URL(page.url()).pathname).toBe('/');
      expect(visited.some((u) => u.includes('/challenge'))).toBe(true);

      const cookies = await context.cookies(baseURL);
      const pass = cookies.find((c) => c.name === 'blink_pass');
      expect(pass && pass.value.length > 0).toBe(true);

      // Reload with the pass cookie: still served from the site, no new challenge.
      visited.length = 0;
      await page.reload();
      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible();
      expect(visited.some((u) => u.includes('/challenge'))).toBe(false);
    } finally {
      await context.close();
    }
  });

  test('a forged blink_pass cookie is rejected', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ userAgent: CHALLENGE_UA });
    try {
      await context.addCookies([
        { name: 'blink_pass', value: 'forged.header.invalidsig', url: baseURL },
      ]);
      const res = await context.request.get(baseURL);
      const body = await res.text();
      expect(body).not.toContain(SITE_HEADING);
      expect(body).toContain('Checking your browser');
    } finally {
      await context.close();
    }
  });

  test('no-JS quiz fallback accepts a correct answer and issues a pass cookie', async ({ browser, baseURL }) => {
    const context = await browser.newContext({
      userAgent: CHALLENGE_UA,
      javaScriptEnabled: false,
      extraHTTPHeaders: { 'Accept-Language': 'en-US' },
    });
    try {
      const page = await context.newPage();
      await page.goto(baseURL);

      const form = page.locator('#quiz-form');
      await expect(form).toBeVisible();
      await expect(form.locator('.question')).not.toBeEmpty();

      const question = await form.locator('.question').innerText();
      const answer = solveEnglishQuiz(question);

      // Server refuses answers submitted faster than QuizMinDwell (2s default).
      await page.waitForTimeout(2500);
      await Promise.all([
        page.waitForNavigation({ timeout: 20 * 1000 }),
        page.getByRole('button', { name: 'Submit and continue' }).click(),
      ]);

      await expect(page.getByRole('heading', { name: SITE_HEADING })).toBeVisible();
      const cookies = await context.cookies(baseURL);
      expect(cookies.some((c) => c.name === 'blink_pass')).toBe(true);
    } finally {
      await context.close();
    }
  });
});
