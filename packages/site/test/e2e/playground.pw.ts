/**
 * Browser checks for /play/ (site design 3.2). Specs that need the UI script
 * are marked test.fail(): the UI module is a stub until Task 7 (playground UI),
 * so they are expected to fail now and must be flipped to test() then.
 */
import { expect, test } from '@playwright/test';
import { defaultSample, engineReady, siteData } from './helpers';

const CTRL_ENTER = process.platform === 'darwin' ? 'Meta+Enter' : 'Control+Enter';

test('/play/ carries the playground CSP, not the site-wide one', async ({ request }) => {
  const res = await request.get('/play/');
  expect(res.status()).toBe(200);
  const csp = res.headers()['content-security-policy'] ?? '';
  expect(csp).toContain("worker-src 'self'");
  expect(csp).toContain("connect-src 'none'");
  expect(csp).not.toContain(', '); // one policy, not two joined
  const home = (await request.get('/')).headers()['content-security-policy'] ?? '';
  expect(home).not.toContain('worker-src');
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('the sample and its build-time findings are in the page', async ({ page }) => {
    await page.goto('/play/');
    await expect(page.locator('#cfg')).toHaveValue(/^hostname edge-rtr-01/);
    const items = page.locator('#findings > li');
    await expect(items).toHaveCount(defaultSample.findings.length);
    await expect(items.first()).toBeVisible();
    const ids = await items.evaluateAll((els) => els.map((el) => el.getAttribute('data-rule')));
    expect([...ids].sort()).toEqual(defaultSample.findings.map((f) => f.ruleId).sort());
    // getByText skips <noscript>, so select the note by class.
    await expect(page.locator('p.play-nojs')).toContainText('The playground needs JavaScript to check your own config');
    await expect(page.locator('#check')).toBeHidden();
  });
});

test.describe('with the engine', () => {
  // Until Task 7 (playground UI): the UI script is a stub, so every spec here is expected to fail.
  test.beforeEach(() => {
    test.fail();
  });

  test('after "Check config" on the default sample the list equals the build-time findings', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#check').click();
    await expect(page.locator('#play-status')).toContainText('Checked');
    const items = page.locator('#findings > li');
    await expect(items).toHaveCount(defaultSample.findings.length);
    const got = await items.evaluateAll((els) => els.map((el) => `${el.getAttribute('data-rule')}@${el.getAttribute('data-line')}`));
    expect([...got].sort()).toEqual(defaultSample.findings.map((f) => `${f.ruleId}@${f.line}`).sort());
  });

  test('loading, choosing a sample, pasting and checking add zero requests', async ({ page }) => {
    const seen: string[] = [];
    page.on('request', (r) => seen.push(r.url()));
    await page.goto('/play/');
    await engineReady(page);
    await page.waitForLoadState('networkidle');
    const before = seen.length;
    const other = siteData.playground.samples[1];
    if (!other) throw new Error('expected a second sample');
    await page.locator('#sample').selectOption(other.name);
    await expect(page.locator('#cfg')).not.toHaveValue(/^hostname edge-rtr-01/);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill(defaultSample.text);
    await page.locator('#check').click();
    await expect(page.locator('#findings > li').first()).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(seen.slice(before)).toEqual([]);
  });

  test('a check still works with the network off', async ({ page, context }) => {
    await page.goto('/play/');
    await engineReady(page);
    await context.setOffline(true);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill(defaultSample.text);
    await page.locator('#cfg').press(CTRL_ENTER);
    await expect(page.locator('#findings > li')).toHaveCount(defaultSample.findings.length);
  });

  test('an ASA snippet gives "Could not tell which platform this is" and marks the platform select invalid', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill('ASA Version 9.16(4)\nhostname fw1\n');
    await page.locator('#check').click();
    await expect(page.getByText('Could not tell which platform this is')).toBeVisible();
    await expect(page.locator('#vendor')).toHaveAttribute('aria-invalid', 'true');
  });

  test('a 5,000,001-character paste is refused and nothing runs', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill('x'.repeat(5_000_001));
    await page.locator('#check').click();
    await expect(page.getByText('That is more than 5 MB.')).toBeVisible();
    await expect(page.locator('#findings > li')).toHaveCount(0);
  });

  test('with the engine blocked, "The engine did not load." appears', async ({ page }) => {
    await page.route('**/play/engine.*.js', (route) => route.abort());
    await page.goto('/play/');
    await expect(page.getByText('The engine did not load.')).toBeVisible();
  });

  test('?rule=NET-MGMT-001 loads that rule\'s example and shows a NET-MGMT-001 finding', async ({ page, request }) => {
    const module = await (await request.get('/play/examples/NET-MGMT-001.js')).text();
    const example = JSON.parse(module.slice(module.indexOf('{'), module.lastIndexOf('}') + 1)) as { text: string };
    await page.goto('/play/?rule=NET-MGMT-001');
    await engineReady(page);
    await expect(page.locator('#cfg')).toHaveValue(example.text);
    await expect(page.locator('#findings .f[data-rule="NET-MGMT-001"]').first()).toBeVisible();
  });
});

test('tab order matches design 3.2', async ({ page }) => {
  test.fail(); // until Task 7 (playground UI): the Check button is hidden until the UI script reveals it
  await page.goto('/play/');
  await page.setViewportSize({ width: 1280, height: 900 });
  await engineReady(page);
  const describe = (): Promise<string> =>
    page.evaluate(() => {
      const el = document.activeElement;
      if (!el) return 'none';
      if (el.closest('footer')) return 'footer';
      if (el.matches('a.skip')) return 'skip';
      if (el.closest('header.site-head')) return 'header';
      if (el.matches('summary')) return `summary#${el.parentElement?.id ?? ''}`;
      if (el.id) return `#${el.id}`;
      if (el.matches('input[name="show"]')) return 'filter';
      if (el.matches('button.f-line')) return 'line-button';
      if (el.matches('a.f-rule')) return 'rule-link';
      if (el.closest('.next')) return 'next';
      return el.tagName.toLowerCase();
    });
  const stops: string[] = [];
  for (let i = 0; i < 120; i++) {
    await page.keyboard.press('Tab');
    const stop = await describe();
    stops.push(stop);
    if (stop === 'footer') break;
  }
  // Collapse runs so the expectation reads like the spec sentence.
  const order = stops.filter((s, i) => s !== stops[i - 1]);
  expect(order).toEqual([
    'skip',
    'header',
    'summary#verify',
    '#sample',
    '#vendor',
    '#check',
    '#cfg',
    'filter',
    // Findings: each "line N" button, then its rule id link.
    ...defaultSample.findings.flatMap(() => ['line-button', 'rule-link']),
    'next',
    'footer',
  ]);
});
