/** Browser checks for /play/ (site design 3.2). */
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { checkOtherSample, defaultSample, engineReady, findingKey, listedFindings, otherKeys, otherSample, siteData } from './helpers';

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
  test('after "Check config" the list equals the build-time findings for what was pasted', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    // Another sample's text: the list can only match its findings if the engine ran.
    await checkOtherSample(page, () => page.locator('#check').click());
  });

  test('loading, choosing a sample, pasting and checking add zero requests', async ({ page }) => {
    const seen: string[] = [];
    page.on('request', (r) => seen.push(r.url()));
    await page.goto('/play/');
    await engineReady(page);
    await page.waitForLoadState('networkidle');
    const before = seen.length;
    // Choosing a sample runs a check; the list then shows that sample's findings, not the prerendered ones.
    await page.locator('#sample').selectOption(otherSample.name);
    await expect.poll(() => listedFindings(page)).toEqual(otherKeys);
    // Paste another config and press Check: the list can only change back if the engine ran.
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill(defaultSample.text);
    await page.locator('#check').click();
    await expect.poll(() => listedFindings(page)).toEqual(defaultSample.findings.map(findingKey).sort());
    await page.waitForLoadState('networkidle');
    expect(seen.slice(before)).toEqual([]);
  });

  test('a check still works with the network off', async ({ page, context }) => {
    await page.goto('/play/');
    await engineReady(page);
    await context.setOffline(true);
    await checkOtherSample(page, () => page.locator('#cfg').press(CTRL_ENTER));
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
    // The worker URL may carry the sanitiser module's URL as a query (Task 7).
    await page.route('**/play/engine.*', (route) => route.abort());
    await page.goto('/play/');
    await expect(page.getByText('The engine did not load.')).toBeVisible();
  });

  test('the engine worker gets the sanitiser module URL, imports it only on a sanitise request, and sanitises under the CSP', async ({ page }) => {
    const paths: string[] = [];
    page.on('request', (r) => paths.push(new URL(r.url()).pathname + new URL(r.url()).search));
    await page.goto('/play/');
    await engineReady(page);
    const data = JSON.parse((await page.locator('#play-data').textContent()) ?? '{}') as { engineUrl: string; sanitizeUrl?: string };
    expect(data.sanitizeUrl).toMatch(/^\/play\/sanitize\.[0-9a-f]{8}\.js$/);
    const sanitizeUrl = data.sanitizeUrl ?? '';
    // The page starts the worker with the module's URL; loading the engine does not load the sanitiser.
    expect(paths).toContain(`${data.engineUrl}?sanitize=${encodeURIComponent(sanitizeUrl)}`);
    expect(paths).not.toContain(sanitizeUrl);

    // A worker as the page starts it, asked to sanitise: it imports the module under the playground CSP.
    const replies = await page.evaluate(
      ({ engineUrl, sanitizeUrl }) =>
        new Promise<unknown[]>((resolve, reject) => {
          const seen: unknown[] = [];
          const w = new Worker(`${engineUrl}?sanitize=${encodeURIComponent(sanitizeUrl)}`, { type: 'module' });
          w.onerror = (e) => reject(new Error(e.message || 'worker error'));
          w.onmessage = (e: MessageEvent) => {
            seen.push(e.data);
            if ('ready' in e.data) w.postMessage({ id: 1, content: 'hostname edge-rtr-01\nsnmp-server community n0tPublic RO\n', vendorId: 'cisco-ios', kind: 'sanitize' });
            else {
              w.terminate();
              resolve(seen);
            }
          };
        }),
      { engineUrl: data.engineUrl, sanitizeUrl },
    );
    expect(replies[0]).toEqual({ ready: true, sanitize: true });
    expect(replies[1]).toMatchObject({ id: 1, sanitized: { text: 'hostname sfhost-1\nsnmp-server community sfcommunity-1 RO\n' } });
    expect(paths).toContain(sanitizeUrl);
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
      if (el.matches('.gutter button')) return 'gutter-mark';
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
  // One tab stop per marked line in the gutter, none for the other line numbers.
  const marked = new Set(defaultSample.findings.filter((f) => f.line > 0).map((f) => f.line));
  expect(stops.filter((s) => s === 'gutter-mark')).toHaveLength(marked.size);
  // Collapse runs so the expectation reads like the spec sentence.
  const order = stops.filter((s, i) => s !== stops[i - 1]);
  expect(order).toEqual([
    'skip',
    'header',
    'summary#verify',
    '#sample',
    '#vendor',
    '#check',
    '#sanitise',
    'gutter-mark',
    '#cfg',
    'filter',
    // Findings: each "line N" button, then its rule id link.
    ...defaultSample.findings.flatMap(() => ['line-button', 'rule-link']),
    'next',
    'footer',
  ]);
});

test.describe('interface details (plan 1b Task 7)', () => {
  const sampleFor = (vendorId: string) => {
    const s = siteData.playground.samples.find((x) => x.vendorId === vendorId);
    if (!s) throw new Error(`no sample for ${vendorId}`);
    return s;
  };
  const keysOf = (s: { findings: { ruleId: string; line: number }[] }) => s.findings.map(findingKey).sort();

  test('a check pressed while the engine loads runs once it is ready', async ({ page }) => {
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    await page.route('**/play/engine.*', async (route) => {
      await held;
      await route.continue();
    });
    await page.goto('/play/');
    const check = page.locator('#check');
    await expect(check).toBeVisible();
    await expect(check).toHaveText('Loading engine…');
    await expect(check).toHaveAttribute('aria-disabled', 'true');
    await expect(page.locator('#play-status')).toHaveText('Loading the engine (about 180 KB, once)');
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill(otherSample.text);
    await check.click({ force: true }); // Playwright will not click an aria-disabled button; a person can
    await expect(page.locator('.results')).toHaveAttribute('aria-busy', 'true');
    release();
    await expect.poll(() => listedFindings(page)).toEqual(otherKeys);
    await expect(page.locator('#play-status')).toHaveText(/^Checked \d+ lines$/);
  });

  test('focus: to the findings heading after the button, kept on the select after a sample change', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').focus(); // selectOption does not focus the select
    await page.locator('#sample').selectOption(otherSample.name);
    await expect.poll(() => listedFindings(page)).toEqual(otherKeys);
    await expect(page.locator('#sample')).toBeFocused();
    await expect(page.locator('#play-live')).toHaveText(await page.locator('#res-h').innerText());
    await page.locator('#check').click();
    await expect(page.locator('#res-h')).toBeFocused();
  });

  test('filters hide a severity and announce "Showing N of M findings"', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const total = defaultSample.findings.length;
    const errors = defaultSample.findings.filter((f) => f.level === 'error').length;
    await page.locator('input[name="show"][value="error"]').uncheck();
    await expect(page.locator('#play-live')).toHaveText(`Showing ${total - errors} of ${total} findings`);
    await expect(page.locator('#findings > li[data-level="error"]').first()).toBeHidden();
    await expect(page.locator('#findings > li:visible')).toHaveCount(total - errors);
  });

  test('"line N" focuses the editor and selects that line', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const button = page.locator('#findings button.f-line').first();
    const line = Number(await button.getAttribute('data-goto'));
    await button.click();
    await expect(page.locator('#cfg')).toBeFocused();
    const selected = await page.locator('#cfg').evaluate((el: HTMLTextAreaElement) => el.value.slice(el.selectionStart, el.selectionEnd));
    expect(selected).toBe(defaultSample.text.split('\n')[line - 1]);
  });

  test('the Copy button is bound by the page script (no /copy.js) and copies the command', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/play/');
    const copy = page.locator('.next button[data-copy]');
    await expect(copy).toBeVisible();
    await copy.click();
    await expect(copy).toHaveText('Copied');
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('npm install -g @sentriflow/cli');
  });

  test('?sample= and ?vendor= for a Tier 1 platform load that sample and check it', async ({ page }) => {
    const junos = sampleFor('juniper-junos');
    await page.goto(`/play/?vendor=juniper-junos`);
    await expect.poll(() => listedFindings(page)).toEqual(keysOf(junos));
    await expect(page.locator('#sample')).toHaveValue(junos.name);
    const vyos = sampleFor('vyos');
    await page.goto(`/play/?sample=${vyos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(keysOf(vyos));
  });

  test('?vendor= for an Experimental platform preselects it with an empty editor', async ({ page }) => {
    await page.goto('/play/?vendor=fortinet-fortigate');
    await expect(page.locator('#vendor')).toHaveValue('fortinet-fortigate');
    await expect(page.locator('#cfg')).toHaveValue('');
    await expect(page.getByText('Nothing checked yet. Paste a config and press Check config, or pick a sample.')).toBeVisible();
    await expect(page.locator('#findings > li')).toHaveCount(0);
  });

  test('an Experimental platform shows its banner with the corpus count from the data', async ({ page }) => {
    const forti = siteData.vendors.find((v) => v.id === 'fortinet-fortigate');
    await page.goto('/play/?vendor=fortinet-fortigate');
    // The empty editor keeps the button aria-disabled, so wait for the loading label to go instead.
    await expect(page.locator('#check')).not.toContainText('Loading engine');
    await page.locator('#cfg').fill('config system global\n    set hostname "fw1"\nend\n');
    await page.locator('#check').click();
    await expect(page.locator('.banner-exp')).toContainText(
      `${forti?.name} support is Experimental. It has been tested on ${forti?.corpus?.deviceFiles} public configs.`,
    );
  });

  test('when the worker cannot even be created, the engine-failed state replaces "Loading engine…"', async ({ page }) => {
    await page.addInitScript(() => {
      // Stands in for a browser that refuses module workers.
      Object.defineProperty(window, 'Worker', {
        value: function Worker() {
          throw new Error('no workers');
        },
      });
    });
    await page.goto('/play/');
    await expect(page.getByText('The engine did not load.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Reload' })).toBeVisible();
    await expect(page.locator('#check')).toHaveText('Check config Ctrl+Enter');
  });

  test('?rule= with an unknown id gives the empty state', async ({ page }) => {
    await page.goto('/play/?rule=NO-SUCH-RULE-999');
    await expect(page.getByText('Nothing checked yet.')).toBeVisible();
    await expect(page.locator('#cfg')).toHaveValue('');
  });
});

test.describe('edits and the sample list', () => {
  test('pasting over a sample and then choosing "None" keeps the paste', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption(otherSample.name);
    await expect(page.locator('#sample')).toHaveValue(otherSample.name);
    await page.locator('#cfg').fill('hostname my-own-router\n');
    await expect(page.locator('#sample')).toHaveValue('');
    // The select already shows "None", so a browser fires no change event for it and the paste stays.
    await expect(page.locator('#cfg')).toHaveValue('hostname my-own-router\n');
  });

  test('an edit while a check runs drops that check: its result is not painted onto the new text', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#cfg').fill(otherSample.text);
    await page.evaluate(() => {
      // Same task: the click starts the check, the input event edits the text before the worker answers.
      const ta = document.querySelector<HTMLTextAreaElement>('#cfg');
      document.querySelector<HTMLButtonElement>('#check')?.click();
      if (!ta) throw new Error('no editor');
      ta.value += '\n! edited';
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await expect(page.locator('#check')).toContainText('Check config'); // the dropped check finished
    await expect(page.locator('.results')).not.toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('.gutter span.e, .gutter span.w, .gutter span.n')).toHaveCount(0);
  });
});

test('the playground raises no CSP violation or console error while checking', async ({ page }) => {
  const problems: string[] = [];
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  page.on('console', (m) => {
    if (m.type() === 'error') problems.push(m.text());
  });
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  await page.goto('/play/');
  await engineReady(page);
  await checkOtherSample(page, () => page.locator('#check').click());
  await page.waitForLoadState('networkidle');
  expect(problems).toEqual([]);
});

test('an inline sentriflow-disable comment hides its finding and the status line says so', async ({ page }) => {
  await page.goto('/play/');
  await engineReady(page);
  const config = [
    '# sentriflow-disable-next-line VYOS-NAT-002 -- reason',
    "set nat source rule 100 outbound-interface name 'eth0'",
    "set nat source rule 100 source address '10.40.0.0/24'",
  ].join('\n');
  await page.locator('#cfg').fill(config);
  await page.locator('#check').click();
  await expect(page.locator('#play-status')).toContainText('1 finding suppressed by an inline comment');
  await expect(page.locator('#findings > li[data-rule="VYOS-NAT-002"]')).toHaveCount(0);
});

test('a mistyped inline directive shows a warning with its line', async ({ page }) => {
  await page.goto('/play/');
  await engineReady(page);
  const config = [
    '# sentriflow-disable-nextline VYOS-NAT-002',
    "set nat source rule 100 outbound-interface name 'eth0'",
  ].join('\n');
  await page.locator('#cfg').fill(config);
  await page.locator('#check').click();
  const box = page.locator('#play-dir-warn');
  await expect(box).toBeVisible();
  await expect(box.locator('summary')).toContainText('1 warning about inline comments');
  await box.locator('summary').click();
  await expect(box).toContainText('Line 1');
  await expect(box).toContainText('unknown directive "sentriflow-disable-nextline"');
});

test.describe('Sanitise to share', () => {
  const ISSUE_FORM = 'https://github.com/sentriflow/sentriflow/issues/new?template=share-config.yml';
  /** The default sample's description line, which the sanitiser replaces unless "Keep descriptions and comments" is on. */
  const description = (() => {
    const line = defaultSample.text.split('\n').find((l) => /^ description /.test(l));
    if (!line) throw new Error('the default sample has no description line');
    return line;
  })();
  const hostname = defaultSample.text.split('\n')[0] ?? '';

  async function openPanel(page: Page): Promise<void> {
    await engineReady(page);
    const sanitise = page.locator('#sanitise');
    await expect(sanitise).toBeVisible();
    await expect(sanitise).toHaveText('Sanitise to share');
    await sanitise.click();
    await expect(page.locator('#share-pre mark.san').first()).toBeVisible({ timeout: 20_000 });
  }

  test('sanitises the default sample: marks, summary, copy; no request but the share and sanitiser modules', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const seen: string[] = [];
    page.on('request', (r) => seen.push(r.url()));
    await page.goto('/play/');
    await engineReady(page);
    await page.waitForLoadState('networkidle');
    const before = seen.length;
    const origin = new URL(page.url()).origin;

    await openPanel(page);
    const panel = page.locator('#share');
    await expect(panel).toBeVisible();
    await expect(panel.locator('h2#share-h')).toHaveText('Sanitised copy');
    await expect(page.locator('#share-h')).toBeFocused();
    await expect(panel.locator('p').first()).toHaveText(/^Replaced \d+ values? on \d+ of \d+ lines: .*\.$/);
    await expect(panel).toContainText('Read it before you share it. A sanitiser can miss a secret it does not know.');
    const marks = await page.locator('#share-pre mark.san').allInnerTexts();
    expect(marks.length).toBeGreaterThan(0);
    for (const m of marks) expect(m).toMatch(/^sf[a-z]+-\d+$/);
    const preview = await page.locator('#share-pre').innerText();
    expect(preview.split('\n').length).toBe(defaultSample.text.replace(/\n$/, '').split('\n').length);
    expect(preview).toContain('hostname sfhost-1');
    expect(preview).not.toContain(hostname);
    expect(preview).not.toContain(description);

    // "Keep descriptions and comments" runs it again with the text kept.
    await page.getByLabel('Keep descriptions and comments').check();
    await expect(page.locator('#share-pre')).toContainText(description);
    await expect(page.getByLabel('Keep descriptions and comments')).toBeChecked();
    await expect(page.getByLabel('Keep descriptions and comments')).toBeFocused();

    // By id: the button's name changes to "Copied".
    const copy = page.locator('#share-copy');
    await expect(copy).toHaveText('Copy sanitised config');
    await copy.click();
    await expect(copy).toHaveText('Copied');
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied).toBe(await page.locator('#share-pre').innerText());
    expect(copied).toContain('hostname sfhost-1');
    expect(copied).toContain(description);
    await expect(copy).toHaveText('Copy sanitised config', { timeout: 4000 });

    await page.waitForLoadState('networkidle');
    const added = seen.slice(before).map((u) => new URL(u));
    expect(added.every((u) => u.origin === origin && /^\/play\/(share|sanitize)\.[0-9a-f]{8}\.js$/.test(u.pathname) && u.search === '')).toBe(true);
    expect(added.some((u) => u.pathname.startsWith('/play/share.'))).toBe(true);
    // The worker's import of the sanitiser is a request this listener sees, so the check above covers the worker too.
    expect(added.some((u) => u.pathname.startsWith('/play/sanitize.'))).toBe(true);
  });

  test('an edit while the share module downloads: the panel stays hidden, with nothing to copy', async ({ page }) => {
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    let asked = false;
    await page.route('**/play/share.*', async (route) => {
      asked = true;
      await held;
      await route.continue();
    });
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sanitise').click();
    await expect.poll(() => asked).toBe(true);
    await page.locator('#cfg').press('End');
    await page.locator('#cfg').pressSequentially('x');
    release();
    // The module loads and the sanitiser could answer; the panel must not open for the old text.
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1500);
    await expect(page.locator('#share')).toBeHidden();
    await expect(page.locator('#share-copy')).toHaveCount(0);
    // A new click opens the panel for the edited text.
    await page.locator('#sanitise').click();
    await expect(page.locator('#share-pre mark.san').first()).toBeVisible({ timeout: 20_000 });
  });

  test('a platform change while the share module downloads: the panel stays hidden', async ({ page }) => {
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    let asked = false;
    await page.route('**/play/share.*', async (route) => {
      asked = true;
      await held;
      await route.continue();
    });
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sanitise').click();
    await expect.poll(() => asked).toBe(true);
    await page.locator('#vendor').selectOption('cisco-nxos');
    release();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1500);
    await expect(page.locator('#share')).toBeHidden();
  });

  test('"Sanitise to share" is aria-disabled on an empty editor, like Check, and does nothing', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const sanitise = page.locator('#sanitise');
    await expect(sanitise).not.toHaveAttribute('aria-disabled', 'true');
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill('');
    await expect(sanitise).toHaveAttribute('aria-disabled', 'true');
    await expect(page.locator('#check')).toHaveAttribute('aria-disabled', 'true');
    await sanitise.click({ force: true });
    await page.waitForTimeout(300);
    await expect(page.locator('#share')).toBeHidden();
  });

  test('over 5 MB the panel says "That is more than 5 MB" at once', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill('x'.repeat(5_000_001));
    await page.locator('#sanitise').click();
    await expect(page.locator('#share [role="alert"]')).toHaveText(
      'That is more than 5 MB. Nothing was copied. Use the CLI instead: sentriflow sanitize <file>.',
    );
  });

  test('a second copy within 2 seconds keeps "Copied" for 2 seconds from that click', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/play/');
    await openPanel(page);
    const copy = page.locator('#share-copy');
    await copy.click();
    await expect(copy).toHaveText('Copied');
    await page.waitForTimeout(1400);
    await copy.click();
    await page.waitForTimeout(1000); // 2.4 s after the first click, 1 s after the second
    await expect(copy).toHaveText('Copied', { timeout: 100 });
    await expect(copy).toHaveText('Copy sanitised config', { timeout: 3000 });
  });

  test('over 5,000 lines the clipboard fallback selects the whole text and drops the "only the changed lines" note', async ({ page }) => {
    test.setTimeout(45_000);
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: () => Promise.reject(new Error('denied')) } });
    });
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    const lines = ['hostname edge-rtr-01', ...Array.from({ length: 5100 }, (_, i) => `interface Loopback${i}`)];
    // One input event, as a paste gives (fill types into the 5,000-line editor too slowly).
    await page.locator('#cfg').evaluate((el: HTMLTextAreaElement, text) => {
      el.value = text;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }, lines.join('\n'));
    await page.locator('#sanitise').click();
    await expect(page.locator('#share-big')).toBeVisible({ timeout: 20_000 });
    await expect(page.locator('#share-pre .san-ln')).toHaveCount(1);
    await page.locator('#share-copy').click();
    await expect(page.locator('#share-copy')).toHaveText('Press Ctrl+C to copy');
    await expect(page.locator('#share-big')).toHaveCount(0);
    const selected = await page.evaluate(() => String(getSelection()));
    expect(selected.split('\n').length).toBe(lines.length);
    expect(selected.startsWith('hostname sfhost-1\n')).toBe(true);
  });

  test('without SHARE_CONFIG the panel has no contribute link; with an issue-form URL its href is that fixed address', async ({ page }) => {
    // Serve /play/ as a build with the given SHARE_CONFIG state, whatever the flag is in this build.
    const withShareConfigUrl = async (url: string): Promise<void> => {
      await page.unrouteAll({ behavior: 'wait' });
      await page.route('**/play/', async (route) => {
        const res = await route.fetch();
        const body = (await res.text()).replace(/"shareConfigUrl":"[^"]*"/, `"shareConfigUrl":${JSON.stringify(url)}`);
        await route.fulfill({ response: res, body });
      });
    };

    // A build with SHARE_CONFIG off: #play-data carries no address.
    await withShareConfigUrl('');
    await page.goto('/play/');
    const data = JSON.parse((await page.locator('#play-data').textContent()) ?? '{}') as { shareConfigUrl: string };
    expect(data.shareConfigUrl).toBe('');
    await openPanel(page);
    await expect(page.locator('#share a')).toHaveCount(0);
    await expect(page.locator('#share')).not.toContainText('Opens a GitHub issue form');
    await expect(page.getByRole('button', { name: 'Copy sanitised config' })).toBeVisible();

    // The same page as a build with SHARE_CONFIG on: #play-data carries the address.
    await withShareConfigUrl(ISSUE_FORM);
    await page.goto('/play/');
    await openPanel(page);
    const link = page.getByRole('link', { name: 'Contribute this config' });
    await expect(link).toHaveAttribute('href', ISSUE_FORM);
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(page.locator('#share')).toContainText('Opens a GitHub issue form. Nothing is sent from this page: you paste the copy there yourself.');
    // Rendered at run time only; the page it names is not followed here (ruling A15).
    await expect(page.getByRole('link', { name: 'What happens to a shared config' })).toHaveAttribute('href', '/community/share-config/');

    // A copy that keeps descriptions and comments is not one to contribute: the link goes while the box is ticked.
    await page.getByLabel('Keep descriptions and comments').check();
    await expect(page.locator('#share')).toContainText('To contribute this config, untick "Keep descriptions and comments"');
    await expect(page.getByRole('link', { name: 'Contribute this config' })).toHaveCount(0);
    await expect(page.locator('#share')).not.toContainText('Opens a GitHub issue form');
    await expect(page.getByRole('button', { name: 'Copy sanitised config' })).toBeVisible();
    await page.getByLabel('Keep descriptions and comments').uncheck();
    await expect(page.getByRole('link', { name: 'Contribute this config' })).toHaveAttribute('href', ISSUE_FORM);
  });

  test('editing the config hides the panel', async ({ page }) => {
    await page.goto('/play/');
    await openPanel(page);
    await page.locator('#cfg').press('End');
    await page.locator('#cfg').pressSequentially('x');
    await expect(page.locator('#share')).toBeHidden();
  });

  test('when the clipboard refuses, the preview is selected and the button says to press Ctrl+C', async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: () => Promise.reject(new Error('denied')) } });
    });
    await page.goto('/play/');
    await openPanel(page);
    const copy = page.locator('#share-copy');
    await copy.click();
    await expect(copy).toHaveText('Press Ctrl+C to copy');
    const selected = await page.evaluate(() => String(getSelection()));
    expect(selected).toBe(await page.locator('#share-pre').innerText());
  });

  test('a sanitiser that cannot load gives "The config could not be sanitised" and copies nothing', async ({ page }) => {
    await page.route('**/play/sanitize.*', (route) => route.abort());
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sanitise').click();
    const alert = page.locator('#share [role="alert"]');
    await expect(alert).toHaveText('The config could not be sanitised. Nothing was copied. Use the CLI instead: sentriflow sanitize <file>.', { timeout: 20_000 });
    await expect(page.locator('#share-pre')).toHaveCount(0);
    await expect(page.locator('#share-copy')).toHaveCount(0);
  });
});

test.describe('gutter marks: a popup with the line\'s findings, and the findings in the list', () => {
  const RANK: Record<string, number> = { error: 0, warning: 1, info: 2 };
  /** The default sample's findings on a line, as the popup lists them: worst level first. */
  const onLine = (line: number) => defaultSample.findings.filter((f) => f.line === line).sort((a, b) => (RANK[a.level] ?? 0) - (RANK[b.level] ?? 0));
  const lines = [...new Set(defaultSample.findings.map((f) => f.line).filter((l) => l > 0))];
  const pick = (what: string, ok: (fs: ReturnType<typeof onLine>) => boolean): number => {
    const line = lines.find((l) => ok(onLine(l)));
    if (line === undefined) throw new Error(`the default sample has no line with ${what}`);
    return line;
  };
  /** One finding whose message has a "<" (escaped, shown as text). */
  const single = pick('one finding with "<" in its message', (fs) => fs.length === 1 && (fs[0]?.message.includes('<') ?? false));
  /** Two or more findings of different levels. */
  const several = pick('findings of two levels', (fs) => new Set(fs.map((f) => f.level)).size > 1);
  /** Exactly two findings: a popup short enough to fit beside its line at 320 px. */
  const pair = pick('two findings', (fs) => fs.length === 2);
  const mark = (page: Page, line: number) => page.locator(`.gutter button[data-mark="${line}"]`);
  const tip = (page: Page) => page.getByRole('tooltip');

  async function expectTipFor(page: Page, line: number): Promise<void> {
    const items = tip(page).locator('li');
    const fs = onLine(line);
    await expect(items).toHaveCount(fs.length);
    for (const [i, f] of fs.entries()) {
      await expect(items.nth(i).locator('.sev')).toHaveText(f.level);
      await expect(items.nth(i).locator('.gtip-id')).toHaveText(f.ruleId);
      await expect(items.nth(i).locator('p')).toHaveText(f.message);
    }
  }

  test('hovering a marked line shows its finding with the exact message; the mark is a named button described by the popup', async ({ page }) => {
    await page.goto('/play/');
    await expect(page.locator('.gutter')).not.toHaveAttribute('aria-hidden', 'true');
    await expect(page.locator('.gutter > span[aria-hidden="true"]')).toHaveCount(defaultSample.text.replace(/\n$/, '').split('\n').length - lines.length);
    const fs = onLine(single);
    const b = mark(page, single);
    await expect(b).toHaveAccessibleName(`Line ${single}: 1 ${fs[0]?.level}. Show findings`);
    await expect(b).toHaveAttribute('aria-describedby', 'gtip');
    await expect(tip(page)).toBeHidden();
    await b.hover();
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, single);
    await expect(tip(page).locator('li p')).toHaveText(fs[0]?.message ?? '');
    await expect(b).toHaveAccessibleDescription(new RegExp(fs[0]?.ruleId ?? '-'));
    // The popup is hoverable; leaving both closes it.
    await tip(page).hover();
    await page.waitForTimeout(300);
    await expect(tip(page)).toBeVisible();
    await page.locator('h1').hover();
    await expect(tip(page)).toBeHidden();
  });

  test('a line with several findings lists them all, worst first, and its name counts each level', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const fs = onLine(several);
    const count = (l: string) => fs.filter((f) => f.level === l).length;
    const parts = [
      count('error') && `${count('error')} ${count('error') === 1 ? 'error' : 'errors'}`,
      count('warning') && `${count('warning')} ${count('warning') === 1 ? 'warning' : 'warnings'}`,
      count('info') && `${count('info')} info`,
    ].filter(Boolean);
    await expect(mark(page, several)).toHaveAccessibleName(`Line ${several}: ${parts.join(', ')}. Show findings`);
    await mark(page, several).hover();
    await expectTipFor(page, several);
  });

  test('keyboard: focus opens the popup, Escape closes it, Enter goes to the first finding of the line', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const b = mark(page, several);
    await b.focus();
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, several);
    await page.keyboard.press('Escape');
    await expect(tip(page)).toBeHidden();
    await expect(b).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator(`#findings > li[data-line="${several}"]`).first()).toBeFocused();
    await expect(tip(page)).toBeHidden();
  });

  test('a click highlights every finding of the line in the list, focuses the first, and the highlight fades', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const items = page.locator(`#findings > li[data-line="${several}"]`);
    await expect(items).toHaveCount(onLine(several).length);
    await mark(page, several).click();
    await expect(items.first()).toBeFocused();
    await expect(items.first()).toBeInViewport();
    for (let i = 0; i < onLine(several).length; i++) await expect(items.nth(i)).toHaveClass(/\bhl\b/);
    await expect(page.locator('#findings > li.hl')).toHaveCount(onLine(several).length);
    await expect(page.locator('#findings > li.hl')).toHaveCount(0, { timeout: 4000 });
    // The "line N" buttons still select the line in the editor.
    await items.first().locator('[data-goto]').click();
    await expect(page.locator('#cfg')).toBeFocused();
  });

  test('when the severity filter hides every finding of the line, the popup and the live region say so', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const level = onLine(single)[0]?.level ?? 'error';
    await page.locator(`input[name="show"][value="${level}"]`).uncheck();
    const b = mark(page, single);
    await b.click();
    await expect(page.locator('#play-live')).toHaveText(`Line ${single}: its finding is hidden by the severity filter`);
    await expect(tip(page)).toBeVisible();
    await expect(tip(page).locator('em')).toHaveText('hidden by the severity filter');
    await expect(b).toBeFocused();
    await expect(page.locator('#findings > li.hl')).toHaveCount(0);
  });

  test('an edit removes the marks and closes the popup', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, single).hover();
    await expect(tip(page)).toBeVisible();
    await page.locator('#cfg').press('End');
    await page.locator('#cfg').pressSequentially('x');
    await expect(page.locator('.gutter button')).toHaveCount(0);
    await expect(page.locator('.gutter .e, .gutter .w, .gutter .n')).toHaveCount(0);
    await expect(tip(page)).toBeHidden();
  });

  test('at 320 px the popup stays inside the viewport and does not cover its line when it fits above or below', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    await page.goto('/play/');
    await engineReady(page);
    for (const line of [single, pair, several]) {
      const b = mark(page, line);
      await b.scrollIntoViewIfNeeded();
      await b.hover();
      await expect(tip(page)).toBeVisible();
      await expectTipFor(page, line);
      const box = await tip(page).boundingBox();
      const row = await b.locator('..').boundingBox();
      if (!box || !row) throw new Error('no box');
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(320);
      expect(box.y).toBeGreaterThanOrEqual(0);
      expect(box.y + box.height).toBeLessThanOrEqual(640);
      // The longest popup may be taller than the room on either side of its line.
      if (line !== several) expect(box.y >= row.y + row.height || box.y + box.height <= row.y).toBe(true);
      await page.locator('h1').hover();
      await expect(tip(page)).toBeHidden();
    }
  });

  test('a 2,000-line config with three findings adds exactly three tab stops to the gutter', async ({ page }) => {
    const vyos = siteData.playground.samples.find((s) => s.vendorId === 'vyos');
    if (!vyos) throw new Error('no VyOS sample');
    const text = vyos.text.replace(/\n$/, '');
    const padded = text + '\n'.repeat(2000 - text.split('\n').length);
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').evaluate((el: HTMLTextAreaElement, t) => {
      el.value = t;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }, padded);
    await page.locator('#check').click();
    await expect.poll(() => listedFindings(page)).toEqual(vyos.findings.map(findingKey).sort());
    const marked = new Set(vyos.findings.map((f) => f.line)).size;
    await expect(page.locator('.gutter > span')).toHaveCount(2000);
    await expect(page.locator('.gutter button')).toHaveCount(marked);
    const focusable = await page.locator('.gutter').evaluate((g) => g.querySelectorAll('a[href], button, input, select, textarea, [tabindex]').length);
    expect(focusable).toBe(marked);
  });

  test.describe('on a touch screen', () => {
    test.use({ hasTouch: true });

    test('a tap opens the popup, a second tap goes to the list, a tap elsewhere closes it', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      const b = mark(page, several);
      await b.tap();
      await expect(tip(page)).toBeVisible();
      await expectTipFor(page, several);
      await expect(tip(page).locator('.gtip-note')).toHaveText('Tap again to show in the list.');
      await page.locator('#res-h').tap();
      await expect(tip(page)).toBeHidden();
      await b.tap();
      await expect(tip(page)).toBeVisible();
      await b.tap();
      await expect(tip(page)).toBeHidden();
      await expect(page.locator(`#findings > li[data-line="${several}"]`).first()).toBeFocused();
    });
  });
});
