/** Browser checks for / and /play/ (site design 3.2). */
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { checkOtherSample, defaultSample, engineReady, findingKey, listedFindings, otherKeys, otherSample, siteData } from './helpers';

const CTRL_ENTER = process.platform === 'darwin' ? 'Meta+Enter' : 'Control+Enter';

test('home and /play/ carry the same single playground CSP', async ({ request }) => {
  const res = await request.get('/play/');
  expect(res.status()).toBe(200);
  const csp = res.headers()['content-security-policy'] ?? '';
  expect(csp).toContain("worker-src 'self'");
  expect(csp).toContain("connect-src 'none'");
  expect(csp).not.toContain(', '); // one policy, not two joined
  const home = (await request.get('/')).headers()['content-security-policy'] ?? '';
  expect(home).toBe(csp);
});

for (const motion of ['no-preference', 'reduce'] as const) {
  test(`home defers the VS Code preview and honours motion preference: ${motion}`, async ({ page }) => {
    const requests: string[] = [];
    page.on('request', (request) => {
      const { pathname } = new URL(request.url());
      if (pathname.startsWith('/vscode-demos/')) requests.push(pathname);
    });
    await page.emulateMedia({ reducedMotion: motion });
    await page.goto('/');
    await engineReady(page);
    const preview = page.locator('.vscode-preview');
    await expect(preview).not.toBeInViewport();
    expect(requests).toEqual([]);
    const height = await preview.evaluate((el) => el.clientHeight);
    expect(height).toBeGreaterThan(0);
    await preview.scrollIntoViewIfNeeded();
    await expect(preview.locator('img')).toHaveJSProperty('naturalWidth', 960);
    expect(await preview.evaluate((el) => el.clientHeight)).toBe(height);
    expect(requests).toEqual([motion === 'reduce' ? '/vscode-demos/fix-telnet-still.png' : '/vscode-demos/fix-telnet-preview.gif']);
    await expect(page.locator('.vscode-demo')).toHaveAttribute('href', 'https://docs.sentriflow.com.au/vscode-demos/fix-telnet.mp4');
  });
}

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

  for (const path of ['/', '/play/']) {
    test(`choosing a sample, pasting and checking on ${path} add zero requests`, async ({ page }) => {
      const seen: string[] = [];
      page.on('request', (r) => seen.push(r.url()));
      await page.goto(path);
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
  }

  test('the home playground uses the wide desktop layout and fits a narrow phone', async ({ page }) => {
    await page.setViewportSize({ width: 1914, height: 1080 });
    await page.goto('/');
    await engineReady(page);
    await expect(page).toHaveURL('/');
    const width = await page.locator('.toolbar:has(#sample)').evaluate((el) => el.getBoundingClientRect().width);
    expect(width).toBeGreaterThanOrEqual(1380);
    expect(width).toBeLessThanOrEqual(1460);

    await page.setViewportSize({ width: 320, height: 568 });
    await checkOtherSample(page, () => page.locator('#check').click());
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  });

  test('a check still works with the network off', async ({ page, context }) => {
    await page.goto('/play/');
    await engineReady(page);
    await context.setOffline(true);
    await checkOtherSample(page, () => page.locator('#cfg').press(CTRL_ENTER));
  });

  test('an ASA snippet shows that the platform is unsupported', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#sample').selectOption('');
    await page.locator('#cfg').fill('ASA Version 9.16(4)\nhostname fw1\n');
    await page.locator('#check').click();
    await expect(page.locator('#play-msgs')).toContainText('not yet supported');
    await expect(page.locator('#res-h')).toHaveText('Not analyzed');
  });

  test('a browser rescan keeps the ICMP MTU guidance in the finding and its accessible gutter', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.locator('#check').click();
    await expect(page.locator('#play-status')).toContainText('Checked');
    const finding = page.locator('#findings [data-rule="CISCO-DATA-003"]');
    await expect(finding).toContainText('IPv4 Path MTU Discovery');
    const line = await finding.getAttribute('data-line');
    await expect(page.locator(`#gd${line}`)).toContainText('IPv4 Path MTU Discovery');
  });

  test('a comment-only export with an explicit vendor does not look clean', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.getByRole('button', { name: 'Use my config' }).click();
    await page.locator('#vendor').selectOption('cisco-ios');
    await page.locator('#cfg').fill('! Export notes\n! No device configuration\n');
    await page.locator('#check').click();
    await expect(page.locator('#play-status')).toHaveText('Not analyzed');
    await expect(page.locator('#res-h')).toHaveText('Not analyzed');
    await expect(page.locator('#play-msgs')).toContainText('No configuration statements were parsed.');
    await expect(page.getByText('No findings', { exact: true })).toHaveCount(0);

    await page.locator('#cfg').fill('hostname example\n');
    await page.locator('#check').click();
    await expect(page.locator('#res-h')).toHaveText('No findings');
  });

  test('recovered hierarchy is partial while an ignored XML DOCTYPE is advisory', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.getByRole('button', { name: 'Use my config' }).click();

    for (const [vendor, config, warning] of [
      ['juniper-junos', 'system {\n host-name edge;\n', 'UNBALANCED_BRACES'],
      ['paloalto-panos', '<config><devices><entry name="local"></devices></config>', 'XML_MALFORMED'],
    ] as const) {
      await page.locator('#vendor').selectOption(vendor);
      await page.locator('#cfg').fill(config);
      await page.locator('#check').click();
      await expect(page.locator('#res-h')).toContainText('Partial analysis');
      await expect(page.locator('#play-status')).toContainText('Partial analysis');
      await expect(page.locator('#play-live')).toContainText('Partial analysis');
      await expect(page.locator('#play-msgs')).toContainText('The parser recovered from configuration problems.');
      await expect(page.locator('#play-warn li')).toContainText(warning);
      await expect(page.locator('.play-msg-pass')).toHaveCount(0);
    }

    await page.locator('#cfg').fill('<!DOCTYPE config><config><devices><entry name="local" /></devices></config>');
    await page.locator('#check').click();
    await expect(page.locator('#play-status')).toContainText('Checked');
    await expect(page.locator('#play-warn li')).toContainText('XML_DTD_IGNORED');
    await expect(page.locator('#res-h')).not.toContainText('Partial analysis');
  });

  test('an unsupported Cumulus export shows how to recover in Auto and manual modes', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.getByRole('button', { name: 'Use my config' }).click();
    await page.locator('#cfg').fill('- set:\n    system:\n      hostname: switch01');
    await page.locator('#check').click();
    await expect(page.locator('#play-msgs')).toContainText('nv config show -o commands');
    await expect(page.locator('#res-h')).toHaveText('Not analyzed');

    await page.locator('#vendor').selectOption('cumulus-linux');
    await expect(page.locator('#play-status')).toHaveText('Not analyzed');
    await expect(page.locator('#play-msgs')).toContainText('nv config show -o commands');
    await expect(page.locator('#res-h')).toHaveText('Not analyzed');
    await expect(page.getByText('No findings', { exact: true })).toHaveCount(0);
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

test('tab order reaches the guide and config controls before the editor', async ({ page }) => {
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
      if (el.matches('a[href="/guides/first-config-check/"]')) return 'quickstart';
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
  // The gutter's marks are one tab stop (a roving tabindex), and the line numbers none.
  expect(stops.filter((s) => s === 'gutter-mark')).toHaveLength(1);
  // Collapse runs so the expectation reads like the spec sentence.
  const order = stops.filter((s, i) => s !== stops[i - 1]);
  expect(order).toEqual([
    'skip',
    'header',
    'summary#verify',
    'quickstart',
    '#use-own-config',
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
    await expect(page.locator('#play-status')).toHaveText('Loading the local engine…');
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
    await expect(page.locator('#check')).toHaveText('Check config Ctrl/⌘+Enter');
  });

  test('?rule= with an unknown id gives the empty state', async ({ page }) => {
    await page.goto('/play/?rule=NO-SUCH-RULE-999');
    await expect(page.getByText('Nothing checked yet.')).toBeVisible();
    await expect(page.locator('#cfg')).toHaveValue('');
  });
});

test.describe('edits and the sample list', () => {
  test('editing clears old findings and switching samples protects the pasted config', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const editor = page.locator('#cfg');
    const list = page.locator('#findings > li');
    await expect(list).toHaveCount(defaultSample.findings.length);
    await editor.fill('hostname my-own-router');
    await expect(list).toHaveCount(0);
    await expect(page.locator('#res-h')).toHaveText('Config not checked');
    await expect(page.locator('#play-status')).toHaveText('Ready to check');

    await page.getByRole('button', { name: 'Use my config' }).click();
    await expect(editor).toBeFocused();
    await expect(editor).toHaveValue('hostname my-own-router');
    const samples = page.locator('#sample');
    page.once('dialog', (dialog) => dialog.dismiss());
    await samples.selectOption(otherSample.name);
    await expect(samples).toHaveValue('');
    await expect(editor).toHaveValue('hostname my-own-router');

    page.once('dialog', (dialog) => dialog.accept());
    await samples.selectOption(otherSample.name);
    await expect.poll(() => listedFindings(page)).toEqual(otherKeys);
  });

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

test.describe('gutter marks: a popup with the line\'s findings, and a line filter on the list', () => {
  type F = (typeof defaultSample.findings)[number];
  type Sample = typeof defaultSample;
  const RANK: Record<string, number> = { error: 0, warning: 1, info: 2 };
  const nxos = (() => {
    const sample = siteData.playground.samples.find((x) => x.vendorId === 'cisco-nxos');
    if (!sample) throw new Error('no NX-OS sample');
    return sample;
  })();
  /** A sample's findings on a line, as the popup lists them: worst level first. */
  const onLine = (line: number, sample: Sample = defaultSample): F[] =>
    sample.findings.filter((f) => f.line === line).sort((a, b) => (RANK[a.level] ?? 0) - (RANK[b.level] ?? 0));
  const linesOf = (sample: Sample): number[] => [...new Set(sample.findings.map((f) => f.line).filter((l) => l > 0))].sort((a, b) => a - b);
  const lines = linesOf(defaultSample);
  const pick = (what: string, ok: (fs: F[]) => boolean): number => {
    const line = lines.find((l) => ok(onLine(l)));
    if (line === undefined) throw new Error(`the default sample has no line with ${what}`);
    return line;
  };
  const counts = (fs: F[]): string => {
    const n = (l: string) => fs.filter((f) => f.level === l).length;
    const e = n('error');
    const w = n('warning');
    const i = n('info');
    return [e && `${e} ${e === 1 ? 'error' : 'errors'}`, w && `${w} ${w === 1 ? 'warning' : 'warnings'}`, i && `${i} info`].filter(Boolean).join(', ');
  };
  /** One finding whose message has a "<" (escaped, shown as text). */
  const single = pick('one finding with "<" in its message', (fs) => fs.length === 1 && (fs[0]?.message.includes('<') ?? false));
  /** Exactly two findings of two levels. */
  const pair = pick('two findings of two levels', (fs) => fs.length === 2 && fs[0]?.level !== fs[1]?.level);
  /** The busiest line: more findings than a popup lists. */
  const busy = pick('more than three findings', (fs) => fs.length > 3);
  const NX_BUSY = 1;
  if (onLine(NX_BUSY, nxos).length < 10) throw new Error('the NX-OS sample\'s line 1 should have 10 findings');
  const mark = (page: Page, line: number) => page.locator(`.gutter button[data-mark="${line}"]`);
  const tip = (page: Page) => page.getByRole('tooltip');
  const shown = (page: Page) => page.locator('#findings > li:visible');
  const more = (n: number, act: string) => `and ${n} more on this line — ${act} to see all in the list`;

  /** The popup lists the line's findings worst first: at least the first, at most 3, each with no "hidden" note. */
  async function expectTipFor(page: Page, fs: F[], all = true): Promise<void> {
    const items = tip(page).locator('li');
    const n = await items.count();
    if (all) expect(n).toBe(fs.length);
    expect(n).toBeGreaterThanOrEqual(1);
    expect(n).toBeLessThanOrEqual(3);
    for (const [i, f] of fs.slice(0, n).entries()) {
      await expect(items.nth(i).locator('.sev')).toHaveText(f.level);
      await expect(items.nth(i).locator('.gtip-id')).toHaveText(f.ruleId);
      await expect(items.nth(i).locator('p')).toHaveText(f.message);
    }
    await expect(tip(page).locator('em')).toHaveCount(0);
    await expectCutSaid(page);
  }

  /** A message cut short (clamped, at any line count) is always said to be in full in the list. */
  async function expectCutSaid(page: Page): Promise<void> {
    const cut = await tip(page).evaluate((t) =>
      [...t.querySelectorAll('li')].map((li) => {
        const p = li.querySelector('p');
        return [p ? p.scrollHeight > p.clientHeight + 1 : false, li.querySelector('.gtip-more')?.textContent ?? ''] as const;
      }),
    );
    for (const [i, [clamped, says]] of cut.entries()) if (clamped) expect(says, `finding ${i + 1} is cut short`).toMatch(/^… (Full text|\+\d+ more) in the list$/);
  }

  /**
   * What is on screen of the popup: its whole box inside the viewport and inside every ancestor that clips
   * (overflow other than visible), its corners and centre hit it (nothing covers it), it does not scroll,
   * and it is 4 px below or above its mark's line, apart from it.
   */
  async function expectPlaced(page: Page, line: number): Promise<void> {
    // Polled: a scroll moves the line at once, and the popup with the scroll event that follows.
    await expect.poll(() => placement(page, line)).toEqual([]);
  }

  async function placement(page: Page, line: number): Promise<string[]> {
    return tip(page).evaluate((el, n) => {
      // A popup opened by hovering lets the pointer through; take it as a target for the hit test.
      el.style.pointerEvents = 'auto';
      const r = el.getBoundingClientRect();
      const vw = document.documentElement.clientWidth;
      const vh = document.documentElement.clientHeight;
      const problems: string[] = [];
      if (r.left < 0 || r.top < 0 || r.right > vw || r.bottom > vh) problems.push(`outside the ${vw}x${vh} viewport: ${JSON.stringify(r)}`);
      for (let a = el.parentElement; a; a = a.parentElement) {
        const cs = getComputedStyle(a);
        if (cs.overflowX === 'visible' && cs.overflowY === 'visible') continue;
        const q = a.getBoundingClientRect();
        if (a !== document.documentElement && a !== document.body && (r.left < q.left || r.top < q.top || r.right > q.right || r.bottom > q.bottom)) problems.push(`clipped by ${a.className || a.tagName}`);
      }
      const i = 4;
      for (const [x, y] of [[r.left + i, r.top + i], [r.right - i, r.top + i], [r.left + i, r.bottom - i], [r.right - i, r.bottom - i], [(r.left + r.right) / 2, (r.top + r.bottom) / 2]] as const) {
        if (!el.contains(document.elementFromPoint(x, y))) problems.push(`covered at ${x},${y}`);
      }
      if (el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth) problems.push('scrolls');
      // The line as far as it is visible in the editor: the popup sits by that part.
      const full = document.querySelector(`.gutter button[data-mark="${n}"]`)?.parentElement?.getBoundingClientRect();
      const ed = document.querySelector('.editor')?.getBoundingClientRect();
      const row = full && ed ? { top: Math.max(full.top, ed.top, 0), bottom: Math.min(full.bottom, ed.bottom, vh) } : undefined;
      const gutter = document.querySelector('.gutter')?.getBoundingClientRect();
      if (!gutter || Math.abs(r.left - gutter.right - 4) > 1) problems.push(`not beside the gutter: popup at ${r.left}, gutter ends at ${gutter?.right}`);
      if (!row) problems.push('no row');
      else if (!(Math.abs(r.top - row.bottom - 4) < 1 || Math.abs(row.top - r.bottom - 4) < 1)) problems.push(`not by its line: popup ${r.top}-${r.bottom}, line ${row.top}-${row.bottom}`);
      el.style.pointerEvents = '';
      return problems;
    }, line);
  }

  test('the marks are named buttons in a labelled group, the line numbers are hidden, and hovering shows the exact message', async ({ page }) => {
    await page.goto('/play/');
    // Exactly the marks' names: no line number reaches the accessibility tree.
    const names = lines.map((l) => `  - 'button "Line ${l}: ${counts(onLine(l))}. Show findings"'`);
    expect(await page.locator('.gutter').ariaSnapshot()).toBe(['- group "Lines with findings, use arrow keys":', ...names].join('\n'));
    const fs = onLine(single);
    const b = mark(page, single);
    await expect(b).toHaveAttribute('aria-describedby', `gd${single}`);
    await expect(tip(page)).toBeHidden();
    await b.hover();
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, fs);
    await expect(tip(page).locator('li p')).toHaveText(fs[0]?.message ?? '');
    // Nothing left out and a mouse: no note.
    await expect(tip(page).locator('.gtip-note')).toHaveCount(0);
    await expect(b).toHaveAccessibleDescription(new RegExp(fs[0]?.ruleId ?? '-'));
    await expectPlaced(page, single);
  });

  test('the pointer can cross from the mark to the popup, select its text there, and leaving both closes it', async ({ page }) => {
    await page.goto('/play/');
    const b = mark(page, pair);
    await b.hover();
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, onLine(pair));
    const box = await tip(page).boundingBox();
    const row = await b.boundingBox();
    if (!box || !row) throw new Error('no box');
    // Through the gap between them, in steps: across the line's text, then into the popup.
    await page.mouse.move(box.x + 20, row.y + row.height / 2, { steps: 4 });
    await page.mouse.move(box.x + 20, box.y + box.height / 2, { steps: 4 });
    await page.waitForTimeout(400);
    await expect(tip(page)).toBeVisible();
    // A drag inside the popup selects its text, keeps it open and leaves the focus on the mark.
    await b.focus();
    const text = await tip(page).locator('li p').first().boundingBox();
    if (!text) throw new Error('no message');
    await page.mouse.move(text.x + 2, text.y + 4);
    await page.mouse.down();
    await page.mouse.move(text.x + text.width - 2, text.y + text.height - 4, { steps: 4 });
    await page.mouse.up();
    expect((await page.evaluate(() => String(getSelection()))).length).toBeGreaterThan(5);
    await expect(b).toBeFocused();
    await expect(tip(page)).toBeVisible();
    // After the press, Tab away still closes it.
    await page.keyboard.press('Tab');
    await expect(page.locator('#cfg')).toBeFocused();
    await expect(tip(page)).toBeHidden();
    await mark(page, pair).hover();
    await expect(tip(page)).toBeVisible();
    await page.locator('h1').hover();
    await expect(tip(page)).toBeHidden();
  });

  test('keyboard: one tab stop; arrows, Home and End move between marks without scrolling the page; Escape closes; Tab away closes', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 600 });
    await page.goto('/play/');
    await engineReady(page);
    await expect(page.locator('.gutter button[tabindex="0"]')).toHaveCount(1);
    await page.locator('#sanitise').focus();
    await page.keyboard.press('Tab');
    const first = lines[0] ?? 0;
    const last = lines[lines.length - 1] ?? 0;
    await expect(mark(page, first)).toBeFocused();
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, onLine(first));
    await page.keyboard.press('ArrowUp');
    await expect(mark(page, first)).toBeFocused();
    await page.keyboard.press('ArrowDown');
    await expect(mark(page, lines[1] ?? 0)).toBeFocused();
    await expectTipFor(page, onLine(lines[1] ?? 0));
    await page.keyboard.press('End');
    await expect(mark(page, last)).toBeFocused();
    await expectTipFor(page, onLine(last));
    // At the last mark, ArrowDown stays and the page does not scroll.
    const y = await page.evaluate(() => scrollY);
    await page.keyboard.press('ArrowDown');
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => scrollY)).toBe(y);
    await expect(mark(page, last)).toBeFocused();
    await page.keyboard.press('Home');
    await expect(mark(page, first)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(tip(page)).toBeHidden();
    await expect(mark(page, first)).toBeFocused();
    await page.keyboard.press('ArrowDown');
    await expect(tip(page)).toBeVisible();
    // Blur: Tab goes on to the editor and the popup closes.
    await page.keyboard.press('Tab');
    await expect(page.locator('#cfg')).toBeFocused();
    await expect(tip(page)).toBeHidden();
    // The gutter's tab stop is now the mark last used; a busy line's note speaks of the keyboard.
    await page.keyboard.press('Shift+Tab');
    await expect(mark(page, lines[1] ?? 0)).toBeFocused();
    await expect(page.locator('.gutter button[tabindex="0"]')).toHaveCount(1);
    await mark(page, busy).focus();
    await expect(tip(page).locator('.gtip-note')).toHaveText(more(onLine(busy).length - (await tip(page).locator('li').count()), 'press Enter'));
  });

  test('Enter filters the list to the line and focuses its first finding; "Show all" keeps the reader there and opens no popup', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const total = defaultSample.findings.length;
    const fs = onLine(busy);
    await mark(page, busy).focus();
    await page.keyboard.press('Enter');
    await expect(shown(page)).toHaveCount(fs.length);
    for (const line of await shown(page).evaluateAll((els) => els.map((el) => el.getAttribute('data-line')))) expect(line).toBe(String(busy));
    await expect(shown(page).first()).toBeFocused();
    await expect(page.locator('#linef')).toBeVisible();
    await expect(page.locator('#linef-t')).toHaveText(`Line ${busy} · ${fs.length} findings`);
    await expect(page.locator('#play-live')).toHaveText(`Showing only line ${busy}: ${fs.length} findings`, { useInnerText: true });
    await expect(page.locator('#res-h')).toBeInViewport();
    await expect(tip(page)).toBeHidden();
    await page.locator('#linef-all').click();
    await expect(page.locator('#linef')).toBeHidden();
    await expect(shown(page)).toHaveCount(total);
    const firstOfLine = page.locator(`#findings > li[data-line="${busy}"]`).first();
    await expect(firstOfLine).toBeFocused();
    await expect(firstOfLine).toBeInViewport();
    await expect(tip(page)).toBeHidden();
    await expect(page.locator('#play-live')).toHaveText(`Showing ${total} of ${total} findings`, { useInnerText: true });
  });

  test('a click on another mark replaces the line filter, and the same mark again is announced again', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, busy).click();
    await expect(page.locator('#linef-t')).toHaveText(`Line ${busy} · ${onLine(busy).length} findings`);
    await mark(page, pair).click();
    await expect(page.locator('#linef-t')).toHaveText(`Line ${pair} · 2 findings`);
    await expect(shown(page)).toHaveCount(2);
    await expect(shown(page).first()).toBeFocused();
    const said = await page.locator('#play-live').textContent();
    expect(said?.trim()).toBe(`Showing only line ${pair}: 2 findings`);
    // The same text again would not be announced: it changes by a trailing no-break space.
    await mark(page, pair).click();
    await expect.poll(() => page.locator('#play-live').textContent()).not.toBe(said);
    expect((await page.locator('#play-live').textContent())?.trim()).toBe(`Showing only line ${pair}: 2 findings`);
    // "line N" still selects the line in the editor.
    await shown(page).first().locator('[data-goto]').click();
    await expect(page.locator('#cfg')).toBeFocused();
  });

  test('the severity filters apply on top of the line filter, and the chip and popup say what they hide', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const [worse, lesser] = onLine(pair);
    await mark(page, pair).click();
    await page.locator(`input[name="show"][value="${lesser?.level}"]`).uncheck();
    await expect(shown(page)).toHaveCount(1);
    await expect(page.locator('#linef-t')).toHaveText(`Line ${pair} · 2 findings, 1 hidden by the severity filter`);
    await expect(page.locator('#play-live')).toHaveText(`Showing only line ${pair}: 2 findings, 1 hidden by the severity filter`);
    // Every finding of a line hidden: the chip says so, focus stays on the mark, and the popup marks each one.
    const level = onLine(single)[0]?.level ?? 'error';
    await page.locator(`input[name="show"][value="${worse?.level}"]`).check();
    await page.locator(`input[name="show"][value="${level}"]`).uncheck();
    const b = mark(page, single);
    await b.click();
    await expect(page.locator('#linef-t')).toHaveText(`Line ${single} · 1 finding, hidden by the severity filter`);
    await expect(page.locator('#play-live')).toHaveText(`Showing only line ${single}: 1 finding, hidden by the severity filter`, { useInnerText: true });
    await expect(shown(page)).toHaveCount(0);
    await expect(b).toBeFocused();
    await expect(tip(page)).toBeVisible();
    await expect(tip(page).locator('em')).toHaveText('hidden by the severity filter');
    // Escape, then Enter: the popup opens again.
    await page.keyboard.press('Escape');
    await expect(tip(page)).toBeHidden();
    await page.keyboard.press('Enter');
    await expect(tip(page)).toBeVisible();
    await expect(tip(page).locator('em')).toHaveCount(1);
  });

  test('an edit removes the marks, closes the popup and ends the line filter', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, busy).click();
    await expect(page.locator('#linef')).toBeVisible();
    await mark(page, single).hover();
    await expect(tip(page)).toBeVisible();
    await page.locator('#cfg').press('End');
    await page.locator('#cfg').pressSequentially('x');
    await expect(page.locator('.gutter button')).toHaveCount(0);
    await expect(page.locator('.gutter .e, .gutter .w, .gutter .n')).toHaveCount(0);
    await expect(page.locator('.gutter')).not.toHaveAttribute('role', 'group');
    await expect(tip(page)).toBeHidden();
    await expect(page.locator('#linef')).toBeHidden();
    await expect(shown(page)).toHaveCount(0);
    await expect(page.locator('#res-h')).toHaveText('Config not checked');
  });

  test('with room for more, the popup of a line with 10 findings lists three, and the note speaks of the mouse', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 1600 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    await mark(page, NX_BUSY).hover();
    await expectTipFor(page, onLine(NX_BUSY, nxos), false);
    await expect(tip(page).locator('li')).toHaveCount(3);
    await expect(tip(page).locator('.gtip-note')).toHaveText(more(onLine(NX_BUSY, nxos).length - 3, 'click the icon'));
    await expectPlaced(page, NX_BUSY);
  });

  // Every sample, by Tab and with marks at the visible editor's top and bottom edges: the whole popup on screen, by its line, with a message.
  for (const size of [{ width: 320, height: 568 }, { width: 360, height: 640 }, { width: 640, height: 360 }, { width: 1280, height: 800 }]) {
    test(`at ${size.width}×${size.height} every popup is wholly on screen beside its line, with at least one message`, async ({ page }) => {
      test.setTimeout(90_000);
      await page.setViewportSize(size);
      for (const sample of siteData.playground.samples) {
        const marked = linesOf(sample);
        await page.goto(`/play/?sample=${sample.name}`);
        await engineReady(page);
        await expect.poll(() => listedFindings(page)).toEqual(sample.findings.map(findingKey).sort());
        const check = async (line: number, how: string) => {
          await expect(tip(page), `${sample.name} line ${line} ${how}`).toBeVisible();
          await expectTipFor(page, onLine(line, sample), false);
          await expectPlaced(page, line);
        };
        await page.locator('#sanitise').focus();
        await page.keyboard.press('Tab');
        await expect(mark(page, marked[0] ?? 0)).toBeFocused();
        await check(marked[0] ?? 0, 'by Tab');
        for (const line of [marked[0] ?? 0, marked[marked.length - 1] ?? 0]) {
          for (const block of ['start', 'end'] as const) {
            // Blur without scrolling (focusing the editor would start a smooth page scroll).
            await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
            await expect(tip(page)).toBeHidden();
            const before = await mark(page, line).evaluate((b, at) => {
              b.parentElement?.scrollIntoView({ block: at, behavior: 'instant' });
              const top = b.getBoundingClientRect().top;
              b.focus({ preventScroll: true });
              return top;
            }, block);
            await check(line, `at the ${block}`);
            // A line in view stays put, and the popup is below it when it fits there, else above.
            const [now, below, fitsBelow] = await mark(page, line).evaluate((b) => {
              const row = b.parentElement?.getBoundingClientRect();
              const t = document.querySelector('#gtip')?.getBoundingClientRect();
              if (!row || !t) return [NaN, false, false];
              return [b.getBoundingClientRect().top, t.top > row.top, row.bottom + 4 + t.height <= document.documentElement.clientHeight - 8];
            });
            expect(now, `${sample.name} line ${line} at the ${block} moved`).toBeCloseTo(before, 0);
            expect(below, `${sample.name} line ${line} at the ${block}: popup below`).toBe(fitsBelow);
          }
        }
      }
    });
  }

  test('in a short viewport a long first message is clamped, with a short note, so that the popup still fits beside its line', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 300 });
    await page.goto('/play/');
    await engineReady(page);
    const before = await mark(page, single).evaluate((b) => {
      b.parentElement?.scrollIntoView({ block: 'center', behavior: 'instant' });
      const top = b.getBoundingClientRect().top;
      b.focus({ preventScroll: true });
      return top;
    });
    await expect(tip(page)).toBeVisible();
    await expectTipFor(page, onLine(single));
    await expectPlaced(page, single);
    expect(await mark(page, single).evaluate((b) => b.getBoundingClientRect().top)).toBeCloseTo(before, 0);
    const [lines, clamped] = await tip(page).locator('li p').evaluate((p) => [Number(getComputedStyle(p).webkitLineClamp), p.scrollHeight > p.clientHeight]);
    expect(lines).toBeGreaterThanOrEqual(1);
    expect(lines).toBeLessThan(5);
    expect(clamped).toBe(true);
    await expect(tip(page).locator('.gtip-more')).toHaveText('… Full text in the list');
  });

  test('with room, a long message is clamped at 5 lines only', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/play/');
    await mark(page, single).hover();
    await expect(tip(page)).toBeVisible();
    expect(await tip(page).locator('li p').evaluate((p) => getComputedStyle(p).webkitLineClamp)).toBe('5');
  });

  // 400% zoom on 1280×1024 and 1280×720 screens. A popup is wholly on screen beside its line or not shown, never
  // shown and then closed by the same action; a mark without one still describes its findings.
  for (const size of [{ width: 320, height: 256 }, { width: 320, height: 180 }]) {
    for (const by of ['keyboard', 'hover', 'tap'] as const) {
      test(`at ${size.width}×${size.height} by ${by}: every popup is wholly on screen or not shown`, async ({ browser }) => {
        test.setTimeout(90_000);
        const context = await browser.newContext({ viewport: size, hasTouch: by === 'tap' });
        const page = await context.newPage();
        let opened = 0;
        for (const sample of [defaultSample, nxos]) {
          await page.goto(`/play/?sample=${sample.name}`);
          await engineReady(page);
          await expect.poll(() => listedFindings(page)).toEqual(sample.findings.map(findingKey).sort());
          // Every show and hide of the popup, in order.
          await page.evaluate(() => {
            const t = document.querySelector<HTMLElement>('#gtip');
            const w = window as unknown as { tipLog: string[] };
            w.tipLog = [];
            if (t) new MutationObserver(() => w.tipLog.push(t.hidden ? 'hide' : 'show')).observe(t, { attributes: true, attributeFilter: ['hidden'] });
          });
          const marked = linesOf(sample);
          if (by === 'keyboard') {
            await page.locator('#sanitise').focus();
          }
          for (const [i, line] of marked.entries()) {
            await page.evaluate(() => ((window as unknown as { tipLog: string[] }).tipLog = []));
            if (by === 'keyboard') await page.keyboard.press(i === 0 ? 'Tab' : 'ArrowDown');
            else if (by === 'hover') await mark(page, line).hover();
            else await mark(page, line).tap();
            // (A tap with no room for a popup filters the list, which scrolls the results into view.)
            if (by !== 'tap') await expect(mark(page, line)).toBeInViewport();
            await page.waitForTimeout(150);
            const log = await page.evaluate(() => (window as unknown as { tipLog: string[] }).tipLog);
            const shown = await tip(page).isVisible();
            const what = `${sample.name} line ${line}`;
            // Not opened and then closed in the same action (the previous mark's popup may close first).
            expect(log.lastIndexOf('hide') < log.lastIndexOf('show') || !log.includes('show'), `${what}: ${log.join(',')}`).toBe(true);
            if (shown) {
              opened++;
              await expectTipFor(page, onLine(line, sample), false);
              await expect.poll(() => placement(page, line), what).toEqual([]);
              // Short of room, the long note goes before the message is clamped.
              const clamp = await tip(page).locator('li p').first().evaluate((p) => Number(getComputedStyle(p).webkitLineClamp));
              if (clamp < 5) await expect(tip(page).locator('.gtip-note'), what).toHaveCount(0);
            } else {
              await expect(mark(page, line), what).toHaveAccessibleDescription(new RegExp(onLine(line, sample)[0]?.ruleId ?? '-'));
            }
            if (by === 'tap') await page.keyboard.press('Escape');
          }
        }
        expect(opened).toBeGreaterThan(0);
        await context.close();
      });
    }
  }

  /** At 320×150 the smallest popup (severity, rule id, one line of message) fits by a line at the top or bottom of the screen, not by one mid-screen. */
  const centre = (page: Page, line: number) =>
    mark(page, line).evaluate((b) => {
      b.parentElement?.scrollIntoView({ block: 'center', behavior: 'instant' });
      const r = b.parentElement?.getBoundingClientRect();
      return r ? (r.top + r.bottom) / 2 : NaN;
    });

  test('at 320×150 no popup opens beside a mid-screen line; the mark still describes its finding and Enter still filters', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 150 });
    await page.goto('/play/');
    await engineReady(page);
    expect(Math.abs((await centre(page, single)) - 75)).toBeLessThan(12);
    await mark(page, single).evaluate((b) => b.focus({ preventScroll: true }));
    await page.waitForTimeout(150);
    await expect(page.locator('#gtip')).toBeHidden();
    await expect(mark(page, single)).toHaveAccessibleDescription(new RegExp(onLine(single)[0]?.ruleId ?? '-'));
    await page.keyboard.press('Enter');
    await expect(page.locator('#linef-t')).toHaveText(`Line ${single} · 1 finding`);
  });

  test('at 320×150 a popup that opened by a line at the top closes, rather than overflow, when a scroll brings the line mid-screen', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 150 });
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, single).evaluate((b) => {
      b.parentElement?.scrollIntoView({ block: 'start', behavior: 'instant' });
      b.focus({ preventScroll: true });
    });
    await expect(tip(page)).toBeVisible();
    await expect.poll(() => placement(page, single)).toEqual([]);
    await mark(page, single).evaluate((b) => {
      const r = b.parentElement?.getBoundingClientRect();
      if (r) window.scrollBy({ top: (r.top + r.bottom) / 2 - 75, behavior: 'instant' });
    });
    await page.waitForTimeout(150);
    expect(Math.abs(await mark(page, single).evaluate((b) => { const r = b.getBoundingClientRect(); return (r.top + r.bottom) / 2; }) - 75)).toBeLessThan(12);
    await expect(page.locator('#gtip')).toBeHidden();
  });

  test('at 320×256 a scroll that leaves no room closes the popup or fits it again, and never moves the editor back', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 256 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    for (const line of linesOf(nxos).slice(0, 6)) {
      await mark(page, line).focus();
      if (!(await tip(page).isVisible())) continue;
      // The editor scrolled until the line is half out of its top edge.
      const set = await mark(page, line).evaluate((b) => {
        const ed = document.querySelector<HTMLElement>('.editor');
        const row = b.parentElement?.getBoundingClientRect();
        if (!ed || !row) return -1;
        ed.scrollTop += row.top - Math.max(ed.getBoundingClientRect().top, 0) + row.height / 2;
        return ed.scrollTop;
      });
      await page.waitForTimeout(150);
      expect(await page.locator('.editor').evaluate((ed) => ed.scrollTop)).toBe(set);
      if (await tip(page).isVisible()) await expect.poll(() => placement(page, line)).toEqual([]);
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    }
  });

  test('a popup opened by hovering lets a click through to the control under it', async ({ page }) => {
    await page.setViewportSize({ width: 640, height: 360 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    // Line 1 near the bottom of the screen: its popup opens above, over the toolbar.
    await mark(page, NX_BUSY).evaluate((b) => {
      const r = b.parentElement?.getBoundingClientRect();
      if (r) window.scrollBy({ top: r.bottom - innerHeight + 30, behavior: 'instant' });
    });
    await mark(page, NX_BUSY).hover();
    await expect(tip(page)).toBeVisible();
    const [t, c] = await Promise.all([tip(page).boundingBox(), page.locator('#check').boundingBox()]);
    if (!t || !c) throw new Error('no box');
    const x = c.x + c.width / 2;
    const y = c.y + c.height / 2;
    expect(x > t.x && x < t.x + t.width && y > t.y && y < t.y + t.height, 'the popup covers "Check config"').toBe(true);
    // Across the popup to the button: the popup stays while the pointer is over it, and the click reaches the button.
    await page.mouse.move(x, y, { steps: 10 });
    await page.waitForTimeout(400);
    await expect(tip(page)).toBeVisible();
    await page.mouse.click(x, y);
    await expect(page.locator('#res-h')).toBeFocused();
    await expect(tip(page)).toBeHidden();
  });

  test('"Show all" with every finding of the line hidden by the severity filters moves the focus to the findings heading', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, single).focus();
    await page.keyboard.press('Enter');
    await page.locator(`input[name="show"][value="${onLine(single)[0]?.level}"]`).uncheck();
    await expect(page.locator('#linef-t')).toHaveText(`Line ${single} · 1 finding, hidden by the severity filter`);
    await page.locator('#linef-all').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#linef')).toBeHidden();
    await expect(page.locator('#res-h')).toBeFocused();
  });

  test('the popup moves with its line as the page scrolls and closes when the line leaves the view', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 600 });
    await page.goto('/play/');
    await engineReady(page);
    const line = lines[lines.length - 1] ?? 0;
    await mark(page, line).focus();
    await expect(tip(page)).toBeVisible();
    const gap = async () => {
      const [t, r] = await Promise.all([tip(page).boundingBox(), mark(page, line).boundingBox()]);
      return (t?.y ?? 0) - (r?.y ?? 0);
    };
    const before = await gap();
    await page.evaluate(() => window.scrollBy({ top: 40, behavior: 'instant' }));
    await expect.poll(gap).toBeCloseTo(before, 0);
    await expect(tip(page)).toBeVisible();
    // Mid-screen, where it would fit either side: it stays on the side it opened on.
    await mark(page, line).evaluate((b) => window.scrollBy({ top: b.getBoundingClientRect().top - document.documentElement.clientHeight / 2, behavior: 'instant' }));
    await expect.poll(gap).toBeCloseTo(before, 0);
    // Scrolled until the popup no longer fits on its side of the line (the line near the bottom, then near the top): it moves to the other side.
    for (const at of ['bottom', 'top'] as const) {
      await mark(page, line).evaluate((b, edge) => {
        const row = b.getBoundingClientRect();
        window.scrollBy({ top: edge === 'bottom' ? row.bottom - (document.documentElement.clientHeight - 30) : row.top - 30, behavior: 'instant' });
      }, at);
      await expect(tip(page)).toBeVisible();
      await expectPlaced(page, line);
    }
    await mark(page, line).evaluate((b) => window.scrollBy({ top: b.getBoundingClientRect().bottom + 10, behavior: 'instant' }));
    await expect(tip(page)).toBeHidden();
  });

  test('the popup closes when its line scrolls out of a narrow editor', async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, lines[0] ?? 0).focus();
    await expect(tip(page)).toBeVisible();
    await page.locator('.editor').evaluate((el) => el.scrollTo({ top: el.scrollHeight }));
    await expect(tip(page)).toBeHidden();
  });

  test('a popup opened in a scrolled editor is by its line, and follows it as the editor scrolls', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    const line = linesOf(nxos).find((l) => l > 20) ?? 0;
    await page.locator('.editor').evaluate((el) => el.scrollTo({ top: 110 }));
    await mark(page, line).focus();
    await expect(tip(page)).toBeVisible();
    await expectPlaced(page, line);
    await page.locator('.editor').evaluate((el) => el.scrollBy({ top: 20 }));
    await expectPlaced(page, line);
  });

  test('a popup follows its line when a resized textarea scrolls', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/play/');
    await engineReady(page);
    // As a reader dragging the textarea's corner shorter.
    await page.locator('#cfg').evaluate((el) => {
      el.style.height = '200px';
    });
    await mark(page, single).focus();
    await expect(tip(page)).toBeVisible();
    await page.locator('#cfg').evaluate((el) => el.scrollTo({ top: 30 }));
    await expect.poll(() => page.locator('.gutter').evaluate((g) => g.scrollTop)).toBe(30);
    await expectPlaced(page, single);
  });

  test('on resize the popup is placed again, on screen and by its line, or closes when its line goes out of view', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, pair).focus();
    await expect(tip(page)).toBeVisible();
    await page.setViewportSize({ width: 1100, height: 900 });
    await expect(tip(page)).toBeVisible();
    await expectPlaced(page, pair);
    // At 400 px the editor moves under the fold: the line is out of view.
    await page.setViewportSize({ width: 400, height: 900 });
    await expect(tip(page)).toBeHidden();
  });

  test('the mark last used stays the tab stop when the config is checked again', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, pair).click();
    await page.locator('#check').click();
    await expect(page.locator('#linef')).toBeHidden();
    await expect(page.locator('.gutter button[tabindex="0"]')).toHaveAttribute('data-mark', String(pair));
  });

  test('after a platform change that unmarks the remembered line, the first mark is the tab stop', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, single).click();
    // Junos rules on the Cisco sample mark other lines (lines 8 and 13 in this build).
    await page.locator('#vendor').selectOption('juniper-junos');
    await expect(page.locator('#play-status')).toContainText('Checked');
    await expect(page.locator(`.gutter button[data-mark="${single}"]`)).toHaveCount(0);
    const marks = page.locator('.gutter button');
    expect(await marks.count()).toBeGreaterThan(0);
    await expect(page.locator('.gutter button[tabindex="0"]')).toHaveCount(1);
    await expect(page.locator('.gutter button[tabindex="0"]')).toHaveAttribute('data-mark', (await marks.first().getAttribute('data-mark')) ?? '');
  });

  test('a 2,000-line config adds exactly one tab stop for its marks', async ({ page }) => {
    const vyos = siteData.playground.samples.find((x) => x.vendorId === 'vyos');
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
    await expect(page.locator('.gutter > span')).toHaveCount(2000);
    await expect(page.locator('.gutter button')).toHaveCount(new Set(vyos.findings.map((f) => f.line)).size);
    const stops = await page.locator('.gutter').evaluate((g) => [...g.querySelectorAll('a[href], button, input, select, textarea, [tabindex]')].filter((el) => el.getAttribute('tabindex') !== '-1').length);
    expect(stops).toBe(1);
  });

  /** Every show and hide of the popup, in order, from now on. */
  const logTip = (page: Page) =>
    page.evaluate(() => {
      const t = document.querySelector<HTMLElement>('#gtip');
      const w = window as unknown as { tipLog: string[]; tipObs?: MutationObserver };
      w.tipLog = [];
      w.tipObs?.disconnect();
      if (t) {
        // Changes as the page settles them (a popup that was tried and not shown in the same task is not one).
        let last = t.hidden ? 'hide' : 'show';
        w.tipObs = new MutationObserver(() => {
          const now = t.hidden ? 'hide' : 'show';
          if (now !== last) w.tipLog.push((last = now));
        });
        w.tipObs.observe(t, { attributes: true, attributeFilter: ['hidden'] });
      }
    });
  const tipLog = (page: Page) => page.evaluate(() => (window as unknown as { tipLog: string[] }).tipLog);
  const scrolls = (page: Page) => page.evaluate(() => [scrollY, document.querySelector('.editor')?.scrollTop ?? 0]);

  /**
   * Puts a mark's line half out of the editor's visible box, at its top or bottom edge (the editor at the top
   * of the screen, scrolled), and returns a point on the visible half; null when the line cannot get there.
   */
  const halfHidden = (page: Page, line: number, edge: 'top' | 'bottom') =>
    mark(page, line).evaluate((b, at) => {
      const ed = document.querySelector<HTMLElement>('.editor');
      const row = b.parentElement;
      if (!ed || !row) return null;
      ed.scrollIntoView({ block: 'start', behavior: 'instant' });
      const e = ed.getBoundingClientRect();
      const visTop = Math.max(e.top, 0);
      const visBottom = Math.min(e.bottom, document.documentElement.clientHeight);
      const r0 = row.getBoundingClientRect();
      const mid = (r0.top + r0.bottom) / 2;
      ed.scrollTop += at === 'bottom' ? mid - visBottom : mid - visTop;
      const r = row.getBoundingClientRect();
      const top = Math.max(r.top, visTop);
      const bottom = Math.min(r.bottom, visBottom);
      // Half of it out, give or take a pixel; else this line cannot sit there.
      if (bottom - top < r.height / 2 - 2 || bottom - top > r.height / 2 + 2) return null;
      const m = b.getBoundingClientRect();
      return { x: (m.left + m.right) / 2, y: (top + bottom) / 2 };
    }, edge);

  for (const height of [256, 220, 120]) {
    test(`at 360×${height} hovering the visible half of a partly hidden mark scrolls nothing and never opens and closes`, async ({ page }) => {
      test.setTimeout(60_000);
      await page.setViewportSize({ width: 360, height });
      await page.goto('/play/');
      await engineReady(page);
      let tried = 0;
      for (const line of lines) {
        for (const edge of ['top', 'bottom'] as const) {
          await page.mouse.move(0, 0);
          await expect(page.locator('#gtip')).toBeHidden();
          const at = await halfHidden(page, line, edge);
          if (!at) continue;
          tried++;
          await page.waitForTimeout(50);
          const before = await scrolls(page);
          await logTip(page);
          await page.mouse.move(at.x, at.y);
          await page.waitForTimeout(400);
          const what = `line ${line} half hidden at the ${edge}`;
          expect(await scrolls(page), `${what}: scrolled`).toEqual(before);
          expect(await tipLog(page), `${what}: opened then closed`).not.toContain('hide');
          if (await page.locator('#gtip').isVisible()) await expect.poll(() => placement(page, line), what).toEqual([]);
        }
      }
      expect(tried).toBeGreaterThan(0);
    });
  }

  test.describe('half-hidden marks on a touch screen', () => {
    test.use({ hasTouch: true });
    for (const height of [256, 220, 120]) {
      test(`at 360×${height} a tap on the visible half of a partly hidden mark scrolls nothing; it shows a popup that fits or filters the list`, async ({ page }) => {
        test.setTimeout(60_000);
        await page.setViewportSize({ width: 360, height });
        await page.goto('/play/');
        await engineReady(page);
        let tried = 0;
        for (const line of lines) {
          for (const edge of ['top', 'bottom'] as const) {
            await page.keyboard.press('Escape');
            await page.locator('#linef-all').evaluate((b: HTMLButtonElement) => b.click());
            const at = await halfHidden(page, line, edge);
            if (!at) continue;
            tried++;
            await page.waitForTimeout(50);
            const before = await scrolls(page);
            await logTip(page);
            await page.evaluate(() => {
              const w = window as unknown as { tapped: number };
              w.tapped = 0;
              document.addEventListener('pointerdown', (e) => (w.tapped = Number((e.target as Element).closest<HTMLElement>('.gutter button')?.dataset['mark'] ?? 0)), { capture: true, once: true });
            });
            await page.touchscreen.tap(at.x, at.y);
            await page.waitForTimeout(300);
            // The browser may give a tap on a sliver of a mark to the next mark, or to what is beside it (touch adjustment).
            const got = await page.evaluate(() => (window as unknown as { tapped: number }).tapped);
            if (!got) {
              tried--;
              continue;
            }
            const what = `line ${line} half hidden at the ${edge} (tap went to line ${got})`;
            if (await page.locator('#gtip').isVisible()) {
              expect(await scrolls(page), `${what}: scrolled`).toEqual(before);
              await expect.poll(() => placement(page, got), what).toEqual([]);
            } else {
              // No room for a popup: the tap filtered the list (which scrolls to the results).
              await expect(page.locator('#linef-t'), what).toHaveText(/^Line \d+ /);
            }
            expect(await tipLog(page), `${what}: opened then closed`).not.toContain('hide');
          }
        }
        expect(tried).toBeGreaterThan(0);
      });
    }
  });

  test('keyboard focus on a partly hidden mark brings its whole line into view first (top and bottom edges)', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 150 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    let tried = 0;
    for (const line of linesOf(nxos).slice(0, 6)) {
      for (const edge of ['top', 'bottom'] as const) {
        await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
        if (!(await halfHidden(page, line, edge))) continue;
        tried++;
        await logTip(page);
        // A key press, then the focus arrives on the mark (as from the arrow keys) without the browser's own scroll.
        await page.keyboard.press('Shift');
        await mark(page, line).evaluate((b) => b.focus({ preventScroll: true }));
        await page.waitForTimeout(200);
        const whole = await mark(page, line).evaluate((b) => {
          const r = b.parentElement?.getBoundingClientRect();
          const e = document.querySelector('.editor')?.getBoundingClientRect();
          return !!r && !!e && r.top >= Math.max(e.top, 0) - 1 && r.bottom <= Math.min(e.bottom, document.documentElement.clientHeight) + 1;
        });
        expect(whole, `line ${line} at the ${edge}: wholly in view`).toBe(true);
        expect(await tipLog(page), `line ${line} at the ${edge}`).not.toContain('hide');
        if (await tip(page).isVisible()) await expect.poll(() => placement(page, line)).toEqual([]);
      }
    }
    expect(tried).toBeGreaterThan(1);
  });

  test('every mark is described by its own line\'s findings, in full, before, while and after a popup is open', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    const expectAll = async (when: string) => {
      for (const line of linesOf(nxos)) {
        const text = onLine(line, nxos).map((f) => `${f.level} ${f.ruleId}: ${f.message}`).join(' ');
        await expect(mark(page, line), `${when}, line ${line}`).toHaveAccessibleDescription(text);
      }
    };
    await expectAll('before any popup');
    await mark(page, NX_BUSY).hover();
    await expect(tip(page)).toBeVisible();
    await expectAll('with line 1\'s popup open');
    await page.mouse.move(0, 0);
    await expect(page.locator('#gtip')).toBeHidden();
    await expectAll('after it closed');
    const other = linesOf(nxos).find((l) => l > 2) ?? 0;
    await mark(page, NX_BUSY).focus();
    await mark(page, other).hover();
    await page.mouse.move(0, 0);
    await expectAll('with line 1 focused, after hovering another line');
  });

  test('a hover popup closes when the pointer leaves the window from over it, or when a scroll moves it away from the pointer', async ({ page }) => {
    await page.setViewportSize({ width: 640, height: 360 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    const into = async () => {
      await mark(page, NX_BUSY).hover();
      await expect(tip(page)).toBeVisible();
      const t = await tip(page).boundingBox();
      if (!t) throw new Error('no popup');
      await page.mouse.move(t.x + t.width - 10, t.y + t.height / 2, { steps: 5 });
      await page.waitForTimeout(300);
      await expect(tip(page)).toBeVisible();
      return t;
    };
    const t = await into();
    // Out of the window, straight from over the popup.
    await page.mouse.move(-5, t.y + t.height / 2);
    await expect(page.locator('#gtip')).toBeHidden({ timeout: 1000 });
    // A wheel that carries the popup away from the still pointer.
    await page.mouse.move(0, 0);
    await into();
    await page.mouse.wheel(0, -60);
    await expect(page.locator('#gtip')).toBeHidden({ timeout: 1000 });
  });

  test('a hover popup closes soon after the pointer leaves it, even while the pointer keeps moving, and again the next time', async ({ page }) => {
    await page.goto('/play/');
    for (const line of [single, pair]) {
      await mark(page, line).hover();
      await expect(tip(page)).toBeVisible();
      const t = await tip(page).boundingBox();
      if (!t) throw new Error('no popup');
      await page.mouse.move(t.x + 30, t.y + t.height / 2, { steps: 4 });
      await page.waitForTimeout(250);
      await expect(tip(page)).toBeVisible();
      // Out of the popup, onto the page, moving on for longer than the delay.
      for (let i = 0; i < 8; i++) await page.mouse.move(t.x + t.width + 20 + i * 5, t.y - 40 - i * 5);
      await expect(page.locator('#gtip')).toBeHidden({ timeout: 400 });
    }
  });

  test('a press that starts in the popup and ends outside it gives the focus back to the mark', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    const b = mark(page, pair);
    await b.focus();
    await expect(tip(page)).toBeVisible();
    const text = await tip(page).locator('li p').first().boundingBox();
    if (!text) throw new Error('no message');
    await page.mouse.move(text.x + 4, text.y + 4);
    await page.mouse.down();
    await page.mouse.move(text.x + text.width + 200, text.y - 150, { steps: 5 });
    await page.mouse.up();
    await expect(b).toBeFocused();
    await expect(tip(page)).toBeVisible();
  });

  test('a popup opened by focus takes the pointer (its text can be selected) even after a mouse move', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await page.mouse.move(5, 5);
    await mark(page, pair).focus();
    await expect(tip(page)).toBeVisible();
    const text = await tip(page).locator('li p').first().boundingBox();
    if (!text) throw new Error('no message');
    await page.mouse.move(text.x + 2, text.y + 4);
    await page.mouse.down();
    await page.mouse.move(text.x + text.width - 2, text.y + text.height - 4, { steps: 4 });
    await page.mouse.up();
    expect((await page.evaluate(() => String(getSelection()))).length).toBeGreaterThan(5);
    await expect(mark(page, pair)).toBeFocused();
  });

  test('a press in the popup that never ends in a click does not keep the popup open when the focus leaves', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    for (const end of ['pointerup', 'lostpointercapture', 'blur', 'escape'] as const) {
      await mark(page, pair).focus();
      await expect(tip(page)).toBeVisible();
      await tip(page).evaluate((t, how) => {
        t.dispatchEvent(new PointerEvent('pointerdown', { pointerType: 'touch', bubbles: true }));
        if (how === 'pointerup') t.dispatchEvent(new PointerEvent('pointerup', { pointerType: 'touch', bubbles: true }));
        if (how === 'lostpointercapture') t.dispatchEvent(new PointerEvent('lostpointercapture', { pointerType: 'touch', bubbles: true }));
        if (how === 'blur') window.dispatchEvent(new Event('blur'));
      }, end);
      if (end === 'escape') {
        // Closed while pressed; another mark's popup, then the focus leaves.
        await page.keyboard.press('Escape');
        await expect(page.locator('#gtip')).toBeHidden();
        await page.keyboard.press('ArrowDown');
        await expect(tip(page)).toBeVisible();
      }
      await page.waitForTimeout(end === 'pointerup' ? 700 : 50);
      await page.keyboard.press('Tab');
      await expect(page.locator('#cfg')).toBeFocused();
      await expect(page.locator('#gtip'), end).toBeHidden();
    }
  });

  test('a popup clamped to one line says, at the end of that line, what the list has', async ({ page }) => {
    // The line mid-screen, at heights where only one finding with one line of message fits.
    let ones = 0;
    for (let height = 140; height <= 240; height += 10) {
      await page.setViewportSize({ width: 320, height });
      await page.goto('/play/');
      await engineReady(page);
      for (const line of [single, busy]) {
        await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
        await mark(page, line).evaluate((b) => b.parentElement?.scrollIntoView({ block: 'center', behavior: 'instant' }));
        await page.keyboard.press('Shift');
        await mark(page, line).evaluate((b) => b.focus({ preventScroll: true }));
        await page.waitForTimeout(100);
        if (!(await page.locator('#gtip').isVisible())) continue;
        await expect.poll(() => placement(page, line)).toEqual([]);
        await expectCutSaid(page);
        const clamp = await tip(page).locator('li p').first().evaluate((p) => Number(getComputedStyle(p).webkitLineClamp));
        if (clamp !== 1) continue;
        ones++;
        const left = onLine(line).length - 1;
        await expect(tip(page).locator('.gtip-note')).toHaveCount(0);
        await expect(tip(page).locator('.gtip-more')).toHaveText(left ? `… +${left} more in the list` : '… Full text in the list');
        // On the message's line, costing no line of its own.
        const [m, p] = await Promise.all([tip(page).locator('.gtip-more').boundingBox(), tip(page).locator('li p').first().boundingBox()]);
        expect(m && p && Math.abs(m.y + m.height - (p.y + p.height)) < 2).toBe(true);
      }
    }
    expect(ones).toBeGreaterThan(0);
  });

  test.describe('a tapped popup and the controls around it', () => {
    test.use({ hasTouch: true });
    test('a tapped popup over "Check config": a tap there closes it, and the next tap presses the button', async ({ page }) => {
      await page.setViewportSize({ width: 640, height: 360 });
      await page.goto(`/play/?sample=${nxos.name}`);
      await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
      await mark(page, NX_BUSY).evaluate((b) => {
        const r = b.parentElement?.getBoundingClientRect();
        if (r) window.scrollBy({ top: r.bottom - innerHeight + 30, behavior: 'instant' });
      });
      const m = await mark(page, NX_BUSY).boundingBox();
      if (!m) throw new Error('no mark');
      await page.touchscreen.tap(m.x + m.width / 2, m.y + m.height / 2);
      await expect(tip(page)).toBeVisible();
      const [t, c] = await Promise.all([tip(page).boundingBox(), page.locator('#check').boundingBox()]);
      if (!t || !c) throw new Error('no box');
      const x = c.x + c.width / 2;
      const y = c.y + c.height / 2;
      expect(x > t.x && x < t.x + t.width && y > t.y && y < t.y + t.height, 'the popup covers the button').toBe(true);
      await page.evaluate(() => {
        const w = window as unknown as { runs: number };
        w.runs = 0;
        document.getElementById('check')?.addEventListener('click', () => w.runs++);
      });
      await page.touchscreen.tap(x, y);
      await expect(page.locator('#gtip')).toBeHidden();
      expect(await page.evaluate(() => (window as unknown as { runs: number }).runs)).toBe(0);
      await page.touchscreen.tap(x, y);
      await expect.poll(() => page.evaluate(() => (window as unknown as { runs: number }).runs)).toBe(1);
      // A tap on the popup's text elsewhere keeps it (M-3): covered by "a tap inside the popup keeps it open".
    });
  });

  // ---------- round 5 ----------

  /** NX-OS line 1 mid-screen at 640×360, hovered, the pointer resting on its popup. */
  async function hoverRest(page: Page): Promise<{ x: number; y: number }> {
    await page.setViewportSize({ width: 640, height: 360 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    await mark(page, NX_BUSY).evaluate((b) => b.parentElement?.scrollIntoView({ block: 'center', behavior: 'instant' }));
    await mark(page, NX_BUSY).hover();
    await expect(tip(page)).toBeVisible();
    const t = await tip(page).boundingBox();
    if (!t) throw new Error('no popup');
    const at = { x: t.x + t.width - 12, y: t.y + t.height / 2 };
    await page.mouse.move(at.x, at.y, { steps: 4 });
    await page.waitForTimeout(250);
    await expect(tip(page)).toBeVisible();
    return at;
  }
  const passesThrough = (page: Page) => page.locator('#gtip').evaluate((t) => getComputedStyle(t).pointerEvents === 'none');

  for (const key of ['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', 'Control']) {
    test(`a hover popup stays a hover popup through a refit after ${key}: it lets clicks through and closes when the pointer leaves`, async ({ page }) => {
      const at = await hoverRest(page);
      const side = async () => {
        const [t, r] = await Promise.all([tip(page).boundingBox(), mark(page, NX_BUSY).boundingBox()]);
        return t && r ? (t.y > r.y ? 'below' : 'above') : 'none';
      };
      const first = await side();
      // Keys until the popup has been fitted again on the other side (or closed with its line out of view).
      let refitted = false;
      for (let i = 0; i < 10 && !refitted; i++) {
        await page.keyboard.press(key);
        if (key === 'Control') await page.setViewportSize({ width: 640 - (i + 1) * 20, height: 360 - (i + 1) * 15 }); // a Ctrl+wheel zoom
        await page.waitForTimeout(150);
        if (!(await page.locator('#gtip').isVisible())) break;
        expect(await passesThrough(page), `${key} ${i + 1}: still lets the pointer through`).toBe(true);
        refitted = (await side()) !== first;
      }
      // The pointer leaves.
      await page.mouse.move(at.x, 2, { steps: 3 });
      await page.mouse.move(2, 2);
      await expect(page.locator('#gtip')).toBeHidden({ timeout: 1000 });
    });
  }

  for (const key of ['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', 'Control', 'Shift']) {
    test(`a hover popup fitted again by a scroll after ${key} (the key's own scroll held back) stays a hover popup`, async ({ page }) => {
      const at = await hoverRest(page);
      await page.evaluate(() => addEventListener('keydown', (e) => e.preventDefault(), { capture: true, once: true }));
      await page.keyboard.press(key);
      // The line to near the bottom of the screen: no room below it any more, so the popup is fitted again above it.
      await mark(page, NX_BUSY).evaluate((b) => {
        const r = b.parentElement?.getBoundingClientRect();
        if (r) window.scrollBy({ top: r.bottom - document.documentElement.clientHeight + 40, behavior: 'instant' });
      });
      await page.waitForTimeout(200);
      await expect(tip(page)).toBeVisible();
      const [t, r] = await Promise.all([tip(page).boundingBox(), mark(page, NX_BUSY).boundingBox()]);
      expect(t && r && t.y < r.y, 'fitted again above its line').toBe(true);
      expect(await passesThrough(page)).toBe(true);
      // Its note still speaks of the mouse that opened it.
      if (await tip(page).locator('.gtip-note').count()) await expect(tip(page).locator('.gtip-note')).toContainText('click the icon');
      await page.mouse.move(at.x, 2, { steps: 3 });
      await page.mouse.move(2, 2);
      await expect(page.locator('#gtip')).toBeHidden({ timeout: 1000 });
    });
  }

  test('a hover popup re-placed by an arrow-key scroll over "Check config" lets the click through to the button', async ({ page }) => {
    const at = await hoverRest(page);
    // Put the popup just inside the bottom edge. A single ArrowUp then flips it
    // above the line. Rest the pointer near the top so it is over both positions.
    await tip(page).evaluate((el) => {
      window.scrollBy({ top: el.getBoundingClientRect().bottom - innerHeight + 10, behavior: 'instant' });
    });
    const before = await tip(page).boundingBox();
    if (!before) throw new Error('Missing popup before scrolling');
    await page.mouse.move(at.x, before.y + 3);
    await page.keyboard.press('ArrowUp');
    const button = page.locator('#check');
    // Wait for the button to stop moving before choosing the click coordinates.
    let previousY: number | undefined;
    await expect.poll(async () => {
      const [popup, control] = await Promise.all([page.locator('#gtip').boundingBox(), button.boundingBox()]);
      if (!popup || !control) return false;
      const mid = control.y + control.height / 2;
      const stable = control.y === previousY;
      previousY = control.y;
      return stable && popup.y < mid && mid < popup.y + popup.height;
    }).toBe(true);
    const [t, c] = await Promise.all([tip(page).boundingBox(), button.boundingBox()]);
    if (!t || !c) throw new Error('Missing popup or Check config button');
    expect(await passesThrough(page)).toBe(true);
    await page.evaluate(() => {
      const w = window as unknown as { runs: number };
      w.runs = 0;
      document.getElementById('check')?.addEventListener('click', () => w.runs++);
    });
    const left = Math.max(c.x, t.x);
    const right = Math.min(c.x + c.width, t.x + t.width);
    expect(right).toBeGreaterThan(left);
    const x = (left + right) / 2;
    await page.mouse.move(x, c.y + c.height / 2, { steps: 3 });
    await expect(tip(page)).toBeVisible();
    await page.mouse.click(x, c.y + c.height / 2);
    expect(await page.evaluate(() => (window as unknown as { runs: number }).runs)).toBe(1);
  });

  test('a hover popup stays a hover popup through a resize and a wheel scroll', async ({ page }) => {
    const at = await hoverRest(page);
    await page.setViewportSize({ width: 620, height: 360 });
    await page.waitForTimeout(200);
    if (await page.locator('#gtip').isVisible()) expect(await passesThrough(page)).toBe(true);
    await page.mouse.move(at.x - 20, at.y);
    await page.mouse.wheel(0, 30);
    await page.waitForTimeout(200);
    if (await page.locator('#gtip').isVisible()) expect(await passesThrough(page)).toBe(true);
    await page.mouse.move(2, 2);
    await expect(page.locator('#gtip')).toBeHidden({ timeout: 1000 });
  });

  for (const width of [320]) {
    test(`at ${width}×568 a message clamped at 5 lines says the full text is in the list, by mouse, keyboard and touch`, async ({ page, browser }) => {
      await page.setViewportSize({ width, height: 568 });
      await page.goto('/play/');
      await engineReady(page);
      // Ensure the sample wraps in every system font, as it does with larger text.
      await page.locator('#gtip').evaluate((el) => { el.style.fontSize = '1rem'; });
      await mark(page, single).hover();
      await expect(tip(page)).toBeVisible();
      expect(await tip(page).locator('li p').evaluate((p) => [getComputedStyle(p).webkitLineClamp, p.scrollHeight > p.clientHeight + 1])).toEqual(['5', true]);
      await expect(tip(page).locator('.gtip-more')).toHaveText('… Full text in the list');
      await page.mouse.move(0, 0);
      await page.keyboard.press('Shift');
      await mark(page, single).focus();
      await expect(tip(page)).toBeVisible();
      await expect(tip(page).locator('.gtip-more')).toHaveText('… Full text in the list');
      const touch = await browser.newContext({ viewport: { width, height: 568 }, hasTouch: true });
      const phone = await touch.newPage();
      await phone.goto('/play/');
      await engineReady(phone);
      await phone.locator('#gtip').evaluate((el) => { el.style.fontSize = '1rem'; });
      await mark(phone, single).tap();
      await expect(tip(phone)).toBeVisible();
      await expect(tip(phone).locator('.gtip-more')).toHaveText('… Full text in the list');
      await touch.close();
    });
  }

  for (const width of [320, 640])
  test(`ArrowUp onto lines half above the editor at ${width}×180 shows a popup for all of them (notes go before the clamp)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 180 });
    let shown = 0;
    let total = 0;
    for (const sample of [defaultSample, nxos]) {
      await page.goto(`/play/?sample=${sample.name}`);
      await engineReady(page);
      await expect.poll(() => listedFindings(page)).toEqual(sample.findings.map(findingKey).sort());
      const marked = linesOf(sample);
      await page.locator('#sanitise').focus();
      await page.keyboard.press('Tab');
      await page.keyboard.press('End');
      for (let i = marked.length - 2; i >= 0; i--) {
        // The line half above the editor's visible top edge, then ArrowUp onto it.
        await mark(page, marked[i] ?? 0).evaluate((b) => {
          const ed = document.querySelector<HTMLElement>('.editor');
          const row = b.parentElement;
          if (!ed || !row) return;
          const top = Math.max(ed.getBoundingClientRect().top, 0);
          const r = row.getBoundingClientRect();
          if (ed.scrollHeight > ed.clientHeight) ed.scrollTop += r.top - (top - r.height / 2);
          else window.scrollBy({ top: r.top - (top - r.height / 2), behavior: 'instant' });
        });
        await page.waitForTimeout(60);
        await page.keyboard.press('ArrowUp');
        await expect(mark(page, marked[i] ?? 0)).toBeFocused();
        await page.waitForTimeout(120);
        total++;
        if (await page.locator('#gtip').isVisible()) {
          shown++;
          await expectCutSaid(page);
          await expect.poll(() => placement(page, marked[i] ?? 0)).toEqual([]);
        }
      }
    }
    expect(shown, `${shown} of ${total}`).toBe(total);
  });

  test('without its long note, a popup that leaves findings out says how many, whether or not the message is cut', async ({ page }) => {
    // NX-OS lines with several findings, by keyboard on short screens, the line mid-screen.
    let seen = 0;
    let dropped = 0;
    for (const height of [256, 220, 200, 180]) {
    await page.setViewportSize({ width: 320, height });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    for (const line of linesOf(nxos).filter((l) => onLine(l, nxos).length > 1)) {
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      await mark(page, line).evaluate((b) => b.parentElement?.scrollIntoView({ block: 'center', behavior: 'instant' }));
      await page.keyboard.press('Shift');
      await mark(page, line).evaluate((b) => b.focus({ preventScroll: true }));
      await page.waitForTimeout(100);
      if (!(await page.locator('#gtip').isVisible())) continue;
      const n = await tip(page).locator('li').count();
      const long = await tip(page).locator('.gtip-note').count();
      // (Short of room, a "+N more" that would need a line of its own goes before the message is clamped.)
      if (n < onLine(line, nxos).length && !long && !(await tip(page).locator('.gtip-more').count())) {
        // The short note went (for want of room) before the message was clamped: it is not cut.
        expect(await tip(page).locator('li p').first().evaluate((p) => p.scrollHeight > p.clientHeight + 1), `line ${line} at ${height}`).toBe(false);
        dropped++;
      }
      if (n < onLine(line, nxos).length && !long && (await tip(page).locator('.gtip-more').count())) {
        seen++;
        const first = tip(page).locator('li').first();
        const shortNote = first.locator('.gtip-more');
        await expect(shortNote).toContainText(`+${onLine(line, nxos).length - n} more`);
        if (await shortNote.evaluate((el) => el.classList.contains('own'))) {
          expect(await first.locator('p').evaluate((p) => p.scrollHeight > p.clientHeight + 1)).toBe(false);
        }
      }
    }
    }
    expect(seen).toBeGreaterThan(0);
    expect(dropped).toBeGreaterThan(0);
  });

  test('a popup opened by focusing its mark takes the pointer, even when the last input was the mouse', async ({ page }) => {
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, single).hover();
    await expect(tip(page)).toBeVisible();
    await page.mouse.move(0, 0);
    await expect(page.locator('#gtip')).toBeHidden();
    await mark(page, pair).focus();
    await expect(tip(page)).toBeVisible();
    expect(await passesThrough(page)).toBe(false);
  });

  test('a hover popup closes 150 ms after the pointer leaves, however long the pointer keeps moving', async ({ page }) => {
    await page.goto('/play/');
    await mark(page, single).hover();
    await expect(tip(page)).toBeVisible();
    await page.mouse.move(2, 300);
    let closedWhileMoving = false;
    for (let i = 0; i < 10; i++) {
      await page.mouse.move(2 + i * 3, 300 + i * 3);
      await page.waitForTimeout(60);
      if (!(await page.locator('#gtip').isVisible())) closedWhileMoving = true;
    }
    expect(closedWhileMoving).toBe(true);
  });

  test('a keyboard popup over "Check config" keeps open on a mouse click in it, with the focus back on its mark', async ({ page }) => {
    await page.setViewportSize({ width: 640, height: 360 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    await mark(page, NX_BUSY).evaluate((b) => {
      const r = b.parentElement?.getBoundingClientRect();
      if (r) window.scrollBy({ top: r.bottom - innerHeight + 30, behavior: 'instant' });
    });
    await page.keyboard.press('Shift');
    await mark(page, NX_BUSY).focus();
    await expect(tip(page)).toBeVisible();
    const [t, c] = await Promise.all([tip(page).boundingBox(), page.locator('#check').boundingBox()]);
    if (!t || !c) throw new Error('no box');
    const x = c.x + c.width / 2;
    const y = c.y + c.height / 2;
    expect(x > t.x && x < t.x + t.width && y > t.y && y < t.y + t.height, 'the popup covers the button').toBe(true);
    await page.mouse.click(x, y);
    await expect(tip(page)).toBeVisible();
    await expect(mark(page, NX_BUSY)).toBeFocused();
  });

  test('a popup pinned by a tap without focus (as in Safari) stays when a mouse then moves elsewhere', async ({ browser }) => {
    const context = await browser.newContext({ hasTouch: true });
    const page = await context.newPage();
    await page.goto('/play/');
    await engineReady(page);
    await mark(page, pair).evaluate((b) => {
      b.dispatchEvent(new PointerEvent('pointerdown', { pointerType: 'touch', bubbles: true }));
      b.dispatchEvent(new MouseEvent('click', { detail: 1, bubbles: true }));
    });
    await expect(tip(page)).toBeVisible();
    await page.mouse.move(600, 20, { steps: 3 });
    await page.mouse.move(620, 30);
    await page.waitForTimeout(400);
    await expect(tip(page)).toBeVisible();
    await context.close();
  });

  test('a keyboard popup re-fitted during a user scroll never scrolls back', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 256 });
    await page.goto(`/play/?sample=${nxos.name}`);
    await expect.poll(() => listedFindings(page)).toEqual(nxos.findings.map(findingKey).sort());
    let tried = 0;
    for (const line of linesOf(nxos).slice(1, 8)) {
      // The line at the bottom of the editor, the editor at the bottom of the screen: the keyboard popup opens above it.
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      await mark(page, line).evaluate((b) => {
        const ed = document.querySelector<HTMLElement>('.editor');
        if (!ed) return;
        ed.scrollIntoView({ block: 'end', behavior: 'instant' });
        const e = ed.getBoundingClientRect();
        const r = b.parentElement?.getBoundingClientRect();
        if (r) ed.scrollTop += r.bottom - Math.min(e.bottom, document.documentElement.clientHeight) + 1;
      });
      await page.keyboard.press('Shift');
      await mark(page, line).evaluate((b) => b.focus({ preventScroll: true }));
      if (!(await page.locator('#gtip').isVisible())) continue;
      const above = await page.evaluate((l) => (document.querySelector('#gtip')?.getBoundingClientRect().top ?? 0) < (document.querySelector(`.gutter button[data-mark="${l}"]`)?.getBoundingClientRect().top ?? 0), line);
      // The user scrolls the editor until the line is half out of its top edge: less room above.
      const set = await mark(page, line).evaluate((b) => {
        const ed = document.querySelector<HTMLElement>('.editor');
        const r = b.parentElement?.getBoundingClientRect();
        if (!ed || !r) return -1;
        ed.scrollTop += r.top - Math.max(ed.getBoundingClientRect().top, 0) + r.height / 2;
        return ed.scrollTop;
      });
      await page.waitForTimeout(200);
      expect(await page.locator('.editor').evaluate((ed) => ed.scrollTop), `line ${line}`).toBe(set);
      // Counted when the popup had to be fitted again on the other side (or closed).
      const nowAbove = (await page.locator('#gtip').isVisible())
        ? await page.evaluate((l) => (document.querySelector('#gtip')?.getBoundingClientRect().top ?? 0) < (document.querySelector(`.gutter button[data-mark="${l}"]`)?.getBoundingClientRect().top ?? 0), line)
        : !above;
      if (above && !nowAbove) tried++;
    }
    expect(tried).toBeGreaterThan(0);
  });

  test.describe('on a touch screen', () => {
    test.use({ hasTouch: true });

    test('a tap opens the popup, a second tap filters the list; a mouse afterwards gets no tap note', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      const b = mark(page, pair);
      await b.tap();
      await expect(tip(page)).toBeVisible();
      await expectTipFor(page, onLine(pair));
      await expect(tip(page).locator('.gtip-note')).toHaveText('Tap again to show in the list.');
      await b.tap();
      await expect(tip(page)).toBeHidden();
      await expect(page.locator('#linef-t')).toHaveText(`Line ${pair} · 2 findings`);
      await expect(shown(page).first()).toBeFocused();
      // The same device with a mouse: hovering speaks of no tap.
      await mark(page, single).hover();
      await expect(tip(page)).toBeVisible();
      await expect(tip(page).locator('.gtip-note')).toHaveCount(0);
      await mark(page, busy).hover();
      await expect(tip(page).locator('.gtip-note')).toContainText('click the icon');
      // A tap, then the keyboard: the note is the keyboard's (a single finding: none).
      await page.mouse.move(0, 0);
      await mark(page, pair).tap();
      await expect(tip(page).locator('.gtip-note')).toHaveText('Tap again to show in the list.');
      await page.keyboard.press('End');
      await expect(mark(page, lines[lines.length - 1] ?? 0)).toBeFocused();
      await expect(tip(page)).toBeVisible();
      await expect(tip(page).locator('.gtip-note')).toHaveCount(0);
    });

    test('at 320×150 a tap on a mid-screen mark, with no room for a popup, filters the list at once', async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 150 });
      await page.goto('/play/');
      await engineReady(page);
      expect(Math.abs((await centre(page, single)) - 75)).toBeLessThan(12);
      const box = await mark(page, single).boundingBox();
      if (!box) throw new Error('no mark');
      await page.touchscreen.tap(box.x + box.width / 2, box.y + box.height / 2);
      await expect(page.locator('#linef-t')).toHaveText(`Line ${single} · 1 finding`);
      await expect(page.locator('#gtip')).toBeHidden();
    });

    test('a tap inside the popup keeps it open and the focus on its mark; a cancelled press does not keep it open', async ({ page }) => {
      await page.setViewportSize({ width: 360, height: 740 });
      await page.goto('/play/');
      await engineReady(page);
      const b = mark(page, pair);
      await b.tap();
      await expect(tip(page)).toBeVisible();
      await expect(b).toBeFocused();
      // On it, over the editor's textarea (which is not a control to reach).
      const over = await tip(page).evaluate((t) => {
        const r = t.getBoundingClientRect();
        for (let y = r.top + 6; y < r.bottom - 6; y += 6)
          for (let x = r.left + 6; x < r.right - 6; x += 6) if (document.elementsFromPoint(x, y).some((el) => el.matches('textarea'))) return { x, y };
        return null;
      });
      if (!over) throw new Error('the popup is not over the textarea');
      await page.touchscreen.tap(over.x, over.y);
      await expect(tip(page)).toBeVisible();
      await expect(b).toBeFocused();
      await page.waitForTimeout(300); // the tap's click, which ends the press, has come
      await expect(tip(page)).toBeVisible();
      await expect(b).toBeFocused();
      // A press that becomes a long press (cancelled), then the focus leaves: the popup closes.
      await tip(page).evaluate((t) => {
        t.dispatchEvent(new PointerEvent('pointerdown', { pointerType: 'touch', bubbles: true }));
        t.dispatchEvent(new PointerEvent('pointercancel', { pointerType: 'touch', bubbles: true }));
      });
      await b.blur();
      await expect(tip(page)).toBeHidden();
    });

    test('a tap outside closes a popup whose mark has no focus (as in Safari, where a tapped button takes none)', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      // The events of a Safari tap: no focus.
      await mark(page, pair).evaluate((b) => {
        b.dispatchEvent(new PointerEvent('pointerdown', { pointerType: 'touch', bubbles: true }));
        b.dispatchEvent(new MouseEvent('click', { detail: 1, bubbles: true }));
      });
      await expect(tip(page)).toBeVisible();
      await expect(mark(page, pair)).not.toBeFocused();
      // Opened by a tap, it takes the next tap (it does not let it through, as a hover popup does).
      expect(await page.locator('#gtip').evaluate((t) => getComputedStyle(t).pointerEvents)).not.toBe('none');
      await page.locator('.play-head p').tap();
      await expect(tip(page)).toBeHidden();
      // Two such taps filter the list and make that mark the gutter's tab stop, still without focus.
      for (let i = 0; i < 2; i++) {
        await mark(page, pair).evaluate((b) => {
          b.dispatchEvent(new PointerEvent('pointerdown', { pointerType: 'touch', bubbles: true }));
          b.dispatchEvent(new MouseEvent('click', { detail: 1, bubbles: true }));
        });
      }
      await expect(page.locator('#linef-t')).toHaveText(`Line ${pair} · 2 findings`);
      await expect(page.locator('.gutter button[tabindex="0"]')).toHaveAttribute('data-mark', String(pair));
    });

    for (const size of [{ width: 320, height: 568 }, { width: 360, height: 640 }]) {
      test(`at ${size.width} px: the popup shows a message and leaves the mark free, the second tap shows the list, and "Show all" stays there`, async ({ page }) => {
        await page.setViewportSize(size);
        await page.goto('/play/');
        await engineReady(page);
        const b = mark(page, busy);
        await b.tap();
        await expect(tip(page)).toBeVisible();
        await expectTipFor(page, onLine(busy), false);
        await expect(tip(page).locator('.gtip-note')).toContainText('tap again to see all in the list');
        await expectPlaced(page, busy);
        // The next marks are not under the popup either.
        const next = lines.find((l) => l > busy) ?? 0;
        const free = await mark(page, next).evaluate((m) => {
          const r = m.getBoundingClientRect();
          const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          return hit === m || m.parentElement?.contains(hit) === true;
        });
        expect(free).toBe(true);
        await b.tap();
        await expect(page.locator('#linef-t')).toHaveText(`Line ${busy} · ${onLine(busy).length} findings`);
        await expect(shown(page).first()).toBeFocused();
        // The results are scrolled to their top.
        await expect.poll(() => page.locator('#res-h').evaluate((h) => h.getBoundingClientRect().top)).toBeLessThan(80);
        await expect.poll(() => page.locator('#res-h').evaluate((h) => h.getBoundingClientRect().top)).toBeGreaterThanOrEqual(0);
        await page.locator('#linef-all').tap();
        const firstOfLine = page.locator(`#findings > li[data-line="${busy}"]`).first();
        await expect(firstOfLine).toBeFocused();
        await expect(firstOfLine).toBeInViewport();
        await expect(tip(page)).toBeHidden();
      });
    }
  });
});

test('unresolved Junos groups keep partial results visible even with zero findings', async ({ page }) => {
  await page.route('**/play/engine.*', (route) => route.fulfill({
    contentType: 'application/javascript',
    body: `
      self.onmessage = ({ data }) => {
        const partial = data.content.includes('apply-groups');
        const findings = data.content.includes('host-name') ? [{
          ruleId: 'JUN-SYS-001', level: 'error', message: 'Example', loc: { startLine: 0, endLine: 0 }
        }] : [];
        self.postMessage({ id: data.id, outcome: {
          vendor: { id: 'juniper-junos', name: 'Junos' }, findings,
          parserWarnings: partial ? [{
            code: 'JUNOS_INHERITANCE_UNRESOLVED', lines: [1], message: 'Partial Junos inheritance'
          }] : []
        } });
      };
      self.postMessage({ ready: true });
    `,
  }));
  await page.goto('/play/');
  const editor = page.locator('#cfg');
  for (const extra of ['', '\nset system host-name edge']) {
    await editor.fill('set apply-groups missing' + extra);
    await page.locator('#check').click();
    await expect(page.locator('#res-h')).toContainText('Partial analysis');
    await expect(page.locator('#play-live')).toContainText('Partial analysis');
    await expect(page.locator('#play-msgs')).toContainText('display inheritance');
    await expect(page.locator('#play-warn summary')).toContainText('inheritance');
    await expect(page.locator('.play-msg-pass')).toHaveCount(0);
    await expect(page.locator('[data-rule="JUN-SYS-001"]')).toHaveCount(extra ? 1 : 0);
  }
  await editor.fill('set system domain-name example.test');
  await page.locator('#check').click();
  await expect(page.locator('#res-h')).toHaveText('No findings');
  await expect(page.locator('#play-warn')).toBeHidden();
});
