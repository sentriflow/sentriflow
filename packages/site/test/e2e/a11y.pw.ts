/** axe-core checks (WCAG 2.x A and AA, plus best practices) in both colour schemes. */
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { checkOtherSample, engineReady, frameworksBase, indexableRuleId, siteData } from './helpers';

const SCHEMES = ['light', 'dark'] as const;
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

/** `allow` drops one rule's findings on one element, matched by the start of its axe target. */
async function violations(page: Page, allow?: { rule: string; target: string }): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  return results.violations
    .map((v) => ({ ...v, nodes: v.nodes.filter((n) => !(allow && v.id === allow.rule && n.target.join(' ').startsWith(allow.target))) }))
    .filter((v) => v.nodes.length > 0)
    .map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`);
}

for (const scheme of SCHEMES) {
  test.describe(`${scheme} scheme`, () => {
    test.use({ colorScheme: scheme });

    test('home page has no axe violations', async ({ page }) => {
      await page.goto('/');
      expect(await violations(page)).toEqual([]);
    });

    test('an indexable rule page has no axe violations', async ({ page }) => {
      await page.goto(`/rules/${indexableRuleId}/`);
      expect(await violations(page)).toEqual([]);
    });

    test('structured rule checks fit mobile and can be reached from the page links', async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 640 });
      await page.goto('/rules/CISCO-BGP-004/');
      const jump = page.getByRole('navigation', { name: 'On this page' });
      await jump.getByRole('link', { name: 'what it checks' }).press('Enter');
      await expect(page).toHaveURL(/#what$/);
      const checks = page.getByRole('region', { name: 'What it checks' });
      await expect(checks.getByRole('heading', { level: 3 }).first()).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      expect(await violations(page)).toEqual([]);
    });

    test('community adoption tables open from the keyboard and fit narrow screens', async ({ page }) => {
      await page.goto('/community/#adopt');
      if (siteData.rules.some((rule) => !rule.indexable)) {
        const firstGroup = page.locator('details[data-platform]').first();
        const summary = firstGroup.locator('summary');
        await summary.focus();
        await summary.press('Enter');
        await expect(firstGroup.getByRole('table')).toBeVisible();
      } else {
        await expect(page.getByText('Every rule page has a title, a reviewed explanation and examples.')).toBeVisible();
        await expect(page.locator('details[data-platform]')).toHaveCount(0);
      }
      expect(await violations(page)).toEqual([]);
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('/community/share-config/ has no axe violations', async ({ page }) => {
      await page.goto('/community/share-config/');
      expect(await violations(page)).toEqual([]);
    });

    for (const path of ['/topics/', '/topics/telnet/', '/topics/ssh-service/', '/topics/http-management/']) {
      test(`${path} is accessible and fits a narrow viewport`, async ({ page }) => {
        await page.goto(path);
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
        expect(await violations(page)).toEqual([]);
        await page.setViewportSize({ width: 320, height: 640 });
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      });
    }

    for (const path of ['/guides/', '/guides/first-config-check/', '/guides/cisco-ios-hardening-checklist/', '/guides/automating-network-compliance/']) {
      test(path + ' supports keyboard navigation and a narrow viewport', async ({ page }) => {
        await page.goto(path);
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
        if (path !== '/guides/') {
          const summary = page.locator('.guide summary');
          const jump = page.getByRole('navigation', { name: 'On this page' });
          await expect(jump).toBeVisible();
          await summary.press('Enter');
          await expect(jump).toBeHidden();
          await summary.press('Enter');
          const first = jump.getByRole('link').first();
          const hash = await first.getAttribute('href');
          await first.press('Enter');
          expect(new URL(page.url()).hash).toBe(hash);
          await expect(page.locator('h2[id="' + hash?.slice(1) + '"]')).toBeInViewport();
        }
        expect(await violations(page)).toEqual([]);
        await page.setViewportSize({ width: 320, height: 640 });
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
        if (path === '/guides/') {
          // System font widths vary. Exercise wrapping even on a narrow local font.
          const topics = page.getByRole('main').getByRole('link', { name: 'Compare settings across platforms' });
          await topics.evaluate((link) => { link.style.fontSize = '125%'; });
          const available = await page.locator('main .actions').evaluate((row) => row.clientWidth);
          expect(await topics.evaluate((link) => link.scrollWidth)).toBeLessThanOrEqual(available);
          expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
        }
      });
    }

    test('/compare/ has no axe violations and fits a narrow viewport', async ({ page }) => {
      await page.goto('/compare/');
      await expect(page.getByRole('table')).toBeVisible();
      expect(await violations(page)).toEqual([]);
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('/corpus/ has no axe violations and fits a narrow viewport', async ({ page }) => {
      await page.goto('/corpus/');
      await expect(page.getByRole('table')).toBeVisible();
      expect(await violations(page)).toEqual([]);
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('/changelog/ is accessible and fits a narrow viewport', async ({ page }) => {
      // Axe scans the full release history, including hundreds of long list items.
      test.setTimeout(60_000);
      await page.goto('/changelog/');
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('Changelog');
      expect(await violations(page)).toEqual([]);
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('/ci/ has no axe violations', async ({ page }) => {
      await page.goto('/ci/');
      expect(await violations(page)).toEqual([]);
    });

    // The flag-on markup (plan 1C Task 12): dist/ once FRAMEWORKS_PUBLISHED is on, else the fixture build.
    for (const path of ['/frameworks/', '/frameworks/nist-csf/', '/frameworks/pci-dss/', '/rules/NET-MGMT-001/', '/rules/FGT-HARD-006/']) {
      test(`${path} with the framework pages published has no axe violations`, async ({ page }) => {
        await page.goto(`${frameworksBase}${path}`);
        // Not vacuous: the page is a flag-on page (the footer links the index; a rule page has its section).
        await expect(page.locator('footer a[href="/frameworks/"]')).toBeAttached();
        if (path.startsWith('/rules/')) await expect(page.locator('#controls')).toBeAttached();
        expect(await violations(page)).toEqual([]);
      });
    }

    test('/play/ as prerendered has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      expect(await violations(page)).toEqual([]);
    });

    test('/play/ after a check has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      // The list changes only after a real run (not the prerendered one).
      await checkOtherSample(page, () => page.locator('#check').click());
      expect(await violations(page)).toEqual([]);
    });

    test('/play/ with a line filter on and a gutter popup open has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      await page.locator('.gutter button[data-mark="8"]').click();
      await expect(page.locator('#linef')).toBeVisible();
      // The filter moves the focus to the list with a smooth scroll: wait until it has stopped, with the pointer off the gutter.
      await page.mouse.move(0, 0);
      let last = -1;
      await expect
        .poll(async () => {
          const y = await page.evaluate(() => scrollY);
          const still = y === last;
          last = y;
          return still;
        }, { intervals: [100] })
        .toBe(true);
      await page.locator('.gutter button[data-mark="16"]').focus();
      await expect(page.getByRole('tooltip')).toBeVisible();
      expect(await violations(page)).toEqual([]);
    });

    for (const size of [{ width: 1280, height: 720 }, { width: 320, height: 568 }]) {
      test(`/play/ at ${size.width} px with the popup of a line with 10 findings open has no axe violations`, async ({ page }) => {
        await page.setViewportSize(size);
        await page.goto('/play/?sample=cisco-nxos-core');
        await engineReady(page);
        await expect(page.locator('#findings > li[data-line="1"]')).toHaveCount(10);
        await page.locator('.gutter button[data-mark="1"]').focus();
        await expect(page.getByRole('tooltip')).toBeVisible();
        // At 320 px the install command's chip (.cmd > code) is a scroll region without focus, which is older than the gutter:
        // that one rule on that one element is allowed here.
        expect(await violations(page, size.width < 400 ? { rule: 'scrollable-region-focusable', target: '.cmd' } : undefined)).toEqual([]);
      });
    }

    test('/play/ with the "Sanitise to share" panel open has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      await page.locator('#sanitise').click();
      await expect(page.locator('#share-pre mark.san').first()).toBeVisible({ timeout: 20_000 });
      expect(await violations(page)).toEqual([]);
    });

    test('/play/ with the panel open and SHARE_CONFIG on (the contribute link) has no axe violations', async ({ page }) => {
      // #play-data as a build with SHARE_CONFIG on writes it.
      await page.route('**/play/', async (route) => {
        const res = await route.fetch();
        const form = 'https://github.com/sentriflow/sentriflow/issues/new?template=share-config.yml';
        await route.fulfill({ response: res, body: (await res.text()).replace('"shareConfigUrl":""', `"shareConfigUrl":${JSON.stringify(form)}`) });
      });
      await page.goto('/play/');
      await engineReady(page);
      await page.locator('#sanitise').click();
      await expect(page.getByRole('link', { name: 'Contribute this config' })).toBeVisible({ timeout: 20_000 });
      expect(await violations(page)).toEqual([]);
    });
  });
}
