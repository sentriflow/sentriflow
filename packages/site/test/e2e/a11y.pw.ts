/** axe-core checks (WCAG 2.x A and AA, plus best practices) in both colour schemes. */
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { checkOtherSample, engineReady, frameworksBase, indexableRuleId } from './helpers';

const SCHEMES = ['light', 'dark'] as const;
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  return results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`);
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

    test('/community/share-config/ has no axe violations', async ({ page }) => {
      await page.goto('/community/share-config/');
      expect(await violations(page)).toEqual([]);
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

    test('/play/ with a gutter popup open and a finding highlighted has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      await engineReady(page);
      // The highlight from a gutter mark, then the popup of another mark (focus opens it).
      await page.locator('.gutter button').first().click();
      await expect(page.locator('#findings > li.hl').first()).toBeVisible();
      await page.locator('.gutter button').nth(1).focus();
      await expect(page.getByRole('tooltip')).toBeVisible();
      expect(await violations(page)).toEqual([]);
    });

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
