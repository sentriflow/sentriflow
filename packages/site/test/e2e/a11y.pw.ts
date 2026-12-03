/**
 * axe-core checks (WCAG 2.x A and AA, plus best practices) in both colour
 * schemes. The /play/ check after a "Check config" needs the UI script, a stub
 * until Task 7 (playground UI), so that spec is marked test.fail().
 */
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { checkOtherSample, engineReady, indexableRuleId } from './helpers';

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

    test('/play/ as prerendered has no axe violations', async ({ page }) => {
      await page.goto('/play/');
      expect(await violations(page)).toEqual([]);
    });

    test('/play/ after a check has no axe violations', async ({ page }) => {
      test.fail(); // until Task 7 (playground UI): needs the Check button and the worker
      await page.goto('/play/');
      await engineReady(page);
      // The list changes only after a real run (not the prerendered one).
      await checkOtherSample(page, () => page.locator('#check').click());
      expect(await violations(page)).toEqual([]);
    });
  });
}
