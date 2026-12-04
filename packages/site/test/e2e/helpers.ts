import { existsSync, readFileSync } from 'node:fs';
import { expect } from '@playwright/test';
import type { Page } from '@playwright/test';

interface Finding {
  ruleId: string;
  level: string;
  line: number;
  message: string;
}
interface Sample {
  name: string;
  label: string;
  vendorId: string;
  text: string;
  findings: Finding[];
}
interface SiteDataSlice {
  rules: { id: string; indexable: boolean }[];
  vendors: { id: string; name: string; tier: 'tier1' | 'experimental'; corpus?: { deviceFiles: number } }[];
  playground: { samples: Sample[] };
}

/**
 * Where the framework pages are served: dist/ itself once it has them
 * (FRAMEWORKS_PUBLISHED on), else the flag-on fixture build that
 * playwright.config.ts then serves on the next port (test/e2e/serve-frameworks.ts).
 */
export const frameworksBase = existsSync(new URL('../../dist/frameworks/index.html', import.meta.url))
  ? ''
  : `http://localhost:${Number(process.env['PORT'] ?? 4321) + 1}`;

/** The data file the build wrote (`bun run build`); read from disk so the specs and the page agree. */
export const siteData = JSON.parse(readFileSync(new URL('../../src/data/site-data.json', import.meta.url), 'utf8')) as SiteDataSlice;

export const defaultSample = (() => {
  const sample = siteData.playground.samples[0];
  if (!sample) throw new Error('site-data.json has no playground samples');
  return sample;
})();

export const indexableRuleId = (() => {
  const rule = siteData.rules.find((r) => r.indexable);
  if (!rule) throw new Error('site-data.json has no indexable rule');
  return rule.id;
})();

/** The Check button is revealed by the UI script and is not aria-disabled once the engine is ready. */
export async function engineReady(page: Page): Promise<void> {
  const check = page.locator('#check');
  await check.waitFor({ state: 'visible', timeout: 10_000 });
  await page.waitForFunction(() => document.querySelector('#check')?.getAttribute('aria-disabled') !== 'true', undefined, { timeout: 10_000 });
}

/**
 * A second sample whose build-time findings differ from the prerendered list
 * (the default sample's). Putting its text in the editor and checking it is
 * only observable if a real run happened: the page ships the default list.
 */
export const otherSample = (() => {
  const sample = siteData.playground.samples[1];
  if (!sample) throw new Error('site-data.json needs a second playground sample');
  return sample;
})();

export const findingKey = (f: { ruleId: string; line: number }): string => `${f.ruleId}@${f.line}`;

/** The rule@line pairs in the findings list, sorted. */
export async function listedFindings(page: Page): Promise<string[]> {
  const keys = await page.locator('#findings > li').evaluateAll((els) => els.map((el) => `${el.getAttribute('data-rule')}@${el.getAttribute('data-line')}`));
  return keys.sort();
}

/** Expected list for `otherSample`; asserted to differ from the prerendered one so a no-op check cannot pass. */
export const otherKeys = otherSample.findings.map(findingKey).sort();
if (JSON.stringify(otherKeys) === JSON.stringify(defaultSample.findings.map(findingKey).sort())) {
  throw new Error('otherSample findings must differ from the prerendered findings');
}

/**
 * Replaces the editor content with `otherSample` and starts a check with
 * `start` (a click or a key press), then waits until the list shows that
 * sample's findings. That state is true only after the engine has run.
 */
export async function checkOtherSample(page: Page, start: () => Promise<void>): Promise<void> {
  await page.locator('#sample').selectOption('');
  await page.locator('#cfg').fill(otherSample.text);
  await start();
  await expect.poll(() => listedFindings(page)).toEqual(otherKeys);
}
