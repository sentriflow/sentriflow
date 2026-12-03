import { readFileSync } from 'node:fs';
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
  playground: { samples: Sample[] };
}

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
  await check.waitFor({ state: 'visible', timeout: 4000 });
  await page.waitForFunction(() => document.querySelector('#check')?.getAttribute('aria-disabled') !== 'true', undefined, { timeout: 4000 });
}
