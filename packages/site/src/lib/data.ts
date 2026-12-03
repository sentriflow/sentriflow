/**
 * The site's only source of engine facts (gecko#60): the JSON file written by
 * scripts/site-data.ts before every build, dev run and type-check. Nothing
 * under src/ imports the engine.
 */
import { readFileSync } from 'node:fs';
import { repoPath } from './repo';
import type { SiteData, SiteRule, SiteVendor } from './types';

export const DATA_FILE = 'packages/site/src/data/site-data.json';

/**
 * The data file to read: SENTRIFLOW_SITE_DATA when set (an absolute path; the
 * fixture build in test/prerelease-build.test.ts uses it), else DATA_FILE.
 * astro.config.mjs reads the same variable.
 */
function dataPath(): string {
  return process.env['SENTRIFLOW_SITE_DATA'] || repoPath(DATA_FILE);
}

let cached: SiteData | undefined;
let rulesById: Map<string, SiteRule> | undefined;

export function getSiteData(): SiteData {
  if (cached) return cached;
  let text: string;
  try {
    text = readFileSync(dataPath(), 'utf8');
  } catch (e) {
    throw new Error(`${DATA_FILE} is missing: run \`bun ../../scripts/site-data.ts\` first (${e instanceof Error ? e.message : String(e)})`);
  }
  const parsed = JSON.parse(text) as { schemaVersion?: unknown };
  if (parsed.schemaVersion !== 1) {
    throw new Error(`${DATA_FILE}: unsupported schemaVersion ${String(parsed.schemaVersion)} (expected 1)`);
  }
  cached = parsed as SiteData;
  return cached;
}

export function getRule(id: string): SiteRule | undefined {
  rulesById ??= new Map(getSiteData().rules.map((r) => [r.id, r]));
  return rulesById.get(id);
}

/** Throws when the id is unknown; removed rules for `common` must not call this. */
export function getVendor(id: string): SiteVendor {
  const vendor = getSiteData().vendors.find((v) => v.id === id);
  if (!vendor) throw new Error(`Unknown vendor: ${id}`);
  return vendor;
}

export function ruleHref(id: string): string {
  return `/rules/${id}/`;
}
