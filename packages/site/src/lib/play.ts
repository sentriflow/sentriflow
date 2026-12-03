/**
 * Build-time facts for the playground page (/play/, site design 3.2): its
 * content security policy, the hashed script URLs, the data block the page
 * script reads and the prerendered findings of the default sample.
 */
import { readFileSync } from 'node:fs';
import { SHARE_CONFIG } from './flags.mjs';
import { getSiteData } from './data';
import { repoPath } from './repo';
import { links } from './site';
import type { DemoFinding, Level, PlayData, PlaygroundAssets, PlaygroundSample } from './types';

/**
 * The /play/ policy as a meta tag (plan 1b Global Constraints). public/_headers
 * sets the same policy plus `frame-ancestors 'none'`, which a meta tag ignores;
 * test/site.test.ts checks that the two agree.
 */
export const PLAY_CSP_META =
  "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

const ASSETS_FILE = 'packages/site/src/data/playground-assets.json';

/** The content-hashed scripts, written by scripts/build-playground.ts before Astro runs. */
export function getPlaygroundAssets(): PlaygroundAssets {
  let text: string;
  try {
    text = readFileSync(repoPath(ASSETS_FILE), 'utf8');
  } catch (e) {
    throw new Error(`${ASSETS_FILE} is missing: run \`bun scripts/build-playground.ts\` first (${e instanceof Error ? e.message : String(e)})`);
  }
  return JSON.parse(text) as PlaygroundAssets;
}

export function getDefaultSample(): PlaygroundSample {
  const { samples, defaultSample } = getSiteData().playground;
  const sample = samples.find((s) => s.name === defaultSample);
  if (!sample) throw new Error(`The default playground sample "${defaultSample}" is not in the site data`);
  return sample;
}

/** What `#play-data` holds. */
export function getPlayData(): PlayData {
  const data = getSiteData();
  const assets = getPlaygroundAssets();
  return {
    engineUrl: assets.engine,
    ...(assets.sanitize !== undefined ? { sanitizeUrl: assets.sanitize } : {}),
    shareUrl: assets.share,
    shareConfigUrl: SHARE_CONFIG ? links.shareConfig : '',
    defaultSample: data.playground.defaultSample,
    samples: data.playground.samples,
    vendors: data.vendors.map((v) => ({ id: v.id, name: v.name, tier: v.tier, ...(v.corpus ? { deviceFiles: v.corpus.deviceFiles } : {}) })),
    report: { falseResult: links.falseResult, bug: links.bugReport },
  };
}

const RANK: Record<Level, number> = { error: 0, warning: 1, info: 2 };

/** Findings as the playground lists them: by severity, then line; ties keep the engine's order. */
export function sortForPlay<T extends Pick<DemoFinding, 'level' | 'line'>>(findings: readonly T[]): T[] {
  return [...findings].sort((a, b) => RANK[a.level] - RANK[b.level] || a.line - b.line);
}

/** "19 findings: 7 errors, 11 warnings, 1 info": every severity, zeros included, as the filters show them. */
export function playSummary(counts: Record<Level, number>): string {
  const n = (k: number, word: string): string => `${k} ${word}${k === 1 ? '' : 's'}`;
  return `${n(counts.error + counts.warning + counts.info, 'finding')}: ${n(counts.error, 'error')}, ${n(counts.warning, 'warning')}, ${counts.info} info`;
}

/** The sample text as the editor shows it: without the file's final newline, so the gutter and the text have the same lines. */
export function editorText(text: string): string {
  return text.replace(/\r?\n$/, '');
}
