/**
 * Prerelease placeholder pages in a real Astro build (spec Part B, ruling C10).
 * The deployed data normally has no prerelease ids, so the checks in
 * site.test.ts pass vacuously. This file builds the site once more from the
 * same data file plus one upcoming and one withdrawn id (SENTRIFLOW_SITE_DATA,
 * into a temporary directory) and runs the same checks on those pages.
 *
 * Needs src/data/site-data.json and the playground assets: run `bun run build` first (CI does).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { PrereleaseRule, SiteData } from '../src/lib/types';
import { PRERELEASE_404, prereleaseProblems } from './prerelease-pages';

const SITE = resolve(import.meta.dir, '..');
const DATA_FILE = join(SITE, 'src', 'data', 'site-data.json');
if (!existsSync(DATA_FILE) || !existsSync(join(SITE, 'dist', 'index.html'))) {
  throw new Error('src/data/site-data.json or dist/ is missing: run `bun run build` in packages/site first');
}

const DATA = JSON.parse(readFileSync(DATA_FILE, 'utf8')) as SiteData;
const taken = new Set([...DATA.rules, ...DATA.removed, ...DATA.prerelease].map((r) => r.id));
const PRE: PrereleaseRule[] = [
  {
    id: 'TEST-PRE-001',
    status: 'upcoming',
    prerelease: '99.1.0-rc.1',
    tag: 'cli-v99.1.0-rc.1',
    arrivesIn: '99.1.0',
    source: { path: 'packages/rules-default/src/paloalto/panos-rules.ts', line: 1270 },
  },
  {
    id: 'TEST-PRE-002',
    status: 'withdrawn',
    prerelease: '0.9.0-rc.1',
    tag: 'cli-v0.9.0-rc.1',
    source: { path: 'packages/rules-default/src/json/juniper-json-rules.json', line: 12 },
  },
];
for (const p of PRE) if (taken.has(p.id)) throw new Error(`${p.id} is already in the site data: pick another fixture id`);

let dir: string;
let out: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'site-prerelease-'));
  out = join(dir, 'dist');
  const data = join(dir, 'site-data.json');
  writeFileSync(data, `${JSON.stringify({ ...DATA, prerelease: [...DATA.prerelease, ...PRE] })}\n`);
  const build = Bun.spawnSync([process.execPath, 'x', 'astro', 'build', '--outDir', out, '--silent'], {
    cwd: SITE,
    env: { ...process.env, SENTRIFLOW_SITE_DATA: data },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  if (build.exitCode !== 0) throw new Error(`fixture build failed:\n${build.stdout.toString()}\n${build.stderr.toString()}`);
}, 180_000);

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('prerelease placeholder pages in a fixture build', () => {
  test('each id gets a noindex page with its notice, heading and source link, no playground link, listed nowhere', () => {
    expect(prereleaseProblems(out, PRE)).toEqual([]);
  });

  test('the checks are not vacuous: the real dist/ has no such pages, and every problem is reported', () => {
    const problems = prereleaseProblems(join(SITE, 'dist'), PRE);
    expect(problems).toEqual(PRE.map((p) => `${p.id}: no page`));
  });

  test('the upcoming page names its release; the withdrawn page says prerelease only', () => {
    const up = readFileSync(join(out, 'rules', 'TEST-PRE-001', 'index.html'), 'utf8');
    const gone = readFileSync(join(out, 'rules', 'TEST-PRE-002', 'index.html'), 'utf8');
    expect(up).toContain('Planned for SentriFlow 99.1.0');
    expect(gone).toContain('Prerelease only');
    expect(gone).not.toContain('Planned for');
  });

  test('the placeholders leave the catalogue count and the sitemap of the real build unchanged', () => {
    const json = JSON.parse(readFileSync(join(out, 'rules', 'rules.json'), 'utf8')) as { rules: unknown[] };
    expect(json.rules.length).toBe(DATA.rules.length);
    const sitemap = (d: string): string => readFileSync(join(d, 'sitemap-0.xml'), 'utf8').replace(/<lastmod>[^<]*<\/lastmod>/g, '');
    expect(sitemap(out)).toBe(sitemap(join(SITE, 'dist')));
  });

  test('the 404 page carries the prerelease sentence', () => {
    expect(readFileSync(join(out, '404.html'), 'utf8')).toContain(PRERELEASE_404);
  });
});
