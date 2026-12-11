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
import type { PrereleaseRule, SiteData, SiteRule } from '../src/lib/types';
import { expectedH2s, relatedControlsProblems, ruleH2s } from './related-controls';
import { expectCoverageLinks } from './rule-coverage';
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

// Exercise missing fields even when every rule in the development catalogue has an example.
const sample = DATA.rules.find((rule) => rule.examples && rule.title && rule.why && rule.frameworks.some((ref) => ref.framework === 'nist-csf'));
if (!sample) throw new Error('Missing complete NIST-mapped rule to seed the catalogue fixtures');
const noExample: SiteRule = { ...sample, id: 'TEST-GAP-001', indexable: false, completeness: { title: true, why: false, examples: false } };
delete noExample.examples;
delete noExample.why;
const noTitle: SiteRule = { ...sample, id: 'TEST-GAP-002', indexable: false, completeness: { title: false, why: true, examples: true } };
delete noTitle.title;
for (const rule of [noExample, noTitle]) if (taken.has(rule.id)) throw new Error(`Fixture id already used: ${rule.id}`);
const fixtureRules = [...DATA.rules, noExample, noTitle];

let dir: string;
let out: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'site-prerelease-'));
  out = join(dir, 'dist');
  const data = join(dir, 'site-data.json');
  writeFileSync(data, `${JSON.stringify({ ...DATA, rules: fixtureRules, prerelease: [...DATA.prerelease, ...PRE] })}\n`);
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

  test('only the two catalogue fixtures add rows and the sitemap stays unchanged', () => {
    const json = JSON.parse(readFileSync(join(out, 'rules', 'rules.json'), 'utf8')) as { rules: unknown[] };
    expect(json.rules.length).toBe(fixtureRules.length);
    const sitemap = (d: string): string => readFileSync(join(d, 'sitemap-0.xml'), 'utf8').replace(/<lastmod>[^<]*<\/lastmod>/g, '');
    expect(sitemap(out)).toBe(sitemap(join(SITE, 'dist')));
  });

  test('incomplete rules show their own adoption links and only example-backed playground buttons', () => {
    const catalogue = readFileSync(join(out, 'rules/index.html'), 'utf8');
    expectCoverageLinks(catalogue, fixtureRules);
    const page = (id: string) => readFileSync(join(out, 'rules', id, 'index.html'), 'utf8');
    const community = readFileSync(join(out, 'community/index.html'), 'utf8');
    expect(relatedControlsProblems(out, { ...DATA, rules: [noExample, noTitle] })).toEqual([]);
    for (const rule of [noExample, noTitle]) {
      const html = page(rule.id);
      const headings = ruleH2s(html);
      expect(headings).toEqual(expectedH2s(rule, DATA.frameworks));
      if (DATA.frameworks.some((f) => f.slug === 'nist-csf' && f.published)) {
        expect(headings).toContain('Related controls');
        expect(html).toContain('href="/frameworks/nist-csf/"');
      }
      expect(html).toContain('<meta name="robots" content="noindex, follow">');
      expect(html).toContain('This page is not finished');
      expect(html).toContain('>Add what is missing</a>');
      expect(html).toContain(`href="https://github.com/sentriflow/sentriflow/edit/main/packages/rules-default/content/rules/${rule.id}.yaml"`);
      expect(html).toContain('CONTRIBUTING.md#finishing-a-rule-page');
      for (const [key, done] of Object.entries(rule.completeness)) {
        expect(html).toContain(`data-item="${key}" data-done="${done}"`);
      }
      expect(community).toContain(`data-rule="${rule.id}"`);
    }
    expect(page(noExample.id)).not.toContain('/play/?rule=');
    expect(page(noExample.id)).not.toContain('Open in the playground');
    expect(page(noTitle.id)).toContain(`href="/play/?rule=${noTitle.id}">Open in the playground</a>`);
  });

  test('the 404 page carries the prerelease sentence', () => {
    expect(readFileSync(join(out, '404.html'), 'utf8')).toContain(PRERELEASE_404);
  });
});
