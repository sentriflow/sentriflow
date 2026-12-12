/**
 * Site data and a site build for the framework flag state the real dist/ was
 * not built in (preflight B12). The deployed data is written with
 * FRAMEWORKS_PUBLISHED as the flag file sets it; these helpers derive, from that
 * same data file, what the data script writes with the flag the other way, and
 * build the site from it into a temporary directory (SENTRIFLOW_SITE_DATA, as
 * prerelease-build.test.ts does). Used by frameworks-build.test.ts and by the
 * accessibility run (test/e2e/serve-frameworks.ts).
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { FrameworkRef, SiteData, SiteFramework } from '../src/lib/types';

export const SITE = resolve(import.meta.dir, '..');

/**
 * A fixture framework with fewer than five rules, added to the flag-on fixture
 * (not a mapping file and never published): it stands for a framework under
 * five rules, so that case is built too.
 */
export const SMALL = 'fixture-small';
/** Rules it maps: one short of a page (0022 §5). */
export const SMALL_RULES = 4;

/**
 * The data with the flag on (preflight A7): published = at least five rules.
 * The real frameworks stay whole and are published. SMALL is added with
 * SMALL_RULES rules that no real framework maps, so it gets no page, no index
 * entry, and nothing on the pages of those rules.
 */
export function flagOnData(real: SiteData): SiteData {
  const mapped = new Set(real.frameworks.flatMap((f) => f.controls.flatMap((c) => c.rules.map((m) => m.id))));
  const keep = new Set(real.rules.filter((r) => !mapped.has(r.id)).slice(0, SMALL_RULES).map((r) => r.id));
  if (keep.size !== SMALL_RULES) throw new Error(`only ${keep.size} rules are mapped by no framework`);
  const source = { title: 'Fixture framework source', url: 'https://example.org/fixture-framework' };
  const date = real.build.releaseDate;
  const control = { id: 'FX-01', title: 'Fixture control', rules: [...keep].map((id) => ({ id, note: 'Fixture note.', checked: { against: source, date } })) };
  const small: SiteFramework = { slug: SMALL, name: 'Fixture Framework', version: '1.0', source, controls: [control], ruleCount: keep.size, published: false };
  const ref = (): FrameworkRef => ({ framework: SMALL, frameworkName: small.name, version: '1.0', controlId: control.id, controlTitle: control.title, note: 'Fixture note.', checkedAgainst: source, date });
  const mappedRule = real.rules.find((r) => r.id === 'NET-MGMT-001');
  const unfinishedId = 'TEST-CONTROL-001';
  if (!mappedRule || real.rules.some((r) => r.id === unfinishedId)) {
    throw new Error('Cannot seed the incomplete mapped rule fixture');
  }
  const unfinished = {
    ...mappedRule, id: unfinishedId, indexable: false,
    completeness: { ...mappedRule.completeness, examples: false },
  };
  delete unfinished.examples;
  return {
    ...real,
    frameworks: [...real.frameworks, small].map((f) => ({ ...f, published: f.ruleCount >= 5 })),
    rules: [
      ...real.rules.map((r) => keep.has(r.id) ? { ...r, frameworks: [...r.frameworks, ref()] } : r),
      unfinished,
    ],
  };
}

/** The data with the flag off: the same mappings, nothing published. */
export function flagOffData(real: SiteData): SiteData {
  return { ...real, frameworks: real.frameworks.map((f) => ({ ...f, published: false })) };
}

/** Builds the site from `data` into `out` (Astro, about half a minute); throws with the log when the build fails. */
export function buildSite(data: SiteData, flagOn: boolean, dir: string): string {
  mkdirSync(dir, { recursive: true });
  const file = join(dir, 'site-data.json');
  const out = join(dir, 'dist');
  writeFileSync(file, `${JSON.stringify(data)}\n`);
  const build = Bun.spawnSync([process.execPath, 'x', 'astro', 'build', '--outDir', out, '--silent'], {
    cwd: SITE,
    env: { ...process.env, SENTRIFLOW_SITE_DATA: file, SITE_FRAMEWORKS_PUBLISHED: flagOn ? '1' : '0' },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  if (build.exitCode !== 0) throw new Error(`fixture build failed:\n${build.stdout.toString()}\n${build.stderr.toString()}`);
  return out;
}
