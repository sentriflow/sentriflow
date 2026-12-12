/**
 * Framework mapping data bundled into the extension at build time
 * (scripts/framework-data.ts): only the frameworks the website publishes,
 * through the site's own loader, never CIS (decision 0022).
 */
import { describe, it, expect } from 'bun:test';
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { builtInRuleIds } from '@sentriflow/rules-default';
import { bundledFrameworks, frameworkDefine, type BundleOptions } from '../scripts/framework-data';
import { FrameworkError, unreviewedMessage } from '../../../scripts/site-data/frameworks';
import { frameworkDisclaimer, frameworkTitleNote } from '../../site/src/lib/text';
import type { BundledFramework } from '../src/frameworks/frameworkIndex';

const VSCODE_DIR = join(import.meta.dir, '..');
const CONTENT_DIR = join(import.meta.dir, '..', '..', 'rules-default', 'content');
const FRAMEWORKS_DIR = join(CONTENT_DIR, 'frameworks');

const NIST_URL = 'https://doi.org/10.6028/NIST.CSWP.29';
const BENCH_A_L1 = 'https://example.org/example-benchmark-a-l1';
const BENCH_B_L1 = 'https://example.org/example-benchmark-b-l1';

// Fixture for the cis slug's file format; names, titles, versions and sources are
// fictitious and no published mapping is implied.
const BENCH_HEAD = `framework: cis
name: Example Benchmarks
benchmarks:
  - id: example-bench-a
    name: "Example Benchmark A"
    version: "v1.0.0"
    listings: [{ level: 1, title: "Example Benchmark A v1.0.0 L1", url: "${BENCH_A_L1}" }]
    vendors: [cisco-ios]
  - id: example-bench-b
    name: "Example Benchmark B"
    version: "v2.0.0"
    listings: [{ level: 1, title: "Example Benchmark B v2.0.0 L1", url: "${BENCH_B_L1}" }]
    vendors: [cisco-nxos, arista-eos]
`;

const NIST_HEAD = `framework: nist-csf
name: NIST Cybersecurity Framework
version: "2.0"
source: { title: "NIST CSWP 29, The NIST Cybersecurity Framework (CSF) 2.0", url: "${NIST_URL}" }
`;

/** A rule entry, indented for a control's `rules` list. */
function rule(id: string, against: string): string {
  return `      - id: ${id}
        note: "Checks that SSH is the only remote login transport."
        checked: { against: "${against}", date: "2026-12-05" }
`;
}

function control(id: string, title: string, rules: string, benchmark?: string): string {
  return `  - id: "${id}"
${benchmark === undefined ? '' : `    benchmark: ${benchmark}\n`}    title: "${title}"
    rules:
${rules}`;
}

const VALID_CIS =
  `${BENCH_HEAD}controls:\n` +
  control('1.1.1', 'Example recommendation',
    ['NET-AAA-003', 'NET-MGMT-001', 'NET-SNMP-004', 'CISCO-MGMT-008'].map((id) => rule(id, BENCH_A_L1)).join(''),
    'example-bench-a') +
  control('2.1.1', 'Another example recommendation', rule('NET-MGMT-003', BENCH_B_L1), 'example-bench-b');

/** A NIST CSF file with one control and these rules. */
function nistWith(ruleIds: readonly string[]): string {
  return `${NIST_HEAD}controls:\n${control('PR.AA-03', 'Users, services, and hardware are authenticated', ruleIds.map((id) => rule(id, NIST_URL)).join(''))}`;
}

const FOUR_RULES = ['ARU-HARD-002', 'ARU-RTG-001', 'ARUWLC-AAA-002', 'ARISTA-VXLAN-002'];

/**
 * A content dir with the real vendors.yaml, the named real mapping files and the
 * given fixture files; runs `fn` on its frameworks dir.
 */
function withFiles<T>(real: readonly string[], files: Record<string, string>, fn: (dir: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'vscode-frameworks-'));
  try {
    const dir = join(root, 'frameworks');
    mkdirSync(dir);
    copyFileSync(join(CONTENT_DIR, 'vendors.yaml'), join(root, 'vendors.yaml'));
    for (const name of real) copyFileSync(join(FRAMEWORKS_DIR, name), join(dir, name));
    for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
    return fn(dir);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** The FrameworkError problems of `bundledFrameworks(options)`; fails when it does not throw one. */
function problemsOf(options: BundleOptions): string[] {
  try {
    bundledFrameworks(options);
  } catch (e) {
    expect(e).toBeInstanceOf(FrameworkError);
    return e instanceof FrameworkError ? e.problems : [];
  }
  throw new Error('bundledFrameworks did not throw');
}

describe('bundled framework data', () => {
  it('bundles NIST CSF 2.0 and PCI DSS v4.0.1 from the real files', () => {
    const bundled = withFiles(['nist-csf.yaml', 'pci-dss.yaml'], {}, (dir) => bundledFrameworks({ dir, published: true }));
    expect(bundled.map((f) => f.slug)).toEqual(['nist-csf', 'pci-dss']);
    expect(bundled.map((f) => f.label)).toEqual(['NIST Cybersecurity Framework 2.0', 'PCI DSS v4.0.1']);
    const [nist, pci] = bundled;
    if (nist === undefined || pci === undefined) throw new Error('expected two frameworks');
    expect(nist.pageUrl).toBe('https://www.sentriflow.com.au/frameworks/nist-csf/');
    expect(pci.pageUrl).toBe('https://www.sentriflow.com.au/frameworks/pci-dss/');
    expect(pci.titleNote).toBe(frameworkTitleNote({ slug: 'pci-dss' }) ?? 'missing');
    expect(pci.titleNote).toBe("The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS.");
    expect('titleNote' in nist).toBe(false);
    expect(nist.disclaimer).toBe(frameworkDisclaimer({ slug: 'nist-csf', name: 'NIST Cybersecurity Framework', version: '2.0' }));
    expect(pci.disclaimer).toBe(frameworkDisclaimer({ slug: 'pci-dss', name: 'PCI DSS', version: 'v4.0.1' }));
    for (const fw of bundled) {
      expect(fw.controls.length).toBeGreaterThan(0);
      for (const c of fw.controls) {
        expect(c.id).not.toBe('');
        expect(c.title).not.toBe('');
        expect(c.ruleIds.length).toBeGreaterThan(0);
        for (const id of c.ruleIds) expect(builtInRuleIds.has(id)).toBe(true);
      }
    }
    const json = JSON.stringify(bundled);
    expect(json).not.toContain('"note"');
    expect(json).not.toContain('"checked"');
  });

  it('the default options read the repository files', () => {
    const real = withFiles(['nist-csf.yaml', 'pci-dss.yaml'], {}, (dir) => bundledFrameworks({ dir, published: true }));
    expect(bundledFrameworks({ published: true })).toEqual(real);
    expect(JSON.parse(frameworkDefine({ published: true }).__SENTRIFLOW_FRAMEWORKS__)).toEqual(real);
  });

  it('by default the site flag FRAMEWORKS_PUBLISHED decides, as SITE_FRAMEWORKS_PUBLISHED sets it', () => {
    // The flag is read when flags.mjs loads, so each value needs its own process.
    const define = (flag: '0' | '1'): string => {
      const script = `import { frameworkDefine } from ${JSON.stringify(join(VSCODE_DIR, 'scripts', 'framework-data.ts'))}; process.stdout.write(frameworkDefine().__SENTRIFLOW_FRAMEWORKS__);`;
      const run = Bun.spawnSync([process.execPath, '-e', script], { cwd: VSCODE_DIR, env: { ...process.env, SITE_FRAMEWORKS_PUBLISHED: flag }, stdout: 'pipe', stderr: 'pipe' });
      expect(run.exitCode).toBe(0);
      return run.stdout.toString();
    };
    expect(define('0')).toBe('[]');
    expect(JSON.parse(define('1'))).toEqual(bundledFrameworks({ published: true }));
  }, 60_000);

  it('an unreviewed framework file fails the bundle', () => {
    const cis = withFiles(['nist-csf.yaml'], { 'cis.yaml': VALID_CIS }, (dir) => problemsOf({ dir, published: true, reviewed: ['nist-csf'] }));
    expect(cis).toEqual(['frameworks/cis.yaml: ' + unreviewedMessage('cis')]);
    const pci = withFiles(['pci-dss.yaml'], {}, (dir) => problemsOf({ dir, published: true, reviewed: ['nist-csf'] }));
    expect(pci).toEqual(['frameworks/pci-dss.yaml: ' + unreviewedMessage('pci-dss')]);
  });

  it('validates reviewed CIS without bundling it even when it meets the five-rule threshold', () => {
    const nistAndPci = ['nist-csf.yaml', 'pci-dss.yaml'];
    const expected = withFiles(nistAndPci, {}, (dir) => bundledFrameworks({ dir, published: true }));
    withFiles(nistAndPci, { 'cis.yaml': VALID_CIS }, (dir) => {
      expect(bundledFrameworks({ dir, published: true, reviewed: ['nist-csf', 'pci-dss', 'cis'] })).toEqual(expected);
    });
  });

  it('nothing is bundled when FRAMEWORKS_PUBLISHED is off', () => {
    expect(bundledFrameworks({ published: false })).toEqual([]);
    expect(frameworkDefine({ published: false })).toEqual({ __SENTRIFLOW_FRAMEWORKS__: '[]' });
  });

  it('an unreviewed file still fails the bundle when FRAMEWORKS_PUBLISHED is off', () => {
    const cis = withFiles(['nist-csf.yaml'], { 'cis.yaml': VALID_CIS }, (dir) => problemsOf({ dir, published: false, reviewed: ['nist-csf'] }));
    expect(cis).toEqual(['frameworks/cis.yaml: ' + unreviewedMessage('cis')]);
    const pci = withFiles(['pci-dss.yaml'], {}, (dir) => problemsOf({ dir, published: false, reviewed: ['nist-csf'] }));
    expect(pci).toEqual(['frameworks/pci-dss.yaml: ' + unreviewedMessage('pci-dss')]);
  });

  it('invalid reviewed CIS fails the bundle in either flag state', () => {
    const invalid = VALID_CIS.replace('date: "2026-12-05"', 'date: "invalid"');
    withFiles([], { 'cis.yaml': invalid }, (dir) => {
      for (const published of [true, false]) {
        const problems = problemsOf({ dir, published, reviewed: ['cis'] });
        expect(problems).toHaveLength(1);
        expect(problems[0]).toContain('"checked.date" must be YYYY-MM-DD');
      }
    });
  });

  it('a framework with fewer than five related rules is not bundled', () => {
    expect(withFiles([], { 'nist-csf.yaml': nistWith(FOUR_RULES) }, (dir) => bundledFrameworks({ dir, published: true }))).toEqual([]);
    // A rule under two controls counts once.
    const twice = `${NIST_HEAD}controls:\n${control('PR.AA-03', 'Users, services, and hardware are authenticated', FOUR_RULES.map((id) => rule(id, NIST_URL)).join(''))}${control('PR.AA-05', 'Access permissions are managed', rule('ARU-HARD-002', NIST_URL))}`;
    expect(withFiles([], { 'nist-csf.yaml': twice }, (dir) => bundledFrameworks({ dir, published: true }))).toEqual([]);
    // Five distinct rules are enough.
    const five = withFiles([], { 'nist-csf.yaml': nistWith([...FOUR_RULES, 'EXOS-BGP-001']) }, (dir) => bundledFrameworks({ dir, published: true }));
    expect(five.map((f) => f.slug)).toEqual(['nist-csf']);
    expect(five[0]?.controls).toEqual([{ id: 'PR.AA-03', title: 'Users, services, and hardware are authenticated', ruleIds: [...FOUR_RULES, 'EXOS-BGP-001'] }]);
  });

  it('the built bundle carries exactly the bundled frameworks', () => {
    const build = Bun.spawnSync([process.execPath, 'build.mjs', '--dev'], { cwd: VSCODE_DIR, stdout: 'pipe', stderr: 'pipe' });
    expect(build.exitCode).toBe(0);
    const bundle = readFileSync(join(VSCODE_DIR, 'dist', 'extension.js'), 'utf8');
    const bundled: BundledFramework[] = bundledFrameworks();
    // Booleans, so a failure does not print the whole bundle.
    for (const fw of bundled) expect({ url: fw.pageUrl, inBundle: bundle.includes(fw.pageUrl) }).toEqual({ url: fw.pageUrl, inBundle: true });
    expect(bundle.includes('/frameworks/cis/')).toBe(false);
    const slugs = new Set([...bundle.matchAll(/\/frameworks\/([a-z0-9-]+)\//g)].map((m) => m[1]));
    expect([...slugs].sort()).toEqual(bundled.map((f) => f.slug).sort());
  }, 60_000);

  it('build.mjs takes its framework data from frameworkDefine', () => {
    expect(readFileSync(join(VSCODE_DIR, 'build.mjs'), 'utf8')).toContain('frameworkDefine(');
  });

  it('the generator is not shipped in the .vsix', () => {
    // vsce matches .vscodeignore's `*.ts` against root files only, so scripts/** is listed on its own.
    const vsce = join(VSCODE_DIR, 'node_modules', '.bin', 'vsce');
    const ls = Bun.spawnSync([process.execPath, vsce, 'ls', '--no-dependencies'], { cwd: VSCODE_DIR, stdout: 'pipe', stderr: 'pipe' });
    expect(ls.exitCode).toBe(0);
    const files = ls.stdout.toString().split('\n').map((l) => l.trim()).filter((l) => l !== '');
    expect(files).toContain('package.json');
    expect(files.filter((f) => f.startsWith('scripts/') || (f.endsWith('.ts') && !f.endsWith('.d.ts')))).toEqual([]);
  }, 60_000);
});
