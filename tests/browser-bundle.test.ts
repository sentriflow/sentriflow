/**
 * The playground runs the engine in the browser: the bundle must build for
 * browsers, stay small, run with no Node globals and match the CLI.
 */
import { describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { buildBrowserBundle } from '../scripts/browser-bundle';

const root = join(import.meta.dir, '..');
const fixture = join(root, 'tests/fixtures/site/edge-rtr-01.cfg');
const GZIP_BUDGET = 260_000;

type Finding = { ruleId: string; level: string; loc?: { startLine: number } };
type Scan = (content: string) => { findings: Finding[] };

const outfile = join(mkdtempSync(join(tmpdir(), 'browser-bundle-')), 'bundle.mjs');

describe('browser bundle', () => {
  test('builds for browsers within the size budget', async () => {
    const { bytes, gzipBytes } = await buildBrowserBundle(outfile);
    console.log(`browser bundle: ${bytes} bytes raw, ${gzipBytes} bytes gzip`);
    expect(gzipBytes).toBeLessThan(GZIP_BUDGET);
    const code = readFileSync(outfile, 'utf-8');
    expect(code).not.toMatch(/require\(["'](?:node:)?(?:fs|path|os|vm|crypto)["']\)/);
    expect(code).not.toMatch(/from\s*["']node:/);
  }, 60_000);

  test('runs with no Node globals and matches the CLI', async () => {
    await buildBrowserBundle(outfile);
    const code = readFileSync(outfile, 'utf-8').replace(/export\s*\{([^}]*)\};?\s*$/, (_m, names: string) => {
      const pairs = names.split(',').map((s) => s.trim().split(/\s+as\s+/));
      return `globalThis.__bundle={${pairs.map(([a, b]) => `${b ?? a}:${a}`).join(',')}};`;
    });
    const context = vm.createContext({});
    vm.runInContext(code, context);
    const bundle = (context as { __bundle: { scanConfig: Scan } }).__bundle;
    const content = readFileSync(fixture, 'utf-8');
    const browser = bundle.scanConfig(content).findings.map((f) => `${f.ruleId}|${f.level}|${f.loc?.startLine}`).sort();

    const proc = Bun.spawnSync(['bun', join(root, 'packages/cli/index.ts'), '-f', 'json', '-q', fixture], {
      cwd: root,
      stderr: 'pipe',
    });
    const json = JSON.parse(proc.stdout.toString()) as {
      results: { ruleId: string; level: string; passed: boolean; loc: { startLine: number } }[];
    };
    const flat = json.results;
    const cli = flat.filter((r) => !r.passed).map((r) => `${r.ruleId}|${r.level}|${r.loc?.startLine}`).sort();

    expect(cli.length).toBe(19);
    expect(browser).toEqual(cli);
  }, 60_000);
});
