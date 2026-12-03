/**
 * The playground runs the engine in the browser: the bundle must build for
 * browsers, stay small, run with no Node globals and match the CLI.
 */
import { beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { buildBrowserBundle } from '../scripts/browser-bundle';

const root = join(import.meta.dir, '..');
const samplesDir = join(root, 'tests/fixtures/site');
const samples = (Bun.YAML.parse(readFileSync(join(samplesDir, 'samples.yaml'), 'utf-8')) as { name: string; file: string }[]).map(
  (s) => ({ name: s.name, path: join(samplesDir, s.file) })
);
const GZIP_BUDGET = 200_000;

type Finding = { ruleId: string; level: string; docsUrl?: string; loc?: { startLine: number } };
type Scan = (content: string) => { findings: Finding[] };

const outfile = join(mkdtempSync(join(tmpdir(), 'browser-bundle-')), 'bundle.mjs');

describe('browser bundle', () => {
  let size: { bytes: number; gzipBytes: number };

  beforeAll(async () => {
    size = await buildBrowserBundle(outfile);
  }, 60_000);

  test('builds for browsers within the size budget', () => {
    const { bytes, gzipBytes } = size;
    console.log(`browser bundle: ${bytes} bytes raw, ${gzipBytes} bytes gzip`);
    expect(gzipBytes).toBeLessThan(GZIP_BUDGET);
    const code = readFileSync(outfile, 'utf-8');
    expect(code).not.toMatch(/require\(["'](?:node:)?(?:fs|path|os|vm|crypto)["']\)/);
    expect(code).not.toMatch(/from\s*["']node:/);
    // CSP: script-src 'self', connect-src 'none' (the expression interpreter's eval(t){...} method definition and this.eval( calls are allowed).
    expect(code).not.toMatch(
      /\bnew Function\b|(?<![.\w])eval\s*\((?![\w,\s]*\)\s*\{)|\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|importScripts/
    );
    // No Node globals (match code identifiers, not message text such as "OSPF process.").
    expect(code).not.toMatch(/\bprocess\.(env|argv|cwd|platform|exit)\b|\bBuffer\.|(?<![.\w])require\s*\(/);
  });

  describe('runs with no Node globals and matches the CLI', () => {
    for (const { name, path } of samples) {
      test(name, () => {
        const code = readFileSync(outfile, 'utf-8').replace(/export\s*\{([^}]*)\};?\s*$/, (_m, names: string) => {
          const pairs = names.split(',').map((s) => s.trim().split(/\s+as\s+/));
          return `globalThis.__bundle={${pairs.map(([a, b]) => `${b ?? a}:${a}`).join(',')}};`;
        });
        const context = vm.createContext({});
        vm.runInContext(code, context);
        const bundle = (context as { __bundle: { scanConfig: Scan } }).__bundle;
        const content = readFileSync(path, 'utf-8');
        const findings = bundle.scanConfig(content).findings;
        const browser = findings.map((f) => `${f.ruleId}|${f.level}|${f.loc?.startLine}`).sort();
        // Every finding of the fixture comes from a built-in rule, so each carries its address.
        for (const f of findings) expect(f.docsUrl).toBe(`https://www.sentriflow.com.au/rules/${f.ruleId}/`);

        const proc = Bun.spawnSync(['bun', join(root, 'packages/cli/index.ts'), '-f', 'json', '-q', '--no-config', path], {
          cwd: root,
          stderr: 'pipe',
        });
        let json: { results: { ruleId: string; level: string; passed: boolean; loc?: { startLine: number } }[] };
        try {
          json = JSON.parse(proc.stdout.toString());
        } catch (e) {
          throw new Error(`CLI JSON did not parse (${String(e)}); stderr: ${proc.stderr.toString()}`);
        }
        const flat = json.results;
        const cli = flat.filter((r) => !r.passed).map((r) => `${r.ruleId}|${r.level}|${r.loc?.startLine}`).sort();

        expect(cli.length).toBeGreaterThan(0);
        expect(browser).toEqual(cli);
      }, 60_000);
    }
  });
});
