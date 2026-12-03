/**
 * The playground runs the engine in the browser: the bundle must build for
 * browsers, stay small, run with no Node globals and match the CLI. The
 * playground loads it as a module Web Worker (packages/site/src/play/worker.ts),
 * so the worker build gets the same checks.
 */
import { beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { buildBrowserBundle } from '../scripts/browser-bundle';
import { scanConfig } from '../scripts/browser-entry';

const root = join(import.meta.dir, '..');
const samplesDir = join(root, 'tests/fixtures/site');
const samples = (Bun.YAML.parse(readFileSync(join(samplesDir, 'samples.yaml'), 'utf-8')) as { name: string; file: string }[]).map(
  (s) => ({ name: s.name, path: join(samplesDir, s.file) })
);
const GZIP_BUDGET = 200_000;

type Finding = { ruleId: string; level: string; docsUrl?: string; loc?: { startLine: number } };
type Scan = (content: string) => { findings: Finding[] };

const outDir = mkdtempSync(join(tmpdir(), 'browser-bundle-'));
const outfile = join(outDir, 'bundle.mjs');
const workerOutfile = join(outDir, 'worker.mjs');
const WORKER_ENTRY = join(root, 'packages/site/src/play/worker.ts');
const ENGINE_ALIAS = { '@engine/browser-entry': join(root, 'scripts/browser-entry.ts') };
const FIXTURE = join(samplesDir, 'edge-rtr-01.cfg');

/** The bundle builds for browsers and runs under the site CSP with no Node globals. */
function expectBrowserSafe(code: string): void {
  expect(code).not.toMatch(/require\(["'](?:node:)?(?:fs|path|os|vm|crypto)["']\)/);
  expect(code).not.toMatch(/from\s*["']node:/);
  // CSP: script-src 'self', connect-src 'none' (the expression interpreter's eval(t){...} method definition and this.eval( calls are allowed).
  expect(code).not.toMatch(
    /\bnew Function\b|(?<![.\w])eval\s*\((?![\w,\s]*\)\s*\{)|\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|importScripts/
  );
  // No Node globals (match code identifiers, not message text such as "OSPF process.").
  expect(code).not.toMatch(/\bprocess\.(env|argv|cwd|platform|exit)\b|\bBuffer\.|(?<![.\w])require\s*\(/);
}

describe('browser bundle', () => {
  let size: { bytes: number; gzipBytes: number };

  beforeAll(async () => {
    size = await buildBrowserBundle(outfile);
  }, 60_000);

  test('builds for browsers within the size budget', () => {
    const { bytes, gzipBytes } = size;
    console.log(`browser bundle: ${bytes} bytes raw, ${gzipBytes} bytes gzip`);
    expect(gzipBytes).toBeLessThan(GZIP_BUDGET);
    expectBrowserSafe(readFileSync(outfile, 'utf-8'));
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

describe('scanConfig outcome: detection confidence and parser warnings', () => {
  test('the home fixture is detected with high confidence and parses cleanly', () => {
    const outcome = scanConfig(readFileSync(FIXTURE, 'utf-8'));
    expect(outcome.vendor?.id).toBe('cisco-ios');
    expect(outcome.confidence).toBe('high');
    expect(outcome.parserWarnings).toEqual([]);
  });

  test('generic IOS-like commands only: low confidence', () => {
    const outcome = scanConfig('hostname r1\ninterface foo\n');
    expect(outcome.vendor?.id).toBe('cisco-ios');
    expect(outcome.confidence).toBe('low');
  });

  test('a platform chosen by hand is not a guess: high confidence (preflight M14)', () => {
    expect(scanConfig('hostname r1\ninterface foo\n', 'cisco-ios').confidence).toBe('high');
  });

  test('no vendor detected: confidence none, no warnings', () => {
    const outcome = scanConfig('ASA Version 9.16\n');
    expect(outcome.vendor).toBeNull();
    expect(outcome.confidence).toBe('none');
    expect(outcome.parserWarnings).toEqual([]);
  });

  test('parser warning lines are 1-based (getWarnings() is 0-based, preflight M13)', () => {
    // Lines 1 and 3 open blocks that are never closed.
    const outcome = scanConfig('system {\n    host-name r1;\n    services {\n        ssh;\n', 'juniper-junos');
    expect(outcome.parserWarnings).toEqual([{ code: 'UNBALANCED_BRACES', lines: [1, 3] }]);
  });
});

describe('scanConfig outcome: inline directive warnings', () => {
  // The same cases as packages/core/test/suppressions.test.ts, which the CLI prints.
  test('an unknown directive keyword gives one warning on its 1-based line', () => {
    const outcome = scanConfig('hostname r1\n! sentriflow-disable-nextline NET-1\n', 'cisco-ios');
    expect(outcome.directiveWarnings).toHaveLength(1);
    expect(outcome.directiveWarnings?.[0]?.lines).toEqual([2]);
    expect(outcome.directiveWarnings?.[0]?.message).toContain('unknown directive "sentriflow-disable-nextline"');
  });

  test('a directive without rule ids gives one warning', () => {
    const outcome = scanConfig('! sentriflow-disable-next-line\nhostname r1', 'cisco-ios');
    expect(outcome.directiveWarnings).toHaveLength(1);
    expect(outcome.directiveWarnings?.[0]?.lines).toEqual([1]);
  });

  test('a valid directive gives no warning', () => {
    const outcome = scanConfig('! sentriflow-disable-next-line NET-1 -- reason\nhostname r1', 'cisco-ios');
    expect(outcome.directiveWarnings).toEqual([]);
  });

  test('no vendor detected: no directive warnings', () => {
    expect(scanConfig('ASA Version 9.16\n').directiveWarnings).toEqual([]);
  });
});

describe('playground engine worker', () => {
  let size: { bytes: number; gzipBytes: number };

  beforeAll(async () => {
    size = await buildBrowserBundle(workerOutfile, { entry: WORKER_ENTRY, alias: ENGINE_ALIAS });
  }, 60_000);

  test('builds for browsers within the size budget', () => {
    const { bytes, gzipBytes } = size;
    console.log(`engine worker: ${bytes} bytes raw, ${gzipBytes} bytes gzip`);
    expect(gzipBytes).toBeLessThan(GZIP_BUDGET);
    expectBrowserSafe(readFileSync(workerOutfile, 'utf-8'));
  });

  /** Runs the worker file in an empty context with a fake worker scope; replies are cloned as postMessage would. */
  function startWorker(): { posted: unknown[]; send: (data: unknown) => void } {
    const posted: unknown[] = [];
    let onMessage: ((e: { data: unknown }) => void) | undefined;
    const self = {
      postMessage: (m: unknown) => posted.push(JSON.parse(JSON.stringify(m))),
      addEventListener: (type: string, listener: (e: { data: unknown }) => void) => {
        if (type === 'message') onMessage = listener;
      },
    };
    vm.runInContext(readFileSync(workerOutfile, 'utf-8'), vm.createContext({ self }));
    return {
      posted,
      send: (data) => {
        if (!onMessage) throw new Error('the worker registered no message listener');
        onMessage({ data });
      },
    };
  }

  test('posts { ready: true } once loaded', () => {
    expect(startWorker().posted).toEqual([{ ready: true }]);
  });

  test('replies with the scan outcome for the request id', () => {
    const worker = startWorker();
    const content = readFileSync(FIXTURE, 'utf-8');
    worker.send({ id: 7, content });
    expect(worker.posted.slice(1)).toEqual([{ id: 7, outcome: JSON.parse(JSON.stringify(scanConfig(content))) }]);
    const reply = worker.posted[1] as { outcome: { confidence: string; parserWarnings: unknown[]; findings: unknown[] } };
    expect(reply.outcome.confidence).toBe('high');
    expect(reply.outcome.parserWarnings).toEqual([]);
    expect(reply.outcome.findings.length).toBeGreaterThan(0);
  });

  test('passes the chosen platform through', () => {
    const worker = startWorker();
    worker.send({ id: 1, content: 'hostname r1\ninterface foo\n', vendorId: 'cisco-ios' });
    expect(worker.posted[1]).toMatchObject({ id: 1, outcome: { vendor: { id: 'cisco-ios' }, confidence: 'high' } });
  });

  test('replies with an error, not a crash, when the scan throws', () => {
    const worker = startWorker();
    worker.send({ id: 2, content: 'hostname r1\n', vendorId: 'no-such-vendor' });
    expect(worker.posted[1]).toMatchObject({ id: 2, error: expect.stringContaining('Unknown vendor: no-such-vendor') });
  });

  test('replies with an error to a malformed request', () => {
    const worker = startWorker();
    worker.send({ id: 3, content: 42 });
    expect(worker.posted[1]).toMatchObject({ id: 3, error: expect.any(String) });
  });
});

describe('scanConfig applies inline suppressions as the CLI does', () => {
  const NAT = ["set nat source rule 100 outbound-interface name 'eth0'", "set nat source rule 100 source address '10.40.0.0/24'"];
  const ids = (text: string) => scanConfig(text, 'vyos').findings.map((f) => f.ruleId);

  test('disable-next-line hides the finding and counts it', () => {
    expect(ids(NAT.join('\n'))).toContain('VYOS-NAT-002');
    const outcome = scanConfig(['# sentriflow-disable-next-line VYOS-NAT-002 -- reason', ...NAT].join('\n'), 'vyos');
    expect(outcome.findings.map((f) => f.ruleId)).not.toContain('VYOS-NAT-002');
    expect(outcome.suppressed).toBe(1);
  });

  test('auto-detected vendor too', () => {
    const outcome = scanConfig(['# sentriflow-disable-next-line VYOS-NAT-002 -- reason', ...NAT].join('\n'));
    expect(outcome.findings.map((f) => f.ruleId)).not.toContain('VYOS-NAT-002');
    expect(outcome.suppressed).toBe(1);
  });

  test('disable / enable block', () => {
    const text = ['# sentriflow-disable VYOS-NAT-002', ...NAT, '# sentriflow-enable VYOS-NAT-002'].join('\n');
    const outcome = scanConfig(text, 'vyos');
    expect(outcome.findings.map((f) => f.ruleId)).not.toContain('VYOS-NAT-002');
    expect(outcome.suppressed).toBe(1);
  });

  test('several ids on one directive', () => {
    const outcome = scanConfig(['# sentriflow-disable-next-line VYOS-NAT-999 VYOS-NAT-002', ...NAT].join('\n'), 'vyos');
    expect(outcome.findings.map((f) => f.ruleId)).not.toContain('VYOS-NAT-002');
    expect(outcome.suppressed).toBe(1);
  });

  test('a wrong rule id suppresses nothing', () => {
    const outcome = scanConfig(['# sentriflow-disable-next-line VYOS-NAT-999', ...NAT].join('\n'), 'vyos');
    expect(outcome.findings.map((f) => f.ruleId)).toContain('VYOS-NAT-002');
    expect(outcome.suppressed).toBe(0);
  });
});
