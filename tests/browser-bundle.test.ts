/**
 * The playground runs the engine in the browser: the bundle must build for
 * browsers, stay small, run with no Node globals and match the CLI. The
 * playground loads it as a module Web Worker (packages/site/src/play/worker.ts),
 * so the worker build gets the same checks.
 *
 * The sanitiser is its own module (scripts/browser-sanitize-entry.ts, ruling
 * A14): the worker loads it with import() on the first sanitise request, so
 * the engine bundles stay under GZIP_BUDGET without it.
 */
import { beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { buildBrowserBundle } from '../scripts/browser-bundle';
import { scanConfig } from '../scripts/browser-entry';
import { sanitizeConfig } from '../packages/core/src/index';
import type { SanitizeOutcome as SiteSanitizeOutcome } from '../packages/site/src/lib/types';

const root = join(import.meta.dir, '..');
const samplesDir = join(root, 'tests/fixtures/site');
const samples = (Bun.YAML.parse(readFileSync(join(samplesDir, 'samples.yaml'), 'utf-8')) as { name: string; file: string }[]).map(
  (s) => ({ name: s.name, path: join(samplesDir, s.file) })
);
// Each scan bundle includes every vendor so scans can run offline after the worker is ready.
// Use one regression ceiling with room for normal rule growth. The scan
// and worker tests report actual sizes so changes remain visible in CI.
const GZIP_BUDGET = 300_000;

const JUNOS_GROUP_INPUT = [
  'set groups PRESENT system radius-server 192.0.2.1 secret synthetic-radius-marker',
  'set apply-groups PRESENT',
  'set apply-groups MISSING_ONE',
  'set apply-groups MISSING_TWO',
  'delete apply-groups MISSING_ONE',
].join('\n');

/** The sanitiser module the worker imports on the first sanitise request (ruling A14; 52,053 B gzip at gzipSync default level when set). */
// Raised from 56,000: the 0.16 masking and parsing fixes add about 2.3 KB gzip to the sanitiser path.
// Raised from 58,000 to 60,000 for 0.17 (about 59,667 B measured): block-starter dispatch, the line decisions
// shared with the incremental parser, the in-word quote masking and the words each statement keeps add about
// 2.6 KB gzip to the sanitiser path.
// Raised from 60,000 to 62,500 for 0.19: the sanitiser chunk holds the parser and the secret masker, which
// grow by design as free text and layout become records the parser keeps and secrets are found once per
// document; moving the sanitiser's own copies of that reading onto the parser's records gives part back.
// Raised from 62,500 to 64,500 for 0.19: one secret-span finder and the document's free-text and line records
// both join the sanitiser chunk (about 64,494 B measured once merged); moving the sanitiser onto the
// document's secret index is meant to give part of this back.
// Raised from 64,500 to 65,400 for 0.19 (about 65,396 B measured): the sanitiser now reads the shared secret
// index's walk and line spans (the light part of the index; its result masking stays out of this chunk).
// Raised from 65,400 to 65,600 for 0.19 (about 65,577 B measured): a line holding the end of a secret value
// that opened on a line above is read whole, and the finder reads more values (an SNMPv3 privacy key with no
// algorithm, or after its algorithm and key size; a key after a `hex` or `clear` marker), so a line masks
// what each statement on it masks; the walk and the finder that do it are in this chunk.
// Raised from 65,600 to 65,800 for 0.19 (about 65,787 B measured): banner text quoted over lines is read with
// the statement it takes up, a Junos secret marker is read past the value a line above opened or continued,
// and the finder reads a keyword after a privacy word with no algorithm as its own and an EXOS community after
// its access word; the readers that do it are in this chunk.
// Raised from 65,800 to 65,900 for 0.19 (about 65,854 B measured): a default community name after the EXOS
// access word is shown only where it was before, as an option word and not after `encrypted`.
// Raised from 65,900 to 66,000 for 0.19 (about 65,901 B measured): on a line that starts with markup, a value
// runs over the elements after it, and a value a quote runs on to a trailing `\` is carried to the next line.
// Raised from 66,000 to 66,200 for 0.19.1 (about 66,058 B measured): a value spelled like a keyword is the value
// where a value starts, and the finder reads a key after an algorithm the lists do not name, after a key number
// and on a Net-SNMP `createUser` line.
// Raised from 66,200 to 67,900 (66,058 B measured at 0.19.1).
// Raised from 67,900 to 68,700 for the 0.20 masking fixes (68,613 B measured once merged): the finder and the walk
// above, and the sanitiser reads secrets inside kept free text and takes every index span on markup and policy lines.
// Raised from 68,700 to 68,900 (68,883 B measured): the sanitiser reads a line with a quote inside a word a
// second way only where the reading can differ, which takes two readers kept in step.
// Raised from 68,900 to 69,100 (69,000 B measured): the secret walk's speed work above is in this chunk too.
// Raised from 69,100 to 69,200 (69,115 B measured) to collect credentials on wrapped RouterOS statements.
// Raised to 69,400 (69,351 B measured) for the line context and equivalent quote-reader optimisations.
// The supported text and continuation readers measured 79,304 B gzip.
// The combined build measured 79,497 B gzip.
// Flat EOS hostname and VRP sysname handling brought the all-vendor sanitiser to 79,606 gzip bytes.
// Allow the IOS SNMP view and IPv4 prefix-list checks in the all-vendor parser.
// FortiOS terminator checks and the EOS and WLC block definitions share this parser.
// The all-vendor EOS, IOS and WLC boundary checks share the document module.
// Include clipped-copy masking and WLC, VRP and NX-OS scope checks.
const SANITIZE_GZIP_BUDGET = 82_200;

type Finding = { ruleId: string; level: string; docsUrl?: string; loc?: { startLine: number } };
type Scan = (content: string) => { findings: Finding[] };

const outDir = mkdtempSync(join(tmpdir(), 'browser-bundle-'));
const outfile = join(outDir, 'bundle.mjs');
const workerOutfile = join(outDir, 'worker.mjs');
const sanitizeOutfile = join(outDir, 'sanitize.mjs');
const SANITIZE_ENTRY = join(root, 'scripts/browser-sanitize-entry.ts');
const WORKER_ENTRY = join(root, 'packages/site/src/play/worker.ts');
const ENGINE_ALIAS = {
  '@engine/browser-entry': join(root, 'scripts/browser-entry.ts'),
  '@engine/parser': join(root, 'packages/core/src/index.ts'),
};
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

/** Runs an ESM bundle in a worker-like context with URL and text codecs but no Node or DOM globals and returns its exports. */
function loadBundle<T>(file: string): T {
  const code = readFileSync(file, 'utf-8').replace(/export\s*\{([^}]*)\};?\s*$/, (_m, names: string) => {
    const pairs = names.split(',').map((s) => s.trim().split(/\s+as\s+/));
    return `globalThis.__bundle={${pairs.map(([a, b]) => `${b ?? a}:${a}`).join(',')}};`;
  });
  const context = vm.createContext({ URL, TextEncoder, TextDecoder });
  vm.runInContext(code, context);
  return (context as { __bundle: T }).__bundle;
}

/** The names an ESM bundle exports. */
const exportedNames = (file: string): string[] =>
  (readFileSync(file, 'utf-8').match(/export\s*\{([^}]*)\};?\s*$/)?.[1] ?? '')
    .split(',')
    .map((s) => (s.trim().split(/\s+as\s+/).pop() ?? '').trim())
    .filter((s) => s !== '')
    .sort();

type SanitizeForShare = (content: string, vendorId?: string, keepText?: boolean) => unknown;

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
    expect(readFileSync(outfile, 'utf-8')).toContain('document/confirmed-globals');
  });

  test('omits static remediation text while retaining the finding and its rule page', () => {
    const config = 'create vlan "test-lab" tag 20\n';
    const vendor = 'extreme-exos';
    const bundled = loadBundle<{ scanConfig: typeof scanConfig }>(outfile);
    const outcome = structuredClone(bundled.scanConfig(config, vendor));
    expect(outcome).toEqual(scanConfig(config, vendor));
    expect(outcome.findings.find((finding) => finding.ruleId === 'EXOS-SYS-001')?.docsUrl)
      .toBe('https://www.sentriflow.com.au/rules/EXOS-SYS-001/');
    expect(readFileSync(outfile, 'utf-8').includes('Configure sysname using: configure snmp sysname')).toBe(false);
  });

  test('the browser scanner recognises a RouterOS DNS-over-HTTPS endpoint', () => {
    const config = '/ip dns\nset use-doh-server=https://resolver.example.test/dns-query verify-doh-cert=yes\n';
    const vendor = 'mikrotik-routeros';
    const bundled = loadBundle<{ scanConfig: typeof scanConfig }>(outfile);
    const outcome = structuredClone(bundled.scanConfig(config, vendor));
    expect(outcome).toEqual(scanConfig(config, vendor));
    expect(outcome.findings.some((finding) => finding.ruleId === 'MIK-SYS-003')).toBe(false);
  });

  test('the browser scanner keeps the surviving Junos group member on its physical line', () => {
    const { scanConfig: scan } = loadBundle<{ scanConfig: typeof scanConfig }>(outfile);
    const { parserWarnings } = scan(JUNOS_GROUP_INPUT, 'juniper-junos');
    expect(structuredClone(parserWarnings)).toEqual([{
      code: 'JUNOS_INHERITANCE_UNRESOLVED',
      lines: [4],
      message: expect.stringContaining('display inheritance'),
    }]);
  });

  test('exports scanConfig only: the sanitiser is its own module (ruling A14)', () => {
    expect(exportedNames(outfile)).toEqual(['scanConfig']);
    // The placeholders are only in the sanitiser: none of its code is in the engine bundle.
    expect(readFileSync(outfile, 'utf-8')).not.toContain('sfcommunity');
  });

  describe('runs with no Node globals and matches the CLI', () => {
    for (const { name, path } of samples) {
      test(name, () => {
        const bundle = loadBundle<{ scanConfig: Scan }>(outfile);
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

  test('Junos inheritance warnings survive empty results and clear on the next scan', () => {
    const partial = scanConfig('set apply-groups missing', 'juniper-junos');
    expect(partial.findings).toEqual([]);
    expect(partial.parserWarnings).toEqual([{
      code: 'JUNOS_INHERITANCE_UNRESOLVED',
      lines: [1],
      message: expect.stringContaining('display inheritance'),
    }]);

    const marker = 'synthetic-radius-marker';
    const resolved = scanConfig([
      'set groups G system radius-server 192.0.2.1 secret ' + marker,
      'set apply-groups G',
    ].join('\n'), 'juniper-junos');
    expect(resolved.parserWarnings).toEqual([]);
    expect(resolved.findings.filter((f) => f.ruleId === 'JUN-SEC-002').map((f) => f.loc?.startLine)).toEqual([0]);
    expect(JSON.stringify(resolved)).not.toContain(marker);
  });

  test('parser warning lines are 1-based (getWarnings() is 0-based, preflight M13)', () => {
    // Lines 1 and 3 open blocks that are never closed.
    const outcome = scanConfig('system {\n    host-name r1;\n    services {\n        ssh;\n', 'juniper-junos');
    expect(outcome.parserWarnings).toEqual([
      { code: 'UNBALANCED_BRACES', message: expect.stringContaining('(lines 1, 3)'), lines: [1, 3] },
    ]);
  });

  test('an unterminated banner warning carries core\'s message, which tells a guessed banner apart', () => {
    // The delimiter alone on the first line: the text after it is guessed.
    const guessed = scanConfig('hostname r1\nbanner login ^C\nAuthorized access only\n', 'cisco-ios');
    expect(guessed.parserWarnings).toEqual([
      {
        code: 'UNTERMINATED_BLOCK',
        message: expect.stringContaining('text was guessed'),
        lines: [2],
      },
    ]);
    expect(guessed.parserWarnings[0]?.message).toContain('(line 2, text line 3)');
    // Text after the delimiter: not guessed, the lines after it are configuration.
    const other = scanConfig('hostname r1\nbanner motd ^C Welcome\nhostname r2\n', 'cisco-ios');
    expect(other.parserWarnings).toEqual([
      {
        code: 'UNTERMINATED_BLOCK',
        message: expect.stringContaining('the lines after them were parsed as configuration (line 2)'),
        lines: [2],
      },
    ]);
    expect(other.parserWarnings[0]?.message).not.toContain('guessed');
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
    const outcome = scanConfig('! sentriflow-disable-next-line NET-AAA-003 -- reason\nhostname r1', 'cisco-ios');
    expect(outcome.directiveWarnings).toEqual([]);
  });

  test('an unknown rule id gives one warning on its 1-based line; a rule of another vendor is known', () => {
    const outcome = scanConfig('! sentriflow-disable NOPE-001\nhostname r1\n', 'cisco-ios');
    expect(outcome.directiveWarnings).toEqual([{ message: 'unknown rule ID "NOPE-001" in sentriflow-disable', lines: [1] }]);
    const other = scanConfig('! sentriflow-disable-next-line JUN-SNMP-001 net-aaa-003:enable\nhostname r1\n', 'cisco-ios');
    expect(other.directiveWarnings).toEqual([]);
  });

  test('no vendor detected: no directive warnings', () => {
    expect(scanConfig('ASA Version 9.16\n').directiveWarnings).toEqual([]);
  });
});

describe('sanitiser module (scripts/browser-sanitize-entry.ts)', () => {
  let size: { bytes: number; gzipBytes: number };
  const fixture = readFileSync(FIXTURE, 'utf-8');

  beforeAll(async () => {
    size = await buildBrowserBundle(sanitizeOutfile, { entry: SANITIZE_ENTRY });
  }, 60_000);

  test('builds for browsers within its own size budget', () => {
    const { bytes, gzipBytes } = size;
    console.log(`sanitiser module: ${bytes} bytes raw, ${gzipBytes} bytes gzip`);
    expect(gzipBytes).toBeLessThan(SANITIZE_GZIP_BUDGET);
    expectBrowserSafe(readFileSync(sanitizeOutfile, 'utf-8'));
    expect(readFileSync(sanitizeOutfile, 'utf-8').includes('document/confirmed-globals')).toBe(false);
  });

  test('the site can build a sanitiser from another engine checkout', async () => {
    const engineRoot = join(outDir, 'release');
    symlinkSync(root, engineRoot, 'junction');
    const other = join(outDir, 'release-sanitize.mjs');
    const entry = join(engineRoot, 'scripts/browser-sanitize-entry.ts');
    const built = await buildBrowserBundle(other, { entry, engineRoot });
    expect(built.gzipBytes).toBeLessThan(SANITIZE_GZIP_BUDGET);
    expect(readFileSync(other, 'utf-8')).toBe(readFileSync(sanitizeOutfile, 'utf-8'));
  }, 60_000);

  test('exports sanitizeForShare only', () => {
    expect(exportedNames(sanitizeOutfile)).toEqual(['sanitizeForShare']);
  });

  test('under vm with no Node globals, sanitizeForShare equals sanitizeConfig from source', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    const plain = (v: unknown): unknown => JSON.parse(JSON.stringify(v));
    const outcome = sanitizeForShare(fixture);
    expect(plain(outcome)).toEqual(plain(sanitizeConfig(fixture)));
    // The fixture has secrets and names to replace, so the comparison is not vacuous.
    expect((outcome as { spans: unknown[] }).spans.length).toBeGreaterThan(0);
    expect(plain(sanitizeForShare(fixture, 'cisco-ios', true))).toEqual(plain(sanitizeConfig(fixture, { vendorId: 'cisco-ios', keepText: true })));
    expect(plain(sanitizeForShare(fixture, 'auto', false))).toEqual(plain(sanitizeConfig(fixture, { vendorId: 'auto' })));
  });

  test('the standalone sanitiser masks physical Junos group statements like the CLI', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    for (const keepText of [false, true]) {
      const output = structuredClone(sanitizeForShare(JUNOS_GROUP_INPUT, 'juniper-junos', keepText)) as SiteSanitizeOutcome;
      expect(output).toEqual(sanitizeConfig(JUNOS_GROUP_INPUT, { vendorId: 'juniper-junos', keepText }));
      expect(output.text).not.toContain('synthetic-radius-marker');
    }
  });

  test('PAN-OS leading markup keeps the selected vendor and masks the trailing command credential', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    const input = '<!-- note --> set mgt-config users admin password example-q7v2m9x\nset deviceconfig system hostname sample\n';
    const expected = '<!-- note --> set mgt-config users admin password sfsecret-1\nset deviceconfig system hostname sfhost-1\n';
    for (const vendorId of ['auto', 'paloalto-panos']) {
      for (const keepText of [false, true]) {
        const out = structuredClone(sanitizeForShare(input, vendorId, keepText)) as SiteSanitizeOutcome;
        expect(out.report.vendor?.id ?? null).toBe(vendorId === 'auto' ? null : vendorId);
        expect(out.report.notices).toEqual(vendorId === 'auto' ? ['vendor-unknown'] : []);
        expect(out.text).toBe(expected);
        expect(out.spans[0]).toEqual({ line: 0, start: 50, end: 60, category: 'secret' });
        expect(structuredClone(sanitizeForShare(out.text, vendorId, keepText))).toMatchObject({ text: out.text, spans: [] });
      }
    }
  });

  test('PAN-OS CDATA passwords keep real XML and replay without replacements', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    const input = '<config>\n<deviceconfig/>\n<password><![CDATA[example-q7v2m9x\nexample-z8w5r4k]]></password>\n</config>\n';
    const expected = '<config>\n<deviceconfig/>\n<password><![CDATA[sfsecret-1\nsfsecret-2]]></password>\n</config>\n';
    for (const vendorId of ['paloalto-panos', 'auto']) {
      for (const keepText of [false, true]) {
        const outcome = structuredClone(sanitizeForShare(input, vendorId, keepText)) as SiteSanitizeOutcome;
        expect(outcome.report.vendor?.id).toBe('paloalto-panos');
        expect(outcome.text).toBe(expected);
        expect(outcome.spans).toEqual([
          { line: 2, start: 19, end: 29, category: 'secret' },
          { line: 3, start: 0, end: 10, category: 'secret' },
        ]);
        expect(structuredClone(sanitizeForShare(outcome.text, vendorId, keepText))).toMatchObject({ text: expected, spans: [] });
      }
    }
  });

  test('the outcome is plain data: a structured clone keeps all of it', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    const outcome = sanitizeForShare(fixture);
    expect(structuredClone(outcome)).toEqual(outcome);
  });

  test('an unknown vendor throws an error whose message holds no input', () => {
    const { sanitizeForShare } = loadBundle<{ sanitizeForShare: SanitizeForShare }>(sanitizeOutfile);
    expect(() => sanitizeForShare('hostname secret-host\n', 'no-such-vendor')).toThrow('unknown vendor id');
  });

  test("the site's plain SanitizeOutcome type accepts the engine's result (compile-time check)", () => {
    const outcome: SiteSanitizeOutcome = sanitizeConfig('hostname r1\n');
    expect(outcome.report.lines).toBe(1);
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

  /**
   * Runs the worker file in an empty context with a fake worker scope; replies are cloned as postMessage would.
   * `sanitizeUrl` is what the page puts in the worker URL's `sanitize` parameter. The worker's one
   * `import(url)` is pointed at `load`, which by default returns the sanitiser module built above.
   */
  function startWorker(
    options: { sanitizeUrl?: string; load?: (url: string) => Promise<unknown> } = {},
  ): { posted: unknown[]; imported: string[]; send: (data: unknown) => void; reply: (n: number) => Promise<unknown> } {
    const posted: unknown[] = [];
    const imported: string[] = [];
    let onMessage: ((e: { data: unknown }) => void) | undefined;
    const href = `https://www.example.test/play/engine.0123abcd.js${
      options.sanitizeUrl === undefined ? '' : `?sanitize=${encodeURIComponent(options.sanitizeUrl)}`
    }`;
    const self = {
      location: { href },
      postMessage: (m: unknown) => posted.push(JSON.parse(JSON.stringify(m))),
      addEventListener: (type: string, listener: (e: { data: unknown }) => void) => {
        if (type === 'message') onMessage = listener;
      },
    };
    const load = options.load ?? (() => Promise.resolve(loadBundle<Record<string, unknown>>(sanitizeOutfile)));
    const __import = (url: string): Promise<unknown> => {
      imported.push(url);
      return load(url);
    };
    const code = readFileSync(workerOutfile, 'utf-8');
    expect(code.match(/\bimport\(/g)?.length).toBe(1);
    // Workers provide URL and the standard text codecs.
    vm.runInContext(code.replace(/\bimport\(/, '__import('), vm.createContext({ self, URL, TextEncoder, TextDecoder, __import }));
    return {
      posted,
      imported,
      send: (data) => {
        if (!onMessage) throw new Error('the worker registered no message listener');
        onMessage({ data });
      },
      /** Waits until `n` messages were posted (a sanitise reply waits for the import). */
      reply: async (n) => {
        for (let i = 0; i < 50 && posted.length < n; i++) await new Promise((r) => setTimeout(r, 0));
        return posted[n - 1];
      },
    };
  }

  beforeAll(async () => {
    await buildBrowserBundle(sanitizeOutfile, { entry: SANITIZE_ENTRY });
  }, 60_000);

  test('posts { ready: true, sanitize: false } when the page gives no sanitiser module', () => {
    expect(startWorker().posted).toEqual([{ ready: true, sanitize: false }]);
  });

  test('posts { ready: true, sanitize: true } when the page gives the sanitiser module URL', () => {
    expect(startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js' }).posted).toEqual([{ ready: true, sanitize: true }]);
  });

  test('a sanitiser URL of another origin is ignored: sanitize false', () => {
    expect(startWorker({ sanitizeUrl: 'https://evil.example/s.js' }).posted).toEqual([{ ready: true, sanitize: false }]);
  });

  test('only the built sanitiser module is accepted: /play/sanitize.<hash8>.js on this origin, with no query or fragment', () => {
    const ready = (sanitizeUrl: string): unknown => startWorker({ sanitizeUrl }).posted[0];
    for (const bad of [
      'blob:https://www.example.test/0123abcd-0000-4000-8000-000000000000', // same-origin blob:
      '/play/../examples/X.js', // traversal out of /play/
      'https:evil.example/x', // scheme-relative form that resolves on this origin
      'http://www.example.test/play/sanitize.0123abcd.js', // another protocol
      '/play/sanitize.0123abcd.js?x=1',
      '/play/sanitize.0123abcd.js#x',
      '/play/sanitize.0123ABCD.js',
      '/play/sanitize.0123abc.js',
      '/play/examples/NET-MGMT-001.js',
    ]) {
      expect({ bad, ready: ready(bad) }).toEqual({ bad, ready: { ready: true, sanitize: false } });
    }
    expect(ready('/play/sanitize.89abcdef.js')).toEqual({ ready: true, sanitize: true });
    expect(ready('https://www.example.test/play/sanitize.89abcdef.js')).toEqual({ ready: true, sanitize: true });
  });

  test('a sanitise request imports the module once and replies with the sanitised outcome', async () => {
    const worker = startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js' });
    const content = readFileSync(FIXTURE, 'utf-8');
    worker.send({ id: 4, content, kind: 'sanitize' });
    expect(await worker.reply(2)).toEqual({ id: 4, sanitized: JSON.parse(JSON.stringify(sanitizeConfig(content))) });
    worker.send({ id: 5, content, kind: 'sanitize', vendorId: 'cisco-ios', keepText: true });
    expect(await worker.reply(3)).toEqual({
      id: 5,
      sanitized: JSON.parse(JSON.stringify(sanitizeConfig(content, { vendorId: 'cisco-ios', keepText: true }))),
    });
    expect(worker.imported).toEqual(['https://www.example.test/play/sanitize.0123abcd.js']);
  });

  test('a scan request still scans when the sanitiser is available; kind scan is a scan', async () => {
    const worker = startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js' });
    worker.send({ id: 6, content: 'hostname r1\ninterface foo\n', vendorId: 'cisco-ios', kind: 'scan' });
    expect(await worker.reply(2)).toMatchObject({ id: 6, outcome: { vendor: { id: 'cisco-ios' } } });
    expect(worker.imported).toEqual([]);
  });

  test('a sanitise request without a sanitiser module replies with an error and imports nothing', async () => {
    const worker = startWorker();
    worker.send({ id: 8, content: 'hostname r1\n', kind: 'sanitize' });
    expect(await worker.reply(2)).toMatchObject({ id: 8, error: expect.any(String) });
    expect(worker.imported).toEqual([]);
  });

  test('an unknown vendor in a sanitise request replies with an error', async () => {
    const worker = startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js' });
    worker.send({ id: 9, content: 'hostname r1\n', kind: 'sanitize', vendorId: 'no-such-vendor' });
    expect(await worker.reply(2)).toMatchObject({ id: 9, error: expect.stringContaining('unknown vendor id') });
  });

  test('a module that fails to load replies with an error, and the next request tries again', async () => {
    let calls = 0;
    const worker = startWorker({
      sanitizeUrl: '/play/sanitize.0123abcd.js',
      load: () => (++calls === 1 ? Promise.reject(new Error('load failed')) : Promise.resolve(loadBundle(sanitizeOutfile))),
    });
    worker.send({ id: 10, content: 'hostname r1\n', kind: 'sanitize', vendorId: 'cisco-ios' });
    expect(await worker.reply(2)).toMatchObject({ id: 10, error: expect.any(String) });
    worker.send({ id: 11, content: 'hostname r1\n', kind: 'sanitize', vendorId: 'cisco-ios' });
    expect(await worker.reply(3)).toMatchObject({ id: 11, sanitized: { text: 'hostname sfhost-1\n' } });
    expect(calls).toBe(2);
  });

  test('a module without sanitizeForShare replies with an error', async () => {
    const worker = startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js', load: () => Promise.resolve({ other: 1 }) });
    worker.send({ id: 12, content: 'hostname r1\n', kind: 'sanitize' });
    expect(await worker.reply(2)).toMatchObject({ id: 12, error: expect.any(String) });
  });

  test('replies with an error to a request of an unknown kind or a non-boolean keepText', () => {
    const worker = startWorker({ sanitizeUrl: '/play/sanitize.0123abcd.js' });
    worker.send({ id: 13, content: 'a', kind: 'upload' });
    worker.send({ id: 14, content: 'a', kind: 'sanitize', keepText: 'yes' });
    expect(worker.posted.slice(1)).toEqual([
      { id: 13, error: 'Malformed request' },
      { id: 14, error: 'Malformed request' },
    ]);
    expect(worker.imported).toEqual([]);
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
