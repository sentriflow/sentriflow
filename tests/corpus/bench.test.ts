// The relative benchmark: two engine checkouts timed in one process, interleaved file by file,
// each file's best time summed, judged on the ratio. These tests use stub checkouts and an injected
// clock; no test here reads a real clock (the two that start the script stop before any timing).

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { BenchError, MAX_FILE_BYTES, bench, bestOf, parseBenchArgs, readBenchFiles, runCli, verdict, type StepTimes } from '../../scripts/corpus/bench';
import { resetStubProbe, type StubProbe } from '../fixtures/bench/stub-engine';

const REPO_ROOT = join(import.meta.dir, '..', '..');
const FIXTURES = join(import.meta.dir, '..', 'fixtures', 'bench');
const BASE = join(FIXTURES, 'base');
const HEAD = join(FIXTURES, 'head');
const FILES = join(FIXTURES, 'files');

const steps = (detect: number, parse: number, index: number, rules: number): StepTimes => ({ detect, parse, index, rules });

const scratch = mkdtempSync(join(tmpdir(), 'sentriflow-bench-test-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

describe('bestOf', () => {
  test('bestOf takes the minimum', () => {
    expect(bestOf([12, 9.5, 30, 10])).toBe(9.5);
    expect(bestOf([4])).toBe(4);
  });

  test('no rounds is an error', () => {
    expect(() => bestOf([])).toThrow(BenchError);
  });
});

describe('verdict', () => {
  test('verdict judges the ratio, not the time', () => {
    const base = steps(100, 100, 100, 100);
    const pass = verdict(base, steps(100, 114, 100, 100), 1.15, 20);
    expect(pass.ok).toBe(true);
    expect(pass.rows.find((r) => r.step === 'parse')).toEqual({ step: 'parse', baseMs: 100, headMs: 114, ratio: 1.14, judged: true });

    const fail = verdict(base, steps(100, 116, 100, 100), 1.15, 20);
    expect(fail.ok).toBe(false);
    expect(fail.rows.filter((r) => r.ratio > 1.15).map((r) => r.step)).toEqual(['parse']);

    // the same ratio passes or fails the same way at any scale
    expect(verdict(steps(1000, 1000, 1000, 1000), steps(1000, 1140, 1000, 1000), 1.15, 20).ok).toBe(true);
    expect(verdict(steps(1000, 1000, 1000, 1000), steps(1000, 1160, 1000, 1000), 1.15, 20).ok).toBe(false);
    // a ratio exactly at the limit passes; a faster head always passes
    expect(verdict(base, steps(100, 115, 100, 100), 1.15, 20).ok).toBe(true);
    expect(verdict(base, steps(50, 50, 50, 50), 1.15, 20).ok).toBe(true);
  });

  test('a step under the floor is reported and not judged', () => {
    const result = verdict(steps(100, 100, 5, 100), steps(100, 100, 50, 100), 1.15, 20);
    expect(result.ok).toBe(true);
    expect(result.rows.map((r) => r.step)).toEqual(['detect', 'parse', 'index', 'rules']);
    expect(result.rows.find((r) => r.step === 'index')).toEqual({ step: 'index', baseMs: 5, headMs: 50, ratio: 10, judged: false });
    // at the floor itself the step is judged
    expect(verdict(steps(100, 100, 20, 100), steps(100, 100, 50, 100), 1.15, 20).ok).toBe(false);
  });

  test('a base time of zero', () => {
    const rows = verdict(steps(0, 0, 1, 1), steps(0, 5, 1, 1), 1.15, 0).rows;
    expect(rows[0]?.ratio).toBe(1);
    expect(rows[1]?.ratio).toBe(Number.POSITIVE_INFINITY);
    expect(verdict(steps(0, 0, 1, 1), steps(0, 5, 1, 1), 1.15, 0).ok).toBe(false);
    expect(verdict(steps(0, 0, 1, 1), steps(0, 5, 1, 1), 1.15, 0.5).ok).toBe(true);
  });
});

describe('bench', () => {
  // visit 1 is the untimed pass, visits 2..4 the three rounds. Round 1 is slow for every file
  // (a cold start), round 2 for r1.cfg only, round 3 for site/r2.cfg only: no whole round is clean,
  // but each file has a clean round, and only each file's best time gives the steady cost.
  const slowRounds: StubProbe['extra'] = (_side, _step, text, visit) => {
    if (visit <= 2) return 50;
    if (visit === 3 && text.startsWith('hostname r1')) return 50;
    if (visit === 4 && text.startsWith('hostname r2')) return 50;
    return 0;
  };

  test('bench alternates base and head on every file, in every round', async () => {
    const probe = resetStubProbe(slowRounds);
    const rounds = 3;
    const result = await bench({ base: BASE, head: HEAD, files: FILES, rounds, clock: () => probe.now });

    // the timed part of the log: per round and file, one checkout's four steps, then the other's;
    // which goes first swaps from file to file and from round to round
    const timed = probe.log.slice(-rounds * 2 * 2 * 4);
    const groups: string[][] = [];
    for (let i = 0; i < timed.length; i += 4) groups.push(timed.slice(i, i + 4));
    for (const group of groups) {
      const side = group[0]?.slice(0, group[0].indexOf(':'));
      expect(group).toEqual([`${side}:detect`, `${side}:parse`, `${side}:index`, `${side}:rules`]);
    }
    const sides = groups.map((g) => g[0]?.slice(0, g[0].indexOf(':')));
    expect(sides).toEqual(['base', 'head', 'head', 'base', 'head', 'base', 'base', 'head', 'base', 'head', 'head', 'base']);

    // r1.cfg and site/r2.cfg are timed; the stubs' steady costs are base (1, 10, 2 per rule, 5) and
    // head (1, 12, 2 per rule, 4); base indexes one rule, head two
    expect(result.base).toEqual(steps(2, 20, 4, 10));
    expect(result.head).toEqual(steps(2, 24, 8, 8));
  });

  test('each checkout indexes its own rules', async () => {
    const probe = resetStubProbe();
    await bench({ base: BASE, head: HEAD, files: FILES, rounds: 2, clock: () => probe.now });
    expect(new Set(probe.indexed)).toEqual(new Set(['base:BASE-1', 'head:HEAD-1,HEAD-2']));
  });

  test('files with no vendor, not text, or that a checkout cannot read are skipped and counted', async () => {
    const probe = resetStubProbe();
    const result = await bench({ base: BASE, head: HEAD, files: FILES, rounds: 2, clock: () => probe.now });
    // crash.cfg: head's parser throws on it, so neither checkout times it
    expect(result.files).toEqual({ benched: 2, noVendor: 1, notText: 1, failed: [{ path: 'crash.cfg', side: 'head' }] });
    expect(probe.visits.get('base\u0000parse\u0000hostname r3\n! crash-head\n')).toBe(1);
  });

  test('a missing checkout fails with its path', async () => {
    const missing = join(FIXTURES, 'no-such-checkout');
    const run = (base: string, head: string) => bench({ base, head, files: FILES, rounds: 1, clock: () => 0 });
    await expect(run(missing, HEAD)).rejects.toThrow(missing);
    await expect(run(BASE, missing)).rejects.toThrow(missing);
    const noFiles = join(FIXTURES, 'no-such-dir');
    await expect(bench({ base: BASE, head: HEAD, files: noFiles, rounds: 1, clock: () => 0 })).rejects.toThrow(noFiles);
  });
});

describe('the sanitize step', () => {
  /** A stub checkout whose core also sanitises, at `cost` per file (a sanitiser that keeps no text is asked for). */
  const sanitisingCheckout = (side: 'base' | 'head', parse: number, cost: number | null): string => {
    const dir = join(scratch, `sanitising-${side}-${cost ?? 'none'}`);
    const stub = join(FIXTURES, 'stub-engine');
    mkdirSync(join(dir, 'packages', 'core', 'src'), { recursive: true });
    mkdirSync(join(dir, 'packages', 'rules-default', 'src'), { recursive: true });
    const sanitise =
      cost === null
        ? ''
        : `export function sanitizeConfig(text: string, options: { vendorId?: string; keepText?: boolean }) {\n` +
          `  const probe = stubProbe();\n  probe.log.push(\`${side}:sanitize:\${options.vendorId}:\${options.keepText}\`);\n` +
          `  probe.now += ${cost};\n  return { text };\n}\n`;
    writeFileSync(
      join(dir, 'packages', 'core', 'src', 'index.ts'),
      `import { stubCore, stubProbe } from ${JSON.stringify(stub)};\n` +
        `export const { detectVendorWithConfidence, SchemaAwareParser, RuleEngine } = stubCore('${side}', { detect: 1, parse: ${parse}, index: 2, rules: 5 });\n` +
        `void stubProbe;\n${sanitise}`
    );
    writeFileSync(
      join(dir, 'packages', 'rules-default', 'src', 'index.ts'),
      `import { stubRules } from ${JSON.stringify(stub)};\nexport const { getRulesByVendor } = stubRules(['R-1']);\n`
    );
    return dir;
  };

  test('the sanitize step is judged', async () => {
    const base = sanitisingCheckout('base', 10, 30);
    const slower = sanitisingCheckout('head', 10, 40);
    const probe = resetStubProbe();
    const result = await bench({ base, head: slower, files: FILES, rounds: 2, clock: () => probe.now });
    // two files timed: 30 and 40 per file and round
    expect(result.base.sanitize).toBe(60);
    expect(result.head.sanitize).toBe(80);
    // each timed file is sanitised after its rules, with the detected vendor and no text kept
    const timed = probe.log.slice(-2 * 2 * 2 * 5);
    for (let i = 0; i < timed.length; i += 5) {
      const side = timed[i]?.slice(0, timed[i]?.indexOf(':'));
      expect(timed.slice(i, i + 5)).toEqual([`${side}:detect`, `${side}:parse`, `${side}:index`, `${side}:rules`, `${side}:sanitize:stub-os:false`]);
    }
    const row = verdict(result.base, result.head, 1.15, 20).rows.find((r) => r.step === 'sanitize');
    expect(row).toEqual({ step: 'sanitize', baseMs: 60, headMs: 80, ratio: 80 / 60, judged: true });

    const out: string[] = [];
    const cli = resetStubProbe();
    const io = { out: (t: string) => out.push(t), err: (t: string) => out.push(t), clock: () => cli.now };
    expect(await runCli(['--base', base, '--head', slower, '--files', FILES, '--rounds', '2', '--min-ms', '0', '--max-ratio', '1.15'], io)).toBe(1);
    expect(out.join('')).toContain('| sanitize | 60.0 | 80.0 | 1.333 | slower than 1.15x |');

    // the same sanitiser on both sides passes
    const same = sanitisingCheckout('head', 10, 30);
    const again = resetStubProbe();
    io.clock = () => again.now;
    out.length = 0;
    expect(await runCli(['--base', base, '--head', same, '--files', FILES, '--rounds', '2', '--min-ms', '0', '--max-ratio', '1.15'], io)).toBe(0);
    expect(out.join('')).toContain('| sanitize | 60.0 | 60.0 | 1.000 | ok |');
  });

  test('one checkout without a sanitiser cannot be compared; neither leaves the step out', async () => {
    const base = sanitisingCheckout('base', 10, 30);
    const none = sanitisingCheckout('head', 10, null);
    await expect(bench({ base, head: none, files: FILES, rounds: 1, clock: () => 0 })).rejects.toThrow('does not export sanitizeConfig');
    const probe = resetStubProbe();
    const result = await bench({ base: BASE, head: HEAD, files: FILES, rounds: 1, clock: () => probe.now });
    expect(result.base.sanitize).toBeUndefined();
    expect(verdict(result.base, result.head, 1.15, 0).rows.map((r) => r.step)).toEqual(['detect', 'parse', 'index', 'rules']);
  });
});

describe('readBenchFiles', () => {
  test('reads every text file, sorted, and skips the rest', () => {
    const dir = join(scratch, 'filters');
    const put = (rel: string, content: string | Uint8Array): void => {
      mkdirSync(join(dir, rel, '..'), { recursive: true });
      writeFileSync(join(dir, rel), content);
    };
    put('b.cfg', 'hostname b\n');
    put('sub/e.cfg', 'hostname e\n');
    put('a.cfg', 'hostname a\n');
    put('max.cfg', 'x'.repeat(MAX_FILE_BYTES));
    put('big.cfg', 'x'.repeat(MAX_FILE_BYTES + 1));
    put('nul.cfg', new Uint8Array([104, 0, 105]));
    put('empty.cfg', '');
    put('.git/c.cfg', 'hostname c\n');
    put('node_modules/d.cfg', 'hostname d\n');
    const { docs, notText } = readBenchFiles(dir);
    expect(docs.map((d) => d.path)).toEqual(['a.cfg', 'b.cfg', 'max.cfg', 'sub/e.cfg']);
    expect(docs[0]?.text).toBe('hostname a\n');
    expect(notText).toBe(3);
  });
});

describe('the command', () => {
  const capture = () => {
    const out: string[] = [];
    const err: string[] = [];
    const probe = resetStubProbe();
    return { out, err, io: { out: (t: string) => out.push(t), err: (t: string) => err.push(t), clock: () => probe.now } };
  };
  const common = ['--base', BASE, '--head', HEAD, '--files', FILES, '--rounds', '2', '--min-ms', '0'];

  test('a slower step fails the run with exit 1', async () => {
    const { out, err, io } = capture();
    expect(await runCli([...common, '--max-ratio', '1.15'], io)).toBe(1);
    const text = out.join('');
    expect(text).toContain('Benchmark: 2 files timed');
    expect(text).toContain('| detect | 2.0 | 2.0 | 1.000 | ok |');
    expect(text).toContain('| parse | 20.0 | 24.0 | 1.200 | slower than 1.15x |');
    expect(text).toContain('| index | 4.0 | 8.0 | 2.000 | slower than 1.15x |');
    expect(text).toContain('| rules | 10.0 | 8.0 | 0.800 | ok |');
    expect(text).toContain('- head could not read crash.cfg');
    expect(text).toContain('FAIL: a judged step is slower than 1.15x base.');
    expect(err).toEqual([]);
  });

  test('every step within the limit exits 0, and --json is written', async () => {
    const { out, io } = capture();
    const json = join(scratch, 'bench.json');
    expect(await runCli([...common, '--max-ratio', '2.5', '--json', json], io)).toBe(0);
    const text = out.join('');
    expect(text).not.toMatch(/\| slower than/);
    expect(text).toContain('| index | 4.0 | 8.0 | 2.000 | ok |');
    expect(text).toContain('OK: no judged step is slower than 2.5x base.');
    const report = JSON.parse(readFileSync(json, 'utf8')) as { ok: boolean; rows: Array<{ step: string; ratio: number }>; files: { benched: number } };
    expect(report.ok).toBe(true);
    expect(report.files.benched).toBe(2);
    expect(report.rows.map((r) => [r.step, r.ratio])).toEqual([
      ['detect', 1],
      ['parse', 1.2],
      ['index', 2],
      ['rules', 0.8],
    ]);
  });

  test('a step under the floor is shown as not judged', async () => {
    const { out, io } = capture();
    expect(await runCli([...common.slice(0, -2), '--min-ms', '5', '--max-ratio', '1.25'], io)).toBe(0);
    const text = out.join('');
    expect(text).toContain('| index | 4.0 | 8.0 | 2.000 | not judged (base under 5 ms) |');
    // the status ignores it, so the closing line names it
    expect(text).toContain('OK: no judged step is slower than 1.25x base (not judged: detect, index, base under 5 ms).');

    const failed = capture();
    expect(await runCli([...common.slice(0, -2), '--min-ms', '5', '--max-ratio', '1.15'], failed.io)).toBe(1);
    expect(failed.out.join('')).toContain('FAIL: a judged step is slower than 1.15x base (not judged: detect, index, base under 5 ms).');
  });

  test('a slower step still exits 1 when --json cannot be written', async () => {
    const { out, err, io } = capture();
    expect(await runCli([...common, '--max-ratio', '1.15', '--json', join(scratch, 'no-such-dir', 'out.json')], io)).toBe(1);
    expect(out.join('')).toContain('FAIL: a judged step is slower than 1.15x base.');
    expect(err.join('')).toContain('could not write');
  });

  test('a checkout whose engine does not load fails with exit 2, naming it', async () => {
    const broken = join(FIXTURES, 'broken');
    await expect(bench({ base: broken, head: HEAD, files: FILES, rounds: 1, clock: () => 0 })).rejects.toThrow(BenchError);
    const { out, err, io } = capture();
    expect(await runCli(['--base', BASE, '--head', broken, '--files', FILES], io)).toBe(2);
    const message = err.join('');
    expect(message).toContain(`head checkout ${broken}: packages/core/src/index.ts did not load`);
    expect(message).toContain('stub engine failed to load');
    expect(out).toEqual([]);
  });

  test('a run that cannot measure exits 2 with one line, never 0 or 1', async () => {
    const empty = join(scratch, 'no-vendor');
    mkdirSync(empty, { recursive: true });
    writeFileSync(join(empty, 'notes.txt'), 'no vendor can be read from this text\n');
    const cases: Array<[string[], string]> = [
      [['--base', BASE, '--head', HEAD, '--files', empty], 'nothing was timed'],
      [['--base', join(FIXTURES, 'no-such-checkout'), '--head', HEAD, '--files', FILES], join(FIXTURES, 'no-such-checkout')],
      [['--base', BASE, '--head', HEAD, '--files', join(FIXTURES, 'no-such-dir')], join(FIXTURES, 'no-such-dir')],
      [[...common, '--max-ratio', '2.5', '--json', join(scratch, 'no-such-dir', 'out.json')], 'could not write'],
      [['--base', BASE, '--head', HEAD], '--files is required'],
    ];
    for (const [argv, message] of cases) {
      const { out, err, io } = capture();
      expect(await runCli(argv, io)).toBe(2);
      expect(err.join('')).toContain(message);
      if (!argv.includes('--json')) expect(out).toEqual([]);
    }
  });

  test('the script exits with the status, without a stack trace', () => {
    const script = join(REPO_ROOT, 'scripts', 'corpus', 'bench.ts');
    for (const argv of [
      ['--base', BASE],
      ['--base', join(FIXTURES, 'no-such-checkout'), '--head', HEAD, '--files', FILES],
    ]) {
      const proc = Bun.spawnSync(['bun', script, ...argv], { stdout: 'pipe', stderr: 'pipe' });
      expect(proc.exitCode).toBe(2);
      const stderr = proc.stderr.toString();
      expect(stderr).not.toMatch(/^\s+at /m);
      expect(stderr.trim().length).toBeGreaterThan(0);
    }
  });
});

describe('parseBenchArgs', () => {
  test('defaults and required options', () => {
    expect(parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c'])).toEqual({
      base: 'a',
      head: 'b',
      files: 'c',
      rounds: 7,
      maxRatio: 1.15,
      minMs: 20,
    });
    expect(parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--rounds', '15', '--max-ratio', '1.25', '--min-ms', '5', '--json', 'out.json'])).toEqual({
      base: 'a',
      head: 'b',
      files: 'c',
      rounds: 15,
      maxRatio: 1.25,
      minMs: 5,
      json: 'out.json',
    });
  });

  test('a bad option is an error', () => {
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--rounds', '0'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--max-ratio', 'x'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--fast'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files'])).toThrow(BenchError);
  });
});
