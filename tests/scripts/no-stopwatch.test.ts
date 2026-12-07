/**
 * No stopwatch in the default test run. A test there measures work (counted
 * reads, built-in work, output size, calls); a check that reads a clock lives
 * in a `*.timing.test.ts` file, which only the serial timing job runs
 * (`bun run test:timing`).
 *
 * The scan covers every file the default run loads: each test file Bun
 * selects (all of them named `*.test.ts`, which a test below enforces) and
 * every file they import by a relative path, test helpers included. Product
 * code (`src/`, `scripts/`) is not scanned: its clocks are its own behaviour,
 * and a test that bounds a duration the product measures is caught by the
 * "time limit" pattern. The only exceptions are clock reads in files that
 * the security-critical tests protect, each pinned to its count here.
 */
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';

const ROOT = join(import.meta.dir, '..', '..');

/** Test files whose assertions the security-critical tests protect. */
const PROTECTED_FILES: readonly string[] = [
  'packages/core/test/secret-mask.test.ts',
  'packages/core/test/secret-spans.test.ts',
  'packages/core/test/security.test.ts',
  'packages/core/test/expression-hardening.test.ts',
  'packages/rules-default/test/secret-masking-fuzz.test.ts',
  'packages/rules-default/test/secret-storage.test.ts',
  'packages/rules-default/test/message-masking.test.ts',
  'packages/cli/test/secret-masking.e2e.test.ts',
];

/**
 * Findings allowed in the default run, with their exact count per file.
 * `secret-mask.test.ts`: a rule spins past the engine's 1 ms rule timeout to
 * check that timeout logs carry masked node ids; nothing is asserted on time.
 */
const ALLOWED: Readonly<Record<string, number>> = {
  'packages/core/test/secret-mask.test.ts': 2,
};

/** A per-test timeout below this is a time limit (Bun's default is 5 s). */
const TIMEOUT_FLOOR_MS = 5_000;

/** This file names the patterns it looks for. */
const SELF = 'tests/scripts/no-stopwatch.test.ts';

/** Trees the default run leaves out (`package.json` "test"), or that hold no sources. */
const SKIP_DIRS = new Set(['node_modules', 'dist', 'out', '.git', '.astro', '.next', 'coverage']);
const NOT_IN_DEFAULT_RUN = ['packages/site/'];

/** Every file name Bun's test runner selects. */
const BUN_TEST_FILE = /(?:\.test|_test|\.spec|_spec)\.[cm]?[jt]sx?$/;

const CODE_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

const toRel = (abs: string): string => relative(ROOT, abs).split(sep).join('/');

function walk(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) walk(join(dir, entry.name), found);
    } else {
      found.push(join(dir, entry.name));
    }
  }
  return found;
}

/** Test files Bun would run in the repository, outside the trees the default run leaves out. */
function bunTestFiles(): string[] {
  return walk(ROOT)
    .filter((abs) => BUN_TEST_FILE.test(abs))
    .filter((abs) => !NOT_IN_DEFAULT_RUN.some((tree) => toRel(abs).startsWith(tree)));
}

// ---------------------------------------------------------------------------
// Source text: comments blanked, and a second copy with strings, templates and
// regular-expression literals blanked too. Offsets and lines are kept.

const REGEX_BEFORE = new Set([...'(,=:[!&|?{};+-*%<>~^']);
const REGEX_AFTER_WORD = /\b(?:return|typeof|case|in|of|void|yield|await|delete|throw|new|else|do)$/;

function lex(src: string): { code: string; shape: string } {
  const code = [...src];
  const shape = [...src];
  const blank = (to: string[], from: number, end: number): void => {
    for (let k = from; k < end && k < to.length; k++) if (to[k] !== '\n') to[k] = ' ';
  };
  const n = src.length;
  /** Brace depth at which each open `${` of a template started. */
  const templates: number[] = [];
  let braces = 0;
  let prev = '';
  let i = 0;
  const scanTemplate = (from: number): number => {
    // from: first character inside the template text; returns the index after the closing backtick or after `${`
    let k = from;
    while (k < n) {
      const c = src[k];
      if (c === '\\') {
        k += 2;
        continue;
      }
      if (c === '`') {
        blank(shape, from, k);
        prev = '`';
        return k + 1;
      }
      if (c === '$' && src[k + 1] === '{') {
        blank(shape, from, k);
        templates.push(braces);
        braces++;
        prev = '{';
        return k + 2;
      }
      k++;
    }
    blank(shape, from, n);
    return n;
  };
  while (i < n) {
    const c = src[i] ?? '';
    const d = src[i + 1] ?? '';
    if (c === '/' && d === '/') {
      const end = src.indexOf('\n', i);
      const stop = end < 0 ? n : end;
      blank(code, i, stop);
      blank(shape, i, stop);
      i = stop;
      continue;
    }
    if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end < 0 ? n : end + 2;
      blank(code, i, stop);
      blank(shape, i, stop);
      i = stop;
      continue;
    }
    if (c === '"' || c === "'") {
      let k = i + 1;
      while (k < n && src[k] !== c && src[k] !== '\n') k += src[k] === '\\' ? 2 : 1;
      blank(shape, i + 1, k);
      prev = c;
      i = k + 1;
      continue;
    }
    if (c === '`') {
      i = scanTemplate(i + 1);
      continue;
    }
    if (c === '{') {
      braces++;
    } else if (c === '}') {
      braces--;
      if (templates.length > 0 && templates[templates.length - 1] === braces) {
        templates.pop();
        i = scanTemplate(i + 1);
        continue;
      }
    }
    if (c === '/') {
      const before = src.slice(Math.max(0, i - 12), i).trimEnd();
      if (prev === '' || REGEX_BEFORE.has(prev) || REGEX_AFTER_WORD.test(before)) {
        let k = i + 1;
        let inClass = false;
        while (k < n && src[k] !== '\n') {
          const r = src[k];
          if (r === '\\') {
            k += 2;
            continue;
          }
          if (r === '[') inClass = true;
          else if (r === ']') inClass = false;
          else if (r === '/' && !inClass) break;
          k++;
        }
        blank(shape, i + 1, k);
        prev = '/';
        i = k + 1;
        while (i < n && /[a-z]/.test(src[i] ?? '')) i++;
        continue;
      }
    }
    if (!/\s/.test(c)) prev = /[\w$]/.test(c) ? 'w' : c;
    i++;
  }
  return { code: code.join(''), shape: shape.join('') };
}

// ---------------------------------------------------------------------------
// What counts as a clock

/** Clock reads, matched on the source without comments. */
const CLOCK_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  // any use of the object: calls, aliases, destructuring, bind, brackets
  ['performance', /\bperformance\b/g],
  ['Bun.nanoseconds', /\bnanoseconds\b/g],
  ['process.hrtime', /\bhrtime\b/g],
  ['process.uptime', /\buptime\b/g],
  ['Date.now', /\bDate\s*(?:\.\s*now\b|\[\s*(['"`])now\1\s*\])/g],
  ['Date.now, destructured', /\{[^{}]*\bnow\b[^{}]*\}\s*=\s*Date\b/g],
  ['Date, aliased', /=\s*Date\s*(?=[;,)\n])/g],
  ['new Date() reads the clock', /\bnew\s+Date\s*(?:\(\s*\)|(?![\s(]))/g],
  ['Date() reads the clock', /(?<![\w$.]\s*|new\s+)\bDate\s*\(\s*\)/g],
  ['the timing helper', /helpers\/timing\b/g],
];

/** A limit on a measured duration: `expect(<...time, ms, elapsed...>).toBeLessThan(`. */
const TIME_LIMIT = /expect\(([^;]*?)\)\s*\.\s*(?:not\s*\.\s*)?toBeLessThan(?:OrEqual)?\s*\(/g;
const DURATION_WORD = /[a-z](?:Time|Ms|Millis|Elapsed|Duration)\b|\b(?:ms|elapsed|duration|time|took|millis|seconds)\b/;

const lineAt = (text: string, index: number): number => text.slice(0, index).split('\n').length;

/** The arguments of the call whose `(` is at `open`, split at top-level commas; `end` is after the `)`. */
function callArgs(shape: string, open: number): { args: string[]; end: number } {
  const args: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let k = open; k < shape.length; k++) {
    const c = shape[k];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) {
        args.push(shape.slice(start, k));
        return { args: args.map((a) => a.trim()).filter((a) => a !== ''), end: k + 1 };
      }
    } else if (c === ',' && depth === 1) {
      args.push(shape.slice(start, k));
      start = k + 1;
    }
  }
  return { args: [], end: shape.length };
}

const numberOf = (text: string): number | undefined => (/^\d[\d_]*$/.test(text) ? Number(text.replace(/_/g, '')) : undefined);

const NAME = /^[A-Za-z_$][\w$]*$/;
const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The milliseconds a timeout argument gives: a number, a product of numbers
 * (`30 * 1000`), `{ timeout: <ms> }`, or a name declared in the same file as
 * one of these (`const LIMIT = 200`). `undefined` when the argument holds no
 * timeout (an options object without one); `NaN` when it names a value the
 * file does not declare as a number, such as an imported constant or a
 * property, which the guard cannot read and so reports.
 */
function timeoutMs(arg: string, shape: string, depth = 0): number | undefined {
  const text = arg.trim();
  if (depth > 4) return Number.NaN;
  if (text.startsWith('{')) {
    const option = /\btimeout\s*:\s*([^,}]+)/.exec(text)?.[1];
    return option === undefined ? (/\btimeout\b/.test(text) ? Number.NaN : undefined) : timeoutMs(option, shape, depth + 1);
  }
  const factors = text.split('*').map((f) => numberOf(f.trim()));
  if (factors.every((f) => f !== undefined)) return factors.reduce<number>((p, f) => p * (f ?? 1), 1);
  if (!NAME.test(text)) return Number.NaN;
  const declared = new RegExp(`\\b(?:const|let|var)\\s+${escapeRegExp(text)}\\s*(?::[^=]*)?=\\s*([^;\\n]+)`, 'g');
  const values = [...shape.matchAll(declared)].map((m) => timeoutMs(m[1] ?? '', shape, depth + 1));
  if (values.length === 0) return Number.NaN;
  const read = values.filter((v): v is number => v !== undefined);
  return read.length === 0 ? undefined : Math.min(...read);
}

/** Per-test timeouts (and default timeouts) under TIMEOUT_FLOOR_MS, or that the guard cannot read. */
function shortTimeouts(shape: string): Array<{ ms: number; index: number }> {
  const found: Array<{ ms: number; index: number }> = [];
  const call = /(?<![\w$.])(?:test|it)\b/g;
  for (let m = call.exec(shape); m; m = call.exec(shape)) {
    let k = m.index + m[0].length;
    // `.each(...)`, `.skip`, `.if(...)`: modifiers before the call that takes the test
    let last: { args: string[]; end: number } | undefined;
    for (;;) {
      while (/\s/.test(shape[k] ?? '')) k++;
      if (shape[k] === '.') {
        k++;
        while (/[\w$]/.test(shape[k] ?? '')) k++;
        continue;
      }
      if (shape[k] === '(') {
        last = callArgs(shape, k);
        k = last.end;
        continue;
      }
      break;
    }
    if (!last || last.args.length < 2) continue;
    // The timeout is the last argument: `test(name, fn, ms)` or `{ timeout: ms }`.
    // With two arguments the last one is the test function, unless it is a
    // number or an options object.
    const arg = last.args[last.args.length - 1] ?? '';
    const ms = timeoutMs(arg, shape);
    if (ms === undefined) continue;
    if (last.args.length === 2 && Number.isNaN(ms) && !arg.startsWith('{')) continue;
    if (!(ms >= TIMEOUT_FLOOR_MS)) found.push({ ms, index: m.index });
  }
  const defaults = /\bsetDefaultTimeout\s*(?=\()/g;
  for (let m = defaults.exec(shape); m; m = defaults.exec(shape)) {
    const arg = callArgs(shape, m.index + m[0].length).args[0];
    const ms = arg === undefined ? Number.NaN : timeoutMs(arg, shape);
    if (ms !== undefined && !(ms >= TIMEOUT_FLOOR_MS)) found.push({ ms, index: m.index });
  }
  return found;
}

/** A test helper file named `timing` (`helpers/timing.ts`): its functions read the clock. */
const TIMING_HELPER = /(?:^|[\\/])helpers[\\/]timing\.[cm]?[jt]sx?$/;

/**
 * Every clock read, time limit and short timeout in a source file, with its
 * line. Given the file's path, an import that resolves to the timing helper
 * under any other spelling (`./timing`, a re-export) is reported too.
 */
function stopwatchFindings(src: string, file?: string): string[] {
  const { code, shape } = lex(src);
  const found: Array<{ index: number; what: string }> = [];
  for (const [what, pattern] of CLOCK_PATTERNS) {
    for (const m of code.matchAll(pattern)) found.push({ index: m.index, what });
  }
  for (const m of code.matchAll(TIME_LIMIT)) {
    if (DURATION_WORD.test(m[1] ?? '')) found.push({ index: m.index, what: 'a time limit on a measured duration' });
  }
  for (const t of shortTimeouts(shape)) {
    found.push({ index: t.index, what: Number.isNaN(t.ms) ? 'a test timeout the guard cannot read' : `a ${t.ms} ms test timeout` });
  }
  if (file !== undefined) {
    for (const m of code.matchAll(IMPORT)) {
      const spec = m[2] ?? '';
      if (/helpers\/timing\b/.test(spec)) continue; // already reported as the timing helper
      const target = resolveImport(file, spec);
      if (target !== undefined && TIMING_HELPER.test(target)) found.push({ index: m.index, what: 'the timing helper, imported by another name' });
    }
  }
  return found.sort((a, b) => a.index - b.index).map((f) => `${f.what} (line ${lineAt(src, f.index)})`);
}

// ---------------------------------------------------------------------------
// What the default run loads

const IMPORT = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"])(\.{1,2}\/[^'"]*)\1/g;

function resolveImport(fromFile: string, spec: string): string | undefined {
  const base = resolve(dirname(fromFile), spec);
  const candidates = [
    base,
    ...CODE_EXTENSIONS.map((ext) => base + ext),
    ...CODE_EXTENSIONS.map((ext) => join(base, `index${ext}`)),
    // `./x.js` written for `./x.ts`
    ...CODE_EXTENSIONS.map((ext) => base.replace(/\.[cm]?jsx?$/, ext)),
  ];
  return candidates.find((p) => existsSync(p) && statSync(p).isFile() && CODE_EXTENSIONS.some((ext) => p.endsWith(ext)));
}

/** Product code: its clocks are its own behaviour, not a test's stopwatch. */
const isProductCode = (abs: string): boolean => /(?:^|\/)(?:src|scripts)\//.test(toRel(abs)) || abs.includes(`${sep}node_modules${sep}`);

/** `roots` and every non-product file they import by a relative path, transitively. */
function reachableFiles(roots: readonly string[]): string[] {
  const seen = new Set<string>(roots);
  const queue = [...roots];
  for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
    const { code } = lex(readFileSync(file, 'utf8'));
    for (const m of code.matchAll(IMPORT)) {
      const target = resolveImport(file, m[2] ?? '');
      if (target && !isProductCode(target) && !seen.has(target)) {
        seen.add(target);
        queue.push(target);
      }
    }
  }
  return [...seen];
}

/** The default run: every Bun test file outside the left-out trees, without the timing files. */
const defaultRunFiles = (): string[] => bunTestFiles().filter((abs) => !abs.endsWith('.timing.test.ts'));

function findingsByFile(): Record<string, number> {
  const out: Record<string, number> = {};
  for (const abs of reachableFiles(defaultRunFiles()).sort()) {
    const rel = toRel(abs);
    if (rel === SELF) continue;
    const count = stopwatchFindings(readFileSync(abs, 'utf8'), abs).length;
    if (count > 0) out[rel] = count;
  }
  return out;
}

describe('no stopwatch in the default test run', () => {
  test('no file the default run loads reads a clock for an assertion', () => {
    const found = findingsByFile();
    const detail = Object.keys(found)
      .filter((file) => found[file] !== ALLOWED[file])
      .map((file) => `${file}: ${stopwatchFindings(readFileSync(join(ROOT, file), 'utf8'), join(ROOT, file)).join('; ')}`);
    expect(detail).toEqual([]);
    expect(found).toEqual({ ...ALLOWED });
  });

  test('the allowlist names only protected files', () => {
    for (const file of Object.keys(ALLOWED)) expect(PROTECTED_FILES).toContain(file);
  });

  test('every test file is named *.test.ts, so both scripts select it as they should', () => {
    // Bun also runs .spec, _test, _spec and .js/.tsx files: the default run's
    // ignore pattern and the timing job's filter assume *.test.ts.
    expect(bunTestFiles().map(toRel).filter((rel) => !rel.endsWith('.test.ts'))).toEqual([]);
  });

  test('the scan sees the test files of every package and the helpers they import', () => {
    const files = reachableFiles(defaultRunFiles()).map(toRel);
    for (const pkg of ['core', 'rules-default', 'cli', 'vscode']) {
      expect(files.some((f) => f.startsWith(`packages/${pkg}/test/`))).toBe(true);
    }
    expect(files).toContain('packages/core/test/helpers/work-counter.ts');
    expect(files).toContain('packages/rules-default/examples/index.ts');
    expect(files).not.toContain('packages/core/test/helpers/timing.ts');
    expect(files.some((f) => f.endsWith('.timing.test.ts'))).toBe(false);
  });
});

describe('the guard reports every way of reading a clock', () => {
  const reported: ReadonlyArray<readonly [string, string]> = [
    ['plain call', 'const t = performance.now();'],
    ['bound', 'const now = performance.now.bind(performance); now();'],
    ['aliased object', 'const p = performance; p.now();'],
    ['destructured', 'const { performance: perf } = globalThis; perf.now();'],
    ['bracketed', "const t = performance['now']();"],
    ['bracketed through globalThis', "const t = globalThis['performance'].now();"],
    ['Bun clock, aliased', 'const ns = Bun.nanoseconds; ns();'],
    ['Bun clock, bracketed', "Bun['nanoseconds']();"],
    ['hrtime', 'const [s] = process.hrtime();'],
    ['hrtime.bigint', 'const t = process.hrtime.bigint();'],
    ['uptime', 'const t = process.uptime();'],
    ['Date.now, subtracted later', 'const s = Date.now();\nwork();\nconst e = Date.now();\nexpect(e - s).toBeLessThan(5);'],
    ['Date.now, bracketed', "const t = Date['now']();"],
    ['Date.now, destructured', 'const { now } = Date; now();'],
    ['Date, aliased', 'const D = Date;\nD.now();'],
    ['new Date().getTime()', 'const t = new Date().getTime();'],
    ['+new Date()', 'const t = +new Date();'],
    ['new Date without parentheses', 'const t = +new Date;'],
    ['the timing helper, with an extension', "import { medianMs } from '../helpers/timing.ts';"],
    ['the timing helper', "import { medianMs } from './helpers/timing';"],
    ["the engine's own stopwatch", 'expect(parser.getLastStats()?.parseTimeMs).toBeLessThan(50);'],
    ['a measured duration', 'const ms = run();\nexpect(ms).toBeLessThanOrEqual(100);'],
    ['a tight per-test timeout', "test('x', () => {\n  run();\n}, 200);"],
    ['a tight timeout as an option', "it('x', () => run(), { timeout: 100 });"],
    ['a tight timeout on test.each', "test.each([[1, 2]])('x %d', (a, b) => run(a, b), 1_000);"],
    ['a tight default timeout', 'setDefaultTimeout(250);'],
    ['a tight timeout through a constant', "const LIMIT = 200;\ntest('x', () => {\n  run();\n}, LIMIT);"],
    ['a timeout through a constant the file does not declare', "import { LIMIT } from './limits';\ntest('x', () => run(), LIMIT);"],
    ['a tight timeout as a product', "test('x', () => run(), 2 * 1000);"],
    ['a tight timeout constant as an option', "const T = 100;\nit('x', () => run(), { timeout: T });"],
    ['a tight default timeout through a constant', 'const T = 250;\nsetDefaultTimeout(T);'],
  ];
  for (const [name, source] of reported) {
    test(`reports ${name}`, () => {
      expect(stopwatchFindings(source).length).toBeGreaterThan(0);
    });
  }

  const notReported: ReadonlyArray<readonly [string, string]> = [
    ['a date from a value', "const d = new Date(0); const e = new Date('2026-01-01T00:00:00Z');"],
    ['a Date type', 'function f(d: Date): Date { return d; }\nconst x: Date | undefined = undefined;'],
    ['a comment', '// performance and Date.now() are not used here\n/* process.hrtime() */'],
    ['a long timeout', "test('x', () => run(), 60_000);\nit('y', () => run(), { timeout: 30_000 });"],
    ['a size argument that is not a timeout', 'expectLinearWork((n) => reads(n), 1000);'],
    ['a ratio', 'expect(ratio).toBeLessThan(10);'],
    ['a test name', "describe('Performance Benchmarks', () => {});"],
    ['a regular expression', "const re = /a(b)c/g;\ntest('x', () => run(re), 60_000);"],
    ['a long timeout through a constant', "const LIMIT = 60_000;\ntest('x', () => run(), LIMIT);\nconst T = 30 * 1000;\nit('y', () => run(), { timeout: T });"],
    ['a test function given by name', "test('x', runCase);\nit.each([[1]])('y %d', runCase);"],
  ];
  for (const [name, source] of notReported) {
    test(`does not report ${name}`, () => {
      expect(stopwatchFindings(source)).toEqual([]);
    });
  }

  test('reports a clock in a helper file that a test imports', () => {
    const dir = mkdtempSync(join(tmpdir(), 'no-stopwatch-'));
    try {
      mkdirSync(join(dir, 'helpers'));
      writeFileSync(join(dir, 'helpers', 'zz-clock.ts'), 'export const elapsedMs = (f: () => void) => {\n  const s = performance.now();\n  f();\n  return performance.now() - s;\n};\n');
      writeFileSync(join(dir, 'x.test.ts'), "import { elapsedMs } from './helpers/zz-clock';\nexpect(elapsedMs(run)).toBeLessThan(5);\n");
      const files = reachableFiles([join(dir, 'x.test.ts')]);
      const helper = files.find((f) => f.endsWith('zz-clock.ts'));
      expect(helper).toBeDefined();
      expect(stopwatchFindings(readFileSync(helper ?? '', 'utf8')).length).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('reports a helper that re-exports the timing helper, where a test imports it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'no-stopwatch-'));
    try {
      mkdirSync(join(dir, 'helpers'));
      writeFileSync(join(dir, 'helpers', 'timing.ts'), 'export const medianMs = (f: () => void) => {\n  const s = performance.now();\n  f();\n  return performance.now() - s;\n};\n');
      writeFileSync(join(dir, 'helpers', 'zz-reexport.ts'), "export * from './timing';\n");
      writeFileSync(join(dir, 'x.test.ts'), "import { medianMs as cost } from './helpers/zz-reexport';\nexpect(cost(run) / cost(run)).toBeLessThan(5);\n");
      const files = reachableFiles([join(dir, 'x.test.ts')]);
      const helper = files.find((f) => f.endsWith('zz-reexport.ts'));
      expect(helper).toBeDefined();
      expect(stopwatchFindings(readFileSync(helper ?? '', 'utf8'), helper)).toEqual(['the timing helper, imported by another name (line 1)']);
      expect(stopwatchFindings(readFileSync(join(dir, 'x.test.ts'), 'utf8'), join(dir, 'x.test.ts'))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('every test file name Bun runs is matched, and only *.test.ts is allowed', () => {
    for (const name of ['x.spec.ts', 'x.test.tsx', 'x_test.ts', 'x.test.js', 'x_spec.mjs', 'x.test.ts']) {
      expect(BUN_TEST_FILE.test(name)).toBe(true);
    }
    for (const name of ['x.spec.ts', 'x.test.tsx', 'x_test.ts', 'x.test.js']) expect(name.endsWith('.test.ts')).toBe(false);
    expect(BUN_TEST_FILE.test('helper.ts')).toBe(false);
  });
});
