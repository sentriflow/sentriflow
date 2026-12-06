/**
 * No stopwatch in the default test run. A test there measures work (counted
 * reads, output size, calls); a check that reads a clock lives in a
 * `*.timing.test.ts` file, which only the serial timing job runs
 * (`bun run test:timing`). The only exceptions are clock reads in files that
 * decision 0014 protects, each pinned to its count here.
 */
import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const ROOT = join(import.meta.dir, '..', '..');

/** Test files whose assertions decision 0014 protects. */
const PROTECTED_0014: readonly string[] = [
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
 * Clock reads allowed in the default run, with their exact count per file.
 * `secret-mask.test.ts`: a rule spins past the engine's 1 ms rule timeout to
 * check that timeout logs carry masked node ids; nothing is asserted on time.
 */
const ALLOWED: Readonly<Record<string, number>> = {
  'packages/core/test/secret-mask.test.ts': 2,
};

/** A clock read: `performance.now(`, an elapsed `Date.now() -`, hrtime, Bun's nanosecond clock, or the timing helper. */
const CLOCK = /performance\.now\(|Date\.now\(\)\s*-|process\.hrtime|Bun\.nanoseconds\(|helpers\/timing['"]/g;

/** This file names the patterns it looks for. */
const SELF = 'tests/scripts/no-stopwatch.test.ts';

const SKIP_DIRS = new Set(['node_modules', 'dist', 'out', '.git', '.astro', '.next']);

function testFiles(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) testFiles(join(dir, entry.name), found);
    } else if (entry.name.endsWith('.test.ts') && !entry.name.endsWith('.timing.test.ts')) {
      found.push(relative(ROOT, join(dir, entry.name)).split(sep).join('/'));
    }
  }
  return found;
}

function clockReads(): Map<string, number> {
  const reads = new Map<string, number>();
  for (const top of ['packages', 'tests']) {
    for (const file of testFiles(join(ROOT, top))) {
      if (file === SELF) continue;
      const count = readFileSync(join(ROOT, file), 'utf8').match(CLOCK)?.length ?? 0;
      if (count > 0) reads.set(file, count);
    }
  }
  return reads;
}

describe('no stopwatch in the default test run', () => {
  test('no default-run test file reads a clock for an assertion', () => {
    const found = Object.fromEntries([...clockReads()].sort(([a], [b]) => a.localeCompare(b)));
    expect(found).toEqual({ ...ALLOWED });
  });

  test('the allowlist names only files protected by 0014', () => {
    for (const file of Object.keys(ALLOWED)) expect(PROTECTED_0014).toContain(file);
  });

  test('the scan sees the test files of every package', () => {
    const files = new Set(testFiles(join(ROOT, 'packages')).map((f) => f.split('/')[1]));
    for (const pkg of ['core', 'rules-default', 'cli', 'vscode']) expect(files.has(pkg)).toBe(true);
  });
});
