// packages/core/test/suppression-glob-perf.test.ts
//
// Suppression-file matching must not be slower than in 0.14.0 for large
// suppression files. The time comparison with the 0.14.0 matcher
// (test/helpers/glob-0.14.0.ts) is in suppression-glob-perf.timing.test.ts;
// here each case checks that both matchers give the same answers on the same
// work. The work is what a scan does per file: every entry's `file` is matched
// against the file's path.

import { describe, expect, test } from 'bun:test';
import { matchSuppressionGlob } from '../src';
import { matchSuppressionGlob as matchSuppressionGlob0140 } from './helpers/glob-0.14.0';
import { matchersBuiltForTests } from '../src/suppressions/glob';

const FILES = Array.from({ length: 300 }, (_, i) => `r${i}.cfg`);

/** Matches every pattern against every file, as a scan of FILES does. */
function scan(match: (pattern: string, path: string) => boolean, patterns: readonly string[]): number {
  let hits = 0;
  for (const file of FILES) {
    for (const pattern of patterns) if (match(pattern, file)) hits++;
  }
  return hits;
}

/** Both matchers give the same answers; returns the number of hits. */
function sameAnswers(patterns: readonly string[]): number {
  const hits = scan(matchSuppressionGlob, patterns);
  expect(hits).toBe(scan(matchSuppressionGlob0140, patterns));
  return hits;
}

describe('suppression matching is no slower than 0.14.0', () => {
  test('5000 plain entries over 300 files', () => {
    const patterns = Array.from({ length: 5000 }, (_, i) => `site${i}/dev${i}.cfg`);
    patterns.push('r7.cfg');
    expect(sameAnswers(patterns)).toBe(1);
  }, 60_000);

  test('600 folder globs over 300 files: kept compiled, unlike 0.14.0', () => {
    // 0.14.0 dropped every compiled pattern once it held 500, so 600 globs
    // were compiled again for every file; the cache now keeps them.
    const patterns = Array.from({ length: 600 }, (_, i) => `site${i}/**`);
    patterns.push('r1*.cfg');
    expect(sameAnswers(patterns)).toBe(111);
  }, 60_000);

  test('600 folder globs over 300 files: each glob is compiled once', () => {
    // The work 0.14.0 repeated: a pattern turned into a matcher again for
    // every file. New patterns, so no earlier test has compiled them.
    const patterns = Array.from({ length: 600 }, (_, i) => `once${i}/**`);
    patterns.push('once1*.cfg');
    const built = matchersBuiltForTests();
    scan(matchSuppressionGlob, patterns);
    expect(matchersBuiltForTests() - built).toBe(601);
    // A second scan compiles nothing
    scan(matchSuppressionGlob, patterns);
    expect(matchersBuiltForTests() - built).toBe(601);
  });
});
