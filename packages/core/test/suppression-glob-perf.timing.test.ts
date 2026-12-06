// packages/core/test/suppression-glob-perf.timing.test.ts
//
// Time checks of suppression-glob-perf.test.ts, run only by the serial timing
// job (`bun run test:timing`). Suppression-file matching must not be slower
// than in 0.14.0 for large suppression files. Each case times the current
// matcher and the 0.14.0 matcher (test/helpers/glob-0.14.0.ts) on the same
// work, as the median of several runs, and compares them. The work is what a
// scan does per file: every entry's `file` is matched against the file's path.

import { describe, expect, test } from 'bun:test';
import { matchSuppressionGlob } from '../src';
import { matchSuppressionGlob as matchSuppressionGlob0140 } from './helpers/glob-0.14.0';
import { medianMs } from './helpers/timing';

const FILES = Array.from({ length: 300 }, (_, i) => `r${i}.cfg`);

/** Matches every pattern against every file, as a scan of FILES does. */
function scan(match: (pattern: string, path: string) => boolean, patterns: readonly string[]): number {
  let hits = 0;
  for (const file of FILES) {
    for (const pattern of patterns) if (match(pattern, file)) hits++;
  }
  return hits;
}

function ratio(patterns: readonly string[]): { now: number; before: number; ratio: number } {
  // same answers first
  expect(scan(matchSuppressionGlob, patterns)).toBe(scan(matchSuppressionGlob0140, patterns));
  const before = medianMs(() => scan(matchSuppressionGlob0140, patterns), 7, 2);
  const now = medianMs(() => scan(matchSuppressionGlob, patterns), 7, 2);
  return { now, before, ratio: now / Math.max(before, 5) };
}

describe('suppression matching is no slower than 0.14.0', () => {
  test('5000 plain entries over 300 files', () => {
    const patterns = Array.from({ length: 5000 }, (_, i) => `site${i}/dev${i}.cfg`);
    patterns.push('r7.cfg');
    const r = ratio(patterns);
    expect(r.ratio).toBeLessThan(1.5);
  }, 60_000);

  test('600 folder globs over 300 files: kept compiled, unlike 0.14.0', () => {
    // 0.14.0 dropped every compiled pattern once it held 500, so 600 globs
    // were compiled again for every file; the cache now keeps them.
    const patterns = Array.from({ length: 600 }, (_, i) => `site${i}/**`);
    patterns.push('r1*.cfg');
    const r = ratio(patterns);
    expect(r.ratio).toBeLessThan(0.5);
  }, 60_000);
});
