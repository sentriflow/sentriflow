// packages/core/test/suppression-glob-linear.timing.test.ts
//
// Time checks of suppression-glob-linear.test.ts, run only by the serial
// timing job (`bun run test:timing`). Suppression-file `file` globs are
// matched in time linear in the path length (times the pattern length),
// whatever the pattern; and ordinary folder globs are no slower than the
// 0.15.0 matcher (test/helpers/glob-0.15.0.ts) beyond a small factor.

import { describe, expect, test } from 'bun:test';
import { matchSuppressionGlob } from '../src';
import { matchSuppressionGlob as matchSuppressionGlob0150 } from './helpers/glob-0.15.0';
import { medianMs } from './helpers/timing';

/** Calls per timed run, so one run takes milliseconds rather than microseconds. */
const CALLS = 200;

const PATHOLOGICAL: ReadonlyArray<{ name: string; pattern: string; path: (n: number) => string }> = [
  { name: '*a repeated, then b', pattern: '*a'.repeat(25) + 'b', path: (n) => 'a'.repeat(n) },
  { name: '**/ repeated, then x', pattern: '**/'.repeat(25) + 'x', path: (n) => 'a/'.repeat(n) + 'y' },
  {
    name: 'a* repeated, **, *b repeated',
    pattern: 'a*'.repeat(12) + '**' + '*b'.repeat(12),
    path: (n) => 'a'.repeat(n),
  },
  // The same with a trailing `*`, so the literal end of the pattern cannot
  // answer early and every path character goes through the token matcher.
  { name: '*a repeated, then b*', pattern: '*a'.repeat(25) + 'b*', path: (n) => 'a'.repeat(n) },
  { name: '**/ repeated, then x*', pattern: '**/'.repeat(25) + 'x*', path: (n) => 'a/'.repeat(n) + 'y' },
  {
    name: 'a* repeated, **, *b repeated, *',
    pattern: 'a*'.repeat(12) + '**' + '*b'.repeat(12) + '*',
    path: (n) => 'a'.repeat(n),
  },
];

describe('suppression globs match in linear time', () => {
  test('pathological patterns finish in linear time', () => {
    for (const { name, pattern, path } of PATHOLOGICAL) {
      const small = path(64);
      const big = path(256);
      const timeOf = (p: string) =>
        medianMs(() => {
          for (let i = 0; i < CALLS; i++) matchSuppressionGlob(pattern, p);
        }, 7, 2);
      const s = timeOf(small);
      const b = timeOf(big);
      // linear work gives about 4; the regular expression did not finish at n = 64.
      // The floor only keeps timer noise on a run of microseconds from failing
      // the test; a run that does reach the token matcher takes milliseconds.
      const ratio = b / Math.max(s, 0.25);
      expect({ name, ratio, under: ratio < 8 }).toMatchObject({ name, under: true });
    }
  }, 60_000);

  test('many folder globs sharing a prefix with the path: no slower than 0.15.0 beyond a small factor', () => {
    // 0.15.0 matched these with a regular expression, fast on ordinary globs;
    // the first linear matcher was 10 to 20 times slower on them. The time
    // stays within 5 times the 0.15.0 time (same process, so the ratio holds
    // on a loaded machine; today it is about 1).
    const files = Array.from({ length: 300 }, (_, i) => `configs/datacenter-east/site-${i}/core/rtr-${i}.cfg`);
    const patterns = [
      ...Array.from({ length: 150 }, (_, i) => `configs/datacenter-east/site-${i}/**`),
      ...Array.from({ length: 150 }, (_, i) => `configs/datacenter-east/site-${i}/**/*.cfg`),
      ...Array.from({ length: 150 }, (_, i) => `**/rtr-${i}.cfg`),
      ...Array.from({ length: 150 }, (_, i) => `configs/*/site-${i}/core/*.cfg`),
    ];
    const scan = (match: (pattern: string, path: string) => boolean): number => {
      let hits = 0;
      for (const file of files) for (const pattern of patterns) if (match(pattern, file)) hits++;
      return hits;
    };
    const before = medianMs(() => scan(matchSuppressionGlob0150), 7, 2);
    const now = medianMs(() => scan(matchSuppressionGlob), 7, 2);
    const ratio = now / Math.max(before, 5);
    expect({ before, now, under: ratio < 5 }).toMatchObject({ under: true });
  }, 60_000);
});
