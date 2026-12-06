// packages/core/test/suppression-glob-linear.test.ts
//
// Suppression-file `file` globs are matched in time linear in the path length
// (times the pattern length), whatever the pattern: no pattern can make a
// scan hang. The answers are those of the 0.15.0 matcher
// (test/helpers/glob-0.15.0.ts), which compiled each pattern to a regular
// expression and backtracked exponentially on patterns with many wildcards.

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
];

describe('suppression globs match in linear time', () => {
  test('pathological patterns finish in linear time', () => {
    for (const { name, pattern, path } of PATHOLOGICAL) {
      const small = path(64);
      const big = path(256);
      expect({ name, small: matchSuppressionGlob(pattern, small), big: matchSuppressionGlob(pattern, big) }).toEqual({
        name,
        small: false,
        big: false,
      });
      const timeOf = (p: string) =>
        medianMs(() => {
          for (let i = 0; i < CALLS; i++) matchSuppressionGlob(pattern, p);
        }, 7, 2);
      const s = timeOf(small);
      const b = timeOf(big);
      // linear work gives about 4; the regular expression did not finish at n = 64
      expect({ name, ratio: b / Math.max(s, 1), under: b / Math.max(s, 1) < 8 }).toMatchObject({ name, under: true });
    }
  }, 60_000);

  test('the same patterns still match where they should', () => {
    expect(matchSuppressionGlob('*a'.repeat(25) + 'b', 'a'.repeat(30) + 'b')).toBe(true);
    expect(matchSuppressionGlob('**/'.repeat(25) + 'x', 'a/'.repeat(40) + 'x')).toBe(true);
    expect(matchSuppressionGlob('**/'.repeat(25) + 'x', 'x')).toBe(true);
    expect(matchSuppressionGlob('a*'.repeat(12) + '**' + '*b'.repeat(12), 'a'.repeat(12) + '/' + 'b'.repeat(12))).toBe(true);
  });

  test('a line break in a name is an ordinary character, for ** too', () => {
    // 0.15.0 compiled ** to `.*`, which stops at a line break, so `lab/**` missed
    // `lab/a\nb.cfg` while `lab/**/*` matched it; both match now
    for (const pattern of ['lab/**', 'lab/**/*', 'lab/*', 'lab/a?b.cfg', '**']) {
      expect({ pattern, match: matchSuppressionGlob(pattern, 'lab/a\nb.cfg') }).toEqual({ pattern, match: true });
    }
    for (const pattern of ['lab/a', 'lab/*/x', 'prod/**']) {
      expect({ pattern, match: matchSuppressionGlob(pattern, 'lab/a\nb.cfg') }).toEqual({ pattern, match: false });
    }
  });
});

/** Pattern pieces of the answer comparison (`\\*` and `\\?` are escaped wildcards). */
const PIECES = ['a', 'b', '/', '*', '**', '**/', '?', '\\*', '\\?', '['] as const;
/** Path characters of the answer comparison. */
const PATH_CHARS = ['a', 'b', '/', '*', '?'] as const;

/** Every string of `alphabet` items joined, from 0 to `max` items long. */
function* words(alphabet: readonly string[], max: number): Generator<string> {
  let level: string[] = [''];
  yield '';
  for (let len = 1; len <= max; len++) {
    const next: string[] = [];
    for (const w of level) for (const a of alphabet) next.push(w + a);
    for (const w of next) yield w;
    level = next;
  }
}

/** A fixed pseudo-random sequence (mulberry32), so every run checks the same pairs. */
function seeded(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function* generatedPairs(): Generator<[string, string]> {
  // every pattern of up to 3 pieces against every path of up to 4 characters
  const shortPaths = [...words(PATH_CHARS, 4)];
  for (const pattern of words(PIECES, 3)) for (const path of shortPaths) yield [pattern, path];
  // and fixed random patterns of 4 to 6 pieces against paths of up to 6 characters
  const rand = seeded(0x5eed);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(rand() * items.length)] as T;
  for (let i = 0; i < 4000; i++) {
    const pieces = 4 + Math.floor(rand() * 3);
    let pattern = '';
    for (let k = 0; k < pieces; k++) pattern += pick(PIECES);
    for (let j = 0; j < 40; j++) {
      const len = Math.floor(rand() * 7);
      let path = '';
      for (let k = 0; k < len; k++) path += pick(PATH_CHARS);
      yield [pattern, path];
    }
  }
}

describe('answers of the linear matcher', () => {
  test('answers equal the 0.15.0 matcher', () => {
    let pairs = 0;
    let matches = 0;
    const differ: Array<[string, string, boolean]> = [];
    for (const [pattern, path] of generatedPairs()) {
      pairs++;
      const expected = matchSuppressionGlob0150(pattern, path);
      if (expected) matches++;
      if (matchSuppressionGlob(pattern, path) !== expected && differ.length < 20) differ.push([pattern, path, expected]);
    }
    expect(differ).toEqual([]);
    // the generator reaches both answers, many times
    expect(pairs).toBeGreaterThan(500_000);
    expect(matches).toBeGreaterThan(10_000);
    expect(pairs - matches).toBeGreaterThan(10_000);
  }, 60_000);
});
