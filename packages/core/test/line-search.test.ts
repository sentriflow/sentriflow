// packages/core/test/line-search.test.ts
//
// LineSearch, which finds the line that ends a banner or another free-text block: every answer is the
// first line at or after `from` that satisfies the test, whether or not the search reads an index; a
// search that reads its index tests only the lines listed there; and the parser never searches from an
// earlier line than its last search, which the index relies on.

import { describe, expect, test } from 'bun:test';
import { Glob } from 'bun';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { type IndexedBy, LineSearch, firstAtOrAfter } from '../src/parser/lineSearch';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { getAvailableVendors, getVendor } from '../src/parser/vendors';

const FIXTURES = join(import.meta.dir, 'fixtures');
const VENDORS = getAvailableVendors();

/** A small seeded generator (mulberry32), so the generated searches are the same on every run. */
const seeded = (seed: number): (() => number) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

/** The codes of a line's UTF-16 code units, once each. */
const codes = (line: string): Set<number> => new Set(Array.from({ length: line.length }, (_, i) => line.charCodeAt(i)));

/** A search for a line that holds `unit`, with or without the index of the lines' units. */
const holding = (unit: string): [(line: string) => boolean, IndexedBy] => [
  (line) => line.includes(unit),
  { kind: 'holds', unit: unit.charCodeAt(0), units: codes },
];

/** Reads every line five times without a hit: more than four times the text, so later searches read their index. */
const readAll = (search: LineSearch): void => {
  for (let i = 0; i < 5; i++) expect(search.next(`all ${i}`, 0, () => false)).toBe(-1);
};

describe('LineSearch', () => {
  test('every answer is the first line at or after from that satisfies the test, with from never decreasing', () => {
    const units = ['a', 'b', 'c', 'd'];
    for (let seed = 1; seed <= 200; seed++) {
      const random = seeded(seed);
      const pick = (): string => units[Math.floor(random() * units.length)] ?? 'a';
      const lines = Array.from({ length: 5 + Math.floor(random() * 40) }, () =>
        Array.from({ length: Math.floor(random() * 4) }, pick).join('')
      );
      const search = new LineSearch(lines);
      // half the runs read the index from the first search on
      if (seed % 2 === 0) readAll(search);
      let from = 0;
      for (let q = 0; q < 60; q++) {
        const unit = pick();
        if (random() < 0.3) from += Math.floor(random() * 3);
        const [check, by] = holding(unit);
        const expected = lines.findIndex((line, j) => j >= from && check(line));
        expect(search.next(`holds ${unit}`, from, check, random() < 0.9 ? by : undefined)).toBe(expected);
      }
    }
  });

  test("the parser's searches never move from back, on every fixture and on generated banners", () => {
    const original = LineSearch.prototype.next;
    const last = new WeakMap<LineSearch, number>();
    let searches = 0;
    let decreasing = 0;
    LineSearch.prototype.next = function (this: LineSearch, ...args: Parameters<LineSearch['next']>): number {
      searches++;
      if (args[1] < (last.get(this) ?? 0)) decreasing++;
      last.set(this, args[1]);
      return original.apply(this, args);
    };
    try {
      for (const rel of new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })) {
        const vendorId = rel.split('/')[0] ?? '';
        if (!VENDORS.includes(vendorId)) continue;
        new SchemaAwareParser({ vendor: getVendor(vendorId) }).parse(readFileSync(join(FIXTURES, rel), 'utf8'));
      }
      const random = seeded(7);
      const pool = ['#', '%', '^', '^C', '\x03', '"', '\\', 'C', 'x', '\u4e00'];
      const pick = (): string => pool[Math.floor(random() * pool.length)] ?? '#';
      for (let d = 0; d < 200; d++) {
        const lines = Array.from({ length: 30 }, () =>
          random() < 0.4 ? `${random() < 0.3 ? ' ' : ''}banner motd ${pick()}${random() < 0.5 ? '' : ' x'}` : `${pick()} text ${pick()}`
        );
        for (const vendorId of ['cisco-ios', 'cisco-nxos', 'aruba-wlc', 'aruba-aosswitch', 'aruba-aoscx', 'arista-eos']) {
          new SchemaAwareParser({ vendor: getVendor(vendorId) }).parse(lines.join('\n'));
        }
      }
    } finally {
      LineSearch.prototype.next = original;
    }
    expect(searches).toBeGreaterThan(1000);
    expect(decreasing).toBe(0);
  });

  test('a search that reads its index tests only the lines listed for its unit, from its from to its hit', () => {
    // every third line holds `#`; the others hold other characters
    const n = 3000;
    const lines = Array.from({ length: n }, (_, j) => (j % 3 === 0 ? `# ${j}` : `text ${j}`));
    const search = new LineSearch(lines);
    readAll(search);
    let tested = 0;
    let searches = 0;
    for (let from = 1; from < n; from += 3) {
      // a new key each time, so no earlier answer is reused
      const found = search.next(`# from ${from}`, from, (line) => (tested++, line.startsWith('#')), {
        kind: 'holds',
        unit: '#'.charCodeAt(0),
        units: codes,
      });
      expect(found).toBe(from + 2 < n ? from + 2 : -1);
      searches++;
    }
    // one test per search: the line that ends it
    expect(tested).toBeLessThanOrEqual(searches);
  });

  test('an index lists a line once, however often it holds the unit', () => {
    const lines = ['x', 'y', '^'.repeat(1000), '^C'];
    const search = new LineSearch(lines);
    readAll(search);
    let tested = 0;
    const found = search.next('^C', 0, (line) => (tested++, line.includes('^C')), {
      kind: 'holds',
      unit: '^'.charCodeAt(0),
      units: codes,
    });
    expect(found).toBe(3);
    expect(tested).toBe(2);
  });

  test('the first listed line at or after from is found in a logarithmic number of reads', () => {
    const n = 4096;
    const sorted = Array.from({ length: n }, (_, i) => 3 * i);
    let reads = 0;
    const counted = new Proxy(sorted, {
      get(target, key, receiver) {
        if (typeof key === 'string' && /^\d+$/.test(key)) reads++;
        return Reflect.get(target, key, receiver) as unknown;
      },
    });
    for (const value of [-1, 0, 1, 2, 3, 1000, 6000, 3 * n - 3, 3 * n - 2, 3 * n + 5]) {
      const expected = sorted.findIndex((line) => line >= value);
      reads = 0;
      expect(firstAtOrAfter(counted, value)).toBe(expected === -1 ? n : expected);
      // log2(4096) + 1
      expect(reads).toBeLessThanOrEqual(13);
    }
  });
});
