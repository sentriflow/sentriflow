// packages/core/test/parser-vendors.timing.test.ts
//
// Time check of parser-vendors.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, getVendor } from '../src';
import { scalingRatio } from './helpers/timing';

describe('Nokia SR OS MD-CLI flat format', () => {
  test('long full-path lines are rebuilt in bounded time and memory', () => {
    // Lines of 1,000 one-letter tokens (2,000 bytes each): every token used to
    // become a trie node (4,800 lines gave 4.8 million of them, 3 GB, 8 s).
    // Time N lines against 4N: linear work gives a ratio near 4, quadratic near 16.
    const tail = Array.from({ length: 1000 }, (_, i) => String.fromCharCode(97 + (i % 26))).join(' ');
    const build = (n: number): string => Array.from({ length: n }, (_, i) => `/configure x${i} ${tail}`).join('\n');
    const N = 400;
    const parse = (text: string) => () => new SchemaAwareParser({ vendor: getVendor('nokia-sros') }).parse(text);
    const { small: smallMs, big: bigMs, ratio } = scalingRatio(parse(build(N)), parse(build(4 * N)), 3);
    expect(ratio, `N=${smallMs.toFixed(0)}ms 4N=${bigMs.toFixed(0)}ms`).toBeLessThan(10);
  }, 120_000);
});
