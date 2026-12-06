// packages/core/test/set-format.timing.test.ts
//
// Time check of set-format.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, it } from 'bun:test';
import { SchemaAwareParser, getVendor } from '../src';
import { scalingRatio } from './helpers/timing';

describe('Set-format values quoted over several lines', () => {
  it('many unclosed quotes stay linear', () => {
    // Each line opens a value (`\"` is not an escape outside quotes) and none
    // closes one or stops a continuation (upper case), so scanning ahead from
    // every line would be quadratic.
    const text = (n: number): string => Array.from({ length: n }, (_, i) => `SET a${i} b \\"`).join('\n');
    const parse = (t: string) => () => new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(t);
    const { small: smallMs, big: bigMs, ratio } = scalingRatio(parse(text(5000)), parse(text(20000)));
    expect(ratio, `1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`).toBeLessThan(10);
  }, 60_000);
});
