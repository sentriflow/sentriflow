// packages/core/test/long-lines.timing.test.ts
//
// Time check of long-lines.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, getVendor, MAX_LINE_LENGTH } from '../src';
import { scalingRatio } from './helpers/timing';

describe('Line length limit fits real configurations', () => {
  test('brace statements at the limit are tokenized in linear time', () => {
    // Whitespace inside a statement was the worst case: the tokenizer trimmed
    // the statement so far at every character
    const text = (width: number): string => {
      const statement = `    description a${' '.repeat(width)}b;`;
      return Array.from({ length: 40 }, () => `system {\n${statement}\n}`).join('\n');
    };
    const small = text((MAX_LINE_LENGTH - 40) / 4);
    const big = text(MAX_LINE_LENGTH - 40);
    const parse = (t: string) => () => new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(t);
    const { small: smallMs, big: bigMs, ratio } = scalingRatio(parse(small), parse(big));
    expect(ratio, `1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`).toBeLessThan(10);
  }, 60_000);
});
