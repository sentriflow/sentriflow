// packages/core/test/secret-projections.timing.test.ts
//
// The time checks of the one span function, run in the serial timing job (`bun run test:timing`): a long
// one-line XML document whose every element holds a blob that runs on over its closing tag, so each span
// gets a tail. Reading its spans grows linearly with the line.

import { describe, expect, test } from 'bun:test';
import { maskSecretText, maskSecretWords } from '../src';
import { secretSpans } from '../src/engine/secrets/spans';
import { scalingRatio } from './helpers/timing';

describe('the span function stays fast on long lines', () => {
  const UNIT = '<entry name="u"><phash>$1$ab$cdefgh</phash></entry>';
  const BASE = 4_000;
  const cases: Array<[string, (line: string) => unknown]> = [
    ['spans', (line) => secretSpans(line)],
    ['masked text', (line) => maskSecretText(line)],
    ['masked words', (line) => maskSecretWords(line)],
  ];
  for (const [name, run] of cases) {
    test(`${name} of a one-line document of blobs that run over their closing tags`, () => {
      const small = UNIT.repeat(BASE);
      const big = UNIT.repeat(4 * BASE);
      expect(secretSpans(small).length).toBe(BASE);
      const { small: smallMs, big: bigMs, ratio } = scalingRatio(() => run(small), () => run(big), 3);
      // linear work gives a ratio near 4, quadratic near 16
      expect(ratio, `1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`).toBeLessThan(10);
      expect(bigMs).toBeLessThan(3000); // loose safety cap
    }, 60_000);
  }
});
