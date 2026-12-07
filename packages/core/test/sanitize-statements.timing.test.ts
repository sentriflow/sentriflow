// packages/core/test/sanitize-statements.timing.test.ts
//
// Time checks of sanitize-statements.test.ts, run only by the serial timing
// job (`bun run test:timing`): four times the input within ten times the
// time, no absolute limit.

import { describe, expect, test } from 'bun:test';
import { identityValues } from '../src/sanitize/statements';
import { tokenize } from '../src/engine/secrets/tokens';
import { scalingRatio } from './helpers/timing';

const commentish = (line: string): boolean => /^\s*(?:!|#|;|\/\/|\/\*)/.test(line);

/** Every input whose time for `make(N)` is over ten times its time for `make(N / 4)`. */
function slowInputs(inputs: ReadonlyArray<(n: number) => string>, run: (text: string) => unknown, n: number): string[] {
  const slow: string[] = [];
  inputs.forEach((make, i) => {
    const small = make(n / 4);
    const big = make(n);
    const r = scalingRatio(() => run(small), () => run(big));
    if (r.ratio >= 10) slow.push(`input ${i}: 1x=${r.small.toFixed(1)}ms 4x=${r.big.toFixed(1)}ms`);
  });
  return slow;
}

describe('linear time (fix round 1)', () => {
  const N = 16 * 1024;

  test('the tokenizer trims a long run of `;` or `{` in linear time', () => {
    // a run of `;` that is not at the end, in a token that ends in `;`, backtracks at every start
    const inputs = [
      (n: number) => ';'.repeat(n),
      (n: number) => `${';'.repeat(n)}x;`,
      (n: number) => `${'{'.repeat(n)}x{`,
      (n: number) => `"a"${';{'.repeat(n / 2)}x;`,
    ];
    expect(slowInputs(inputs, (text) => tokenize(text), N)).toEqual([]);
  }, 60_000);

  test('identityValues stays fast on 16 KiB lines', () => {
    const inputs = [
      (n: number) => `${';'.repeat(n)}x;`,
      (n: number) => `hostname ${';'.repeat(n)}x;`,
      (n: number) => `# ${'by '.repeat(n / 3)}RouterOS`,
      (n: number) => `! ${'a: '.repeat(n / 3)}`,
      (n: number) => ` subject-name ${'cn=a,'.repeat(n / 5)}`,
      (n: number) => ` base-dn ${'dc=a, '.repeat(n / 6)}`,
      (n: number) => ` base-dn dc=a${',x'.repeat(n / 2)}`,
    ];
    const run = (line: string) => identityValues(line, undefined, { keepText: false, comment: commentish(line) });
    expect(slowInputs(inputs, run, N)).toEqual([]);
  }, 60_000);
});
