// packages/core/test/mikrotik-helpers.timing.test.ts
//
// Time check of mikrotik-helpers.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, test } from 'bun:test';
import { hasProperty, parseProperty } from '../src/helpers/mikrotik';
import { scalingRatio } from './helpers/timing';

describe('quoted values hide the text inside them', () => {
  test('long runs of quotes and backslashes stay fast', () => {
    const cases: Array<[string, (n: number) => () => unknown]> = [
      ['a run of quotes', (n) => () => parseProperty('add .a=1 ' + '"'.repeat(n) + ' x=1', 'x')],
      ['a run of backslashes', (n) => () => parseProperty('add comment="' + '\\'.repeat(n), 'comment')],
      ['an unclosed value of settings', (n) => () => hasProperty('add comment="' + 'a disabled=yes '.repeat(n / 8), 'disabled')],
    ];
    for (const [name, run] of cases) {
      const { small, big, ratio } = scalingRatio(run(12_500), run(50_000));
      expect({ name, ratio, under: ratio < 10 }, `1x=${small.toFixed(1)}ms 4x=${big.toFixed(1)}ms`).toMatchObject({ name, under: true });
    }
  }, 60_000);
});
