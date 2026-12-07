// packages/core/test/sanitize-config.timing.test.ts
//
// Time checks of sanitize-config.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/index';
import { scalingRatio } from './helpers/timing';

describe('sanitizeConfig: the brief', () => {
  /** `blocks` interfaces with addresses spread over `nets` distinct public /24s. */
  const large = (blocks: number, nets: number): string => {
    const lines: string[] = [];
    for (let i = 0; i < blocks; i++) {
      const a = (2 * i) % nets;
      const b = (2 * i + 1) % nets;
      lines.push(
        `interface Ethernet${i}`,
        ` description link ${i} to site`,
        ` ip address 20.${a >> 8}.${a & 255}.1 255.255.255.0`,
        ` ip helper-address 20.${b >> 8}.${b & 255}.9`,
        '!'
      );
    }
    return `${lines.join('\n')}\n`;
  };

  test('linear on a large config', () => {
    // 50,000 lines with 12,000 distinct public /24s, and a quarter of it
    const run = (text: string) => () => sanitizeConfig(text, { vendorId: 'cisco-ios' });
    const { small, big, ratio } = scalingRatio(run(large(2_500, 3_000)), run(large(10_000, 12_000)), 3);
    expect(ratio, `1x=${small.toFixed(0)}ms 4x=${big.toFixed(0)}ms`).toBeLessThan(10);
  }, 120_000);
});

describe('sanitizeConfig: Task 5 review round 1', () => {
  test('a deep one-line brace document is read in time linear in its depth', () => {
    const run = (depth: number): (() => unknown) => {
      const text = `system { host-name r1; }\n${`${'a { '.repeat(depth)}${'}'.repeat(10)}\n`.repeat(40)}`;
      return () => sanitizeConfig(text, { vendorId: 'juniper-junos' });
    };
    // four times the depth within ten times the time (a copy of the block
    // stack per statement is quadratic in the depth)
    const { small, big, ratio } = scalingRatio(run(900), run(3600), 5);
    expect(ratio, `1x=${small.toFixed(0)}ms 4x=${big.toFixed(0)}ms`).toBeLessThan(10);
  }, 120_000);
});
