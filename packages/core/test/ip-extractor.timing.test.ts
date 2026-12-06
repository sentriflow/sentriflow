// packages/core/test/ip-extractor.timing.test.ts
//
// Time check of ip-extractor.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, test } from 'bun:test';
import { extractIPSummary } from '../src/ip';
import { scalingRatio } from './helpers/timing';

describe('extractIPSummary', () => {
  describe('security', () => {
    // T029: ReDoS protection
    test('should not hang on ReDoS-triggering IPv6 input', () => {
      // Input that could trigger ReDoS, at 4,000 and 16,000 groups
      const run = (groups: number) => {
        const malicious = 'aaaa:'.repeat(groups) + 'aaaa';
        return () => extractIPSummary(malicious);
      };
      const { small, big, ratio } = scalingRatio(run(4_000), run(16_000));
      expect(ratio, `1x=${small.toFixed(1)}ms 4x=${big.toFixed(1)}ms`).toBeLessThan(10);
    }, 60_000);
  });
});
