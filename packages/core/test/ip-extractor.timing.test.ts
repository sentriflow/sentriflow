// packages/core/test/ip-extractor.timing.test.ts
//
// Time checks of ip-extractor.test.ts, run in the serial timing job
// (`bun run test:timing`) on every push and pull request. The first is the
// default run's original check, moved unchanged; the second compares four
// times the input with the input. ip-extractor.test.ts counts the work of the
// same calls in the default run.

import { describe, expect, test } from 'bun:test';
import { extractIPSummary } from '../src/ip';
import { scalingRatio } from './helpers/timing';

describe('extractIPSummary', () => {
  describe('security', () => {
    // T029: Test ReDoS protection
    test('should not hang on ReDoS-triggering IPv6 input', () => {
      // Create potentially malicious input that could trigger ReDoS
      const malicious = 'aaaa:'.repeat(100) + 'aaaa';
      const start = Date.now();
      extractIPSummary(malicious);
      const elapsed = Date.now() - start;
      // Should complete in less than 1 second
      expect(elapsed).toBeLessThan(1000);
    });

    test('ReDoS-triggering IPv6 input: four times the input within ten times the time', () => {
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
