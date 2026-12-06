// packages/core/test/incremental-parser.timing.test.ts
//
// Time check of incremental-parser.test.ts, run only by the serial timing job
// (`bun run test:timing`). The default run checks the parser's own stats for
// each edit instead.

import { describe, expect, test } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';

describe('IncrementalParser Performance', () => {
  test('should handle rapid sequential edits efficiently', () => {
    const parser = new IncrementalParser();

    let content = `
interface GigabitEthernet0/0
 description Original
 ip address 10.0.0.1 255.255.255.0
`;

    // Simulate typing - many rapid small edits
    const editCount = 20;
    const times: number[] = [];

    for (let i = 0; i < editCount; i++) {
      const start = performance.now();
      content = content.replace('Original', `Edit ${i}`);
      parser.parse('doc1', content, i + 1);
      times.push(performance.now() - start);
    }

    const avgTime = times.reduce((a, b) => a + b, 0) / times.length;

    // Each parse should be fast (under 50ms for small content)
    expect(avgTime).toBeLessThan(50);
  });
});
