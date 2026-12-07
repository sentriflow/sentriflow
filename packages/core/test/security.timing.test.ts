// packages/core/test/security.timing.test.ts
//
// The time limit of security.test.ts, run in the serial timing job
// (`bun run test:timing`) on every push and pull request. Security-critical test: never skipped or weakened.
// The assertion is unchanged; security.test.ts keeps the node count and a bound on
// the parser's output size in the default run.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';

describe('Security: ReDoS Protection (M-2)', () => {
    test('parser handles many lines efficiently', () => {
        const parser = new SchemaAwareParser();
        // Use block starters so they don't get wrapped in virtual_root
        const lines = Array(1000).fill(0).map((_, i) => `interface GigabitEthernet${i}`);
        const config = lines.join('\n');

        const start = Date.now();
        const nodes = parser.parse(config);
        const elapsed = Date.now() - start;

        // Should complete quickly (under 1 second)
        expect(elapsed).toBeLessThan(1000);
        // Each interface block becomes a separate top-level node
        expect(nodes.length).toBe(1000);
    });
});
