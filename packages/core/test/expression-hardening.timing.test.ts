// packages/core/test/expression-hardening.timing.test.ts
//
// The time limit of expression-hardening.test.ts, run in the serial timing job
// (`bun run test:timing`) on every push and pull request. Security-critical test, never skipped or weakened: the
// assertion is unchanged; expression-hardening.test.ts keeps the limit errors
// and counts the items an oversized join reads, in the default run.

import { describe, expect, test } from 'bun:test';
import { lexLine } from '../src';
import type { ConfigNode } from '../src/types/ConfigNode';
import { ExpressionLimitError } from '../src/json-rules/ExpressionInterpreter';
import { createExpressionEvaluator } from '../src/json-rules/ExpressionEvaluator';

function fakeNode(id: string): ConfigNode {
    return {
        id,
        type: 'command',
        rawText: id,
        params: id.split(' '),
        words: lexLine(id).words,
        children: [],
        source: 'base',
        loc: { startLine: 1, endLine: 1 },
        indent: 0,
    };
}

/** Run `fn` and return how long it took in milliseconds. */
function timed(fn: () => void): number {
    const start = performance.now();
    fn();
    return performance.now() - start;
}

describe('Expression budget: string and array amplification', () => {
    const node = fakeNode('interface Gi0/1');
    const A = '"aaaaaaaaaaaaaaaaaaaa"'; // 20 characters
    const S = `.split("").join(${A})`;

    test('chained split/join is stopped before it builds an oversized string', () => {
        // The third step would join 8380 items into ~170k characters
        const expr = `${A}${S}${S}${S}.length > 0`;
        const evaluator = createExpressionEvaluator();
        const ms = timed(() => {
            expect(() => evaluator.evaluate(expr, node)).toThrow(ExpressionLimitError);
        });
        expect(ms).toBeLessThan(1000);
    });
});
