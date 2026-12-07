// packages/core/test/secret-mask.timing.test.ts
//
// The time checks of secret-mask.test.ts, run in the serial timing job
// (`bun run test:timing`) on every push and pull request. Security-critical test, never skipped or weakened: the
// assertions are unchanged; secret-mask.test.ts runs each case at both sizes
// and checks that the masked output grows linearly, in the default run.

import { describe, expect, test } from 'bun:test';
import { RuleEngine, SchemaAwareParser, getVendor, maskSecretText } from '../src';
import type { ConfigNode, IRule } from '../src';
import { scalingRatio } from './helpers/timing';

const parse = (vendor: string, text: string): ConfigNode[] =>
  new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);

/** A rule that reports every node with a fixed text that names common words, and the node id. */
const templated = (id: string, selector: string, text: (node: ConfigNode) => string): IRule => ({
  id,
  selector,
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({ passed: false, message: text(node), remediation: text(node), ruleId: id, nodeId: node.id, level: 'warning', loc: node.loc }),
});

describe('masking stays fast on long lines', () => {
  // Each case is a line built from `reps` copies of its unit: time 1x against 4x.
  // Linear work gives a ratio near 4, quadratic work near 16.
  const BASE = 4_000;
  const cases: Array<[string, (reps: number) => string]> = [
    ['long keyword-like words', (r) => `${'a'.repeat(r - 10)}-key x`],
    ['many -key words', (r) => 'route-key '.repeat(Math.ceil(r / 10))],
    ['many secret keywords', (r) => 'secret Ab1x '.repeat(Math.ceil(r / 12))],
    ['many communities', (r) => `snmp-server ${'community Ab1x '.repeat(Math.ceil(r / 15))}`],
    ['many name= settings', (r) => `/snmp community add ${'name=Ab1x '.repeat(Math.ceil(r / 10))}`],
    ['many quotes', (r) => 'secret "a\\" b '.repeat(Math.ceil(r / 12))],
  ];
  const echoAll: IRule = templated('T-ECHO', '', (n) => `${n.id} ${n.rawText}`);
  for (const [name, make] of cases) {
    test(name, () => {
      const prepare = (reps: number) => {
        const line = make(reps);
        const text = Array.from({ length: 40 }, () => line).join('\n') + '\n';
        return { line, nodes: parse('cisco-ios', text) };
      };
      const small = prepare(BASE);
      const big = prepare(4 * BASE);
      let count = 0;
      const timed = ({ line, nodes }: ReturnType<typeof prepare>) => () => {
        count = new RuleEngine().run(nodes, [echoAll]).length;
        for (let i = 0; i < 40; i++) maskSecretText(line);
      };
      const { small: smallMs, big: bigMs, ratio } = scalingRatio(timed(small), timed(big));
      expect(count).toBeGreaterThan(0);
      expect(ratio, `1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`).toBeLessThan(10);
      expect(bigMs).toBeLessThan(2000); // loose safety cap
    });
  }
});
