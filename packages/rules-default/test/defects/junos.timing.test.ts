// packages/rules-default/test/defects/junos.timing.test.ts
//
// Time checks of junos.test.ts, run only by the serial timing job
// (`bun run test:timing`). The time for an input is compared with the time
// for four times that input; no absolute limit.

import { describe, expect, test } from 'bun:test';
import { allRules } from '../../src/index';
import { runExample } from '../../examples';
import { scalingRatio } from '../../../core/test/helpers/timing';

const ruleOf = (id: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return rule;
};

const conf = (...rows: string[]): string => `${rows.join('\n')}\n`;

describe('Junos routing-options rules scale linearly', () => {
    /** n routing instances running BGP, and n static routes in the top-level routing-options. */
    const big = (n: number): string => {
        const rows = ['routing-options {', '    autonomous-system 65000;'];
        for (let i = 0; i < n; i++) rows.push(`    static { route 198.51.${(i >> 8) & 255}.${i & 255}/32 next-hop 192.0.2.1; }`);
        rows.push('}', 'routing-instances {');
        for (let i = 0; i < n; i++) {
            rows.push(`    VRF${i} {`, '        routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }', '        protocols { bgp { group X { neighbor 192.0.2.9; } } }', '    }');
        }
        rows.push('}');
        return conf(...rows);
    };
    for (const id of ['JUN-BGP-001', 'JUN-BGP-002']) {
        test(`${id}: 4N instances and routes take about 4 times N`, () => {
            const small = big(500);
            const large = big(2000);
            const { ratio } = scalingRatio(
                () => runExample(ruleOf(id), 'junos', small),
                () => runExample(ruleOf(id), 'junos', large),
                7
            );
            expect(ratio).toBeLessThan(12);
        }, 60_000);
    }
});
