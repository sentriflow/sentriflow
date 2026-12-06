// packages/rules-default/test/cisco-reference-rules.timing.test.ts
//
// Time check of cisco-reference-rules.test.ts, run only by the serial timing
// job (`bun run test:timing`): four times the input within ten times the
// time, no absolute limit. The defects it pins were in the symbol table's own
// lists (a copy per lookup, a scan per undefined reference), which a count of
// tree reads does not see.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, RuleEngine, CiscoIOSSchema } from '@sentriflow/core';
import type { ConfigNode } from '@sentriflow/core';
import {
    CiscoUndefinedFilterAcl,
    CiscoUndefinedAclReference,
    CiscoUndefinedRouteMap,
    CiscoUndefinedPrefixList,
    CiscoUnusedObject,
} from '../src/cisco/ios-rules';
import { scalingRatio } from '../../core/test/helpers/timing';

const REFERENCE_RULES = [
    CiscoUndefinedFilterAcl,
    CiscoUndefinedAclReference,
    CiscoUndefinedRouteMap,
    CiscoUndefinedPrefixList,
    CiscoUnusedObject,
];

describe('Cisco reference rules', () => {
    test('stay linear on many definitions and many undefined references', () => {
        // N lines of prefix lists (4 per list) and N/4 undefined references, half of
        // them differing from a defined list only in case. Time N against 4N: linear
        // work gives a ratio near 4, quadratic work near 16.
        const build = (n: number): ConfigNode[] => {
            const lines = ['hostname big'];
            for (let i = 0; i < n; i++) {
                lines.push(`ip prefix-list PL-${Math.floor(i / 4)} seq ${((i % 4) + 1) * 5} permit 10.${(i >> 8) & 255}.${i & 255}.0/24`);
            }
            lines.push('router bgp 65000', ' address-family ipv4');
            for (let i = 0; i < n / 4; i++) lines.push(`  neighbor 192.0.2.1 prefix-list ${i % 2 ? 'MISSING-' : 'pl-'}${i} in`);
            return new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(lines.join('\n'));
        };
        const N = 5000;
        const small = build(N);
        const big = build(4 * N);
        const engine = new RuleEngine({ enableTimeoutProtection: false });
        const { small: smallMs, big: bigMs, ratio } = scalingRatio(
            () => engine.run(small, REFERENCE_RULES),
            () => engine.run(big, REFERENCE_RULES),
            3
        );
        expect(ratio, `N=${smallMs.toFixed(0)}ms 4N=${bigMs.toFixed(0)}ms`).toBeLessThan(10);
    }, 120_000);
});
