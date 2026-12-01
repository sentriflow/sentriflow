// Regression tests for the corpus review (decision 0002 point 4, gecko#43) of the
// Cisco IOS and Arista EOS rules ported from the former commercial set
// (decision 0001 S3a). Each case is reduced from a corpus file whose finding was
// noise before the fix.

import { describe, expect, test } from 'bun:test';
import { RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { CiscoBgpTtlSecurity, CiscoLoginBannerNoDisclosure } from '../src/cisco/ios-rules';

const run = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const nodes = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
    return new RuleEngine().run(nodes, [rule]).filter((r) => r.ruleId === rule.id);
};
const failures = (rule: IRule, config: string, vendor?: VendorSchema) =>
    run(rule, config, vendor).filter((r) => !r.passed);

describe('Cisco IOS (ported)', () => {
    test('CISCO-BGP-003: iBGP and ebgp-multihop peers are not asked for GTSM', () => {
        const config = `router bgp 65000
 neighbor 10.0.0.2 remote-as 65000
 neighbor 198.51.100.1 remote-as 65010
 neighbor 198.51.100.1 ebgp-multihop 2
`;
        expect(failures(CiscoBgpTtlSecurity, config)).toEqual([]);
        const singleHop = `${config} neighbor 192.0.2.1 remote-as 65001\n`;
        expect(failures(CiscoBgpTtlSecurity, singleHop).map((r) => r.message)).toEqual([
            'eBGP peers without TTL security (GTSM): 192.0.2.1. Configure "neighbor <ip> ttl-security hops 1".',
        ]);
    });

    test('CISCO-MGMT-008: the IOSv evaluation banner names the platform', () => {
        const config = `banner login ^C
* IOSv is strictly limited to use for evaluation, demonstration and IOS  *
* education. IOSv is provided as-is and is not supported by Cisco's      *
^C
`;
        expect(failures(CiscoLoginBannerNoDisclosure, config)).toHaveLength(1);
    });
});

