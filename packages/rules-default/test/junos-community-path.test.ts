// packages/rules-default/test/junos-community-path.test.ts
//
// A Junos `community` section written outside `snmp` with a key below it is an SNMP community: a finding
// on the key prints the path to it, and neither the community nor the key shows there.

import { describe, expect, test } from 'bun:test';
import { RuleSet, getVendor, scan } from '@sentriflow/core';
import { allRules } from '../src/index';
import { K1, K2 } from '../../core/test/helpers/every-path';

const rules = new RuleSet(allRules);
const junos = getVendor('juniper-junos');

describe('a community outside snmp in a finding', () => {
    test("JUN-SEC-002 masks a community outside snmp in a finding's path", () => {
        for (const config of [
            `community ${K2} {\n    authentication-key ${K1};\n}`,
            `policy-options {\n    community ${K2} {\n        authentication-key ${K1};\n    }\n}`,
        ]) {
            const results = scan(config, { vendor: junos, rules, suppressions: false }).results;
            const found = results.filter((r) => r.ruleId === 'JUN-SEC-002' && !r.passed);
            expect(found).toHaveLength(1);
            expect(found[0]?.message).toContain('community **** authentication-key ****');
            for (const result of results) {
                for (const text of [result.message, result.nodeId, result.remediation ?? '']) {
                    expect(text).not.toContain(K2);
                    expect(text).not.toContain(K1);
                }
            }
        }
    });
});
