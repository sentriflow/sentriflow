// packages/rules-default/test/snmp-and-ike-masking.test.ts
//
// The secret-storage rules that build a finding's path from the statements above a key mask a value
// after `ike-key` in it.

import { describe, expect, test } from 'bun:test';
import { RuleSet, getVendor, scan, type RuleResult } from '@sentriflow/core';
import { allRules } from '../src/index';
import { K1, K2 } from '../../core/test/helpers/every-path';

const resultsOf = (id: string, text: string, vendorId: string): RuleResult[] => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return scan(text, { rules: new RuleSet([rule]), vendor: getVendor(vendorId) }).results;
};

describe('ike-key in findings', () => {
    test('JUN-SEC-002 and NOKIA-SEC-003 mask a value after ike-key in a finding\'s path', () => {
        const cases: Array<[string, string, string]> = [
            ['JUN-SEC-002', 'juniper-junos', `security {\n    ike {\n        ike-key ${K2} {\n            pre-shared-key ascii-text ${K1};\n        }\n    }\n}\n`],
            ['NOKIA-SEC-003', 'nokia-sros', `configure\n    ipsec\n        ike-key ${K2}\n            pre-shared-key "${K1}"\n        exit\n    exit\nexit\n`],
        ];
        for (const [id, vendor, text] of cases) {
            const found = resultsOf(id, text, vendor).filter((r) => !r.passed);
            expect([id, found.length > 0]).toEqual([id, true]);
            for (const r of found) {
                for (const field of [r.message, r.nodeId, r.remediation ?? '']) {
                    expect([id, field.includes(K1), field.includes(K2)]).toEqual([id, false, false]);
                }
            }
        }
    });
});
