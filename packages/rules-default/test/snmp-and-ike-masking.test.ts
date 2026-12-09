// packages/rules-default/test/snmp-and-ike-masking.test.ts
//
// Sanitised SNMPv3 users keep the word `priv` after a key that looks like a keyword, so a scan of the
// sanitised text finds what a scan of the original finds; and the secret-storage rules that build a
// finding's path from the statements above a key mask a value after `ike-key` in it.

import { describe, expect, test } from 'bun:test';
import { RuleSet, getVendor, sanitizeConfig, scan, type RuleResult } from '@sentriflow/core';
import { allRules } from '../src/index';
import { K1, K2 } from '../../core/test/helpers/every-path';

const ALL = new RuleSet(allRules);

const failedIds = (text: string, vendorId: string): string[] =>
    scan(text, { rules: ALL, vendor: getVendor(vendorId) })
        .results.filter((r) => !r.passed)
        .map((r) => r.ruleId)
        .sort();

const resultsOf = (id: string, text: string, vendorId: string): RuleResult[] => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return scan(text, { rules: new RuleSet([rule]), vendor: getVendor(vendorId) }).results;
};

describe('SNMPv3 users and ike-key in findings', () => {
    test('scanning sanitised SNMPv3 users gives the findings of the original', () => {
        const cases: Array<[string, string]> = [
            ['cisco-ios', 'snmp-server group g1 v3 priv\nsnmp-server user u1 g1 v3 auth md5 example-auth-key priv des example-priv-key\n'],
            ['cisco-nxos', 'snmp-server user u1 network-admin auth md5 example-auth-key priv example-priv-key\n'],
            ['cisco-nxos', 'snmp-server user u1 network-admin auth sha example-auth-key priv aes-128 example-priv-key\n'],
        ];
        for (const [vendor, text] of cases) {
            const sanitised = sanitizeConfig(text, { vendorId: vendor }).text;
            expect(sanitised).not.toContain('example-auth-key');
            expect(sanitised).not.toContain('example-priv-key');
            expect([vendor, failedIds(sanitised, vendor)]).toEqual([vendor, failedIds(text, vendor)]);
        }
    });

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
