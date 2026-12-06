// packages/rules-default/test/message-masking.test.ts
//
// Messages print the words beside a secret that are not secret values
// (password policy and user-level words, algorithm names), and never the
// secret itself.

import { describe, expect, test } from 'bun:test';
import type { RuleResult } from '@sentriflow/core';
import { allRules } from '../src/index';
import { runExample, type ExampleVendor } from '../examples';

const results = (id: string, vendor: ExampleVendor, config: string): RuleResult[] => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return runExample(rule, vendor, config);
};

const failures = (id: string, vendor: ExampleVendor, config: string): RuleResult[] =>
    results(id, vendor, config).filter((r) => !r.passed);

const messageOf = (id: string, vendor: ExampleVendor, config: string): string => {
    const found = failures(id, vendor, config);
    expect(found.length).toBeGreaterThan(0);
    return found.map((r) => r.message).join('\n');
};

describe('messages show words that are not secret values', () => {
    test('ARU-HARD-002 names the password complexity context', () => {
        const config = 'hostname core-sw-01\npassword complexity\n    minimum-length 8\ninterface 1/1/1\n    no shutdown\n';
        const found = failures('ARU-HARD-002', 'aoscx', config);
        expect(found.map((r) => [r.loc?.startLine, r.message])).toEqual([
            [1, 'Password complexity is not enabled: add "enable" in the password complexity context.'],
        ]);
    });

    test('AOSSW-SEC-004 shows the user level and masks the password', () => {
        const message = messageOf('AOSSW-SEC-004', 'aosswitch', 'password all plaintext Example-Key-1\n');
        expect(message).toContain('password all plaintext ****');
        expect(message).not.toContain('Example-Key-1');
    });

    test('CISCO-SEC-001 quotes "password encryption aes" and masks the key', () => {
        const message = messageOf('CISCO-SEC-001', 'cisco', 'password encryption aes\nntp authentication-key 1 md5 plainkey\n');
        expect(message).toContain('"password encryption aes"');
        expect(message).not.toContain('plainkey');
    });

    test('HUAWEI-SYS-006 names the algorithm', () => {
        const message = messageOf('HUAWEI-SYS-006', 'huawei', 'snmp-agent usm-user v3 monitor authentication-mode sha\n');
        // The rule prints the algorithm in upper case
        expect(message).toMatch(/\bsha\b/i);
        expect(message).not.toContain('****');
    });
});

describe('messages mask the secrets beside those words', () => {
    test('HUAWEI-SYS-003 masks the community of an undo line', () => {
        const found = results('HUAWEI-SYS-003', 'huawei', 'snmp-agent\n undo community read Example-Key-1\n');
        expect(found.length).toBeGreaterThan(0);
        for (const r of found) expect(JSON.stringify(r)).not.toContain('Example-Key-1');
    });

    test('HUAWEI-SYS-003 names the default community public', () => {
        const message = messageOf('HUAWEI-SYS-003', 'huawei', 'snmp-agent\n undo community read public\n');
        expect(message).toContain('public');
    });

    test('HUAWEI-SYS-006 masks a key that follows the algorithm', () => {
        const found = results('HUAWEI-SYS-006', 'huawei', 'snmp-agent usm-user v3 monitor authentication-mode md5 S3cret-Example\n');
        expect(found.length).toBeGreaterThan(0);
        for (const r of found) expect(r.message).not.toContain('S3cret-Example');
    });
});
