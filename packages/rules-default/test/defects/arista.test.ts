// packages/rules-default/test/defects/arista.test.ts
// Arista rules from the rule defect register: each case reproduces a register
// row (the configurations are the register's reproductions) or pins the fixed
// behaviour around it.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, applySuppressions, parseInlineDirectives } from '@sentriflow/core';
import { allRules } from '../../src/index';
import { runExample } from '../../examples';
import { defectSuite, type DefectCase } from './cases';

// Register appendix A reproductions.
const NO_NTP = 'hostname sw1\nlogging host 192.0.2.10\n';
const NO_LOGGING = 'hostname sw1\nntp server 192.0.2.1\n';
const NO_BANNER = 'hostname sw1\nntp server 192.0.2.1\n';
const NO_CONSOLE_SECTION = 'hostname sw1\n';
const NO_AAA_LINE = 'hostname sw1\nusername admin privilege 15 secret sha512 $6$abc\n';
const NO_CP_SECTION = 'hostname sw1\n';

const ABSENCE_RULES = [
    'ARI-SYS-002',
    'ARI-SYS-003',
    'ARI-SYS-004',
    'ARISTA-MGMT-013',
    'ARISTA-MGMT-007',
    'ARISTA-CTRL-001',
] as const;

const task1: DefectCase[] = [
    // ARI-SYS-002: NTP server
    { rule: 'ARI-SYS-002', vendor: 'arista', name: 'no-ntp', config: NO_NTP, expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'ARI-SYS-002', vendor: 'arista', name: 'vrf server', config: 'hostname sw1\nntp server vrf MGMT 192.0.2.1\n', expect: 'pass' },
    {
        rule: 'ARI-SYS-002',
        vendor: 'arista',
        name: 'ntp lines but no server',
        config: 'hostname sw1\nntp local-interface Management1\nntp authenticate\n',
        expect: { fail: 1, level: 'warning', absent: true, lines: [0], results: 1 },
    },
    // ARI-SYS-003: log host
    { rule: 'ARI-SYS-003', vendor: 'arista', name: 'no-logging', config: NO_LOGGING, expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'ARI-SYS-003', vendor: 'arista', name: 'vrf host', config: 'hostname sw1\nlogging vrf MGMT host 192.0.2.10\n', expect: 'pass' },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'logging lines but no host',
        config: 'hostname sw1\nlogging buffered 10000\nlogging console errors\n',
        expect: { fail: 1, level: 'warning', absent: true, lines: [0], results: 1 },
    },
    // ARI-SYS-004: banner
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'no-banner', config: NO_BANNER, expect: { fail: 1, level: 'info', absent: true, lines: [0] } },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'login banner', config: 'hostname sw1\nbanner login\nAuthorized access only\nEOF\n', expect: 'pass' },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'motd banner', config: 'hostname sw1\nbanner motd\nAuthorized access only\nEOF\n', expect: 'pass' },
    // ARISTA-MGMT-013: console idle timeout
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'no-console-section',
        config: NO_CONSOLE_SECTION,
        expect: { fail: 1, level: 'warning', absent: true, lines: [0] },
    },
    { rule: 'ARISTA-MGMT-013', vendor: 'arista', name: 'idle-timeout 10', config: 'management console\n   idle-timeout 10\n', expect: 'pass' },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'section without idle-timeout',
        config: 'hostname sw1\nmanagement console\n   exec-timeout 5\n',
        expect: { fail: 1, level: 'warning', absent: false, lines: [1] },
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 0',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 0\n',
        expect: { fail: 1, level: 'warning', absent: false, message: /disabled/, lines: [1] },
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 60',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 60\n',
        expect: { fail: 1, level: 'warning', absent: false, message: /60 minutes/, lines: [1] },
    },
    // ARISTA-MGMT-007: login authentication
    { rule: 'ARISTA-MGMT-007', vendor: 'arista', name: 'no-aaa-line', config: NO_AAA_LINE, expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'ARISTA-MGMT-007', vendor: 'arista', name: 'tacacs then local', config: 'aaa authentication login default group tacacs+ local\n', expect: 'pass' },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'explicit local only',
        config: 'hostname sw1\naaa authentication login default local\n',
        expect: { fail: 1, level: 'warning', absent: false, lines: [1] },
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'only a console list',
        config: 'hostname sw1\naaa authentication login console group tacacs+ local\n',
        expect: { fail: 1, level: 'warning', absent: true, lines: [0] },
    },
    // ARISTA-CTRL-001: control-plane ACL
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'no-cp-section',
        config: NO_CP_SECTION,
        expect: { fail: 1, level: 'warning', absent: true, message: /default-control-plane-acl/, lines: [0] },
    },
    { rule: 'ARISTA-CTRL-001', vendor: 'arista', name: 'ip access-group in', config: 'system control-plane\n   ip access-group CP-ACL in\n', expect: 'pass' },
    { rule: 'ARISTA-CTRL-001', vendor: 'arista', name: 'vrf access-group', config: 'hostname sw1\nsystem control-plane\n   ip access-group CP-ACL vrf MGMT in\n', expect: 'pass' },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'section without ACL',
        config: 'hostname sw1\nsystem control-plane\n   tcp mss ceiling ipv4 1344\n',
        expect: { fail: 1, level: 'warning', absent: false, message: /default-control-plane-acl/, lines: [1] },
    },
    {
        // EOS 4.20 writes the section as "control-plane" (later "system control-plane").
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'older control-plane section',
        config: 'hostname sw1\ncontrol-plane\n   ip access-group CP-ACL in\n',
        expect: 'pass',
    },
];

defectSuite('Arista absence rules (Task 1)', task1);

const ruleOf = (id: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`no rule ${id}`);
    return rule;
};

describe('Arista absence rules: whole configuration only', () => {
    // A fragment (one interface stanza linted in the editor) is not evidence
    // that a setting is missing: no absent finding, at most one result, at the
    // first statement.
    const FRAGMENT = 'interface Ethernet1\n   description access\n';
    for (const id of ABSENCE_RULES) {
        test(`${id} passes a fragment, once, at its first statement`, () => {
            const results = runExample(ruleOf(id), 'arista', FRAGMENT);
            expect(results.filter((r) => !r.passed)).toEqual([]);
            expect(results.length).toBeLessThanOrEqual(1);
            for (const r of results) expect(r.loc?.startLine).toBe(0);
        });
    }

    // A whole configuration lacking everything: one failure per rule, at the
    // first statement, never per node.
    const WHOLE = 'hostname sw1\ninterface Ethernet1\n   description access\ninterface Ethernet2\n   shutdown\n';
    for (const id of ABSENCE_RULES) {
        test(`${id} reports once on a whole configuration`, () => {
            const results = runExample(ruleOf(id), 'arista', WHOLE);
            expect(results.length).toBe(1);
            const [r] = results;
            expect(r?.passed).toBe(false);
            expect(r?.absent).toBe(true);
            expect(r?.loc?.startLine).toBe(0);
            // Anchored on a real statement, never on the parser's virtual_root.
            expect(r?.nodeId).toBe('hostname sw1');
        });
    }

    test('a comment before the first statement does not move the anchor', () => {
        const results = runExample(ruleOf('ARI-SYS-002'), 'arista', `! device: sw1\n${NO_NTP}`);
        expect(results.map((r) => [r.passed, r.loc?.startLine, r.nodeId])).toEqual([[false, 1, 'hostname sw1']]);
    });

    test('the anchor line is masked when it holds a secret', () => {
        const config = 'username admin privilege 15 secret 0 Cleartext1\nhostname sw1\n';
        const [r] = runExample(ruleOf('ARISTA-MGMT-007'), 'arista', config);
        expect(r?.absent).toBe(true);
        expect(r?.nodeId).not.toContain('Cleartext1');
    });
});

describe('Arista absence rules: inline suppression', () => {
    test('a disable directive at the top of the file suppresses the absent finding', () => {
        const config = `! sentriflow-disable ARI-SYS-002\n${NO_NTP}`;
        const results = runExample(ruleOf('ARI-SYS-002'), 'arista', config);
        expect(results.filter((r) => !r.passed).length).toBe(1);
        const { kept, suppressed } = applySuppressions(results, {
            inline: parseInlineDirectives(config, AristaEOSSchema),
            sourceText: config,
        });
        expect(kept.filter((r) => !r.passed)).toEqual([]);
        expect(suppressed.map((s) => s.result.ruleId)).toEqual(['ARI-SYS-002']);
    });
});
