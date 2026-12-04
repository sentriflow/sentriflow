// packages/rules-default/test/defects/arista.test.ts
// Arista rules from the rule defect register: each case reproduces a register
// row (the configurations are the register's reproductions) or pins the fixed
// behaviour around it.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, applySuppressions, parseInlineDirectives } from '@sentriflow/core';
import { allRules } from '../../src/index';
import { runExample } from '../../examples';
import { defectSuite, type DefectCase, type Expect } from './cases';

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

/** A regex that matches exactly `text`. */
const exact = (text: string): RegExp => new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);

// Messages, pinned: they state the platform default and SARIF fingerprints hash them.
const MSG = {
    ntpAbsent:
        'No NTP server is configured: EOS synchronizes its clock only when the configuration has an "ntp server" line. Time synchronization is critical for logging and certificates.',
    ntpPass: 'NTP server is configured.',
    logAbsent:
        'No remote logging host is configured ("logging host" or "logging vrf <name> host"): EOS sends its syslog messages to no remote host. Centralized logging is recommended.',
    logPass: 'Logging host is configured.',
    bannerAbsent:
        'No login or MOTD banner is configured: EOS shows none unless "banner login" or "banner motd" is set. Consider adding a legal warning banner.',
    bannerPass: 'Banner is configured.',
    consoleAbsent:
        'No "management console" section: the console idle timeout keeps its default of 0, which never closes an idle session. Set a timeout (e.g., 5 minutes).',
    consoleNoTimeout:
        'Console idle timeout is not configured: it keeps its default of 0, which never closes an idle session. Set a timeout (e.g., 5 minutes).',
    consoleZero: 'Console idle timeout is disabled (0). Set a timeout.',
    consoleTooLong: (n: number) => `Console idle timeout of ${n} minutes is too long. Recommend 5-10 minutes.`,
    consolePass: 'Console idle timeout is configured.',
    aaaAbsent:
        'No "aaa authentication login default" line: EOS then authenticates logins against local accounts only. Configure centralized authentication (TACACS+/RADIUS).',
    aaaLocal: 'AAA uses local-only authentication. Configure centralized authentication (TACACS+/RADIUS).',
    aaaPass: 'The default login authentication list is not local-only.',
    cpAbsent:
        'No custom control-plane ACL: EOS applies default-control-plane-acl, which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source. Apply an ACL that limits them to trusted sources.',
    cpVrfOnly: (vrfs: string) =>
        `The IPv4 control-plane ACL is applied only in VRF ${vrfs}: the default VRF's IPv4 control plane uses default-control-plane-acl, which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source. Apply an ACL that limits them to trusted sources.`,
    cpIpv6Only:
        "Only an IPv6 control-plane ACL is applied: the default VRF's IPv4 control plane uses default-control-plane-acl, which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source. Apply an ACL that limits them to trusted sources.",
    cpExplicitDefault:
        "\"ip access-group default-control-plane-acl in\" applies the default ACL: the default VRF's IPv4 control plane uses default-control-plane-acl, which permits SSH, Telnet, HTTP(S), SNMP and BGP from any source. Apply an ACL that limits them to trusted sources.",
    cpPass: 'A custom IPv4 control-plane ACL is applied in the default VRF.',
};

const absent = (level: 'warning' | 'info', message: string): Expect => ({
    fail: 1,
    level,
    absent: true,
    message: exact(message),
    lines: [0],
    results: 1,
});
const present = (line: number, message: string): Expect => ({
    fail: 1,
    level: 'warning',
    absent: false,
    message: exact(message),
    lines: [line],
    results: 1,
});
const passes = (message: string): Expect => ({ pass: true, message: exact(message) });

const task1: DefectCase[] = [
    // ARI-SYS-002: NTP server
    { rule: 'ARI-SYS-002', vendor: 'arista', name: 'no-ntp', config: NO_NTP, expect: absent('warning', MSG.ntpAbsent) },
    { rule: 'ARI-SYS-002', vendor: 'arista', name: 'vrf server', config: 'hostname sw1\nntp server vrf MGMT 192.0.2.1\n', expect: passes(MSG.ntpPass) },
    {
        rule: 'ARI-SYS-002',
        vendor: 'arista',
        name: 'ntp lines but no server',
        config: 'hostname sw1\nntp local-interface Management1\nntp authenticate\n',
        expect: absent('warning', MSG.ntpAbsent),
    },
    // ARI-SYS-003: log host
    { rule: 'ARI-SYS-003', vendor: 'arista', name: 'no-logging', config: NO_LOGGING, expect: absent('warning', MSG.logAbsent) },
    { rule: 'ARI-SYS-003', vendor: 'arista', name: 'vrf host', config: 'hostname sw1\nlogging vrf MGMT host 192.0.2.10\n', expect: passes(MSG.logPass) },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'logging lines but no host',
        config: 'hostname sw1\nlogging buffered 10000\nlogging console errors\n',
        expect: absent('warning', MSG.logAbsent),
    },
    // ARI-SYS-004: banner
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'no-banner', config: NO_BANNER, expect: absent('info', MSG.bannerAbsent) },
    {
        rule: 'ARI-SYS-004',
        vendor: 'arista',
        name: 'login banner',
        config: 'hostname sw1\nbanner login\nAuthorized access only\nEOF\n',
        expect: passes(MSG.bannerPass),
    },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'motd banner', config: 'hostname sw1\nbanner motd\nAuthorized access only\nEOF\n', expect: passes(MSG.bannerPass) },
    // Only a login or MOTD banner counts: an exec banner shows after login.
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'exec banner only', config: 'hostname sw1\nbanner exec\nx\nEOF\n', expect: absent('info', MSG.bannerAbsent) },
    {
        rule: 'ARI-SYS-004',
        vendor: 'arista',
        name: 'exec banner beside a login banner',
        config: 'hostname sw1\nbanner exec\nx\nEOF\nbanner login\nAuthorized access only\nEOF\n',
        expect: passes(MSG.bannerPass),
    },
    // ARISTA-MGMT-013: console idle timeout
    { rule: 'ARISTA-MGMT-013', vendor: 'arista', name: 'no-console-section', config: NO_CONSOLE_SECTION, expect: absent('warning', MSG.consoleAbsent) },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'other management sections only',
        config: 'hostname sw1\nmanagement ssh\n   idle-timeout 5\nmanagement telnet\n   idle-timeout 5\n',
        expect: absent('warning', MSG.consoleAbsent),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 10',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 10\n',
        expect: passes(MSG.consolePass),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 15',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 15\n',
        expect: passes(MSG.consolePass),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'section without idle-timeout',
        config: 'hostname sw1\nmanagement console\n   exec-timeout 5\n',
        expect: present(1, MSG.consoleNoTimeout),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 0',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 0\n',
        expect: present(1, MSG.consoleZero),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 16',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 16\n',
        expect: present(1, MSG.consoleTooLong(16)),
    },
    {
        rule: 'ARISTA-MGMT-013',
        vendor: 'arista',
        name: 'idle-timeout 60',
        config: 'hostname sw1\nmanagement console\n   idle-timeout 60\n',
        expect: present(1, MSG.consoleTooLong(60)),
    },
    // ARISTA-MGMT-007: login authentication
    { rule: 'ARISTA-MGMT-007', vendor: 'arista', name: 'no-aaa-line', config: NO_AAA_LINE, expect: absent('warning', MSG.aaaAbsent) },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'tacacs then local',
        config: 'hostname sw1\naaa authentication login default group tacacs+ local\n',
        expect: passes(MSG.aaaPass),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'explicit local only',
        config: 'hostname sw1\naaa authentication login default local\n',
        expect: present(1, MSG.aaaLocal),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'only a console list',
        config: 'hostname sw1\naaa authentication login console group tacacs+ local\n',
        expect: absent('warning', MSG.aaaAbsent),
    },
    // ARISTA-CTRL-001: control-plane ACL
    { rule: 'ARISTA-CTRL-001', vendor: 'arista', name: 'no-cp-section', config: NO_CP_SECTION, expect: absent('warning', MSG.cpAbsent) },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'ip access-group in',
        config: 'hostname sw1\nsystem control-plane\n   ip access-group CP-ACL in\n',
        expect: passes(MSG.cpPass),
    },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'default-VRF ACL beside a VRF ACL',
        config: 'hostname sw1\nsystem control-plane\n   ip access-group CP-ACL vrf MGMT in\n   ip access-group CP-ACL in\n',
        expect: passes(MSG.cpPass),
    },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'section without ACL',
        config: 'hostname sw1\nsystem control-plane\n   tcp mss ceiling ipv4 1344\n',
        expect: present(1, MSG.cpAbsent),
    },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'outbound ACL only',
        config: 'hostname sw1\nsystem control-plane\n   ip access-group CP-ACL out\n',
        expect: present(1, MSG.cpAbsent),
    },
    {
        // The "vrf" form sets a user-defined VRF's ACL, not the default VRF's.
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'VRF ACL only',
        config: 'hostname sw1\nsystem control-plane\n   ip access-group CP vrf MGMT in\n',
        expect: present(1, MSG.cpVrfOnly('MGMT')),
    },
    {
        // IPv4 and IPv6 control-plane ACLs are applied separately.
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'IPv6 ACL only',
        config: 'hostname sw1\nsystem control-plane\n   ipv6 access-group CP6 in\n',
        expect: present(1, MSG.cpIpv6Only),
    },
    {
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'explicit default ACL',
        config: 'hostname sw1\nsystem control-plane\n   ip access-group Default-Control-Plane-ACL in\n',
        expect: present(2, MSG.cpExplicitDefault.replace('default-control-plane-acl in', 'Default-Control-Plane-ACL in')),
    },
    {
        // EOS 4.20 writes the section as "control-plane" (later "system control-plane").
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'older control-plane section',
        config: 'hostname sw1\ncontrol-plane\n   ip access-group CP-ACL in\n',
        expect: passes(MSG.cpPass),
    },
    {
        // "system control-plane" is not a parser block starter, so after an
        // empty section it nests under it.
        rule: 'ARISTA-CTRL-001',
        vendor: 'arista',
        name: 'section nested by the parser',
        config: 'hostname sw1\ninterface Ethernet1\n!\nsystem control-plane\n   ip access-group CP in\n',
        expect: passes(MSG.cpPass),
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
