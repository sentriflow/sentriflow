// packages/rules-default/test/defects/arista.test.ts
// Arista rules fixed so that each fails what its title names: each case is a
// reproduction config for a rule or pins the fixed behaviour around it.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleEngine, AristaEOSSchema, applySuppressions, parseInlineDirectives } from '@sentriflow/core';
import { allRules } from '../../src/index';
import { parseExample, runExample } from '../../examples';
import { defectSuite, type DefectCase, type Expect } from './cases';

// Reproduction configs.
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
    logDisabled: 'System logging is disabled. Enable it with "logging on".',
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
    aaaLocalNone:
        'AAA uses local-only authentication and ends in "none", a method that lets every login attempt in once the earlier methods are passed over. Configure centralized authentication (TACACS+/RADIUS) and remove "none".',
    aaaNoneFallback:
        'The default login list has "none" after a server group: when the servers do not answer, EOS lets every login attempt in without checking credentials. Remove "none" and keep "local" as the fallback.',
    aaaNone:
        'The default login list is "none", which EOS counts as success for every access attempt: any user gets in without credentials being checked. Name a real method first, for example "group tacacs+ local".',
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

const absenceCases: DefectCase[] = [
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
        name: 'a host followed by no logging on cannot send messages',
        config: 'hostname sw1\nlogging host 192.0.2.10\nno logging on\n',
        expect: present(2, MSG.logDisabled),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'the last logging toggle disables all configured hosts',
        config: 'hostname sw1\nlogging host 192.0.2.10\nlogging on\nNO  LOGGING ON\nlogging vrf MGMT host 192.0.2.11\n',
        expect: present(3, MSG.logDisabled),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'a disabled VRF host is reported even in a fragment',
        config: 'no logging on\nlogging vrf MGMT host 192.0.2.10\nlogging buffered 10000\n',
        expect: present(0, MSG.logDisabled),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'default logging on disables logging',
        config: 'hostname sw1\nlogging host 192.0.2.10\nlogging on\ndefault logging on\n',
        expect: present(3, MSG.logDisabled),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'logging on restores remote logging',
        config: 'hostname sw1\nno logging on\nlogging host 192.0.2.10\nlogging on\n',
        expect: passes(MSG.logPass),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'only a complete global logging toggle counts',
        config: 'hostname sw1\nlogging host 192.0.2.10\nno logging on-call\n! no logging on\ninterface Ethernet1\n   no logging on\n',
        expect: passes(MSG.logPass),
    },
    {
        rule: 'ARI-SYS-003',
        vendor: 'arista',
        name: 'disabled without a host still reports the missing host once',
        config: 'hostname sw1\nno logging on\n',
        expect: absent('warning', MSG.logAbsent),
    },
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
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'empty login banner', config: 'hostname sw1\nbanner login\nEOF\n', expect: absent('info', MSG.bannerAbsent) },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'whitespace-only MOTD banner', config: 'hostname sw1\r\nbanner motd\r\n\r\n \t\r\nEOF\r\n', expect: absent('info', MSG.bannerAbsent) },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'unterminated banner', config: 'hostname sw1\nbanner login\nAuthorized access only\n', expect: absent('info', MSG.bannerAbsent) },
    { rule: 'ARI-SYS-004', vendor: 'arista', name: 'unsupported inline banner', config: 'hostname sw1\nbanner login Authorized access only\n', expect: absent('info', MSG.bannerAbsent) },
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
    // ARISTA-MGMT-007: a default login list of none
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'none alone',
        config: 'hostname sw1\naaa authentication login default none\n',
        expect: { fail: 1, level: 'error', absent: false, message: exact(MSG.aaaNone), lines: [1], results: 1 },
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'none first',
        config: 'hostname sw1\naaa authentication login default none group tacacs+ local\n',
        expect: { fail: 1, level: 'error', absent: false, message: exact(MSG.aaaNone), lines: [1], results: 1 },
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'local none (none as a fallback)',
        config: 'hostname sw1\naaa authentication login default local none\n',
        expect: present(1, MSG.aaaLocalNone),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'tacacs then none (none as a fallback)',
        config: 'hostname sw1\naaa authentication login default group tacacs+ none\n',
        expect: present(1, MSG.aaaNoneFallback),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'tacacs, local, then none',
        config: 'hostname sw1\naaa authentication login default group tacacs+ local none\n',
        expect: present(1, MSG.aaaNoneFallback),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'tacacs, none, then local',
        config: 'hostname sw1\naaa authentication login default group tacacs+ none local\n',
        expect: present(1, MSG.aaaNoneFallback),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'a group named none-servers is not the none method',
        config: 'hostname sw1\naaa authentication login default group none-servers local\n',
        expect: passes(MSG.aaaPass),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'last wins: none replaced by tacacs',
        config: 'hostname sw1\naaa authentication login default none\naaa authentication login default group tacacs+ local\n',
        expect: passes(MSG.aaaPass),
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'last wins: tacacs replaced by none',
        config: 'hostname sw1\naaa authentication login default group tacacs+ local\naaa authentication login default none\n',
        expect: { fail: 1, level: 'error', absent: false, message: exact(MSG.aaaNone), lines: [2], results: 1 },
    },
    {
        rule: 'ARISTA-MGMT-007',
        vendor: 'arista',
        name: 'none on the console list only',
        config: 'hostname sw1\naaa authentication login console none\n',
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

defectSuite('Arista absence rules', absenceCases);

const ruleOf = (id: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`no rule ${id}`);
    return rule;
};

describe('ARI-SYS-004 banner body', () => {
    test('the first banner with text qualifies and the result omits the body', () => {
        const config = 'hostname sw1\nbanner login\nEOF\nBANNER MOTD\n\nAuthorized access only\nEOF\n';
        const results = runExample(ruleOf('ARI-SYS-004'), 'arista', config);
        expect(results).toHaveLength(1);
        expect(results[0]).toMatchObject({ passed: true, message: MSG.bannerPass, nodeId: 'BANNER MOTD', loc: { startLine: 3 } });
    });

    test('an empty banner in a fragment does not prove absence', () => {
        const results = runExample(ruleOf('ARI-SYS-004'), 'arista', 'banner motd\nEOF\n');
        expect(results).toHaveLength(1);
        expect(results[0]).toMatchObject({ passed: true, loc: { startLine: 0 } });
        expect(results[0]?.message).toContain('fragment');
    });
});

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

// ---------------------------------------------------------------------------
// Protocol rules read every interface, peer and VRF
// ---------------------------------------------------------------------------

interface Outcome {
    ok: boolean;
    level: string | undefined;
    line: number | undefined;
    message: string;
}

/** Every result of `id` on `config`, reduced to what the tests pin: verdict, level, line, full message. */
const outcomes = (id: string, config: string): Outcome[] =>
    runExample(ruleOf(id), 'arista', config).map((r) => ({
        ok: r.passed,
        level: r.passed ? undefined : r.level,
        line: r.loc?.startLine,
        message: r.message,
    }));
const bad = (level: 'error' | 'warning' | 'info', line: number, message: string): Outcome => ({ ok: false, level, line, message });
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, message });

describe('Arista password rules read the declared encryption type', () => {
    test.each([
        'username sha512 secret 5 example',
        'username netops privilege 15 role sha512 secret 5 example',
        'username netops secret example-$6$-text',
    ])('rejects an unrelated SHA-512 marker in %s', (statement) => {
        expect(outcomes('ARISTA-MGMT-001', `${statement}\n`)).toEqual([
            bad('warning', 0, 'Username password should use SHA-512 encryption for maximum security.'),
        ]);
    });

    test.each([
        'enable secret example-sha512-text',
        'enable secret $6$example',
        'enable secret sha512',
    ])('requires the SHA-512 type to have a separate value in %s', (statement) => {
        expect(outcomes('ARISTA-MGMT-002', `${statement}\n`)).toEqual([
            bad('error', 0, 'Enable password should use SHA-512 encryption.'),
        ]);
    });

    test('accepts the declared type after username options', () => {
        const config = 'username netops role secret privilege 15 secret SHA512 $6$example\n';
        expect(outcomes('ARISTA-MGMT-001', config)).toEqual([
            good(0, 'Username uses SHA-512 password encryption.'),
        ]);
    });

    test('accepts a declared type on an enable password', () => {
        expect(outcomes('ARISTA-MGMT-002', 'enable password sha512 $6$example\n')).toEqual([
            good(0, 'Enable password uses SHA-512 encryption.'),
        ]);
    });

    test.each([
        'username secret role sha512 nopassword',
        'username netops role password privilege 15',
        'username netops ssh-key file password',
    ])('recognises a password-free username command in %s', (statement) => {
        expect(outcomes('ARISTA-MGMT-001', `${statement}\n`)).toEqual([good(0, 'No password on this username line.')]);
    });

    test.each(['""', '" "', '"synthetic-unclosed'])('requires a complete, nonblank value after SHA-512 for username and enable %#', (value) => {
        expect(outcomes('ARISTA-MGMT-001', `username netops secret sha512 ${value} role network-admin\n`)).toEqual([
            bad('warning', 0, 'Username password should use SHA-512 encryption for maximum security.'),
        ]);
        expect(outcomes('ARISTA-MGMT-002', `enable password sha512 ${value}\n`)).toEqual([
            bad('error', 0, 'Enable password should use SHA-512 encryption.'),
        ]);
    });

    test('a following role option is not a password value', () => {
        expect(outcomes('ARISTA-MGMT-001', 'username netops secret sha512 role network-admin\n')).toEqual([
            bad('warning', 0, 'Username password should use SHA-512 encryption for maximum security.'),
        ]);
    });

    test('accepts an account hash before options and masks the value', () => {
        const marker = '$6$SyntheticReviewMarker';
        const config = `username  netops\tsecret sha512 "${marker}" role network-admin privilege 15\n`;
        const [result] = runExample(ruleOf('ARISTA-MGMT-001'), 'arista', config);
        expect(result).toMatchObject({ passed: true, message: 'Username uses SHA-512 password encryption.' });
        expect(JSON.stringify(result)).not.toContain(marker);
    });
});

describe('ARISTA-MGMT-011 reports the configured management VRF', () => {
    test.each([
        ['vrf MGMT', 'MGMT'],
        ['vrf forwarding MgmtTransit', 'MgmtTransit'],
        ['vrf forwarding', 'forwarding'],
    ])('reports the name from %s', (statement, name) => {
        const config = `hostname sw1\ninterface Management1\n   ${statement}\n`;
        expect(outcomes('ARISTA-MGMT-011', config)).toEqual([good(1, `Management interface is in VRF ${name}.`)]);
    });

    test('keeps the warning when no VRF is configured', () => {
        const config = 'hostname sw1\ninterface Management1\n   ip address 192.0.2.5/24\n';
        expect(outcomes('ARISTA-MGMT-011', config)).toEqual([
            bad('warning', 1, 'Management interface should be in a dedicated VRF for isolation.'),
        ]);
    });
});

// ---- ARISTA-CTRL-003 ------------------------------------------------------

const OSPF_FIX = 'Use "ip ospf authentication message-digest" with "ip ospf message-digest-key".';
const OSPF = {
    missing: (iface: string, proc: string) =>
        `OSPF interface ${iface} (process ${proc}) has no authentication. Configure "ip ospf authentication message-digest" with "ip ospf message-digest-key <id> md5 <key>" on the interface.`,
    missingKey: (iface: string, proc: string) =>
        `OSPF interface ${iface} (process ${proc}) uses message-digest authentication without a configured key. Configure "ip ospf message-digest-key <id> md5 <key>" on the interface.`,
    plain: (iface: string, proc: string, via: string) =>
        `OSPF interface ${iface} (process ${proc}) uses plain text (simple) authentication ("${via}"): the key is sent unprotected. ${OSPF_FIX}`,
    off: (iface: string, proc: string, via: string) =>
        `OSPF interface ${iface} (process ${proc}) has authentication switched off ("${via}"). ${OSPF_FIX}`,
    other: (iface: string, proc: string, via: string) =>
        `OSPF interface ${iface} (process ${proc}) does not use message-digest authentication ("${via}"). ${OSPF_FIX}`,
    pass: (n: number, proc: string) => `All ${n} OSPF interface(s) of process ${proc} use message-digest authentication.`,
    none: (proc: string) =>
        `No non-passive interface joins OSPF process ${proc} ("ip ospf area" or a matching "network" statement), so there is nothing to authenticate.`,
};

const OSPF_ONE_OF_TWO =
    'interface Ethernet1\n   no switchport\n   ip address 198.51.100.1/31\n   ip ospf authentication message-digest\n   ip ospf message-digest-key 1 md5 7 abc\n' +
    'interface Ethernet2\n   no switchport\n   ip address 198.51.100.3/31\n   ip ospf area 0.0.0.0\n' +
    'router ospf 1\n   network 198.51.100.0/24 area 0.0.0.0\n';
const OSPF_PLAINTEXT =
    'interface Ethernet1\n   no switchport\n   ip address 198.51.100.1/31\n   ip ospf authentication\n   ip ospf authentication-key 7 abc\n' +
    'router ospf 1\n   network 198.51.100.0/24 area 0.0.0.0\n';
/** One OSPF interface in 198.51.100.0/24 (line 0) with `extra` lines, and a process `body`. */
const ospf1 = (extra: string, body = '   network 198.51.100.0/24 area 0.0.0.0\n'): string =>
    `interface Ethernet1\n   no switchport\n   ip address 198.51.100.1/31\n${extra}router ospf 1\n${body}`;
const OSPF_MD = '   ip ospf authentication message-digest\n';
const OSPF_KEY = '   ip ospf message-digest-key 1 md5 7 ExampleKey\n';

describe('ARISTA-CTRL-003 requires an effective message-digest key', () => {
    test.each([
        ['no key command', ''],
        ['simple-authentication key', '   ip ospf authentication-key 7 ExampleKey\n'],
        ['missing key text', '   ip ospf message-digest-key 1 md5\n'],
        ['type marker alone', '   ip ospf message-digest-key 1 md5 7\n'],
        ['empty key', '   ip ospf message-digest-key 1 md5 ""\n'],
        ['blank typed key', '   ip ospf message-digest-key 1 md5 0 " "\n'],
        ['unterminated typed key', '   ip ospf message-digest-key 1 md5 0 "example-key\n'],
        ['unterminated single-quoted key', "   ip ospf message-digest-key 1 md5 'example-key\n"],
        ['an unterminated quote after a closed quote', `   ip ospf message-digest-key 1 md5 "example"'suffix"\n`],
        ['unrecognised algorithm', '   ip ospf message-digest-key 1 unknown ExampleKey\n'],
        ['out-of-range ID', '   ip ospf message-digest-key 256 md5 ExampleKey\n'],
    ])('%s leaves message-digest without a key', (_name, commands) => {
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + commands))).toEqual([bad('error', 0, OSPF.missingKey('Ethernet1', '1'))]);
    });

    test.each([
        'ip ospf message-digest-key 1 md5 ExampleKey',
        'ip ospf message-digest-key 1 md5 0 ExampleKey',
        'ip ospf message-digest-key 1 md5 7 ExampleKey',
        'IP OSPF MESSAGE-DIGEST-KEY 255 SHA512 8A ExampleKey',
        'ip  ospf message-digest-key 1 md5 0 "Example Key"',
        "ip ospf message-digest-key 1 md5 'example key'",
        'ip ospf message-digest-key 1 md5 "7"',
    ])('accepts the supported key syntax form %#', (command) => {
        expect(outcomes('ARISTA-CTRL-003', ospf1(`${OSPF_MD}   ${command}\n`))).toEqual([good(5, OSPF.pass(1, '1'))]);
    });

    test.each(['no', 'default'])('%s removes the key only for its ID and permits re-adding it', (command) => {
        const remove = `   ${command} ip ospf message-digest-key 01\n`;
        const removed = ospf1(OSPF_MD + OSPF_KEY + remove);
        expect(outcomes('ARISTA-CTRL-003', removed)).toEqual([bad('error', 0, OSPF.missingKey('Ethernet1', '1'))]);
        const [result] = runExample(ruleOf('ARISTA-CTRL-003'), 'arista', removed);
        expect(result?.nodeId).toBe('interface Ethernet1');
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + remove + OSPF_KEY))).toEqual([good(6, OSPF.pass(1, '1'))]);
        const second = '   ip ospf message-digest-key 2 sha256 7 ExampleKey2\n';
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY + second + remove))).toEqual([good(7, OSPF.pass(1, '1'))]);
    });

    test('a key on another interface or under the process does not qualify', () => {
        const config = OSPF_ONE_OF_TWO.replace('   ip ospf area 0.0.0.0\n', `   ip ospf area 0.0.0.0\n${OSPF_MD}`) + OSPF_KEY;
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([bad('error', 5, OSPF.missingKey('Ethernet2', '1'))]);
    });

    test('a key without message-digest mode still reports no authentication', () => {
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_KEY))).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
    });

    test('default clears message-digest mode and leaves the key available to a later enable', () => {
        const reset = '   DEFAULT IP OSPF AUTHENTICATION\n';
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY + reset))).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY + reset + OSPF_MD))).toEqual([good(7, OSPF.pass(1, '1'))]);
    });

    test('default on a different setting or with an extra argument leaves the mode in place', () => {
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY + '   default ip ospf authentication-key\n'))).toEqual([good(6, OSPF.pass(1, '1'))]);
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY + '   default ip ospf authentication ""\n'))).toEqual([good(6, OSPF.pass(1, '1'))]);
    });
});

describe('ARISTA-CTRL-003 judges every OSPF interface', () => {
    test('one-of-two: the interface without authentication fails, at its own line', () => {
        expect(outcomes('ARISTA-CTRL-003', OSPF_ONE_OF_TWO)).toEqual([bad('error', 5, OSPF.missing('Ethernet2', '1'))]);
    });
    test('plaintext: simple authentication is its own error', () => {
        expect(outcomes('ARISTA-CTRL-003', OSPF_PLAINTEXT)).toEqual([bad('error', 0, OSPF.plain('Ethernet1', '1', 'ip ospf authentication'))]);
    });
    test('message-digest on every interface passes and says how many were judged', () => {
        const config = OSPF_ONE_OF_TWO.replace('   ip ospf area 0.0.0.0\n', `   ip ospf area 0.0.0.0\n${OSPF_MD}${OSPF_KEY}`);
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([good(11, OSPF.pass(2, '1'))]);
    });
    test('three interfaces without authentication give three findings, one per line', () => {
        const config =
            'interface Ethernet0\n   no switchport\n   ip address 198.51.100.9/31\n' +
            ospf1('') +
            'interface Ethernet2\n   no switchport\n   ip address 198.51.100.3/31\n';
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([
            bad('error', 0, OSPF.missing('Ethernet0', '1')),
            bad('error', 3, OSPF.missing('Ethernet1', '1')),
            bad('error', 8, OSPF.missing('Ethernet2', '1')),
        ]);
    });
    // EOS has no OSPFv2 area-level authentication command (the manual configures it per interface):
    // an "area <id> authentication" line authenticates nothing, in any area spelling.
    test('an area authentication line does not authenticate the interface (area written as 0 or 0.0.0.0)', () => {
        for (const area of ['0', '0.0.0.0']) {
            const config = ospf1('', `   network 198.51.100.0/24 area ${area}\n   area ${area} authentication message-digest\n`);
            expect(outcomes('ARISTA-CTRL-003', config)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
        }
    });
    test('interface message-digest passes beside an area line, and interface null still fails', () => {
        const area = '   network 198.51.100.0/24 area 0.0.0.0\n   area 0.0.0.0 authentication message-digest\n';
        expect(outcomes('ARISTA-CTRL-003', ospf1(OSPF_MD + OSPF_KEY, area))).toEqual([good(5, OSPF.pass(1, '1'))]);
        expect(outcomes('ARISTA-CTRL-003', ospf1('   ip ospf authentication null\n', area))).toEqual([
            bad('error', 0, OSPF.off('Ethernet1', '1', 'ip ospf authentication null')),
        ]);
    });
    test('decimal and dotted area ids in network and ip ospf area place the interface alike', () => {
        for (const area of ['0', '0.0.0.0']) {
            expect(outcomes('ARISTA-CTRL-003', ospf1('', `   network 198.51.100.0/24 area ${area}\n`))).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
            const config = `interface Ethernet1\n   no switchport\n   ip ospf area ${area}\nrouter ospf 1\n   router-id 203.0.113.1\n`;
            expect(outcomes('ARISTA-CTRL-003', config)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
        }
    });
    test('an authentication type other than message-digest is reported with its text', () => {
        expect(outcomes('ARISTA-CTRL-003', ospf1('   ip ospf authentication md5\n'))).toEqual([
            bad('error', 0, OSPF.other('Ethernet1', '1', 'ip ospf authentication md5')),
        ]);
    });
    test('a later "no ip ospf authentication" removes the authentication', () => {
        const config = ospf1('   ip ospf authentication message-digest\n   no ip ospf authentication message-digest\n');
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
    });
    test('"ip ospf authentication-key" alone is not authentication', () => {
        expect(outcomes('ARISTA-CTRL-003', ospf1('   ip ospf authentication-key 7 abc\n'))).toEqual([
            bad('error', 0, OSPF.missing('Ethernet1', '1')),
        ]);
    });
    test('an interface outside every network range and without "ip ospf area" is not judged', () => {
        const config = ospf1(OSPF_MD + OSPF_KEY) + 'interface Ethernet9\n   no switchport\n   ip address 192.0.2.1/31\n';
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([good(5, OSPF.pass(1, '1'))]);
    });
    test('an interface with "ip ospf area" is judged without any network statement', () => {
        const config = 'interface Ethernet1\n   no switchport\n   ip address 192.0.2.1/31\n   ip ospf area 0.0.0.5\nrouter ospf 1\n   router-id 203.0.113.1\n';
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
    });
    test('network statements in wildcard form place the interface', () => {
        const wildcard = 'interface Ethernet1\n   no switchport\n   ip address 192.0.2.5 255.255.255.254\nrouter ospf 1\n   network 192.0.2.0 0.0.0.255 area 0\n';
        expect(outcomes('ARISTA-CTRL-003', wildcard)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
        const outside = wildcard.replace('192.0.2.0 0.0.0.255', '198.51.100.0 0.0.0.255');
        expect(outcomes('ARISTA-CTRL-003', outside)).toEqual([good(3, OSPF.none('1'))]);
    });
    test('a loopback has no neighbor: it needs no authentication', () => {
        const config = 'interface Loopback0\n   ip address 203.0.113.1/32\n   ip ospf area 0.0.0.0\n' + ospf1(OSPF_MD + OSPF_KEY);
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([good(8, OSPF.pass(1, '1'))]);
    });
    test('a passive interface is not judged, "passive-interface default" with "no passive-interface" is', () => {
        const passive = ospf1('', '   network 198.51.100.0/24 area 0.0.0.0\n   passive-interface Ethernet1\n');
        expect(outcomes('ARISTA-CTRL-003', passive)).toEqual([good(3, OSPF.none('1'))]);
        const byDefault = ospf1('', '   network 198.51.100.0/24 area 0.0.0.0\n   passive-interface default\n');
        expect(outcomes('ARISTA-CTRL-003', byDefault)).toEqual([good(3, OSPF.none('1'))]);
        const opened = ospf1('', '   network 198.51.100.0/24 area 0.0.0.0\n   passive-interface default\n   no passive-interface Ethernet1\n');
        expect(outcomes('ARISTA-CTRL-003', opened)).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
    });
    test('a process without interfaces says so instead of claiming authentication', () => {
        expect(outcomes('ARISTA-CTRL-003', 'router ospf 1\n   router-id 203.0.113.1\n')).toEqual([good(0, OSPF.none('1'))]);
    });
    test('a shut down interface is still judged', () => {
        expect(outcomes('ARISTA-CTRL-003', ospf1('   shutdown\n'))).toEqual([bad('error', 0, OSPF.missing('Ethernet1', '1'))]);
    });
    test('VRF processes: an interface belongs to the process of its own VRF', () => {
        const config =
            `interface Ethernet1\n   no switchport\n   ip address 198.51.100.1/31\n${OSPF_MD}${OSPF_KEY}   ip ospf area 0.0.0.0\n` +
            'interface Ethernet2\n   no switchport\n   vrf RED\n   ip address 198.51.100.3/31\n   ip ospf area 0.0.0.0\n' +
            'router ospf 1\n   router-id 203.0.113.1\n' +
            'router ospf 2 vrf RED\n   router-id 203.0.113.2\n';
        expect(outcomes('ARISTA-CTRL-003', config)).toEqual([
            good(11, OSPF.pass(1, '1')),
            bad('error', 6, OSPF.missing('Ethernet2', '2 vrf RED')),
        ]);
    });
});

// ---- ARISTA-CTRL-004 ------------------------------------------------------

const ISIS = {
    missing: (iface: string, inst: string) =>
        `IS-IS interface ${iface} has no authentication: instance ${inst} sets no "authentication mode" and the interface sets no "isis authentication mode". Configure "isis authentication mode sha key-id <id>" on the interface or "authentication mode sha key-id <id>" under "router isis ${inst}".`,
    plain: (iface: string, via: string) =>
        `IS-IS interface ${iface} uses plain text authentication ("${via}"): the key is sent unprotected. Use "isis authentication mode sha key-id <id>" or md5.`,
    plainInstance: (inst: string, via: string) =>
        `IS-IS instance ${inst} uses plain text authentication ("${via}"): the key is sent unprotected. Use "authentication mode sha key-id <id>" or md5.`,
    partial: (iface: string, level: string) =>
        `IS-IS interface ${iface} is authenticated for one level only: ${level} has no authentication. Set the mode without a level, or for both levels.`,
    keyMissing: (level: number) =>
        `IS-IS interface Ethernet1 has an authentication mode without a matching key for level ${level}. Configure a matching MD5 key or SHA key-ID entry in the same scope as the mode.`,
    pass: (n: number, inst: string) => `All ${n} IS-IS interface(s) of instance ${inst} have "authentication mode" set, on the interface or on the instance.`,
    none: (inst: string) => `No non-passive interface enables IS-IS instance ${inst}, so there is nothing to authenticate.`,
};

const ISIS_ONE_OF_TWO =
    'interface Ethernet1\n   no switchport\n   isis enable CORE\n   isis authentication mode md5\n   isis authentication key 7 abc\n' +
    'interface Ethernet2\n   no switchport\n   isis enable CORE\n' +
    'router isis CORE\n   net 49.0001.0000.0000.0001.00\n';
/** One IS-IS interface (line 0) with `extra` lines and an instance `body`. */
const isis1 = (extra: string, body = '   net 49.0001.0000.0000.0001.00\n'): string =>
    `interface Ethernet1\n   no switchport\n   isis enable CORE\n${extra}router isis CORE\n${body}`;

describe('ARISTA-CTRL-004 judges every IS-IS interface', () => {
    test.each(['md5', 'sha key-id 1'])('mode %s without a key fails in either scope', (mode) => {
        expect(outcomes('ARISTA-CTRL-004', isis1(`   isis authentication mode ${mode}\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', isis1('', `   authentication mode ${mode}\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test('MD5 needs a value in the same scope and for the same level as the selected mode', () => {
        const mode = '   isis authentication mode md5\n';
        const config = isis1(`${mode}   isis authentication key 7 example-md5 level-1\n`);
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.keyMissing(2))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}   isis authentication key 0\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(mode, '   authentication mode md5\n   authentication key example-md5\n'))).toEqual([
            bad('error', 0, ISIS.keyMissing(1)),
        ]);
        expect(outcomes('ARISTA-CTRL-004', isis1('   isis authentication key example-md5\n', '   authentication mode md5\n'))).toEqual([
            bad('error', 0, ISIS.keyMissing(1)),
        ]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`   isis authentication key 0 example-md5\n${mode}`))).toEqual([good(5, ISIS.pass(1, 'CORE'))]);
    });
    test('SHA needs a key with the selected ID and scope; an unnumbered key does not count', () => {
        const mode = '   isis authentication mode sha key-id 1\n';
        const key = '   isis authentication key-id 1 algorithm sha-256 rfc-5310 key 0 example-sha';
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}${key}\n`))).toEqual([good(5, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}${key} level-1\n`))).toEqual([bad('error', 0, ISIS.keyMissing(2))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}${key.replace('key-id 1', 'key-id 2')}\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}   isis authentication key 0 example-sha\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`   isis authentication mode sha\n${key}\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', isis1(`${mode}${key.replace(' example-sha', '')}\n`))).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test.each(['sha-1', 'sha-224', 'sha-256', 'sha-384', 'sha-512'])('accepts the documented key algorithm %s', (algorithm) => {
        const config = isis1('', `   authentication mode sha key-id 65535\n   authentication key-id 65535 algorithm ${algorithm} key 0 example-sha\n`);
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
    });
    test.each([['1', 'invalid'], ['1', 'sha-128'], ['0', 'sha-256'], ['65536', 'sha-256']])('rejects SHA key ID %s with algorithm %s when either is invalid', (id, algorithm) => {
        const config = isis1('', `   authentication mode sha key-id ${id}\n   authentication key-id ${id} algorithm ${algorithm} key 0 example-sha\n`);
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test('uses decimal key IDs consistently when setting, selecting, and clearing', () => {
        const config = '   authentication mode sha key-id 001\n   authentication key-id 1 algorithm sha-256 key 0 example-sha\n';
        expect(outcomes('ARISTA-CTRL-004', isis1('', config))).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', isis1('', `${config}   no authentication key-id 01 level-2\n`))).toEqual([bad('error', 0, ISIS.keyMissing(2))]);
        expect(outcomes('ARISTA-CTRL-004', isis1('', config.replace('key-id 1 algorithm', 'key-id 0001 algorithm')))).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
    });
    test.each(['"" algorithm sha-256 key 0 "example-unclosed', 'algorithm sha-256 key 0 example-sha extra'])('rejects malformed SHA key fields %s', (fields) => {
        const config = isis1('', `   authentication mode sha key-id 1\n   authentication key-id 1 ${fields}\n`);
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test.each([
        [isis1('   isis authentication mode text example-private level-2\n', '   is-type level-2\n'), 0, ISIS.plain('Ethernet1', 'isis authentication mode text level-2')],
        [isis1('', '   authentication mode text example-private\n'), 0, ISIS.plain('Ethernet1', 'authentication mode text')],
        ['router isis CORE\n   authentication mode text rx-disabled example-private level-2\n', 1, ISIS.plainInstance('CORE', 'authentication mode text rx-disabled level-2')],
    ])('never displays unexpected text-mode operands', (config, line, message) => {
        const results = runExample(ruleOf('ARISTA-CTRL-004'), 'arista', config);
        expect(JSON.stringify(results)).not.toContain('example-private');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', line, message)]);
    });
    test('removing a key clears only the specified levels and never displays key material', () => {
        const md5 = '   isis authentication mode md5\n   isis authentication key example-md5\n';
        expect(outcomes('ARISTA-CTRL-004', isis1(`${md5}   no isis authentication key level-2\n`))).toEqual([bad('error', 0, ISIS.keyMissing(2))]);
        const sha = '   authentication mode sha key-id 1\n   authentication key-id 1 algorithm sha-256 key 0 example-sha\n';
        const config = isis1('', `${sha}   default authentication key-id 1 level-1\n`);
        const results = runExample(ruleOf('ARISTA-CTRL-004'), 'arista', config);
        expect(JSON.stringify(results)).not.toContain('example-sha');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test.each(['"level-2"', '"7"'])('a quoted key %s is a value, not a command option', (key) => {
        const config = isis1(`   isis authentication mode md5\n   isis authentication key ${key}\n`);
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(5, ISIS.pass(1, 'CORE'))]);
    });
    test('quoted whitespace is not an MD5 or SHA key', () => {
        const md5 = isis1('   isis authentication mode md5\n   isis authentication key 0 "   "\n');
        const sha = isis1('', '   authentication mode sha key-id 1\n   authentication key-id 1 algorithm sha-256 key 0 "   "\n');
        expect(outcomes('ARISTA-CTRL-004', md5)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', sha)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test('an unterminated quoted key does not count for MD5 or SHA', () => {
        const md5 = isis1('   isis authentication mode md5\n   isis authentication key 0 "example-md5\n');
        const sha = isis1('', "   authentication mode sha key-id 1\n   authentication key-id 1 algorithm sha-256 key 0 'example-sha\n");
        expect(outcomes('ARISTA-CTRL-004', md5)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
        expect(outcomes('ARISTA-CTRL-004', sha)).toEqual([bad('error', 0, ISIS.keyMissing(1))]);
    });
    test('one-of-two: the interface without authentication fails, at its own line', () => {
        expect(outcomes('ARISTA-CTRL-004', ISIS_ONE_OF_TWO)).toEqual([bad('error', 5, ISIS.missing('Ethernet2', 'CORE'))]);
    });
    test('instance authentication mode covers every interface', () => {
        const config = ISIS_ONE_OF_TWO.replace('   net 49', '   authentication mode sha key-id 1\n   authentication key-id 1 algorithm sha-256 key 0 example-router\n   net 49');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(8, ISIS.pass(2, 'CORE'))]);
    });
    test('instance authentication mode text fails each interface it covers', () => {
        const config = ISIS_ONE_OF_TWO.replace('   net 49', '   authentication mode text\n   net 49').replace('mode md5', 'mode text');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([
            bad('error', 0, ISIS.plain('Ethernet1', 'isis authentication mode text')),
            bad('error', 5, ISIS.plain('Ethernet2', 'authentication mode text')),
        ]);
    });
    test('an interface mode of text overrides an instance mode of sha', () => {
        const config = isis1('   isis authentication mode text\n', '   authentication mode sha key-id 1\n   authentication key-id 1 algorithm sha-256 key 0 example-router\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.plain('Ethernet1', 'isis authentication mode text'))]);
    });
    test('an interface mode of sha overrides an instance mode of text', () => {
        const config = isis1('   isis authentication mode sha key-id 1\n   isis authentication key-id 1 algorithm sha-256 key 0 example-interface\n', '   authentication mode text\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(5, ISIS.pass(1, 'CORE'))]);
    });
    test('a later "no isis authentication mode" removes the authentication', () => {
        const config = isis1('   isis authentication mode md5\n   isis authentication key example-interface\n   no isis authentication mode\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.missing('Ethernet1', 'CORE'))]);
    });
    test('"isis authentication key" without a mode is not authentication', () => {
        expect(outcomes('ARISTA-CTRL-004', isis1('   isis authentication key 7 abc\n'))).toEqual([bad('error', 0, ISIS.missing('Ethernet1', 'CORE'))]);
    });
    test('authentication for level-1 only leaves level-2 open', () => {
        const config = isis1('   isis authentication mode md5 level-1\n   isis authentication key example-interface level-1\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([bad('error', 0, ISIS.partial('Ethernet1', 'level-2'))]);
    });
    test('level-1 and level-2 lines together cover the interface', () => {
        const config = isis1(
            '   isis authentication mode md5 level-1\n   isis authentication key example-interface level-1\n' +
            '   isis authentication mode sha key-id 1 level-2\n   isis authentication key-id 1 algorithm sha-256 key 0 example-sha level-2\n',
        );
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(7, ISIS.pass(1, 'CORE'))]);
    });
    test('level-2-only instance: authentication for level-2 is enough, level-1-only needs level-1', () => {
        const l2 = (is: string, mode: string) => isis1('', `   is-type ${is}\n   authentication mode ${mode}\n   authentication key example-router\n`);
        expect(outcomes('ARISTA-CTRL-004', l2('level-2', 'md5 level-2'))).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', l2('level-1', 'md5 level-1'))).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', l2('level-2', 'md5 level-1'))).toEqual([bad('error', 0, ISIS.missing('Ethernet1', 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', l2('level-1', 'md5 level-2'))).toEqual([bad('error', 0, ISIS.missing('Ethernet1', 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', l2('level-1-2', 'md5 level-2'))).toEqual([bad('error', 0, ISIS.partial('Ethernet1', 'level-1'))]);
        expect(outcomes('ARISTA-CTRL-004', l2('level-1-2', 'md5'))).toEqual([good(3, ISIS.pass(1, 'CORE'))]);
    });
    test('interface circuit-type limits the levels an interface runs', () => {
        const c = (circuit: string, mode: string) => isis1(`   isis circuit-type ${circuit}\n   isis authentication mode ${mode}\n   isis authentication key example-interface\n`);
        expect(outcomes('ARISTA-CTRL-004', c('level-2', 'md5 level-2'))).toEqual([good(6, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', c('level-1', 'md5 level-1'))).toEqual([good(6, ISIS.pass(1, 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', c('level-2', 'md5 level-1'))).toEqual([bad('error', 0, ISIS.missing('Ethernet1', 'CORE'))]);
        expect(outcomes('ARISTA-CTRL-004', c('level-1-2', 'md5 level-2'))).toEqual([bad('error', 0, ISIS.partial('Ethernet1', 'level-1'))]);
    });
    test('the instance and the interface levels intersect; no common level means no adjacency', () => {
        const config = isis1('   isis circuit-type level-1\n', '   is-type level-2\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(4, ISIS.none('CORE'))]);
        const both = isis1('   isis circuit-type level-2\n   isis authentication mode text level-2\n', '   is-type level-1-2\n');
        expect(outcomes('ARISTA-CTRL-004', both)).toEqual([bad('error', 0, ISIS.plain('Ethernet1', 'isis authentication mode text level-2'))]);
    });
    test('interfaces of another instance are not judged for this one', () => {
        const config = ISIS_ONE_OF_TWO.replace('interface Ethernet2\n   no switchport\n   isis enable CORE', 'interface Ethernet2\n   no switchport\n   isis enable EDGE');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(8, ISIS.pass(1, 'CORE'))]);
    });
    test('each instance is judged for its own interfaces', () => {
        const config =
            'interface Ethernet1\n   isis enable CORE\n   isis authentication mode md5\n   isis authentication key example-interface\n' +
            'interface Ethernet2\n   isis enable EDGE\n' +
            'router isis CORE\n   net 49.0001.0000.0000.0001.00\n' +
            'router isis EDGE\n   net 49.0002.0000.0000.0001.00\n';
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(6, ISIS.pass(1, 'CORE')), bad('error', 4, ISIS.missing('Ethernet2', 'EDGE'))]);
    });
    test('loopback and passive interfaces are not judged', () => {
        const config =
            'interface Loopback0\n   isis enable CORE\ninterface Ethernet3\n   isis enable CORE\n   isis passive\n' +
            isis1('   isis authentication mode md5\n   isis authentication key example-interface\n');
        expect(outcomes('ARISTA-CTRL-004', config)).toEqual([good(10, ISIS.pass(1, 'CORE'))]);
    });
    test('an instance without interfaces says so instead of claiming authentication', () => {
        expect(outcomes('ARISTA-CTRL-004', 'router isis CORE\n   net 49.0001.0000.0000.0001.00\n')).toEqual([good(0, ISIS.none('CORE'))]);
    });
    test('an instance with plain text authentication and no interface is reported at its line', () => {
        expect(outcomes('ARISTA-CTRL-004', 'router isis CORE\n   authentication mode text\n')).toEqual([
            bad('error', 1, ISIS.plainInstance('CORE', 'authentication mode text')),
        ]);
    });
});

// ---- ARISTA-MGMT-006 ------------------------------------------------------

const TELNET = {
    default: 'Telnet management is enabled. Disable it for security.',
    vrf: (v: string) => `Telnet management is enabled in VRF ${v}. Disable it for security.`,
    pass: 'No "no shutdown" under management telnet: Telnet stays disabled.',
};

describe('ARISTA-MGMT-006 reads every no shutdown under management telnet', () => {
    test('vrf-telnet: Telnet enabled inside a VRF fails and names the VRF', () => {
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   vrf MGMT\n      no shutdown\n')).toEqual([bad('error', 2, TELNET.vrf('MGMT'))]);
    });
    test('default-telnet-on: still fails at the no shutdown line', () => {
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   no shutdown\n')).toEqual([bad('error', 1, TELNET.default)]);
    });
    test('two VRFs give one finding each, at their own lines', () => {
        const config = 'management telnet\n   vrf A\n      no shutdown\n   vrf B\n      no shutdown\n';
        expect(outcomes('ARISTA-MGMT-006', config)).toEqual([bad('error', 2, TELNET.vrf('A')), bad('error', 4, TELNET.vrf('B'))]);
    });
    test('the default instance and a VRF are judged separately', () => {
        const config = 'management telnet\n   no shutdown\n   vrf MGMT\n      no shutdown\n';
        expect(outcomes('ARISTA-MGMT-006', config)).toEqual([bad('error', 1, TELNET.default), bad('error', 3, TELNET.vrf('MGMT'))]);
    });
    test('a VRF with shutdown stays quiet, another VRF with no shutdown still fails', () => {
        const config = 'management telnet\n   shutdown\n   vrf A\n      shutdown\n   vrf B\n      no shutdown\n';
        expect(outcomes('ARISTA-MGMT-006', config)).toEqual([bad('error', 5, TELNET.vrf('B'))]);
    });
    test('the last of shutdown and no shutdown in a block decides', () => {
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   no shutdown\n   shutdown\n')).toEqual([good(0, TELNET.pass)]);
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   shutdown\n   no shutdown\n')).toEqual([bad('error', 2, TELNET.default)]);
    });
    test('case and spacing of the line do not matter', () => {
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   No  Shutdown\n')).toEqual([bad('error', 1, TELNET.default)]);
    });
    test('shutdown, or no shutdown line at all, passes and claims only that', () => {
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   shutdown\n')).toEqual([good(0, TELNET.pass)]);
        expect(outcomes('ARISTA-MGMT-006', 'management telnet\n   idle-timeout 5\n')).toEqual([good(0, TELNET.pass)]);
    });
});

// ---- ARISTA-DATA-001 ------------------------------------------------------

describe('ARISTA-DATA-001 checks storm control on active Ethernet access ports', () => {
    const id = 'ARISTA-DATA-001';
    const missing = 'Access port missing storm control for: broadcast, multicast';
    const skipped = 'Not an active access port.';

    test.each([
        ['an otherwise bare interface', ''],
        ['an access VLAN without a mode line', '   switchport access vlan 10\n'],
        ['explicit access mode', '   switchport mode access\n'],
        ['an explicit access member of a channel group', '   switchport mode access\n   channel-group 1 mode on\n'],
    ])('reports missing controls for %s at the interface line', (_name, lines) => {
        const config = `hostname sw1\n!\ninterface Ethernet1\n${lines}`;
        expect(outcomes(id, config)).toEqual([bad('warning', 2, missing)]);
    });

    test('reports only the missing control on an interface with default access mode', () => {
        const config = 'interface Ethernet1\n   storm-control broadcast level 1\n';
        expect(outcomes(id, config)).toEqual([bad('warning', 0, 'Access port missing storm control for: multicast')]);
        expect(outcomes(id, `${config}   storm-control multicast level 1\n`)).toEqual([good(0, 'Storm control is configured.')]);
    });

    test.each([
        ['a trunk', 'Ethernet1', 'switchport mode trunk'],
        ['a routed port', 'Ethernet1', 'no switchport'],
        ['a dot1q tunnel', 'Ethernet1', 'switchport mode dot1q-tunnel'],
        ['an addressed interface', 'Ethernet1', 'ip address 192.0.2.1/31'],
        ['a subinterface', 'Ethernet1.100', 'encapsulation dot1q vlan 100'],
        ['a member without its own mode', 'Ethernet1', 'channel-group 1 mode active'],
        ['a shut down port', 'Ethernet1', 'shutdown'],
    ])('skips %s', (_name, iface, line) => {
        expect(outcomes(id, `interface ${iface}\n   ${line}\n`)).toEqual([good(0, skipped)]);
    });

    test('honors the global switchport default and the local switchport override', () => {
        const routedDefault = 'switchport default mode routed\n';
        expect(outcomes(id, `${routedDefault}interface Ethernet1\n`)).toEqual([good(1, skipped)]);
        expect(outcomes(id, `${routedDefault}interface Ethernet1\n   switchport\n`)).toEqual([bad('warning', 1, missing)]);
        expect(outcomes(id, `${routedDefault}switchport default mode access\ninterface Ethernet1\n`)).toEqual([bad('warning', 2, missing)]);
    });

    test('keeps Port-Channel interfaces outside the Ethernet selector', () => {
        expect(outcomes(id, 'interface Port-Channel1\n   switchport mode access\n')).toEqual([]);
    });
});

// ---- ARISTA-DATA-004 ------------------------------------------------------

const PORTSEC = {
    fail: 'Consider enabling port security on access port to prevent MAC flooding.',
    pass: 'Port security is configured.',
    notAccess: 'Not an access port.',
    shut: 'Interface is shut down.',
    member: 'Channel-group member: its switchport mode comes from the Port-Channel.',
};

describe('ARISTA-DATA-004 treats a default-mode Ethernet port as an access port', () => {
    test('default-access: no "switchport mode" line is the access default', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   switchport access vlan 10\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('a bare Ethernet port is an access port too', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   description host\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('explicit-access still fails', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   switchport mode access\n   switchport access vlan 10\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('a routed port (no switchport) passes as not an access port', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet2\n   no switchport\n   ip address 192.0.2.1/31\n')).toEqual([good(0, PORTSEC.notAccess)]);
    });
    test('no switchport alone (no ip address) is a routed port', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet2\n   no switchport\n')).toEqual([good(0, PORTSEC.notAccess)]);
    });
    for (const mode of ['trunk', 'trunk phone', 'routed', 'dot1q-tunnel', 'tap', 'tool']) {
        test(`switchport mode ${mode} is not an access port`, () => {
            expect(outcomes('ARISTA-DATA-004', `interface Ethernet1\n   switchport mode ${mode}\n`)).toEqual([good(0, PORTSEC.notAccess)]);
        });
    }
    test('a port with an ip address and a subinterface are not access ports', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   ip address 192.0.2.1/31\n')).toEqual([good(0, PORTSEC.notAccess)]);
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1.100\n   encapsulation dot1q vlan 100\n')).toEqual([good(0, PORTSEC.notAccess)]);
    });
    test('a default-mode channel-group member takes its mode from the Port-Channel', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   channel-group 1 mode active\n')).toEqual([good(0, PORTSEC.member)]);
    });
    test('an explicit access member of a channel group is still judged', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   switchport mode access\n   channel-group 1 mode on\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('a shut down default port passes, no shutdown after shutdown fails', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   shutdown\n')).toEqual([good(0, PORTSEC.shut)]);
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   shutdown\n   no shutdown\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('port security passes; "no switchport port-security" does not count', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   switchport port-security\n')).toEqual([good(0, PORTSEC.pass)]);
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1\n   no switchport port-security\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('"switchport default mode routed" makes a bare port routed; "access" after it restores the default', () => {
        expect(outcomes('ARISTA-DATA-004', 'switchport default mode routed\ninterface Ethernet1\n')).toEqual([good(1, PORTSEC.notAccess)]);
        expect(outcomes('ARISTA-DATA-004', 'switchport default mode routed\ninterface Ethernet1\n   switchport mode access\n')).toEqual([bad('info', 1, PORTSEC.fail)]);
        expect(outcomes('ARISTA-DATA-004', 'switchport default mode routed\ninterface Ethernet1\n   switchport\n')).toEqual([bad('info', 1, PORTSEC.fail)]);
        expect(outcomes('ARISTA-DATA-004', 'switchport default mode routed\nswitchport default mode access\ninterface Ethernet1\n')).toEqual([bad('info', 2, PORTSEC.fail)]);
    });
    test('an interface range is judged once', () => {
        expect(outcomes('ARISTA-DATA-004', 'interface Ethernet1-4\n   switchport access vlan 10\n')).toEqual([bad('info', 0, PORTSEC.fail)]);
    });
    test('only the unprotected port of two fails, at its own line', () => {
        const config = 'interface Ethernet1\n   switchport port-security\ninterface Ethernet2\n';
        expect(outcomes('ARISTA-DATA-004', config)).toEqual([good(0, PORTSEC.pass), bad('info', 2, PORTSEC.fail)]);
    });
});

// ---- ARISTA-MGMT-009 ------------------------------------------------------

const SNMP = {
    pass: 'SNMP configuration checked.',
    v2c: (host: string) => `SNMP host ${host} sends SNMPv2c with a community string. Migrate to SNMPv3 with authentication and privacy.`,
    v1: (host: string) => `SNMP host ${host} sends SNMPv1 with a community string. Migrate to SNMPv3 with authentication and privacy.`,
    bare: (host: string) =>
        `SNMP host ${host} names no "version", so it sends SNMPv2c (the default) with a community string. Migrate to SNMPv3 with authentication and privacy.`,
    dflt: (host: string, c: string) => `Default SNMP community "${c}" detected on host ${host}. Use SNMPv3 with auth and priv.`,
    noPriv: (host: string, v: string) => `SNMP host ${host} uses SNMPv3 without privacy ("${v}"). Use "version 3 priv".`,
};

describe('ARISTA-MGMT-009 judges snmp-server host lines', () => {
    test('v2c-trap-host fails as a community line does', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 2c COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.v2c('192.0.2.5'))]);
    });
    test('version 3 priv passes', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 3 priv NMSUSER\n')).toEqual([good(0, SNMP.pass)]);
    });
    test('version 1 fails', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 1 COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.v1('192.0.2.5'))]);
    });
    test('no version fails (it is a community host)', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.bare('192.0.2.5'))]);
    });
    test('vrf and message type words around the version are skipped', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 vrf MGMT informs version 2c COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.v2c('192.0.2.5'))]);
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 vrf MGMT traps version 3 priv NMSUSER\n')).toEqual([good(0, SNMP.pass)]);
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 traps COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.bare('192.0.2.5'))]);
    });
    test('case of the version words does not matter', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 Version 2C COMMUNITY1\n')).toEqual([bad('error', 0, SNMP.v2c('192.0.2.5'))]);
    });
    test('SNMPv3 without privacy fails (noauth, auth)', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 3 noauth NMSUSER\n')).toEqual([bad('error', 0, SNMP.noPriv('192.0.2.5', 'version 3 noauth'))]);
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 3 auth NMSUSER\n')).toEqual([bad('error', 0, SNMP.noPriv('192.0.2.5', 'version 3 auth'))]);
    });
    test('a default community on a host is reported as a default (the name is shown)', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server host 192.0.2.5 version 2c public\n')).toEqual([bad('error', 0, SNMP.dflt('192.0.2.5', 'public'))]);
        // any other name on the host stays masked
        const results = runExample(ruleOf('ARISTA-MGMT-009'), 'arista', 'snmp-server host 192.0.2.5 version 2c S3cret-Example\n');
        expect(results.length).toBeGreaterThan(0);
        expect(JSON.stringify(results)).not.toContain('S3cret-Example');
    });
    test('three host lines: one finding per offending line', () => {
        const config = 'snmp-server host 192.0.2.5 version 2c C1\nsnmp-server host 192.0.2.6 version 3 priv U\nsnmp-server host 192.0.2.7 version 1 C2\n';
        expect(outcomes('ARISTA-MGMT-009', config)).toEqual([bad('error', 0, SNMP.v2c('192.0.2.5')), good(1, SNMP.pass), bad('error', 2, SNMP.v1('192.0.2.7'))]);
    });
    test('the community line and group line behaviour is unchanged', () => {
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server community COMM1 ro\n')).toEqual([
            bad('error', 0, 'SNMPv1/v2c community string detected. Migrate to SNMPv3 with authentication and privacy.'),
        ]);
        expect(outcomes('ARISTA-MGMT-009', 'snmp-server group OPS v3 auth\n')).toEqual([
            bad('error', 0, 'SNMPv3 group should use "priv" mode for encryption. Current configuration lacks privacy.'),
        ]);
    });
    test('the finding does not carry the community string in its node id', () => {
        const [r] = runExample(ruleOf('ARISTA-MGMT-009'), 'arista', 'snmp-server host 192.0.2.5 version 2c Sup3rSecretCommunity\n');
        expect(r?.nodeId).not.toContain('Sup3rSecretCommunity');
    });
});

// ---- ARISTA-BGP-001 -------------------------------------------------------

const BGP = {
    listen: (group: string, as: string, range: string) =>
        `eBGP listen-range peer group ${group} (AS ${as}) has no session authentication. Configure TCP MD5 ("neighbor ${group} password <key>") or TCP-AO ("neighbor ${group} password shared-secret profile <profile> algorithm aes-128-cmac-96") on the peer group (listen range ${range}).`,
    listenIbgp: (group: string) =>
        `iBGP listen-range peer group ${group} has no session authentication. Optional inside one AS; consider TCP MD5 ("neighbor ${group} password <key>") or TCP-AO ("neighbor ${group} password shared-secret profile <profile> algorithm aes-128-cmac-96").`,
    listenUnknown: (group: string, range: string) =>
        `BGP listen-range peer group ${group} (session type unknown, treated as eBGP) has no session authentication. Configure TCP MD5 ("neighbor ${group} password <key>") or TCP-AO ("neighbor ${group} password shared-secret profile <profile> algorithm aes-128-cmac-96") on the peer group (listen range ${range}).`,
    iface: (group: string, as: string, range: string) =>
        `eBGP interface peer group ${group} (AS ${as}) has no session authentication. Configure TCP MD5 ("neighbor ${group} password <key>") or TCP-AO ("neighbor ${group} password shared-secret profile <profile> algorithm aes-128-cmac-96") on the peer group (interfaces ${range}).`,
    neighbor: (id: string, as: string) =>
        `eBGP neighbor ${id} (AS ${as}) has no session authentication. Configure TCP MD5 ("neighbor ${id} password <key>") or TCP-AO ("neighbor ${id} password shared-secret profile <profile> algorithm aes-128-cmac-96") on the neighbor or its peer group.`,
    pass: (n: number) => `Authentication is configured on all ${n} BGP peer(s) judged (neighbors, listen ranges and interface peers).`,
    none: 'No BGP neighbor with a remote AS, listen range or interface peer to judge.',
};

describe('ARISTA-BGP-001 judges listen ranges and interface peers', () => {
    test('listen-range: an unauthenticated dynamic peer group fails at its listen line', () => {
        const config = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.listen('LEAVES', '65002', '192.0.2.0/24'))]);
    });
    test('interface-peer: neighbor interface with a peer group fails', () => {
        const config = 'router bgp 65001\n   neighbor interface Ethernet1-4 peer-group FABRIC remote-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.iface('FABRIC', '65002', 'Ethernet1-4'))]);
    });
    test('plain-neighbor: a static eBGP neighbor still fails with its own message', () => {
        const config = 'router bgp 65001\n   neighbor 192.0.2.1 remote-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.neighbor('192.0.2.1', '65002'))]);
    });
    test('a password on the group authenticates the listen range and says how many peers were judged', () => {
        const config = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n   neighbor LEAVES password 7 abc\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([good(0, BGP.pass(1))]);
    });
    test('a password on an undeclared interface peer group authenticates it', () => {
        const config = 'router bgp 65001\n   neighbor interface Ethernet1-4 peer-group FABRIC remote-as 65002\n   neighbor FABRIC password 7 abc\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([good(0, BGP.pass(1))]);
    });
    test('TCP-AO on the group authenticates the listen range', () => {
        const config =
            'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n   neighbor LEAVES password shared-secret profile P algorithm aes-128-cmac-96\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([good(0, BGP.pass(1))]);
    });
    test('a password on a different group does not cover the listen range', () => {
        const config =
            'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n   neighbor OTHER peer group\n   neighbor OTHER password 7 abc\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.listen('LEAVES', '65002', '192.0.2.0/24'))]);
    });
    test('two listen ranges of two groups: only the unauthenticated group fails', () => {
        const config =
            'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   bgp listen range 198.51.100.0/24 peer-group SPINES remote-as 65003\n' +
            '   neighbor LEAVES peer group\n   neighbor LEAVES password 7 abc\n   neighbor SPINES peer group\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 2, BGP.listen('SPINES', '65003', '198.51.100.0/24'))]);
    });
    test('two listen ranges of one unauthenticated group give one finding per line', () => {
        const config =
            'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   bgp listen range 198.51.100.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([
            bad('warning', 1, BGP.listen('LEAVES', '65002', '192.0.2.0/24')),
            bad('warning', 2, BGP.listen('LEAVES', '65002', '198.51.100.0/24')),
        ]);
    });
    test('a listen range with the local AS is iBGP (info)', () => {
        const config = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65001\n   neighbor LEAVES peer group\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('info', 1, BGP.listenIbgp('LEAVES'))]);
    });
    test('a listen range with a peer-filter has no AS: treated as eBGP, warning', () => {
        const config = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES peer-filter LEAF-AS\n   neighbor LEAVES peer group\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.listenUnknown('LEAVES', '192.0.2.0/24'))]);
    });
    test('the AS is read from the group when the listen line names none', () => {
        const config = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES\n   neighbor LEAVES peer group\n   neighbor LEAVES remote-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 1, BGP.listen('LEAVES', '65002', '192.0.2.0/24'))]);
    });
    test('a listen range inside a vrf section is judged, with the vrf local-as', () => {
        const config = 'router bgp 65001\n   vrf RED\n      local-as 65002\n      bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('info', 3, BGP.listenIbgp('LEAVES'))]);
    });
    test('a negated listen range is not a peer', () => {
        const config = 'router bgp 65001\n   no bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([good(0, BGP.none)]);
    });
    test('a group-level local-as decides the session type of a dynamic peer', () => {
        const config =
            'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   neighbor LEAVES peer group\n   neighbor LEAVES local-as 65002\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('info', 1, BGP.listenIbgp('LEAVES'))]);
    });
    test('a later "no" form cancels the matching listen range and interface peer line', () => {
        const listen = 'router bgp 65001\n   bgp listen range 192.0.2.0/24 peer-group LEAVES remote-as 65002\n   no bgp listen range 192.0.2.0/24 peer-group LEAVES\n';
        expect(outcomes('ARISTA-BGP-001', listen)).toEqual([good(0, BGP.none)]);
        const iface = 'router bgp 65001\n   neighbor interface Ethernet1-4 peer-group FABRIC remote-as 65002\n   no neighbor interface Ethernet1-4 peer-group FABRIC\n';
        expect(outcomes('ARISTA-BGP-001', iface)).toEqual([good(0, BGP.none)]);
        const other = iface.replace('no neighbor interface Ethernet1-4', 'no neighbor interface Ethernet9');
        expect(outcomes('ARISTA-BGP-001', other)).toEqual([bad('warning', 1, BGP.iface('FABRIC', '65002', 'Ethernet1-4'))]);
    });
    test('static neighbors and dynamic groups are judged together', () => {
        const config =
            'router bgp 65001\n   neighbor 192.0.2.1 remote-as 65002\n   neighbor 192.0.2.1 password 7 abc\n   neighbor interface Ethernet1-4 peer-group FABRIC remote-as 65003\n';
        expect(outcomes('ARISTA-BGP-001', config)).toEqual([bad('warning', 3, BGP.iface('FABRIC', '65003', 'Ethernet1-4'))]);
    });
    test('a router bgp section without any peer does not claim authentication', () => {
        expect(outcomes('ARISTA-BGP-001', 'router bgp 65001\n   router-id 203.0.113.1\n')).toEqual([good(0, BGP.none)]);
    });
});

describe('EOS version marker placement', () => {
    for (const id of ABSENCE_RULES) {
        test(`${id} distinguishes a RIP version from a global marker in mixed layouts`, () => {
            const evaluate = (prefix: string) => {
                const text = prefix + '\ninterface Ethernet1\n  shutdown\n';
                const doc = ConfigDocument.from({ roots: parseExample('arista', text), text, vendor: AristaEOSSchema });
                const results = new RuleEngine().run(doc, [ruleOf(id)]);
                expect(results).toHaveLength(1);
                return results[0]!;
            };
            const absent = (prefix: string) => {
                const result = evaluate(prefix);
                expect(result?.passed).toBe(result?.absent !== true);
                return result?.absent === true;
            };
            // A one-line setting must leave the same rule evidence as a
            // full release marker. A RIP body cannot supply that evidence.
            for (const setting of [
                'spanning-tree mode mstp', 'ip virtual-router mac-address 0200.0000.0001',
                'aaa authentication login default local', 'ntp authenticate',
                'snmp-server view example-view system include', 'ip routing vrf BLUE',
            ]) {
                const short = evaluate(setting + '\nversion 2');
                const full = evaluate(setting + '\nversion 4.31.1F');
                expect([short.passed, short.absent, short.message], setting).toEqual([full.passed, full.absent, full.message]);
            }
            expect(absent('router rip\nversion 2')).toBe(false);
            expect(absent('spanning-tree mode mstp\nversion 4.31.1F')).toBe(true);
            expect(absent('interface Ethernet3\n!\nhostname edge')).toBe(true);
            expect(absent('version 4.31.1F')).toBe(true);
            expect(absent('interface Ethernet3\n!\nversion 4.31.1F')).toBe(true);
            expect(absent('router rip\nexit\nversion 4.31.1F')).toBe(true);
            expect(absent('router rip\nversion 1')).toBe(false);
            expect(absent('spanning-tree mode mstp\nversion 2')).toBe(true);
            const raw = runExample(ruleOf(id), 'arista', 'router rip\nversion 2\ninterface Ethernet1\n  shutdown\n');
            expect(raw.map((result) => result.passed)).toEqual([true]);
        });
    }
});
