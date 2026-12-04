// packages/rules-default/test/defects/huawei.test.ts
// Huawei VRP rules from the rule defect register: Telnet, logging, NTP, idle
// timeout, IS-IS authentication and SNMP. The register's reproductions are
// kept verbatim; the other cases pin the fixed behaviour around them, with
// the full message, level and line of every outcome.

import { describe, expect, test } from 'bun:test';
import { HuaweiVRPSchema, applySuppressions, parseInlineDirectives } from '@sentriflow/core';
import { allRules } from '../../src/index';
import { runExample } from '../../examples';
import { defectSuite, type DefectCase } from './cases';

const ruleOf = (id: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return rule;
};

interface Outcome {
    ok: boolean;
    level: string | undefined;
    line: number | undefined;
    absent: boolean;
    message: string;
}
const outcomes = (id: string, config: string): Outcome[] =>
    runExample(ruleOf(id), 'huawei', config).map((r) => ({
        ok: r.passed,
        level: r.passed ? undefined : r.level,
        line: r.loc?.startLine,
        absent: r.absent === true,
        message: r.message,
    }));
const bad = (line: number, message: string, absent = false): Outcome => ({
    ok: false,
    level: 'warning',
    line,
    absent,
    message,
});
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, absent: false, message });

// ---- Messages, pinned (SARIF fingerprints hash them) -----------------------

const MSG = {
    telnet: (family: '' | 'ipv6 ') =>
        `Telnet ${family ? 'IPv6 ' : ''}server is enabled ("telnet ${family}server enable"): Telnet sends passwords and sessions in clear text. Use SSH and disable Telnet with "undo telnet ${family}server enable".`,
    telnetOff: (family: '' | 'ipv6 ') =>
        `Telnet ${family ? 'IPv6 ' : ''}server is disabled: a later "undo telnet ${family}server enable" line overrides this line.`,
    infoCenterOff: 'Info-center (logging) is disabled by "undo info-center enable". Enable it with "info-center enable".',
    infoCenterOn:
        'Info-center (logging) is enabled: a later "info-center enable" line overrides this "undo info-center enable".',
    logAbsent: 'No remote log host is configured ("info-center loghost <address>"). Centralized logging is recommended.',
    logPass: 'Remote syslog server is configured.',
    ntpAbsent:
        'No NTP server is configured ("ntp-service unicast-server <address>"). Time synchronization is critical for logging.',
    ntpPass: 'NTP server is configured.',
    vtyZero: 'An idle timeout of 0 disables the timeout, so an idle session is never closed. Set 30 minutes or less.',
    vtyLong: (what: string) => `Idle timeout is ${what}. Consider reducing to 30 minutes or less.`,
    vtyPass: 'Idle timeout is configured.',
    vtyDefault: "No idle-timeout is configured: VRP's default timeout applies.",
    vtyUndo: 'idle-timeout is reset by "undo idle-timeout": VRP\'s default timeout applies.',
    isisSendOnly: (kind: 'area' | 'domain') =>
        `IS-IS ${kind} authentication authenticates sent packets only ("all-send-only"); received LSPs and SNPs are not checked. Remove "all-send-only".`,
    isisPass: (kind: 'area' | 'domain') => `IS-IS has ${kind} authentication configured.`,
    isisSnp: (kind: 'area' | 'domain', opt: string) =>
        `IS-IS has ${kind} authentication configured; received SNPs are not checked ("snp-packet ${opt}").`,
    ntpPeers:
        'No NTP server is configured ("ntp-service unicast-server <address>"): only "unicast-peer" lines are present, and a peer is not a server. Time synchronization is critical for logging.',
    isisNone: (kind: 'area' | 'domain') =>
        `IS-IS does not have ${kind} authentication configured. Enable MD5 authentication.`,
    isisSimple: (kind: 'area' | 'domain') =>
        `IS-IS ${kind} authentication is plain text (simple). Use MD5, HMAC-SHA256 or a keychain.`,
    snmpDefault: (access: string) =>
        `SNMPv1/v2c community configured (${access}). Community strings are sent in clear text whenever SNMPv1/v2c is enabled; use SNMPv3 with authentication and encryption.`,
    snmpOff: (access: string) =>
        `SNMPv1/v2c community configured (${access}) but "snmp-agent sys-info version" enables SNMPv3 only, so it is not served. Remove it: community strings are sent in clear text if SNMPv1/v2c is enabled later.`,
    snmp: (access: string) =>
        `SNMPv1/v2c community configured (${access}). Community strings travel in clear text; use SNMPv3 with authentication and encryption.`,
    snmpV3: (access: string) =>
        `SNMPv1/v2c community configured (${access}). SNMPv3 is also configured; the communities still travel in clear. Remove them.`,
    snmpPass: 'No SNMPv1/v2c community string is configured.',
};

const exact = (text: string): RegExp => new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);

// ---- Register reproductions and the brief's table --------------------------

const cases: DefectCase[] = [
    { rule: 'HUAWEI-SSH-002', vendor: 'huawei', name: 'telnet-on', config: 'sysname R1\ntelnet server enable\n', expect: { fail: 1, level: 'warning', message: exact(MSG.telnet('')), lines: [1], results: 1 } },
    { rule: 'HUAWEI-SSH-002', vendor: 'huawei', name: 'telnet-off', config: 'sysname R1\nundo telnet server enable\n', expect: 'no-failure' },
    { rule: 'HUAWEI-LOG-001', vendor: 'huawei', name: 'info-center-off', config: 'sysname R1\nundo info-center enable\n', expect: { fail: 1, level: 'warning', message: exact(MSG.infoCenterOff), lines: [1], results: 1 } },
    { rule: 'HUAWEI-LOG-001', vendor: 'huawei', name: 'info-center-on', config: 'sysname R1\ninfo-center enable\n', expect: 'no-failure' },
    { rule: 'HUAWEI-LOG-002', vendor: 'huawei', name: 'no-loghost', config: 'sysname R1\ninfo-center enable\n', expect: { fail: 1, level: 'warning', absent: true, message: exact(MSG.logAbsent), lines: [0], results: 1 } },
    { rule: 'HUAWEI-LOG-002', vendor: 'huawei', name: 'loghost', config: 'sysname R1\ninfo-center loghost 192.0.2.10\n', expect: { pass: true, message: exact(MSG.logPass) } },
    { rule: 'HUAWEI-SYS-002', vendor: 'huawei', name: 'no-ntp-at-all', config: 'sysname R1\ninfo-center loghost 192.0.2.10\n', expect: { fail: 1, level: 'warning', absent: true, message: exact(MSG.ntpAbsent), lines: [0], results: 1 } },
    { rule: 'HUAWEI-SYS-002', vendor: 'huawei', name: 'ntp-no-server', config: 'sysname R1\nntp-service enable\n', expect: { fail: 1, level: 'warning', absent: true, message: exact(MSG.ntpAbsent), lines: [0], results: 1 } },
    { rule: 'HUAWEI-VTY-003', vendor: 'huawei', name: 'zero', config: 'user-interface vty 0 4\n authentication-mode aaa\n idle-timeout 0 0\n', expect: { fail: 1, level: 'warning', message: exact(MSG.vtyZero), lines: [2], results: 1 } },
    { rule: 'HUAWEI-VTY-003', vendor: 'huawei', name: '30', config: 'user-interface vty 0 4\n authentication-mode aaa\n idle-timeout 30 0\n', expect: { pass: true, message: exact(MSG.vtyPass) } },
    { rule: 'HUAWEI-VTY-003', vendor: 'huawei', name: 'absent', config: 'user-interface vty 0 4\n authentication-mode aaa\n', expect: { pass: true, message: exact(MSG.vtyDefault) } },
    { rule: 'HUAWEI-ISIS-001', vendor: 'huawei', name: 'all-send-only', config: 'isis 1\n network-entity 49.0001.0000.0000.0001.00\n area-authentication-mode md5 cipher Key123 all-send-only\n', expect: { fail: 1, level: 'warning', message: exact(MSG.isisSendOnly('area')), lines: [0], results: 1 } },
    { rule: 'HUAWEI-ISIS-002', vendor: 'huawei', name: 'all-send-only', config: 'isis 1\n network-entity 49.0001.0000.0000.0001.00\n domain-authentication-mode md5 cipher Key123 all-send-only\n', expect: { fail: 1, level: 'warning', message: exact(MSG.isisSendOnly('domain')), lines: [0], results: 1 } },
    // Not red before the fix: the flat form already fails once; kept as a regression row.
    { rule: 'HUAWEI-SYS-004', vendor: 'huawei', name: 'v2c-only-flat', config: 'snmp-agent\nsnmp-agent community read cipher %^%#abc%^%#\nsnmp-agent sys-info version v2c\n', expect: { fail: 1, level: 'warning', message: exact(MSG.snmp('read-only')), lines: [1], results: 1 } },
    { rule: 'HUAWEI-SYS-004', vendor: 'huawei', name: 'v2c-and-v3', config: 'snmp-agent\nsnmp-agent community read cipher %^%#abc%^%#\nsnmp-agent sys-info version v2c v3\nsnmp-agent usm-user v3 admin\n', expect: { fail: 1, level: 'warning', message: exact(MSG.snmpV3('read-only')), lines: [1], results: 1 } },
    { rule: 'HUAWEI-SYS-004', vendor: 'huawei', name: 'two communities', config: 'snmp-agent\nsnmp-agent community read cipher %^%#a%^%#\nsnmp-agent community write cipher %^%#b%^%#\n', expect: { fail: 2, level: 'warning', lines: [1, 2], results: 2 } },
];
defectSuite('Huawei VRP defect register rows', cases);

// ---- HUAWEI-SSH-002 --------------------------------------------------------

describe('HUAWEI-SSH-002: Telnet server', () => {
    const id = 'HUAWEI-SSH-002';
    test('IPv6 form is reported with its own message', () => {
        expect(outcomes(id, 'sysname R1\ntelnet ipv6 server enable\n')).toEqual([bad(1, MSG.telnet('ipv6 '))]);
    });
    test('both families give one finding per line', () => {
        expect(outcomes(id, 'sysname R1\ntelnet server enable\ntelnet ipv6 server enable\n')).toEqual([
            bad(1, MSG.telnet('')),
            bad(2, MSG.telnet('ipv6 ')),
        ]);
    });
    test('the last line wins: enable then undo is off', () => {
        expect(outcomes(id, 'sysname R1\ntelnet server enable\nundo telnet server enable\n')).toEqual([good(1, MSG.telnetOff(''))]);
    });
    test('the last line wins: undo then enable is on, at the enabling line', () => {
        expect(outcomes(id, 'sysname R1\nundo telnet server enable\ntelnet server enable\n')).toEqual([bad(2, MSG.telnet(''))]);
    });
    test('undoing IPv4 Telnet does not switch IPv6 Telnet off', () => {
        expect(outcomes(id, 'sysname R1\ntelnet ipv6 server enable\nundo telnet server enable\n')).toEqual([bad(1, MSG.telnet('ipv6 '))]);
    });
    test('undoing IPv6 Telnet does not switch IPv4 Telnet off', () => {
        expect(outcomes(id, 'sysname R1\ntelnet server enable\nundo telnet ipv6 server enable\n')).toEqual([bad(1, MSG.telnet(''))]);
    });
    test('a repeated enabling line is reported once, at the last one', () => {
        expect(outcomes(id, 'sysname R1\ntelnet server enable\ntelnet server enable\n')).toEqual([bad(2, MSG.telnet(''))]);
    });
    test('case and a fragment: the enabling line is still reported', () => {
        expect(outcomes(id, 'Telnet Server Enable\n')).toEqual([bad(0, MSG.telnet(''))]);
    });
    test('other telnet commands and no telnet line give no result', () => {
        expect(outcomes(id, 'sysname R1\ntelnet server-source -a 192.0.2.1\n')).toEqual([]);
        expect(outcomes(id, 'sysname R1\n')).toEqual([]);
    });
});

// ---- HUAWEI-LOG-001 --------------------------------------------------------

describe('HUAWEI-LOG-001: info-center', () => {
    const id = 'HUAWEI-LOG-001';
    test('undo then enable: enabled, the undo line passes', () => {
        expect(outcomes(id, 'sysname R1\nundo info-center enable\ninfo-center enable\n')).toEqual([good(1, MSG.infoCenterOn)]);
    });
    test('enable then undo: disabled, reported at the undo line', () => {
        expect(outcomes(id, 'sysname R1\ninfo-center enable\nundo info-center enable\n')).toEqual([bad(2, MSG.infoCenterOff)]);
    });
    test('two undo lines are one finding, at the last', () => {
        expect(outcomes(id, 'sysname R1\nundo info-center enable\nundo info-center enable\n')).toEqual([bad(2, MSG.infoCenterOff)]);
    });
    test('case-insensitive', () => {
        expect(outcomes(id, 'sysname R1\nUndo Info-Center Enable\n')).toEqual([bad(1, MSG.infoCenterOff)]);
    });
    test('no info-center line: nothing disabled it, no result', () => {
        expect(outcomes(id, 'sysname R1\n')).toEqual([]);
    });
    test('other undo info-center lines are not the switch', () => {
        expect(outcomes(id, 'sysname R1\nundo info-center source default channel 0 log state off\n')).toEqual([]);
    });
});

// ---- HUAWEI-LOG-002 --------------------------------------------------------

describe('HUAWEI-LOG-002: remote log host', () => {
    const id = 'HUAWEI-LOG-002';
    const absent = [bad(0, MSG.logAbsent, true)];
    const passAt = (line: number) => [good(line, MSG.logPass)];
    test('VPN-instance, IPv6 and upper-case forms count', () => {
        expect(outcomes(id, 'sysname R1\ninfo-center loghost 192.0.2.10 vpn-instance MGMT\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\ninfo-center loghost ipv6 2001:db8::10\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\nInfo-Center Loghost 192.0.2.10 channel 2\n')).toEqual(passAt(1));
    });
    test('loghost option lines are not log hosts', () => {
        expect(outcomes(id, 'sysname R1\ninfo-center loghost source LoopBack0\n')).toEqual(absent);
        expect(outcomes(id, 'sysname R1\ninfo-center loghost transport tcp\ninfo-center loghost ssl-policy p1\n')).toEqual(absent);
    });
    test('undo removes that host only', () => {
        expect(outcomes(id, 'sysname R1\ninfo-center loghost 192.0.2.10\nundo info-center loghost 192.0.2.10\n')).toEqual(absent);
        expect(outcomes(id, 'sysname R1\ninfo-center loghost 192.0.2.10\nundo info-center loghost 198.51.100.7\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\ninfo-center loghost 192.0.2.10 vpn-instance MGMT\nundo info-center loghost 192.0.2.10\n')).toEqual(passAt(1));
    });
    test('a host added again after its undo counts', () => {
        expect(outcomes(id, 'sysname R1\nundo info-center loghost 192.0.2.10\ninfo-center loghost 192.0.2.10\n')).toEqual(passAt(2));
    });
    test('a fragment gets no absent finding, only a not-judged pass', () => {
        const got = outcomes(id, 'info-center enable\n');
        expect(got).toHaveLength(1);
        expect(got[0]?.ok).toBe(true);
        expect(got[0]?.message).toMatch(/^Not judged/);
    });
    test('a fragment with a log host still passes it', () => {
        expect(outcomes(id, 'info-center loghost 192.0.2.10\n')).toEqual(passAt(0));
    });
    test('a disable directive at the top suppresses the absent finding', () => {
        const config = '! sentriflow-disable HUAWEI-LOG-002\nsysname R1\ninfo-center enable\n';
        const results = runExample(ruleOf(id), 'huawei', config);
        expect(results.filter((r) => !r.passed)).toHaveLength(1);
        const { kept, suppressed } = applySuppressions(results, {
            inline: parseInlineDirectives(config, HuaweiVRPSchema),
            sourceText: config,
        });
        expect(kept.filter((r) => !r.passed)).toEqual([]);
        expect(suppressed.map((s) => s.result.ruleId)).toEqual([id]);
    });
});

// ---- HUAWEI-SYS-002 --------------------------------------------------------

describe('HUAWEI-SYS-002: NTP server', () => {
    const id = 'HUAWEI-SYS-002';
    const absent = [bad(0, MSG.ntpAbsent, true)];
    const passAt = (line: number) => [good(line, MSG.ntpPass)];
    test('server forms: plain, VPN instance, IPv6, nested', () => {
        expect(outcomes(id, 'sysname R1\nntp-service unicast-server 192.0.2.1\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\nntp-service unicast-server 192.0.2.1 vpn-instance MGMT\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\nntp-service ipv6 unicast-server 2001:db8::1\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\nntp-service\n unicast-server 192.0.2.1\n')).toEqual(passAt(2));
        expect(outcomes(id, 'sysname R1\nNTP-Service Unicast-Server 192.0.2.1\n')).toEqual(passAt(1));
    });
    test('other ntp-service lines are not servers', () => {
        expect(outcomes(id, 'sysname R1\nntp-service server disable\nntp-service source-interface LoopBack0\n')).toEqual(absent);
        expect(outcomes(id, 'sysname R1\nntp-service\n enable\n')).toEqual(absent);
    });
    test('undo removes that server only', () => {
        expect(outcomes(id, 'sysname R1\nntp-service unicast-server 192.0.2.1\nundo ntp-service unicast-server 192.0.2.1\n')).toEqual(absent);
        expect(outcomes(id, 'sysname R1\nntp-service unicast-server 192.0.2.1 vpn-instance MGMT\nundo ntp-service unicast-server 192.0.2.1\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname R1\nntp-service unicast-server 192.0.2.1\nntp-service unicast-server 192.0.2.2\nundo ntp-service unicast-server 192.0.2.1\n')).toEqual(passAt(2));
    });
    test('a fragment gets no absent finding', () => {
        const got = outcomes(id, 'ntp-service enable\n');
        expect(got).toHaveLength(1);
        expect(got[0]?.ok).toBe(true);
    });
});

// ---- HUAWEI-VTY-003 --------------------------------------------------------

describe('HUAWEI-VTY-003: idle timeout', () => {
    const id = 'HUAWEI-VTY-003';
    const ui = (...lines: string[]) => `user-interface vty 0 4\n${lines.map((l) => ` ${l}\n`).join('')}`;
    test('minutes and seconds are both read', () => {
        expect(outcomes(id, ui('idle-timeout 0 30'))).toEqual([good(0, MSG.vtyPass)]);
        expect(outcomes(id, ui('idle-timeout 10'))).toEqual([good(0, MSG.vtyPass)]);
        expect(outcomes(id, ui('idle-timeout 30 0'))).toEqual([good(0, MSG.vtyPass)]);
        expect(outcomes(id, ui('idle-timeout 31 0'))).toEqual([bad(1, MSG.vtyLong('31 minutes'))]);
        expect(outcomes(id, ui('idle-timeout 60'))).toEqual([bad(1, MSG.vtyLong('60 minutes'))]);
        expect(outcomes(id, ui('idle-timeout 30 1'))).toEqual([bad(1, MSG.vtyLong('30 minutes 1 second'))]);
    });
    test('zero minutes and zero seconds disables the timeout, in either spelling', () => {
        expect(outcomes(id, ui('idle-timeout 0'))).toEqual([bad(1, MSG.vtyZero)]);
        expect(outcomes(id, ui('idle-timeout 0 0'))).toEqual([bad(1, MSG.vtyZero)]);
        expect(outcomes(id, 'user-interface con 0\n idle-timeout 0 0\n')).toEqual([bad(1, MSG.vtyZero)]);
    });
    test('the last idle-timeout line wins', () => {
        expect(outcomes(id, ui('idle-timeout 0 0', 'idle-timeout 10 0'))).toEqual([good(0, MSG.vtyPass)]);
        expect(outcomes(id, ui('idle-timeout 10 0', 'idle-timeout 0 0'))).toEqual([bad(2, MSG.vtyZero)]);
        expect(outcomes(id, ui('idle-timeout 0 0', 'undo idle-timeout'))).toEqual([good(0, MSG.vtyUndo)]);
        expect(outcomes(id, ui('undo idle-timeout', 'idle-timeout 0 0'))).toEqual([bad(2, MSG.vtyZero)]);
    });
    test('each user-interface range is judged on its own', () => {
        const two = 'user-interface vty 0 4\n idle-timeout 0 0\nuser-interface vty 16 20\n idle-timeout 10 0\n';
        expect(outcomes(id, two)).toEqual([bad(1, MSG.vtyZero), good(2, MSG.vtyPass)]);
        const rev = 'user-interface vty 0 4\n idle-timeout 10 0\nuser-interface vty 16 20\n idle-timeout 0 0\n';
        expect(outcomes(id, rev)).toEqual([good(0, MSG.vtyPass), bad(3, MSG.vtyZero)]);
        const mixed = 'user-interface vty 0 4\n idle-timeout 10 0\nuser-interface vty 16 20\n authentication-mode aaa\n';
        expect(outcomes(id, mixed)).toEqual([good(0, MSG.vtyPass), good(2, MSG.vtyDefault)]);
    });
    test('user-interface maximum-vty is not a line and gets no result', () => {
        expect(outcomes(id, 'user-interface maximum-vty 15\n')).toEqual([]);
    });
});

// ---- HUAWEI-ISIS-001/002 ---------------------------------------------------

describe('HUAWEI-ISIS-001/002: send-only authentication', () => {
    const isis = (...lines: string[]) => `isis 1\n network-entity 49.0001.0000.0000.0001.00\n${lines.map((l) => ` ${l}\n`).join('')}`;
    const area = 'HUAWEI-ISIS-001';
    const domain = 'HUAWEI-ISIS-002';
    test('all-send-only fails whatever the digest, in any case', () => {
        expect(outcomes(area, isis('area-authentication-mode hmac-sha256 key-id 1 cipher Key123 all-send-only'))).toEqual([bad(0, MSG.isisSendOnly('area'))]);
        expect(outcomes(area, isis('Area-Authentication-Mode MD5 cipher Key123 ALL-SEND-ONLY'))).toEqual([bad(0, MSG.isisSendOnly('area'))]);
        expect(outcomes(domain, isis('domain-authentication-mode keychain k1 all-send-only'))).toEqual([bad(0, MSG.isisSendOnly('domain'))]);
    });
    test('without all-send-only the same modes pass', () => {
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123'))).toEqual([good(0, MSG.isisPass('area'))]);
        expect(outcomes(domain, isis('domain-authentication-mode md5 cipher Key123'))).toEqual([good(0, MSG.isisPass('domain'))]);
    });
    test('snp-packet send-only checks received LSPs, so it still passes', () => {
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123 snp-packet send-only'))).toEqual([good(0, MSG.isisSnp('area', 'send-only'))]);
        expect(outcomes(domain, isis('domain-authentication-mode md5 cipher Key123 snp-packet authentication-avoid'))).toEqual([good(0, MSG.isisSnp('domain', 'authentication-avoid'))]);
    });
    test('a later mode line without snp-packet drops the SNP note', () => {
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123 snp-packet send-only', 'area-authentication-mode md5 cipher Key123'))).toEqual([good(0, MSG.isisPass('area'))]);
    });
    test('area send-only does not fail the domain rule and the reverse', () => {
        const config = isis('area-authentication-mode md5 cipher Key123 all-send-only', 'domain-authentication-mode md5 cipher Key123');
        expect(outcomes(area, config)).toEqual([bad(0, MSG.isisSendOnly('area'))]);
        expect(outcomes(domain, config)).toEqual([good(0, MSG.isisPass('domain'))]);
        const rev = isis('area-authentication-mode md5 cipher Key123', 'domain-authentication-mode md5 cipher Key123 all-send-only');
        expect(outcomes(area, rev)).toEqual([good(0, MSG.isisPass('area'))]);
        expect(outcomes(domain, rev)).toEqual([bad(0, MSG.isisSendOnly('domain'))]);
    });
    test('the last mode line wins, and undo removes it', () => {
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123 all-send-only', 'area-authentication-mode md5 cipher Key123'))).toEqual([good(0, MSG.isisPass('area'))]);
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123', 'area-authentication-mode md5 cipher Key123 all-send-only'))).toEqual([bad(0, MSG.isisSendOnly('area'))]);
        expect(outcomes(area, isis('area-authentication-mode md5 cipher Key123', 'undo area-authentication-mode'))).toEqual([bad(0, MSG.isisNone('area'))]);
    });
    test('several processes are judged one by one', () => {
        const config = 'isis 1\n area-authentication-mode md5 cipher Key123\nisis 2\n area-authentication-mode md5 cipher Key123 all-send-only\n';
        expect(outcomes(area, config)).toEqual([good(0, MSG.isisPass('area')), bad(2, MSG.isisSendOnly('area'))]);
    });
    test('a process that runs only the other level is not judged', () => {
        expect(outcomes(area, isis('is-level level-2', 'area-authentication-mode md5 cipher Key123 all-send-only'))).toEqual([
            good(0, 'IS-IS runs at level-2 only; area authentication does not apply.'),
        ]);
        expect(outcomes(domain, isis('is-level level-1', 'domain-authentication-mode md5 cipher Key123 all-send-only'))).toEqual([
            good(0, 'IS-IS runs at level-1 only; domain authentication does not apply.'),
        ]);
    });
    test('plain text keeps its own message', () => {
        expect(outcomes(area, isis('area-authentication-mode simple cipher Key123 all-send-only'))).toEqual([bad(0, MSG.isisSimple('area'))]);
    });
    test('the key never shows in a message or node id', () => {
        const results = runExample(ruleOf(area), 'huawei', isis('area-authentication-mode md5 cipher Key123 all-send-only'));
        for (const r of results) {
            expect(r.message).not.toContain('Key123');
            expect(r.nodeId).not.toContain('Key123');
        }
    });
});

// ---- HUAWEI-SYS-004 --------------------------------------------------------

describe('HUAWEI-SYS-004: SNMP communities', () => {
    const id = 'HUAWEI-SYS-004';
    test('read and write communities are each a finding, at their line', () => {
        expect(outcomes(id, 'snmp-agent\nsnmp-agent community read cipher %^%#a%^%#\nsnmp-agent community write cipher %^%#b%^%#\n')).toEqual([
            bad(1, MSG.snmpDefault('read-only')),
            bad(2, MSG.snmpDefault('read-write')),
        ]);
    });
    test('a configuration is judged once, not once per snmp-agent line', () => {
        const got = outcomes(id, 'snmp-agent\nsnmp-agent community read cipher %^%#abc%^%#\nsnmp-agent sys-info version v2c\n');
        expect(got).toHaveLength(1);
    });
    test('children of a snmp-agent block are read', () => {
        expect(outcomes(id, 'snmp-agent\n community read my-community\n')).toEqual([bad(1, MSG.snmpDefault('read-only'))]);
    });
    test('communities without a leading snmp-agent line are found', () => {
        expect(outcomes(id, 'sysname R1\nsnmp-agent community read cipher %^%#abc%^%#\n')).toEqual([bad(1, MSG.snmpDefault('read-only'))]);
    });
    test('the v3 sentence needs a v3 user or version, not a v2c user', () => {
        const base = 'snmp-agent community read cipher %^%#abc%^%#\n';
        const v2c = `${base}snmp-agent sys-info version v2c\n`;
        expect(outcomes(id, `${v2c}snmp-agent usm-user v3 admin\n`)).toEqual([bad(0, MSG.snmpV3('read-only'))]);
        expect(outcomes(id, `${base}snmp-agent sys-info version v2c v3\n`)).toEqual([bad(0, MSG.snmpV3('read-only'))]);
        expect(outcomes(id, `${v2c}snmp-agent usm-user v2c ops\n`)).toEqual([bad(0, MSG.snmp('read-only'))]);
        expect(outcomes(id, v2c)).toEqual([bad(0, MSG.snmp('read-only'))]);
    });
    test('the v3 sentence also applies when v3 comes first', () => {
        expect(outcomes(id, 'snmp-agent usm-user v3 admin\nsnmp-agent sys-info version v1 v3\nsnmp-agent community write cipher %^%#abc%^%#\n')).toEqual([bad(2, MSG.snmpV3('read-write'))]);
    });
    test('community complexity-check is not a community', () => {
        expect(outcomes(id, 'snmp-agent community complexity-check disable\n')).toEqual([good(0, MSG.snmpPass)]);
    });
    test('undo removes that community only', () => {
        expect(outcomes(id, 'snmp-agent community read cipher %^%#a%^%#\nundo snmp-agent community read cipher %^%#a%^%#\n')).toEqual([good(0, MSG.snmpPass)]);
        expect(outcomes(id, 'snmp-agent community read cipher %^%#a%^%#\nsnmp-agent community read cipher %^%#b%^%#\nundo snmp-agent community read cipher %^%#a%^%#\n')).toEqual([bad(1, MSG.snmpDefault('read-only'))]);
    });
    test('v3 only passes', () => {
        expect(outcomes(id, 'snmp-agent\nsnmp-agent sys-info version v3\nsnmp-agent usm-user v3 admin\n')).toEqual([good(0, MSG.snmpPass)]);
    });
    test('the community never shows in a message or node id', () => {
        const results = runExample(ruleOf(id), 'huawei', 'snmp-agent\nsnmp-agent community read cipher %^%#SeCrEt%^%#\nsnmp-agent community write plainsecret\n');
        expect(results).toHaveLength(2);
        for (const r of results) {
            expect(r.message).not.toMatch(/SeCrEt|plainsecret/);
            expect(r.nodeId).not.toMatch(/SeCrEt|plainsecret/);
        }
    });
});

// ---- Fix round 1 ------------------------------------------------------------

describe('VRP whole-configuration marker is sysname, at any depth', () => {
    const log = 'HUAWEI-LOG-002';
    const ntp = 'HUAWEI-SYS-002';
    const absentBoth = (id: string, line: number) => [bad(line, id === log ? MSG.logAbsent : MSG.ntpAbsent, true)];
    test('a banner file with sysname nested under [V...] is judged whole', () => {
        const config = '[V200R003C00]\n#\n sysname DHCP\n#\n';
        expect(outcomes(log, config)).toEqual(absentBoth(log, 0));
        expect(outcomes(ntp, config)).toEqual(absentBoth(ntp, 0));
    });
    test('sysname nested under another section is judged whole (filewall.cfg shape)', () => {
        const config = '# CLI_VERSION=V300R001\nright-manager server-group\n sysname SRG\n#\n';
        expect(outcomes(log, config)[0]?.absent).toBe(true);
        expect(outcomes(ntp, config)[0]?.absent).toBe(true);
    });
    test('a rip fragment with version 2 is not judged whole', () => {
        const config = 'rip 1\n version 2\n network 198.51.100.0\n';
        for (const id of [log, ntp, 'HUAWEI-SYS-004']) {
            const got = outcomes(id, config);
            expect(got.some((o) => !o.ok), id).toBe(false);
            expect(got).toHaveLength(1);
        }
        expect(outcomes(log, config)[0]?.message).toMatch(/^Not judged/);
    });
    test('an ike peer fragment with version 2 is not judged whole', () => {
        const config = 'ike peer p1\n version 2\n';
        for (const id of [log, ntp]) expect(outcomes(id, config).some((o) => !o.ok), id).toBe(false);
    });
    test('a top-level version line alone does not make a VRP file whole', () => {
        expect(outcomes(log, 'version 2\ninfo-center enable\n').some((o) => !o.ok)).toBe(false);
    });
});

describe('HUAWEI-SYS-002: other NTP spellings and edge cases', () => {
    const id = 'HUAWEI-SYS-002';
    const passAt = (line: number) => [good(line, MSG.ntpPass)];
    test('YunShan OS writes "ntp unicast-server" (oxidized S5700 V600R024 shape)', () => {
        const config = '# Huawei YunShan OS\nsysname S5700\nntp ipv6 server disable\nntp unicast-server 192.0.2.21\nntp unicast-server 192.0.2.22\n';
        expect(outcomes(id, config)).toEqual(passAt(3));
        expect(outcomes(id, 'sysname S5700\nntp ipv6 unicast-server 2001:db8::1\n')).toEqual(passAt(1));
        expect(outcomes(id, 'sysname S5700\nntp unicast-server 192.0.2.21\nundo ntp unicast-server 192.0.2.21\n')).toEqual([bad(0, MSG.ntpAbsent, true)]);
    });
    test('two servers in the "unicast-server ipv6" form: undoing one keeps the other', () => {
        const two = 'sysname R1\nntp-service unicast-server ipv6 2001:db8::1\nntp-service unicast-server ipv6 2001:db8::2\n';
        expect(outcomes(id, `${two}undo ntp-service unicast-server ipv6 2001:db8::1\n`)).toEqual(passAt(2));
        expect(outcomes(id, `${two}undo ntp-service unicast-server ipv6 2001:db8::1\nundo ntp-service unicast-server ipv6 2001:db8::2\n`)).toEqual([bad(0, MSG.ntpAbsent, true)]);
    });
    test('a repeated server line anchors the pass at its first line', () => {
        expect(outcomes(id, 'sysname R1\nntp-service enable\nntp-service unicast-server 192.0.2.1\nntp-service unicast-server 192.0.2.1\n')).toEqual(passAt(2));
    });
    test('a peer is not a server, and the message says so', () => {
        expect(outcomes(id, 'sysname R1\nntp-service unicast-peer 192.0.2.1\n')).toEqual([bad(0, MSG.ntpPeers, true)]);
        expect(outcomes(id, 'sysname R1\nntp unicast-peer 192.0.2.1\n')).toEqual([bad(0, MSG.ntpPeers, true)]);
    });
});

describe('HUAWEI-SYS-004: what the SNMP version line enables', () => {
    const id = 'HUAWEI-SYS-004';
    const c = 'snmp-agent community read cipher %^%#a%^%#\n';
    test('version all enables v1/v2c: the clear-text message, without a v3 claim', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version all\n`)).toEqual([bad(0, MSG.snmp('read-only'))]);
    });
    test('version v1 enables v1/v2c', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version v1\n`)).toEqual([bad(0, MSG.snmp('read-only'))]);
    });
    test('version v3 only: the community is not served, an info finding', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version v3\n`)).toEqual([
            { ok: false, level: 'info', line: 0, absent: false, message: MSG.snmpOff('read-only') },
        ]);
    });
    test('version v2c v3 gets the v3 sentence; no version line gets the neutral message', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version v2c v3\n`)).toEqual([bad(0, MSG.snmpV3('read-only'))]);
        expect(outcomes(id, c)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
    });
    test('the last version line wins and undo returns to no version line', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version v2c\nsnmp-agent sys-info version v3\n`)[0]?.level).toBe('info');
        expect(outcomes(id, `${c}snmp-agent sys-info version v3\nsnmp-agent sys-info version v2c\n`)).toEqual([bad(0, MSG.snmp('read-only'))]);
        expect(outcomes(id, `${c}snmp-agent sys-info version v3\nundo snmp-agent sys-info version\n`)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
    });
    test('undo of a community by name, with or without read or write', () => {
        const both = 'snmp-agent community read cipher %^%#a%^%#\nsnmp-agent community write cipher %^%#a%^%#\n';
        expect(outcomes(id, `${both}undo snmp-agent community write cipher %^%#a%^%#\n`)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
        expect(outcomes(id, `${both}undo snmp-agent community read cipher %^%#a%^%#\n`)).toEqual([bad(1, MSG.snmpDefault('read-write'))]);
        expect(outcomes(id, `${both}undo snmp-agent community cipher %^%#a%^%#\n`)).toEqual([good(0, MSG.snmpPass)]);
    });
});

describe('HUAWEI-VTY-003: message grammar', () => {
    test('one second is singular', () => {
        expect(outcomes('HUAWEI-VTY-003', 'user-interface vty 0 4\n idle-timeout 30 1\n')).toEqual([bad(1, MSG.vtyLong('30 minutes 1 second'))]);
        expect(outcomes('HUAWEI-VTY-003', 'user-interface vty 0 4\n idle-timeout 30 2\n')).toEqual([bad(1, MSG.vtyLong('30 minutes 2 seconds'))]);
    });
});

// ---- Fix round 2 ------------------------------------------------------------

describe('HUAWEI-SYS-004: undo snmp-agent disables the agent', () => {
    const id = 'HUAWEI-SYS-004';
    const c = 'snmp-agent community read cipher %^%#a%^%#\n';
    const off = (access: string): Outcome => ({
        ok: false,
        level: 'info',
        line: 0,
        absent: false,
        message: `SNMPv1/v2c community configured (${access}) but "undo snmp-agent" disables the SNMP agent, so it is not served. Remove it: community strings are sent in clear text if the agent is enabled later.`,
    });
    test('undo snmp-agent after communities: info, not served', () => {
        expect(outcomes(id, `${c}undo snmp-agent\n`)).toEqual([off('read-only')]);
        const two = 'snmp-agent community read cipher %^%#a%^%#\nsnmp-agent community write cipher %^%#b%^%#\nundo snmp-agent\n';
        expect(outcomes(id, two).map((o) => [o.level, o.line])).toEqual([['info', 0], ['info', 1]]);
    });
    test('the agent disabled wins over a version line', () => {
        expect(outcomes(id, `${c}snmp-agent sys-info version v2c\nundo snmp-agent\n`)).toEqual([off('read-only')]);
    });
    test('snmp-agent after undo snmp-agent enables it again', () => {
        expect(outcomes(id, `undo snmp-agent\nsnmp-agent\n${c}`)).toEqual([bad(2, MSG.snmpDefault('read-only'))]);
        expect(outcomes(id, `${c}undo snmp-agent\nsnmp-agent\n`)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
    });
    test('no bare snmp-agent line: communities are judged as before', () => {
        expect(outcomes(id, c)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
    });
    test('undo snmp-agent with no community passes', () => {
        expect(outcomes(id, 'undo snmp-agent\n')).toEqual([good(0, MSG.snmpPass)]);
    });
    test('undo of another snmp-agent command does not disable the agent', () => {
        expect(outcomes(id, `${c}undo snmp-agent trap enable\n`)).toEqual([bad(0, MSG.snmpDefault('read-only'))]);
    });
});

describe('HUAWEI-SYS-002: ntp-service disable', () => {
    const id = 'HUAWEI-SYS-002';
    const disabled = (line: number): Outcome => ({
        ok: false,
        level: 'warning',
        line,
        absent: false,
        message:
            'NTP service is disabled ("ntp-service disable"), so no NTP server is used. Re-enable it with "undo ntp-service disable".',
    });
    const srv = 'ntp-service unicast-server 192.0.2.1\n';
    test('disable with a server present is reported at the disable line', () => {
        expect(outcomes(id, `sysname R1\n${srv}ntp-service disable\n`)).toEqual([disabled(2)]);
    });
    test('the last of disable and undo disable decides', () => {
        expect(outcomes(id, `sysname R1\n${srv}ntp-service disable\nundo ntp-service disable\n`)).toEqual([good(1, MSG.ntpPass)]);
        expect(outcomes(id, `sysname R1\n${srv}undo ntp-service disable\nntp-service disable\n`)).toEqual([disabled(3)]);
    });
    test('disable is reported in a fragment too, and without servers', () => {
        expect(outcomes(id, 'ntp-service disable\n')).toEqual([disabled(0)]);
        expect(outcomes(id, 'sysname R1\nntp-service disable\n')).toEqual([disabled(1)]);
    });
    test('ntp-service server disable is a different command', () => {
        expect(outcomes(id, `sysname R1\n${srv}ntp-service server disable\n`)).toEqual([good(1, MSG.ntpPass)]);
    });
});

// ---- Linear time ------------------------------------------------------------

describe('Huawei defect rules scale linearly', () => {
    const time = (id: string, config: string): number => {
        const rule = ruleOf(id);
        const start = performance.now();
        runExample(rule, 'huawei', config);
        return performance.now() - start;
    };
    const build = (n: number): Record<string, string> => ({
        'HUAWEI-SSH-002': 'sysname R1\n' + 'telnet server enable\nundo telnet server enable\n'.repeat(n),
        'HUAWEI-LOG-001': 'sysname R1\n' + 'undo info-center enable\ninfo-center enable\n'.repeat(n),
        'HUAWEI-LOG-002': 'sysname R1\n' + Array.from({ length: n }, (_, i) => `undo info-center loghost 192.0.2.${i % 250}\n`).join(''),
        'HUAWEI-SYS-002': 'sysname R1\n' + Array.from({ length: n }, (_, i) => `ntp-service unicast-server 192.0.2.${i % 250}\n`).join(''),
        'HUAWEI-SYS-004': 'sysname R1\n' + Array.from({ length: n }, (_, i) => `snmp-agent community read cipher %^%#k${i}%^%#\n`).join(''),
        'HUAWEI-VTY-003': Array.from({ length: n }, (_, i) => `user-interface vty ${i} ${i}\n idle-timeout 10 0\n`).join(''),
    });
    for (const id of Object.keys(build(1))) {
        test(`${id}: 4x the lines takes well under 10x as long`, () => {
            const small = build(1000)[id] ?? '';
            const large = build(4000)[id] ?? '';
            time(id, small);
            const a = Math.max(time(id, small), 1);
            const b = time(id, large);
            expect(b / a).toBeLessThan(10);
        });
    }
});
