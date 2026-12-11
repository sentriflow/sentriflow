// packages/rules-default/test/defects/switches.test.ts
// Switch rules (HPE Aruba AOS-Switch, Extreme EXOS) and
// the common address rule NET-IP-001. Each rule has a reproduction config;
// the other cases pin the fixed behaviour with the full message, level and line of every
// outcome, and the exact pass message.

import { describe, expect, test } from 'bun:test';
import { ArubaAOSSwitchSchema, RuleEngine, applySuppressions, parseInlineDirectives, ruleAppliesToVendor } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '../../src/index';
import { parseExample, runExample, type ExampleVendor } from '../../examples';
import { countingTree, expectLinearWork } from '../../../core/test/helpers/work-counter';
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
const outcomes = (id: string, vendor: ExampleVendor, config: string): Outcome[] =>
    runExample(ruleOf(id), vendor, config).map((r) => ({
        ok: r.passed,
        level: r.passed ? undefined : r.level,
        line: r.loc?.startLine,
        absent: r.absent === true,
        message: r.message,
    }));
const bad = (line: number, message: string, level: string, absent = false): Outcome => ({
    ok: false,
    level,
    line,
    absent,
    message,
});
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, absent: false, message });

// ---- Reproduction configs ---------------------------------------------------

const NONE = 'hostname "SW1"\nmodule 1 type j9728a\n';
const cases: DefectCase[] = [
    { rule: 'AOSSW-SEC-001', vendor: 'aosswitch', name: 'none', config: NONE, expect: 'silent' },
    {
        rule: 'AOSSW-SEC-001',
        vendor: 'aosswitch',
        name: 'none with include-credentials',
        config: `${NONE}include-credentials\n`,
        expect: { fail: 1, level: 'error', absent: true },
    },
    {
        rule: 'AOSSW-SEC-001',
        vendor: 'aosswitch',
        name: 'operator-only with include-credentials',
        config: 'hostname "SW1"\ninclude-credentials\npassword operator user-name ops sha1 "abc"\n',
        expect: { fail: 1, level: 'error' },
    },
    {
        rule: 'AOSSW-SEC-002',
        vendor: 'aosswitch',
        name: 'manager-only with include-credentials',
        config: 'hostname "SW1"\ninclude-credentials\npassword manager user-name admin sha1 "abc"\n',
        expect: { fail: 1, level: 'warning' },
    },
    {
        rule: 'AOSSW-MGMT-002',
        vendor: 'aosswitch',
        name: 'absent',
        config: NONE,
        expect: { fail: 1, level: 'warning', absent: true },
    },
    {
        rule: 'AOSSW-MGMT-002',
        vendor: 'aosswitch',
        name: 'inactivity-timer',
        config: 'hostname "SW1"\nconsole inactivity-timer 5\n',
        expect: 'pass',
    },
    {
        rule: 'AOSSW-MGMT-002',
        vendor: 'aosswitch',
        name: '1sec',
        config: 'hostname "SW1"\nconsole idle-timeout 7200\n',
        expect: 'pass',
    },
    {
        rule: 'EXOS-MGMT-008',
        vendor: 'exos',
        name: 'absent',
        config: 'configure snmp sysname "sw1"\n',
        expect: { fail: 1, level: 'info', absent: true, message: /22\.1/ },
    },
    {
        rule: 'NET-IP-001',
        vendor: 'junos',
        name: 'network-address',
        config: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 203.0.113.0/24;
            }
        }
    }
}
`,
        expect: { fail: 1, level: 'error' },
    },
    {
        rule: 'NET-IP-001',
        vendor: 'huawei',
        name: 'vrp-masklen',
        config: 'interface GigabitEthernet0/0/1\n ip address 203.0.113.0 24\n',
        expect: { fail: 1, level: 'error' },
    },
    {
        rule: 'NET-IP-001',
        vendor: 'cisco',
        name: 'class-e',
        config: 'interface GigabitEthernet0/0\n ip address 240.0.0.1 255.255.255.0\n',
        expect: { fail: 1, level: 'error' },
    },
    {
        rule: 'NET-IP-001',
        vendor: 'cisco',
        name: 'network-address',
        config: 'interface GigabitEthernet0/0\n ip address 203.0.113.0 255.255.255.0\n',
        expect: { fail: 1, level: 'error' },
    },
];
defectSuite('Switch rules: reproduction configs', cases);

// ---- AOSSW-SEC-001 and AOSSW-SEC-002 ---------------------------------------------

describe.each([
    {
        id: 'AOSSW-SEC-001',
        word: 'manager',
        other: 'operator',
        level: 'error',
        absentMessage:
            'No manager password is configured, although "include-credentials" makes the configuration show the passwords that are set. Set one with "password manager".',
        passMessage: 'Manager password is configured.',
    },
    {
        id: 'AOSSW-SEC-002',
        word: 'operator',
        other: 'manager',
        level: 'warning',
        absentMessage:
            'No operator password is configured, although "include-credentials" makes the configuration show the passwords that are set. Set one with "password operator".',
        passMessage: 'Operator password is configured.',
    },
])('$id', ({ id, word, other, level, absentMessage, passMessage }) => {
    const base = 'hostname "SW1"\nmodule 1 type j9728a\n';
    const mine = `password ${word} user-name "u" sha1 "abc"`;
    const theirs = `password ${other} user-name "v" sha1 "abc"`;

    test('without include-credentials the password lines are not shown: no result, with or without the password', () => {
        expect(outcomes(id, 'aosswitch', base)).toEqual([]);
        expect(outcomes(id, 'aosswitch', `${base}${theirs}\n`)).toEqual([]);
        expect(outcomes(id, 'aosswitch', `${base}${mine}\n`)).toEqual([]);
    });

    test('include-credentials and no password of this kind: one absent finding at the first statement', () => {
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\n`)).toEqual([bad(0, absentMessage, level, true)]);
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\n${theirs}\n`)).toEqual([
            bad(0, absentMessage, level, true),
        ]);
    });

    test('the first statement can be a comment header: the finding is at the first statement, not the comment', () => {
        const config = `; JL322A Configuration Editor\n\nhostname "SW1"\nmodule 1 type j9728a\ninclude-credentials\n`;
        expect(outcomes(id, 'aosswitch', config)).toEqual([bad(2, absentMessage, level, true)]);
    });

    test('include-credentials and the password: passes, anchored at the first statement', () => {
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\n${mine}\n`)).toEqual([good(0, passMessage)]);
        // the other order
        expect(outcomes(id, 'aosswitch', `${base}${mine}\ninclude-credentials\n`)).toEqual([good(0, passMessage)]);
    });

    test('with encrypt-credentials the switch writes encrypted-password (real export form)', () => {
        const config = `${base}include-credentials\nencrypt-credentials\nencrypted-password ${word} user-name "u" U2FsdGVkX1abcdef00000=\n`;
        expect(outcomes(id, 'aosswitch', config)).toEqual([good(0, passMessage)]);
    });

    test('the hash on a continuation line (real export form) still counts', () => {
        const config = `${base}include-credentials\npassword ${word} user-name "u" sha1\n "1111111111111111111111111111111111111111"\n`;
        expect(outcomes(id, 'aosswitch', config)).toEqual([good(0, passMessage)]);
    });

    test('last line wins: no include-credentials after include-credentials switches the check off, and back on', () => {
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\nno include-credentials\n`)).toEqual([]);
        expect(outcomes(id, 'aosswitch', `${base}no include-credentials\ninclude-credentials\n`)).toEqual([
            bad(0, absentMessage, level, true),
        ]);
    });

    test('only the bare include-credentials is read: a form with an option is neither on nor off', () => {
        expect(outcomes(id, 'aosswitch', `${base}include-credentials store-in-config\n`)).toEqual([]);
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\nno include-credentials store-in-config\n`)).toEqual([
            bad(0, absentMessage, level, true),
        ]);
    });

    test('"no password ..." is not a password; a password nested in a block is not a top-level setting', () => {
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\nno password ${word}\n`)).toEqual([
            bad(0, absentMessage, level, true),
        ]);
        expect(outcomes(id, 'aosswitch', `${base}include-credentials\noobm\n   ${mine}\n`)).toEqual([
            bad(0, absentMessage, level, true),
        ]);
    });

    test('a fragment with no AOS-Switch marker is not evidence of an absent password', () => {
        expect(outcomes(id, 'aosswitch', 'hostname "SW1"\ninclude-credentials\n')).toEqual([]);
    });

    test('the finding is suppressed by a comment at the top of the file', () => {
        const config = `; sentriflow-disable ${id}\n${base}include-credentials\n`;
        const results = runExample(ruleOf(id), 'aosswitch', config);
        expect(results.filter((r) => !r.passed)).toHaveLength(1);
        const { kept, suppressed } = applySuppressions(results, {
            inline: parseInlineDirectives(config, ArubaAOSSwitchSchema),
            sourceText: config,
        });
        expect(kept.filter((r) => !r.passed)).toEqual([]);
        expect(suppressed.map((s) => s.result.ruleId)).toEqual([id]);
    });

    test('a real 2930M export (include-credentials, both passwords) passes', () => {
        const config = `; JL322A Configuration Editor; Created on release #WC.16.11.0028
hostname "XXXXXXXXX"
module 1 type jl322a
include-credentials
password operator user-name "operator" sha1
 "1111111111111111111111111111111111111111"
password manager user-name "manager" sha1
 "1111111111111111111111111111111111111111"
`;
        expect(outcomes(id, 'aosswitch', config).every((o) => o.ok)).toBe(true);
        expect(outcomes(id, 'aosswitch', config)).toHaveLength(1);
    });
});

// ---- AOSSW-MGMT-002 ------------------------------------------------------------------

describe('AOSSW-MGMT-002: console timeout', () => {
    const id = 'AOSSW-MGMT-002';
    const absent =
        'No console timeout is configured ("console inactivity-timer" or "console idle-timeout"), so an idle console session may stay open. Set "console inactivity-timer 5".';
    const zero = (line: string) =>
        `The console timeout is turned off ("${line}"). Set "console inactivity-timer 5" so an idle console session closes.`;
    const ok = (line: string) => `A console timeout is configured ("${line}").`;
    const base = 'hostname "SW1"\nmodule 1 type j9728a\n';

    test('absent in a recognised configuration: one absent warning at the first statement', () => {
        expect(outcomes(id, 'aosswitch', base)).toEqual([bad(0, absent, 'warning', true)]);
    });

    test('inactivity-timer and idle-timeout with a value pass at their own line', () => {
        expect(outcomes(id, 'aosswitch', 'hostname "SW1"\nconsole inactivity-timer 5\n')).toEqual([
            good(1, ok('console inactivity-timer 5')),
        ]);
        expect(outcomes(id, 'aosswitch', 'hostname "SW1"\nconsole idle-timeout 7200\n')).toEqual([
            good(1, ok('console idle-timeout 7200')),
        ]);
        expect(outcomes(id, 'aosswitch', `${base}console idle-timeout 1\n`)).toEqual([
            good(2, ok('console idle-timeout 1')),
        ]);
    });

    test('a zero value fails at its own line, for both commands', () => {
        expect(outcomes(id, 'aosswitch', `${base}console inactivity-timer 0\n`)).toEqual([
            bad(2, zero('console inactivity-timer 0'), 'warning'),
        ]);
        expect(outcomes(id, 'aosswitch', `${base}console idle-timeout 0\n`)).toEqual([
            bad(2, zero('console idle-timeout 0'), 'warning'),
        ]);
    });

    test('last line wins for each command; the no form turns it off', () => {
        expect(outcomes(id, 'aosswitch', `${base}console inactivity-timer 5\nconsole inactivity-timer 0\n`)).toEqual([
            bad(3, zero('console inactivity-timer 0'), 'warning'),
        ]);
        expect(outcomes(id, 'aosswitch', `${base}console inactivity-timer 0\nconsole inactivity-timer 5\n`)).toEqual([
            good(3, ok('console inactivity-timer 5')),
        ]);
        expect(outcomes(id, 'aosswitch', `${base}console idle-timeout 600\nno console idle-timeout\n`)).toEqual([
            bad(3, zero('no console idle-timeout'), 'warning'),
        ]);
    });

    test('the no form is off whatever follows it', () => {
        expect(outcomes(id, 'aosswitch', `${base}console idle-timeout 600\nno console idle-timeout 600\n`)).toEqual([
            bad(3, zero('no console idle-timeout 600'), 'warning'),
        ]);
    });

    test('either command in force is enough, even when the other one is zero', () => {
        expect(
            outcomes(id, 'aosswitch', `${base}console inactivity-timer 0\nconsole idle-timeout 600\n`)
        ).toEqual([good(3, ok('console idle-timeout 600'))]);
    });

    test('the serial-usb timer is a different timer: it does not stand for the console timeout (real export form)', () => {
        expect(outcomes(id, 'aosswitch', `${base}console idle-timeout serial-usb 3600\n`)).toEqual([
            bad(0, absent, 'warning', true),
        ]);
        expect(
            outcomes(id, 'aosswitch', `${base}console idle-timeout 3600\nconsole idle-timeout serial-usb 0\n`)
        ).toEqual([good(2, ok('console idle-timeout 3600'))]);
    });

    test('a timer nested in a block (oobm) is not the console timer', () => {
        expect(outcomes(id, 'aosswitch', `${base}oobm\n   console idle-timeout 600\n`)).toEqual([
            bad(0, absent, 'warning', true),
        ]);
    });

    test('a fragment without an AOS-Switch marker and without a timer line gives no result', () => {
        expect(outcomes(id, 'aosswitch', 'hostname "SW1"\n')).toEqual([]);
    });

    test('suppressed by a comment at the top', () => {
        const config = `; sentriflow-disable ${id}\n${base}`;
        const results = runExample(ruleOf(id), 'aosswitch', config);
        const { kept } = applySuppressions(results, {
            inline: parseInlineDirectives(config, ArubaAOSSwitchSchema),
            sourceText: config,
        });
        expect(kept.filter((r) => !r.passed)).toEqual([]);
    });
});

// ---- EXOS-MGMT-008 ------------------------------------------------------------------

describe('EXOS-MGMT-008: SNMPv1/v2c access', () => {
    const id = 'EXOS-MGMT-008';
    const hint =
        'No line enables or disables SNMPv1/v2c access ("enable snmp access" or "disable snmp access", with or without "snmp-v1v2c"). ExtremeXOS 16.1 enables both SNMP versions by default and 22.1 disables both, so whether SNMPv1/v2c is on depends on the release. Run "disable snmp access snmp-v1v2c" to be sure.';
    const enabled =
        'SNMPv1/v2c access is enabled; community strings travel in cleartext. Disable it and use SNMPv3.';

    test('absent is an info hint naming both defaults, marked absent', () => {
        expect(outcomes(id, 'exos', 'configure snmp sysname "sw1"\n')).toEqual([bad(0, hint, 'info', true)]);
    });

    test('a line for snmpv3 alone does not set SNMPv1/v2c access: the hint says so truthfully', () => {
        expect(outcomes(id, 'exos', 'enable snmp access snmpv3\n')).toEqual([bad(0, hint, 'info', true)]);
        expect(outcomes(id, 'exos', 'disable snmp access snmpv3\n')).toEqual([bad(0, hint, 'info', true)]);
    });

    test('an explicit enable stays an error at its line; an explicit disable passes', () => {
        expect(outcomes(id, 'exos', 'configure snmp sysname "sw1"\nenable snmp access\n')).toEqual([
            bad(1, enabled, 'error'),
        ]);
        expect(outcomes(id, 'exos', 'enable snmp access snmp-v1v2c\n')).toEqual([bad(0, enabled, 'error')]);
        expect(outcomes(id, 'exos', 'disable snmp access snmp-v1v2c\n')).toEqual([
            good(0, 'SNMPv1/v2c access is disabled.'),
        ]);
        expect(outcomes(id, 'exos', 'disable snmp access\n')).toEqual([good(0, 'SNMPv1/v2c access is disabled.')]);
    });

    test('last line wins', () => {
        expect(outcomes(id, 'exos', 'enable snmp access\ndisable snmp access snmp-v1v2c\n')).toEqual([
            good(1, 'SNMPv1/v2c access is disabled.'),
        ]);
        expect(outcomes(id, 'exos', 'disable snmp access\nenable snmp access snmp-v1v2c\n')).toEqual([
            bad(1, enabled, 'error'),
        ]);
    });
});

// ---- NET-IP-001 ----------------------------------------------------------------------

const ipOut = (vendor: ExampleVendor, config: string): Outcome[] => outcomes('NET-IP-001', vendor, config);
const failures = (vendor: ExampleVendor, config: string) => ipOut(vendor, config).filter((o) => !o.ok);
const netId = (token: string, label: string) => `Invalid assignment: ${token} is the Network ID for subnet ${label}.`;
const bcast = (token: string, label: string) => `Invalid assignment: ${token} is the Broadcast address for subnet ${label}.`;
const classE = (token: string) => `Invalid assignment: ${token} is a Class E (reserved, 240.0.0.0/4) address.`;
const loop = (token: string) => `Invalid assignment: ${token} is in the loopback range 127.0.0.0/8.`;

describe('NET-IP-001: every address form it reads', () => {
    test('Cisco IOS mask form: network ID, broadcast, Class E, loopback, multicast', () => {
        const cfg = (a: string) => `interface GigabitEthernet0/0\n ip address ${a}\n`;
        expect(failures('cisco', cfg('203.0.113.0 255.255.255.0'))).toEqual([
            bad(1, netId('203.0.113.0', '255.255.255.0'), 'error'),
        ]);
        expect(failures('cisco', cfg('203.0.113.255 255.255.255.0'))).toEqual([
            bad(1, bcast('203.0.113.255', '255.255.255.0'), 'error'),
        ]);
        expect(failures('cisco', cfg('240.0.0.1 255.255.255.0'))).toEqual([bad(1, classE('240.0.0.1'), 'error')]);
        expect(failures('cisco', cfg('254.1.1.1 255.255.255.0'))).toEqual([bad(1, classE('254.1.1.1'), 'error')]);
        expect(failures('cisco', cfg('127.0.0.1 255.255.255.0'))).toEqual([bad(1, loop('127.0.0.1'), 'error')]);
        expect(failures('cisco', cfg('224.0.0.1 255.255.255.0'))).toEqual([
            bad(1, 'Invalid assignment: 224.0.0.1 is a Multicast address.', 'error'),
        ]);
        expect(failures('cisco', cfg('255.255.255.255 255.255.255.255'))).toEqual([
            bad(1, 'Invalid assignment: 255.255.255.255 is the Global Broadcast address.', 'error'),
        ]);
    });

    test('the same lines on the other vendors that write ip address', () => {
        const nx = 'interface Ethernet1/1\n  ip address 240.0.0.1/24\n';
        expect(failures('nxos', nx)).toEqual([bad(1, classE('240.0.0.1/24'), 'error')]);
        expect(failures('arista', 'interface Ethernet1\n   ip address 192.0.2.0/24\n')).toEqual([
            bad(1, netId('192.0.2.0/24', '/24'), 'error'),
        ]);
        expect(failures('aoscx', 'interface 1/1/1\n    ip address 198.51.100.255/24\n')).toEqual([
            bad(1, bcast('198.51.100.255/24', '/24'), 'error'),
        ]);
        expect(failures('aosswitch', 'vlan 10\n   ip address 192.0.2.0 255.255.255.0\n')).toEqual([
            bad(1, netId('192.0.2.0', '255.255.255.0'), 'error'),
        ]);
        expect(failures('arubawlc', 'interface vlan 10\n ip address 240.1.1.1 255.255.255.0\n')).toEqual([
            bad(1, classE('240.1.1.1'), 'error'),
        ]);
        expect(failures('voss', 'interface Vlan 10\nip address 192.0.2.0/255.255.255.0\nexit\n')).toEqual([
            bad(1, netId('192.0.2.0/255.255.255.0', '255.255.255.0'), 'error'),
        ]);
    });

    test('Huawei VRP mask length: network ID, broadcast, Class E, loopback, bad length', () => {
        const cfg = (a: string) => `interface GigabitEthernet0/0/1\n ip address ${a}\n`;
        expect(failures('huawei', cfg('203.0.113.0 24'))).toEqual([bad(1, netId('203.0.113.0', '/24'), 'error')]);
        expect(failures('huawei', cfg('198.51.100.255 24'))).toEqual([bad(1, bcast('198.51.100.255', '/24'), 'error')]);
        expect(failures('huawei', cfg('240.0.0.1 24'))).toEqual([bad(1, classE('240.0.0.1'), 'error')]);
        expect(failures('huawei', cfg('127.0.0.1 24'))).toEqual([bad(1, loop('127.0.0.1'), 'error')]);
        expect(failures('huawei', cfg('192.0.2.1 33'))).toEqual([bad(1, 'Invalid subnet mask: 33', 'error')]);
        expect(failures('huawei', cfg('192.0.2.0 24 sub'))).toEqual([bad(1, netId('192.0.2.0', '/24'), 'error')]);
    });

    test('Huawei VRP valid addresses pass: host, /31 and /32 lengths, dotted mask, secondary', () => {
        const cfg = (a: string) => `interface GigabitEthernet0/0/1\n ip address ${a}\n`;
        const valid = 'IP address 192.0.2.1 is valid.';
        const point = (a: string, kind: string) => `IP address ${a} with ${kind} is valid (RFC 3021 point-to-point).`;
        for (const [a, message] of [
            ['192.0.2.1 24', valid],
            ['192.0.2.0 31', point('192.0.2.0', '/31 mask')],
            ['192.0.2.1 31', point('192.0.2.1', '/31 mask')],
            ['192.0.2.5 32', 'IP address 192.0.2.5 with /32 mask is valid (host route/loopback).'],
            ['192.0.2.1 255.255.255.0', valid],
            ['198.51.100.1 24 sub', 'IP address 198.51.100.1 is valid.'],
            // a length of 0 is a /0 mask: neither a /31 nor a /32 message
            ['192.0.2.1 0', valid],
        ] as const) {
            expect(ipOut('huawei', cfg(a)), a).toEqual([good(1, message)]);
        }
    });

    test('Junos brace form under family inet: network ID, broadcast, Class E, loopback, host passes', () => {
        const cfg = (a: string) => `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address ${a};
            }
        }
    }
}
`;
        expect(failures('junos', cfg('203.0.113.0/24'))).toEqual([bad(4, netId('203.0.113.0/24', '/24'), 'error')]);
        expect(failures('junos', cfg('198.51.100.255/24'))).toEqual([bad(4, bcast('198.51.100.255/24', '/24'), 'error')]);
        expect(failures('junos', cfg('240.0.0.1/24'))).toEqual([bad(4, classE('240.0.0.1/24'), 'error')]);
        expect(failures('junos', cfg('127.0.0.1/24'))).toEqual([bad(4, loop('127.0.0.1/24'), 'error')]);
        expect(failures('junos', cfg('127.0.0.1/32'))).toEqual([bad(4, loop('127.0.0.1/32'), 'error')]);
        expect(ipOut('junos', cfg('192.0.2.1/24'))).toEqual([good(4, 'IP address 192.0.2.1/24 is valid.')]);
        expect(ipOut('junos', cfg('192.0.2.0/31'))[0]?.ok).toBe(true);
        expect(ipOut('junos', cfg('192.0.2.5/32'))[0]?.ok).toBe(true);
    });

    test('Junos display set form gives the same findings as the brace form', () => {
        const set = (a: string) => `set interfaces ge-0/0/0 unit 0 family inet address ${a}\n`;
        expect(failures('junos', set('203.0.113.0/24'))).toEqual([bad(0, netId('203.0.113.0/24', '/24'), 'error')]);
        expect(failures('junos', set('240.0.0.1/24'))).toEqual([bad(0, classE('240.0.0.1/24'), 'error')]);
        expect(ipOut('junos', set('192.0.2.1/24'))).toEqual([good(0, 'IP address 192.0.2.1/24 is valid.')]);
    });

    test('Junos: several addresses, a block form with primary and vrrp-group, each judged at its own line', () => {
        const cfg = `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 192.0.2.0/24 {
                    primary;
                }
                address 198.51.100.1/24 {
                    vrrp-group 1 {
                        virtual-address 198.51.100.254;
                    }
                }
                address 203.0.113.255/24;
            }
        }
    }
}
`;
        expect(failures('junos', cfg)).toEqual([
            bad(4, netId('192.0.2.0/24', '/24'), 'error'),
            bad(12, bcast('203.0.113.255/24', '/24'), 'error'),
        ]);
    });

    test('Junos: lo0 keeps its 127.0.0.1/32 (real exports); other interfaces do not; 127 outside lo0 fails', () => {
        const lo = `interfaces {
    lo0 {
        unit 0 {
            family inet {
                address 127.0.0.1/32;
                address 127.0.0.64/32;
                address 192.0.2.1/32;
            }
        }
    }
}
`;
        expect(ipOut('junos', lo)).toEqual([
            good(4, 'IP address 127.0.0.1/32 with /32 mask is valid (host route/loopback).'),
            good(5, 'IP address 127.0.0.64/32 with /32 mask is valid (host route/loopback).'),
            good(6, 'IP address 192.0.2.1/32 with /32 mask is valid (host route/loopback).'),
        ]);
    });

    test('Junos: addresses outside a top-level interfaces (logical-systems, groups) are judged under family inet', () => {
        const ls = 'set logical-systems LS1 interfaces ge-0/0/0 unit 0 family inet address 192.0.2.0/24\n';
        expect(failures('junos', ls)).toEqual([bad(0, netId('192.0.2.0/24', '/24'), 'error')]);
        const groups = 'set groups G1 interfaces ge-0/0/0 unit 0 family inet address 198.51.100.255/24\n';
        expect(failures('junos', groups)).toEqual([bad(0, bcast('198.51.100.255/24', '/24'), 'error')]);
        // no family inet around it: not an interface address
        expect(ipOut('junos', 'set logical-systems LS1 security address-book global address h1 192.0.2.0/24\n')).toEqual([]);
    });

    test('Junos: IPv6, family inet6 and address-book / NAT / policy addresses are not interface addresses', () => {
        const cfg = `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet6 {
                address 2001:db8::/64;
                address 2001:db8::1/64;
            }
        }
    }
}
security {
    address-book {
        global {
            address h1 198.51.100.0/24;
            address h2 192.0.2.0/24;
        }
    }
    nat {
        source {
            pool P1 {
                address {
                    192.0.2.0/24;
                }
            }
        }
    }
}
`;
        expect(ipOut('junos', cfg)).toEqual([]);
        const set =
            'set security address-book global address h1 198.51.100.0/24\nset interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::/64\n';
        expect(ipOut('junos', set)).toEqual([]);
        // proxy-arp names an interface and lists prefixes (real export form)
        const proxyArp = 'set security nat proxy-arp interface ge-0/0/2.0 address 192.0.2.0/24\n';
        expect(ipOut('junos', proxyArp)).toEqual([]);
        const proxyBrace = 'security {\n    nat {\n        proxy-arp {\n            interface ge-0/0/2.0 {\n                address {\n                    192.0.2.0/24;\n                }\n            }\n        }\n    }\n}\n';
        expect(ipOut('junos', proxyBrace)).toEqual([]);
        const proxyBrace2 = 'security {\n    nat {\n        proxy-arp {\n            interface ge-0/0/2.0 {\n                address 192.0.2.0/24;\n            }\n        }\n    }\n}\n';
        expect(ipOut('junos', proxyBrace2)).toEqual([]);
    });

    test('VyOS brace and set forms: interface addresses are judged, firewall groups and dhcp are not', () => {
        const brace = `interfaces {
    ethernet eth0 {
        address 192.0.2.0/24
        address dhcp
        address 2001:db8::/64
        vif 10 {
            address 198.51.100.255/24
        }
    }
}
firewall {
    group {
        address-group G {
            address 198.51.100.0/24
        }
    }
}
`;
        expect(ipOut('vyos', brace)).toEqual([
            bad(2, netId('192.0.2.0/24', '/24'), 'error'),
            bad(6, bcast('198.51.100.255/24', '/24'), 'error'),
        ]);
        const set = `set interfaces ethernet eth0 address 192.0.2.0/24
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth0 address 240.0.0.1/24
set interfaces ethernet eth0 vif 10 address 192.0.2.1/24
set firewall group address-group G address 198.51.100.0/24
`;
        expect(failures('vyos', set)).toEqual([
            bad(0, netId('192.0.2.0/24', '/24'), 'error'),
            bad(2, classE('240.0.0.1/24'), 'error'),
        ]);
        expect(ipOut('vyos', set).filter((o) => o.ok)).toEqual([good(3, 'IP address 192.0.2.1/24 is valid.')]);
    });

    test('Nokia SR OS classic address and MD-CLI primary address with prefix-length', () => {
        const classic = `configure
    router
        interface "to-r2"
            address 192.0.2.0/24
            port 1/1/1
        exit
        interface "to-r3"
            address 198.51.100.1/31
        exit
    exit
exit
`;
        expect(failures('nokia', classic)).toEqual([bad(3, netId('192.0.2.0/24', '/24'), 'error')]);
        expect(ipOut('nokia', classic).filter((o) => o.ok)).toHaveLength(1);
        const md = (a: string, len: number) => `configure {
    router "Base" {
        interface "to-r2" {
            ipv4 {
                primary {
                    address ${a}
                    prefix-length ${len}
                }
            }
        }
    }
}
`;
        expect(failures('nokia', md('192.0.2.0', 24))).toEqual([bad(5, netId('192.0.2.0', '/24'), 'error')]);
        expect(failures('nokia', md('240.0.0.1', 24))).toEqual([bad(5, classE('240.0.0.1'), 'error')]);
        expect(ipOut('nokia', md('192.0.2.0', 31)).map((o) => o.ok)).toEqual([true]);
        // an address and prefix-length that are not the primary address of an interface are not judged
        const other = md('192.0.2.0', 24).replace('primary {', 'secondary {');
        expect(ipOut('nokia', other)).toEqual([]);
        // an address that is not an interface address (a RADIUS server) is not judged
        const radius =
            'configure {\n    system {\n        security {\n            radius {\n                server 1 {\n                    address 192.0.2.0\n                }\n            }\n        }\n    }\n}\n';
        expect(ipOut('nokia', radius)).toEqual([]);
    });

    test('Cumulus Linux iface address', () => {
        expect(failures('cumulus', 'auto swp1\niface swp1\n    address 192.0.2.0/24\n')).toEqual([
            bad(2, netId('192.0.2.0/24', '/24'), 'error'),
        ]);
        expect(ipOut('cumulus', 'auto swp1\niface swp1\n    address 2001:db8::/64\n')).toEqual([]);
        expect(
            ipOut('cumulus', 'auto lo\niface lo inet loopback\n    address 127.0.0.1/8\n    address 192.0.2.1/32\n')
        ).toEqual([
            good(2, 'IP address 127.0.0.1/8 is valid.'),
            good(3, 'IP address 192.0.2.1/32 with /32 mask is valid (host route/loopback).'),
        ]);
    });
});

describe('NET-IP-001: what must keep passing', () => {
    const cfg = (a: string) => `interface GigabitEthernet0/0\n ip address ${a}\n`;

    test('documentation, private, shared, link-local, benchmark and other special-use ranges are valid hosts', () => {
        // The private (RFC 1918) addresses are the point of this test: each range must pass as a host.
        for (const a of [
            '192.0.2.1 255.255.255.0',
            '198.51.100.1 255.255.255.0',
            '203.0.113.1 255.255.255.0',
            '10.1.1.1 255.0.0.0',
            '172.16.1.1 255.240.0.0',
            '192.168.1.1 255.255.255.0',
            '100.64.0.1 255.192.0.0',
            '169.254.1.1 255.255.0.0',
            '198.18.0.1 255.254.0.0',
            '223.255.255.1 255.255.255.0',
        ]) {
            expect(failures('cisco', cfg(a)), a).toEqual([]);
        }
    });

    test('secondary addresses are judged like primary ones, each at its own line', () => {
        const c =
            'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.0 255.255.255.0 secondary\n ip address 203.0.113.1 255.255.255.0 secondary\n';
        expect(failures('cisco', c)).toEqual([bad(2, netId('198.51.100.0', '255.255.255.0'), 'error')]);
    });

    test('IPv6 lines and keyword forms are not judged', () => {
        expect(ipOut('cisco', 'interface GigabitEthernet0/0\n ipv6 address 2001:db8::/64\n')).toEqual([]);
        expect(failures('cisco', cfg('dhcp'))).toEqual([]);
        expect(failures('cisco', 'interface Loopback0\n no ip address\n')).toEqual([]);
    });

    test('127/8 on a loopback interface is not reported', () => {
        expect(failures('cisco', 'interface Loopback0\n ip address 127.0.0.1 255.255.255.255\n')).toEqual([]);
    });
});

describe('NET-IP-001: vendors it runs on', () => {
    test('lists the platforms whose address syntax it reads, the Aruba platforms included', () => {
        expect(ruleOf('NET-IP-001').vendor).toEqual([
            'cisco-ios',
            'cisco-nxos',
            'juniper-junos',
            'arista-eos',
            'vyos',
            'aruba-aoscx',
            'aruba-aosswitch',
            'aruba-wlc',
            'extreme-voss',
            'huawei-vrp',
            'nokia-sros',
            'cumulus-linux',
        ]);
    });

    // A directory scan (`-D`, the GitHub Action, `--vendor auto`) runs every rule of allRules that
    // `ruleAppliesToVendor` accepts for the file's detected vendor.
    test.each([
        ['aruba-aoscx', 'aoscx', 'interface 1/1/1\n    ip address 192.0.2.0/24\n', '192.0.2.0/24', '/24', 1],
        ['aruba-aosswitch', 'aosswitch', 'vlan 10\n   ip address 192.0.2.0 255.255.255.0\n', '192.0.2.0', '255.255.255.0', 1],
        ['aruba-wlc', 'arubawlc', 'interface vlan 10\n ip address 192.0.2.0 255.255.255.0\n', '192.0.2.0', '255.255.255.0', 1],
    ] as const)('%s: reports the same network ID in auto-directory and vendor scans', (vendorId, example, config, token, label, line) => {
        const rule = ruleOf('NET-IP-001');
        expect(ruleAppliesToVendor(rule, vendorId)).toBe(true);
        const auto = allRules.filter((r) => ruleAppliesToVendor(r, vendorId));
        for (const rules of [auto, getRulesByVendor(vendorId)]) {
            expect(rules.filter((r) => r.id === rule.id)).toEqual([rule]);
            const results = new RuleEngine()
                .run(parseExample(example, config), rules)
                .filter((r) => r.ruleId === 'NET-IP-001');
            expect(results.map((r) => ({ ok: r.passed, level: r.level, line: r.loc?.startLine, message: r.message }))).toEqual([
                { ok: false, level: 'error', line, message: netId(token, label) },
            ]);
            // and a valid host passes, with the exact message
            const ok = new RuleEngine()
                .run(parseExample(example, config.replace('192.0.2.0', '192.0.2.1')), rules)
                .filter((r) => r.ruleId === 'NET-IP-001');
            expect(ok.map((r) => r.message)).toEqual([`IP address ${token.replace('192.0.2.0', '192.0.2.1')} is valid.`]);
        }
    });

    test('linear in the configuration', () => {
        const build = (n: number) =>
            Array.from(
                { length: n },
                (_, i) => `interface Ethernet${i}\n ip address 198.51.100.${(i % 250) + 1} 255.255.255.0\n`
            ).join('');
        const rule = ruleOf('NET-IP-001');
        // Tree reads at 1,000 and 4,000 interfaces.
        expectLinearWork((n) => {
            const counted = countingTree(parseExample('cisco', build(n)));
            new RuleEngine().run(counted.nodes, [rule]);
            return counted.reads();
        }, 1000);
    }, 30_000);
});
