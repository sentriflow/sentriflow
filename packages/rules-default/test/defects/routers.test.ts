// packages/rules-default/test/defects/routers.test.ts
// Router rules: SR OS SSH, SNMP and NTP,
// RouterOS neighbour discovery and IP Cloud, VyOS firewall default action.
// Each rule has a reproduction config; the other cases pin the fixed
// behaviour around it, with the full message, level and line of every outcome.

import { describe, expect, test } from 'bun:test';
import { NokiaSROSSchema, RuleEngine, applySuppressions, parseInlineDirectives } from '@sentriflow/core';
import { allRules } from '../../src/index';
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
const bad = (line: number, message: string, absent = false, level = 'warning'): Outcome => ({
    ok: false,
    level,
    line,
    absent,
    message,
});
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, absent: false, message });

// ---- Reproduction configs ---------------------------------------------------

const NO_SSH_BLOCK = `configure {
    system {
        security {
            telnet-server false
        }
    }
}`;
const HASHED = `configure {
    system {
        security {
            snmp {
                community "zK8tA0d1fG3+hashedvalue" hash2 {
                    access-permissions r
                    version both
                }
            }
        }
    }
}`;
const NO_TIME_BLOCK = `configure {
    system {
        name "PE1"
    }
}`;
const NTP_DISABLED = `configure {
    system {
        time {
            ntp {
                server 192.0.2.1 router-instance "Base" {
                }
            }
        }
    }
}`;
const AUTO_BTH = `/ip cloud
set ddns-enabled=auto back-to-home-vpn=enabled
`;
const WAN_LIST = `/ip neighbor discovery-settings
set discover-interface-list=WAN
`;
const ACCEPT = `firewall {
    name WAN_IN {
        default-action accept
    }
}`;
const NO_DEFAULT_ACTION = `firewall {
    name WAN_IN {
        rule 10 {
            action accept
            state established
        }
    }
}`;
// The cleartext community of the rule's example (unchanged by the fix)
const CLEARTEXT_PUBLIC = `configure
    system
        security
            snmp
                community "public" r version both
            exit
        exit
    exit
exit`;

const cases: DefectCase[] = [
    { rule: 'NOKIA-MGMT-002', vendor: 'nokia', name: 'no-ssh-block', config: NO_SSH_BLOCK, expect: { fail: 1, level: 'warning', absent: true } },
    { rule: 'NOKIA-MGMT-003', vendor: 'nokia', name: 'hashed', config: HASHED, expect: { fail: 1, level: 'warning' } },
    { rule: 'NOKIA-MGMT-003', vendor: 'nokia', name: 'cleartext "public"', config: CLEARTEXT_PUBLIC, expect: { fail: 1, level: 'error' } },
    { rule: 'NOKIA-SYS-003', vendor: 'nokia', name: 'no-time-block', config: NO_TIME_BLOCK, expect: { fail: 1, level: 'warning' } },
    { rule: 'NOKIA-SYS-003', vendor: 'nokia', name: 'ntp-disabled', config: NTP_DISABLED, expect: { fail: 1, level: 'warning', message: /admin-state/ } },
    {
        rule: 'NOKIA-SYS-003',
        vendor: 'nokia',
        name: 'ntp-disabled with admin-state enable',
        config: NTP_DISABLED.replace('            ntp {\n', '            ntp {\n                admin-state enable\n'),
        expect: 'pass',
    },
    { rule: 'MIK-SEC-010', vendor: 'mikrotik', name: 'auto-bth', config: AUTO_BTH, expect: { fail: 1, level: 'warning', message: /Back To Home/ } },
    { rule: 'MIK-SEC-010', vendor: 'mikrotik', name: 'auto alone', config: '/ip cloud\nset ddns-enabled=auto\n', expect: 'pass' },
    { rule: 'MIK-SEC-009', vendor: 'mikrotik', name: 'wan-list', config: WAN_LIST, expect: { fail: 1, level: 'warning' } },
    {
        rule: 'MIK-SEC-009',
        vendor: 'mikrotik',
        name: 'LAN list',
        config: '/ip neighbor discovery-settings\nset discover-interface-list=LAN\n',
        expect: { pass: true, notMessage: /management/ },
    },
    { rule: 'VYOS-FW-001', vendor: 'vyos', name: 'accept', config: ACCEPT, expect: { fail: 1, level: 'warning' } },
    { rule: 'VYOS-FW-001', vendor: 'vyos', name: 'no-default-action', config: NO_DEFAULT_ACTION, expect: 'pass' },
];
defectSuite('Router rules: reproduction configs', cases);

// ---- NOKIA-MGMT-002 ---------------------------------------------------------

describe('NOKIA-MGMT-002: system security without an ssh block', () => {
    const id = 'NOKIA-MGMT-002';
    const defaults =
        'the SR OS default list includes 3des-cbc and CBC ciphers. Configure server-cipher-list with aes*-ctr ciphers only.';
    const noBlock = `No SSH server cipher list is configured ("system security" has no "ssh" block); ${defaults}`;
    const noList = `No SSH server cipher list is configured; ${defaults}`;
    const off =
        'The SSH server is disabled ("server-admin-state disable" or "server-shutdown"), so no cipher list is in use.';
    const ok = 'SSH v2 is configured with appropriate ciphers.';
    const aesList = `            ssh {
                server-cipher-list-v2 {
                    cipher 190 {
                        name aes256-ctr
                    }
                }
            }
`;
    const wrap = (inner: string) => `configure {\n    system {\n        security {\n${inner}        }\n    }\n}`;

    test('no ssh block: one warning at the security line, with the full message', () => {
        expect(outcomes(id, 'nokia', NO_SSH_BLOCK)).toEqual([bad(2, noBlock, true)]);
    });
    test('an ssh block with a cipher list passes (unchanged)', () => {
        expect(outcomes(id, 'nokia', wrap(aesList))).toEqual([good(2, ok)]);
    });
    test('an ssh block without a cipher list keeps its warning at the ssh line', () => {
        expect(outcomes(id, 'nokia', wrap('            ssh {\n                preserve-key true\n            }\n'))).toEqual([bad(3, noList, true)]);
    });
    test('weak cipher and SSH version 1 are still errors at their own lines', () => {
        const config = `configure
    system
        security
            ssh
                version 1-2
                server-cipher-list
                    cipher 190 name aes256-ctr
                    cipher 205 name 3des-cbc
                exit
            exit
        exit
    exit
exit`;
        expect(outcomes(id, 'nokia', config)).toEqual([
            bad(4, 'SSH version 1 is enabled. SSHv1 is insecure and must be disabled.', false, 'error'),
            bad(7, 'Weak SSH cipher 3des-cbc is in the server cipher list. Remove it.', false, 'error'),
        ]);
    });
    test('a disabled SSH server is not reported for the default list (MD-CLI)', () => {
        const ssh = '            ssh {\n                server-admin-state disable\n            }\n';
        expect(outcomes(id, 'nokia', wrap(ssh))).toEqual([good(2, off)]);
    });
    test('a disabled SSH server is not reported for the default list (classic server-shutdown)', () => {
        const config = 'configure\n    system\n        security\n            ssh\n                server-shutdown\n            exit\n        exit\n    exit\nexit';
        expect(outcomes(id, 'nokia', config)).toEqual([good(2, off)]);
    });
    test('the last of server-shutdown and no server-shutdown decides', () => {
        const config = (order: string[]) =>
            `configure\n    system\n        security\n            ssh\n                ${order.join('\n                ')}\n            exit\n        exit\n    exit\nexit`;
        expect(outcomes(id, 'nokia', config(['server-shutdown', 'no server-shutdown']))).toEqual([bad(3, noList, true)]);
        expect(outcomes(id, 'nokia', config(['no server-shutdown', 'server-shutdown']))).toEqual([good(2, off)]);
        const md = (order: string[]) => wrap(`            ssh {\n                ${order.join('\n                ')}\n            }\n`);
        expect(outcomes(id, 'nokia', md(['server-admin-state disable', 'server-admin-state enable']))).toEqual([bad(3, noList, true)]);
    });
    test('a weak cipher is still reported when the server is disabled', () => {
        const ssh = `            ssh {
                server-admin-state disable
                server-cipher-list-v2 {
                    cipher 205 {
                        name 3des-cbc
                    }
                }
            }
`;
        expect(outcomes(id, 'nokia', wrap(ssh))).toEqual([bad(6, 'Weak SSH cipher 3des-cbc is in the server cipher list. Remove it.', false, 'error')]);
    });
    test('security blocks of several system sections are judged together, once', () => {
        const classic = (first: string, second: string) =>
            `configure\n    system\n        security\n${first}        exit\n    exit\n    system\n        security\n${second}        exit\n    exit\nexit`;
        const classicSsh = '            ssh\n                server-cipher-list\n                    cipher 190 name aes256-ctr\n                exit\n            exit\n';
        const none = '            telnet-server\n';
        // ssh in the second block only: the first block does not report the absence
        const got = outcomes(id, 'nokia', classic(none, classicSsh));
        expect(got).toEqual([good(2, ok), good(7, 'Judged with the first block (line 3).')]);
        // no ssh in either: one warning, at the first block
        expect(outcomes(id, 'nokia', classic(none, none))).toEqual([
            bad(2, noBlock, true),
            good(7, 'Judged with the first block (line 3).'),
        ]);
    });
    test('last wins across system security blocks: server-shutdown then no server-shutdown is enabled', () => {
        const classic = (first: string, second: string) =>
            `configure\n    system\n        security\n            ssh\n                ${first}\n            exit\n        exit\n    exit\n    system\n        security\n            ssh\n                ${second}\n            exit\n        exit\n    exit\nexit`;
        expect(outcomes(id, 'nokia', classic('server-shutdown', 'no server-shutdown'))).toEqual([
            bad(3, noList, true),
            good(9, 'Judged with the first block (line 3).'),
        ]);
        expect(outcomes(id, 'nokia', classic('no server-shutdown', 'server-shutdown'))).toEqual([
            good(2, off),
            good(9, 'Judged with the first block (line 3).'),
        ]);
    });
    test('an ssh block in each system security block: a cipher list in the second one counts', () => {
        const config = `configure
    system
        security
            ssh
                preserve-key
            exit
        exit
    exit
    system
        security
            ssh
                server-cipher-list
                    cipher 190 name aes256-ctr
                exit
            exit
        exit
    exit
exit`;
        expect(outcomes(id, 'nokia', config)).toEqual([good(2, ok), good(9, 'Judged with the first block (line 3).')]);
    });
    test('the last version line of all ssh blocks decides', () => {
        const classic = (first: string, second: string) =>
            `configure\n    system\n        security\n            ssh\n                ${first}\n                server-cipher-list\n                    cipher 190 name aes256-ctr\n                exit\n            exit\n        exit\n    exit\n    system\n        security\n            ssh\n                ${second}\n            exit\n        exit\n    exit\nexit`;
        expect(outcomes(id, 'nokia', classic('version 1', 'version 2')).filter((o) => !o.ok)).toEqual([]);
        expect(outcomes(id, 'nokia', classic('version 2', 'version 1')).filter((o) => !o.ok)).toEqual([
            bad(14, 'SSH version 1 is enabled. SSHv1 is insecure and must be disabled.', false, 'error'),
        ]);
    });
    test('a security block that is not system security is not judged', () => {
        expect(outcomes(id, 'nokia', 'configure {\n    router "Base" {\n        security {\n        }\n    }\n}')).toEqual([]);
    });
    test('a configuration without system security gives no result (nothing to judge)', () => {
        expect(outcomes(id, 'nokia', 'configure {\n    system {\n        name "PE1"\n    }\n}')).toEqual([]);
    });
});

// ---- NOKIA-MGMT-003 ---------------------------------------------------------

describe('NOKIA-MGMT-003: a hashed community has no readable name', () => {
    const id = 'NOKIA-MGMT-003';
    const noPrivacy =
        'SNMPv1/v2c community is configured without SNMPv3 privacy. Configure security-level privacy for auth+encryption.';
    // A default community name is shown; any other name is masked
    const dflt = (name: string) => `Default SNMP community string "${name}" is configured. Remove it and use SNMPv3.`;
    const leaks = (config: string) => JSON.stringify(runExample(ruleOf(id), 'nokia', config)).includes('S3cret-Example');
    const classic = (line: string, extra = '') =>
        `configure\n    system\n        security\n            snmp\n                ${line}\n${extra}            exit\n        exit\n    exit\nexit`;

    test('hashed (reproduction config): warning at the community line with the privacy message', () => {
        expect(outcomes(id, 'nokia', HASHED)).toEqual([bad(4, noPrivacy)]);
    });
    test('cleartext public stays an error', () => {
        expect(outcomes(id, 'nokia', CLEARTEXT_PUBLIC)).toEqual([bad(4, dflt('public'), false, 'error')]);
        // any other name in the same place is not a default and is never echoed
        const other = CLEARTEXT_PUBLIC.replace('"public"', '"S3cret-Example"');
        expect(outcomes(id, 'nokia', other)).toEqual([bad(4, noPrivacy)]);
        expect(leaks(other)).toBe(false);
    });
    test('hash, hash2 and custom keywords make the string a hash, not a name', () => {
        for (const kw of ['hash', 'hash2', 'custom']) {
            expect(outcomes(id, 'nokia', classic(`community "public" ${kw} r version both`)), kw).toEqual([bad(4, noPrivacy)]);
            expect(outcomes(id, 'nokia', classic(`community "private" ${kw} rw version v2c`)), kw).toEqual([bad(4, noPrivacy)]);
        }
    });
    // The string is one token, so a community named after a keyword is not a default name either way: the strip in
    // isHashedCommunity is defensive and no outcome depends on it.
    test('a community named hash2 or public without a keyword is read as cleartext', () => {
        expect(outcomes(id, 'nokia', classic('community "hash2" r version both'))).toEqual([bad(4, noPrivacy)]);
        expect(outcomes(id, 'nokia', classic('community hash2 r version both'))).toEqual([bad(4, noPrivacy)]);
        expect(outcomes(id, 'nokia', classic('community public r version both'))).toEqual([bad(4, dflt('public'), false, 'error')]);
        expect(outcomes(id, 'nokia', classic('community "Private" rw version both'))).toEqual([bad(4, dflt('Private'), false, 'error')]);
        expect(leaks(classic('community S3cret-Example r version both'))).toBe(false);
        expect(leaks(classic('community "S3cret-Example" rw version both'))).toBe(false);
    });
    test('MD-CLI: community "public" without a hash keyword is the default name', () => {
        const config = HASHED.replace('"zK8tA0d1fG3+hashedvalue" hash2', '"public"');
        expect(outcomes(id, 'nokia', config)).toEqual([bad(4, dflt('public'), false, 'error')]);
        expect(leaks(HASHED.replace('"zK8tA0d1fG3+hashedvalue" hash2', '"S3cret-Example"'))).toBe(false);
    });
    test('with SNMPv3 privacy configured a hashed community passes', () => {
        const priv = '            access group "NMS" security-model usm security-level privacy read "iso" write "no-security"\n';
        expect(outcomes(id, 'nokia', classic('community "zK8tA0d1fG3+hashedvalue" hash2 r version both', priv))).toEqual([
            good(4, 'SNMP is configured with appropriate security.'),
        ]);
    });
    test('a disabled SNMP agent still passes every community', () => {
        const config = `configure
    system
        snmp
            shutdown
        exit
        security
            snmp
                community "x" hash2 r version both
            exit
        exit
    exit
exit`;
        expect(outcomes(id, 'nokia', config)).toEqual([good(7, 'SNMP agent is disabled.')]);
    });
});

// ---- NOKIA-SYS-003 ----------------------------------------------------------

describe('NOKIA-SYS-003: NTP must be enabled and have a server', () => {
    const id = 'NOKIA-SYS-003';
    const absent =
        'NTP is not configured ("system time ntp" is missing). Time synchronization is critical for logging and security.';
    const notEnabled =
        'NTP is configured but not enabled: "admin-state enable" (classic CLI: "no shutdown") is not set under "time ntp", so the node does not synchronise its clock.';
    const noServer = 'NTP is enabled but no "server" is configured under "time ntp", so it has no time source.';
    const pass = 'NTP is enabled and a server is configured.';
    const md = (ntp: string, name = '        name "PE1"\n') =>
        `configure {\n    system {\n${name}        time {\n            ntp {\n${ntp}            }\n        }\n    }\n}`;
    const server = '                server 192.0.2.1 router-instance "Base" {\n                }\n';
    const classic = (ntp: string) =>
        `configure\n    system\n        name "PE1"\n        time\n            ntp\n${ntp}            exit\n        exit\n    exit\nexit`;

    test('no time block in a whole configuration: one absent warning at the first statement', () => {
        expect(outcomes(id, 'nokia', NO_TIME_BLOCK)).toEqual([bad(0, absent, true)]);
    });
    test('ntp without admin-state enable: warning at the ntp line, not absent', () => {
        expect(outcomes(id, 'nokia', NTP_DISABLED)).toEqual([bad(3, notEnabled)]);
    });
    test('admin-state enable and a server pass', () => {
        expect(outcomes(id, 'nokia', md(`                admin-state enable\n${server}`))).toEqual([good(4, pass)]);
    });
    test('admin-state enable without a server fails', () => {
        expect(outcomes(id, 'nokia', md('                admin-state enable\n'))).toEqual([bad(4, noServer)]);
    });
    test('an explicit admin-state disable with a server fails', () => {
        expect(outcomes(id, 'nokia', md(`                admin-state disable\n${server}`))).toEqual([bad(4, notEnabled)]);
    });
    test('classic CLI: no shutdown passes, shutdown fails, the last line wins', () => {
        const srv = '                server 192.0.2.1\n';
        expect(outcomes(id, 'nokia', classic(`                no shutdown\n${srv}`))).toEqual([good(4, pass)]);
        expect(outcomes(id, 'nokia', classic(`                shutdown\n${srv}`))).toEqual([bad(4, notEnabled)]);
        expect(outcomes(id, 'nokia', classic(`                shutdown\n                no shutdown\n${srv}`))).toEqual([good(4, pass)]);
        expect(outcomes(id, 'nokia', classic(`                no shutdown\n                shutdown\n${srv}`))).toEqual([bad(4, notEnabled)]);
    });
    test('classic ntp-server (broadcast client switch) is not a server, and is not an ntp block', () => {
        const config = 'configure\n    system\n        name "PE1"\n        time\n            ntp-server\n        exit\n    exit\nexit';
        expect(outcomes(id, 'nokia', config)).toEqual([bad(0, absent, true)]);
    });
    test('ntp blocks of several system sections are judged together', () => {
        const config = `configure
    system
        name "PE1"
    exit
    system
        time
            ntp
                no shutdown
                server 192.0.2.1
            exit
        exit
    exit
exit`;
        expect(outcomes(id, 'nokia', config)).toEqual([good(6, pass)]);
    });
    test('an SNTP-only node is still reported, and the message names the sntp block', () => {
        const sntpAbsent =
            'NTP is not configured ("system time ntp" is missing); the "system time sntp" block is SNTP, which this rule does not count as NTP. Time synchronization is critical for logging and security.';
        const config = 'configure\n    system\n        name "PE1"\n        time\n            sntp\n                server-address 192.0.2.1 preferred\n                no shutdown\n            exit\n        exit\n    exit\nexit';
        expect(outcomes(id, 'nokia', config)).toEqual([bad(0, sntpAbsent, true)]);
        const elsewhere = 'configure {\n    system {\n        name "PE1"\n    }\n    router "Base" {\n        time {\n            sntp {\n            }\n        }\n    }\n}';
        expect(outcomes(id, 'nokia', elsewhere)).toEqual([bad(0, absent, true)]);
    });
    test('ntp that is not under system time does not count', () => {
        const config = 'configure {\n    system {\n        name "PE1"\n    }\n    router "Base" {\n        time {\n            ntp {\n                admin-state enable\n            }\n        }\n    }\n}';
        expect(outcomes(id, 'nokia', config)).toEqual([bad(0, absent, true)]);
    });
    test('last wins across system sections: no shutdown then shutdown is not enabled, and the reverse is', () => {
        const blocks = (first: string, second: string) =>
            `configure\n    system\n        name "PE1"\n        time\n            ntp\n                ${first}\n                server 192.0.2.1\n            exit\n        exit\n    exit\n    system\n        time\n            ntp\n                ${second}\n            exit\n        exit\n    exit\nexit`;
        expect(outcomes(id, 'nokia', blocks('no shutdown', 'shutdown'))).toEqual([bad(4, notEnabled)]);
        expect(outcomes(id, 'nokia', blocks('shutdown', 'no shutdown'))).toEqual([good(4, pass)]);
    });
    test('a whole export without a node name is whole when system security holds the local users (MD-CLI user-params)', () => {
        const config = `configure {
    router "Base" {
        interface "system" {
            ipv4 {
                primary {
                    address 192.0.2.1
                    prefix-length 32
                }
            }
        }
    }
    system {
        security {
            user-params {
                local-user {
                    user "admin" {
                        access {
                            console true
                        }
                    }
                }
            }
        }
    }
}`;
        expect(outcomes(id, 'nokia', config)).toEqual([bad(0, absent, true)]);
    });
    test('a whole export without a node name is whole when system security holds a classic user', () => {
        const config = 'configure\n    system\n        security\n            user "admin"\n                access console\n            exit\n        exit\n    exit\nexit';
        expect(outcomes(id, 'nokia', config)).toEqual([bad(0, absent, true)]);
    });
    test('a security stanza with neither a node name nor local users is a fragment', () => {
        for (const config of [
            NO_SSH_BLOCK,
            'configure {\n    system {\n        security {\n            aaa {\n                remote-servers {\n                    tacplus {\n                        server 1 {\n                            address 192.0.2.5\n                        }\n                    }\n                }\n            }\n        }\n    }\n}',
        ]) {
            const got = outcomes(id, 'nokia', config);
            expect(got).toHaveLength(1);
            expect(got[0]?.ok).toBe(true);
            expect(got[0]?.message).toMatch(/^Not judged/);
        }
    });
    test('user-params or user directly under security counts; a user deeper down or under another block does not', () => {
        const deeper = 'configure {\n    system {\n        security {\n            aaa {\n                user "x"\n            }\n        }\n    }\n}';
        expect(outcomes(id, 'nokia', deeper)[0]?.message).toMatch(/^Not judged/);
        const elsewhere = 'configure {\n    router "Base" {\n        user "x"\n    }\n}';
        expect(outcomes(id, 'nokia', elsewhere)[0]?.message).toMatch(/^Not judged/);
        const securityElsewhere = 'configure {\n    router "Base" {\n        security {\n            user-params {\n            }\n        }\n    }\n}';
        expect(outcomes(id, 'nokia', securityElsewhere)[0]?.message).toMatch(/^Not judged/);
    });
    test('a fragment (no system name) is not reported as missing NTP', () => {
        const got = outcomes(id, 'nokia', 'configure {\n    system {\n        security {\n            telnet-server false\n        }\n    }\n}');
        expect(got).toHaveLength(1);
        expect(got[0]?.ok).toBe(true);
        expect(got[0]?.message).toMatch(/^Not judged/);
    });
    test('a name leaf outside system (policy, cipher list) does not make a whole configuration', () => {
        const policy = `configure {
    router "Base" {
        policy-options {
            policy-statement "P" {
                entry 10 {
                    from {
                        community {
                            name "C1"
                        }
                    }
                }
            }
        }
    }
}`;
        const got = outcomes(id, 'nokia', policy);
        expect(got).toHaveLength(1);
        expect(got[0]?.message).toMatch(/^Not judged/);
        const ssh = 'configure {\n    system {\n        security {\n            ssh {\n                server-cipher-list-v2 {\n                    cipher 190 {\n                        name aes256-ctr\n                    }\n                }\n            }\n        }\n    }\n}';
        expect(outcomes(id, 'nokia', ssh)[0]?.message).toMatch(/^Not judged/);
    });
    test('a fragment with an ntp block still reports it', () => {
        expect(outcomes(id, 'nokia', md('                admin-state disable\n', ''))).toEqual([bad(3, notEnabled)]);
    });
    test('a disable directive at the top suppresses the absent finding', () => {
        const config = `# sentriflow-disable NOKIA-SYS-003\n${NO_TIME_BLOCK}`;
        const results = runExample(ruleOf(id), 'nokia', config);
        expect(results.filter((r) => !r.passed)).toHaveLength(1);
        const { kept, suppressed } = applySuppressions(results, {
            inline: parseInlineDirectives(config, NokiaSROSSchema),
            sourceText: config,
        });
        expect(kept.filter((r) => !r.passed)).toEqual([]);
        expect(suppressed.map((s) => s.result.ruleId)).toEqual([id]);
    });
});

// ---- Linear time ------------------------------------------------------------

describe('Nokia rules are linear in the configuration', () => {
    /** Tree reads at 1,000 and 4,000 repetitions. */
    const expectLinear = (id: string, build: (n: number) => string): void => {
        const rule = ruleOf(id);
        expectLinearWork((n) => {
            const counted = countingTree(parseExample('nokia', build(n)));
            new RuleEngine().run(counted.nodes, [rule]);
            return counted.reads();
        }, 1000);
    };
    test('NOKIA-MGMT-002 with many system sections', () => {
        const build = (n: number) =>
            `configure\n${Array.from({ length: n }, () => '    system\n        security\n            telnet-server\n        exit\n    exit\n').join('')}exit`;
        expectLinear('NOKIA-MGMT-002', build);
    }, 30_000);
    test('NOKIA-SYS-003 with many ntp blocks', () => {
        const build = (n: number) =>
            `configure\n    system\n        name "PE1"\n${Array.from({ length: n }, () => '        time\n            ntp\n                shutdown\n            exit\n        exit\n').join('')}    exit\nexit`;
        expectLinear('NOKIA-SYS-003', build);
    }, 30_000);
});

// ---- MIK-SEC-010 ------------------------------------------------------------

describe('MIK-SEC-010: ddns-enabled=auto follows Back To Home', () => {
    const id = 'MIK-SEC-010';
    const on = 'IP Cloud DDNS is enabled. This exposes router information externally.';
    const autoOn =
        'IP Cloud DDNS is enabled: ddns-enabled=auto enables DDNS while Back To Home is enabled (back-to-home-vpn=enabled). This exposes router information externally.';
    const autoOff =
        'ddns-enabled=auto enables IP Cloud DDNS only while Back To Home is enabled, and back-to-home-vpn=enabled is not set in /ip cloud.';
    const off = 'IP Cloud DDNS is disabled.';
    const unsetBth =
        'IP Cloud DDNS is enabled: ddns-enabled is not set, and RouterOS 7.17 and later default it to auto, which enables DDNS while Back To Home is enabled (back-to-home-vpn=enabled). Earlier releases need ddns-enabled=yes for Back To Home, and an export prints it. This exposes router information externally.';
    const cloud = (...sets: string[]) => `/ip cloud\n${sets.map((s) => `set ${s}\n`).join('')}`;

    test('auto with Back To Home enabled fails at the path line', () => {
        expect(outcomes(id, 'mikrotik', AUTO_BTH)).toEqual([bad(0, autoOn)]);
    });
    test('auto alone passes with a message that names the condition', () => {
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=auto'))).toEqual([good(0, autoOff)]);
    });
    // back-to-home-vpn values: enabled | revoked-and-disabled, default revoked-and-disabled
    // (help.mikrotik.com Back To Home page, /ip/cloud/set back-to-home-vpn=enabled)
    test('auto with Back To Home revoked-and-disabled passes', () => {
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=auto back-to-home-vpn=revoked-and-disabled'))).toEqual([good(0, autoOff)]);
    });
    test('the settings may be on separate set lines; the last one wins', () => {
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=auto', 'back-to-home-vpn=enabled'))).toEqual([bad(0, autoOn)]);
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=auto', 'back-to-home-vpn=enabled', 'back-to-home-vpn=revoked-and-disabled'))).toEqual([good(0, autoOff)]);
        expect(outcomes(id, 'mikrotik', cloud('back-to-home-vpn=enabled', 'ddns-enabled=yes', 'ddns-enabled=auto', 'back-to-home-vpn=revoked-and-disabled'))).toEqual([good(0, autoOff)]);
    });
    test('terse and verbose exports', () => {
        expect(outcomes(id, 'mikrotik', '/ip cloud set ddns-enabled=auto back-to-home-vpn=enabled\n')).toEqual([bad(0, autoOn)]);
        expect(outcomes(id, 'mikrotik', '/ip cloud\nset ddns-enabled=auto back-to-home-vpn=enabled \\\n    update-time=yes\n')).toEqual([bad(0, autoOn)]);
    });
    test('yes still fails; no passes', () => {
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=yes'))).toEqual([bad(0, on)]);
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=yes back-to-home-vpn=revoked-and-disabled'))).toEqual([bad(0, on)]);
        expect(outcomes(id, 'mikrotik', cloud('ddns-enabled=no update-time=no'))).toEqual([good(0, off)]);
    });
    test('ddns-enabled not set: disabled without Back To Home; the 7.17+ default auto with it (compact export)', () => {
        expect(outcomes(id, 'mikrotik', cloud('update-time=no'))).toEqual([good(0, off)]);
        expect(outcomes(id, 'mikrotik', cloud('back-to-home-vpn=enabled'))).toEqual([bad(0, unsetBth)]);
        expect(outcomes(id, 'mikrotik', '/ip cloud set back-to-home-vpn=enabled\n')).toEqual([bad(0, unsetBth)]);
        expect(outcomes(id, 'mikrotik', cloud('back-to-home-vpn=enabled', 'back-to-home-vpn=revoked-and-disabled'))).toEqual([good(0, off)]);
    });
});

// ---- MIK-SEC-009 ------------------------------------------------------------

describe('MIK-SEC-009: a WAN list is not a restriction', () => {
    const id = 'MIK-SEC-009';
    const wan = (list: string) =>
        `Neighbor discovery runs on the "${list}" interface list (discover-interface-list=${list}), which names the Internet-facing WAN list. Restrict it to a trusted list or set none.`;
    const every = (list: string, dflt: boolean) =>
        `Neighbor discovery runs on every configured interface (discover-interface-list=${list}${dflt ? ', the RouterOS default' : ''}). Restrict it to a trusted interface list or set none.`;
    const disc = (...sets: string[]) => `/ip neighbor discovery-settings\n${sets.map((s) => `set ${s}\n`).join('')}`;

    test('WAN fails in any case, alone or in a list', () => {
        expect(outcomes(id, 'mikrotik', WAN_LIST)).toEqual([bad(0, wan('WAN'))]);
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=wan'))).toEqual([bad(0, wan('wan'))]);
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=Wan'))).toEqual([bad(0, wan('Wan'))]);
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=LAN,WAN'))).toEqual([bad(0, wan('LAN,WAN'))]);
    });
    test('LAN and a management list pass with the list named, without the word management', () => {
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=LAN'))).toEqual([
            good(0, 'Neighbor discovery is restricted to the LAN interface list.'),
        ]);
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=MGMT'))).toEqual([
            good(0, 'Neighbor discovery is restricted to the MGMT interface list.'),
        ]);
    });
    test('none passes as turned off', () => {
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=none'))).toEqual([
            good(0, 'Neighbor discovery is turned off (discover-interface-list=none).'),
        ]);
    });
    test('static, all and !dynamic still fail', () => {
        for (const v of ['static', 'all', '!dynamic']) {
            expect(outcomes(id, 'mikrotik', disc(`discover-interface-list=${v}`)), v).toEqual([bad(0, every(v, false))]);
        }
    });
    test('the last set command wins', () => {
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=WAN', 'discover-interface-list=LAN'))).toEqual([
            good(0, 'Neighbor discovery is restricted to the LAN interface list.'),
        ]);
        expect(outcomes(id, 'mikrotik', disc('discover-interface-list=LAN', 'discover-interface-list=WAN'))).toEqual([bad(0, wan('WAN'))]);
    });
    test('terse export', () => {
        expect(outcomes(id, 'mikrotik', '/ip neighbor discovery-settings set discover-interface-list=WAN\n')).toEqual([bad(0, wan('WAN'))]);
    });
    test('a path that is not in the export is judged by the default (static), once, as absent', () => {
        const got = outcomes(id, 'mikrotik', '/system identity\nset name=R1\n');
        expect(got).toEqual([
            bad(0, `${every('static', true)}\n(/ip neighbor discovery-settings is not configured; RouterOS defaults apply.)`, true),
        ]);
    });
});

// ---- VYOS-FW-001 ------------------------------------------------------------

describe('VYOS-FW-001: default-action accept in a custom ruleset', () => {
    const id = 'VYOS-FW-001';
    const acc = (name: string) =>
        `Firewall ruleset "${name}" has default-action accept: traffic that matches no rule is allowed. Use default-action drop or reject.`;
    const passMsg = 'No custom firewall ruleset has default-action accept (a custom rule set drops when none is set).';
    const noCustom = 'No custom firewall rulesets configured.';

    test('accept fails at the default-action line', () => {
        expect(outcomes(id, 'vyos', ACCEPT)).toEqual([bad(2, acc('WAN_IN'))]);
    });
    test('a ruleset without default-action passes (VyOS drops in a custom rule set)', () => {
        expect(outcomes(id, 'vyos', NO_DEFAULT_ACTION)).toEqual([good(0, passMsg)]);
    });
    test('drop and reject pass; jump and return are not accept', () => {
        for (const a of ['drop', 'reject', 'jump', 'return', 'continue']) {
            expect(outcomes(id, 'vyos', ACCEPT.replace('accept', a)), a).toEqual([good(0, passMsg)]);
        }
    });
    test('one finding per accepting ruleset, each at its own line', () => {
        const config = `firewall {
    name A {
        default-action accept
    }
    name B {
        default-action drop
    }
    name C {
        default-action accept
    }
}`;
        expect(outcomes(id, 'vyos', config)).toEqual([bad(2, acc('A')), bad(8, acc('C'))]);
    });
    test('VyOS 1.3 ipv6-name and VyOS 1.4 ipv4 / ipv6 name rulesets are judged', () => {
        const v13 = 'firewall {\n    ipv6-name WAN6_IN {\n        default-action accept\n    }\n}';
        expect(outcomes(id, 'vyos', v13)).toEqual([bad(2, acc('WAN6_IN'))]);
        const v14 = (family: string) => `firewall {\n    ${family} {\n        name WAN_IN {\n            default-action accept\n        }\n    }\n}`;
        expect(outcomes(id, 'vyos', v14('ipv4'))).toEqual([bad(3, acc('WAN_IN'))]);
        expect(outcomes(id, 'vyos', v14('ipv6'))).toEqual([bad(3, acc('WAN_IN'))]);
        expect(outcomes(id, 'vyos', v14('ipv4').replace('accept', 'drop'))).toEqual([good(0, passMsg)]);
    });
    test('a 1.4 base chain is not a custom ruleset', () => {
        const config = `firewall {
    ipv4 {
        forward {
            filter {
                default-action accept
            }
        }
    }
}`;
        expect(outcomes(id, 'vyos', config)).toEqual([good(0, noCustom)]);
    });
    test('set format, quoted values; the last default-action line wins', () => {
        expect(outcomes(id, 'vyos', "set firewall name WAN_IN default-action 'accept'\n")).toEqual([bad(0, acc('WAN_IN'))]);
        expect(outcomes(id, 'vyos', "set firewall name WAN_IN default-action 'accept'\nset firewall name WAN_IN default-action 'drop'\n")).toEqual([good(0, passMsg)]);
        expect(outcomes(id, 'vyos', "set firewall name WAN_IN default-action 'drop'\nset firewall name WAN_IN default-action 'accept'\n")).toEqual([bad(1, acc('WAN_IN'))]);
    });
    test('an accept rule inside a ruleset is not a default action', () => {
        const config = 'firewall {\n    name WAN_IN {\n        default-action drop\n        rule 10 {\n            default-action accept\n            action accept\n        }\n    }\n}';
        expect(outcomes(id, 'vyos', config)).toEqual([good(0, passMsg)]);
    });
    test('1.4 bridge rulesets are judged (docs.vyos.io firewall/bridge: custom rule set default-action)', () => {
        const brace = 'firewall {\n    bridge {\n        name BR_IN {\n            default-action accept\n        }\n    }\n}';
        expect(outcomes(id, 'vyos', brace)).toEqual([bad(3, acc('BR_IN'))]);
        expect(outcomes(id, 'vyos', brace.replace('accept', 'drop'))).toEqual([good(0, passMsg)]);
        expect(outcomes(id, 'vyos', "set firewall bridge name BR_IN default-action 'accept'\n")).toEqual([bad(0, acc('BR_IN'))]);
    });
    test('no firewall rulesets at all', () => {
        expect(outcomes(id, 'vyos', 'firewall {\n    all-ping enable\n}')).toEqual([good(0, noCustom)]);
    });
});
