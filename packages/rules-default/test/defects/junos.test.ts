// packages/rules-default/test/defects/junos.test.ts
// Juniper Junos rules: IPsec encryption
// (JUN-VPN-002), RPKI origin validation (JUN-BGP-007), router-id and
// autonomous-system in routing instances (JUN-BGP-001, JUN-BGP-002), SNMP
// communities beside SNMPv3 (JUN-MGMT-005), SSH root password logins
// (JUN-MGMT-003) and SRX security logs (JUN-LOG-002). Each rule has a
// reproduction config; the other cases pin the fixed behaviour
// with full messages, levels and lines, in brace form and in `set` form,
// with the forms a device prints: `protect:` and
// `inactive:` prefixes, one-line statements, configuration groups, routing
// instances and logical systems, repeated statements and `deactivate`.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '@sentriflow/core';
import { allRules } from '../../src/index';
import { parseExample, runExample } from '../../examples';
import { countBuiltinWork, countingTree, expectLinearWork } from '../../../core/test/helpers/work-counter';
import { braceAstToSet } from '../../../core/test/helpers/brace-to-set';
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
    message: string;
}
const outcomes = (id: string, config: string): Outcome[] =>
    runExample(ruleOf(id), 'junos', config).map((r) => ({
        ok: r.passed,
        level: r.passed ? undefined : r.level,
        line: r.loc?.startLine,
        message: r.message,
    }));
const bad = (level: string, line: number, message: string): Outcome => ({ ok: false, level, line, message });
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, message });
const exact = (text: string): RegExp => new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);
const conf = (...rows: string[]): string => `${rows.join('\n')}\n`;

/** The configuration as `show configuration | display set` prints it. */
const asSet = (config: string): string => braceAstToSet(parseExample('junos', config), { expandLists: true });
/** Failed findings (level and message, sorted) of a configuration. */
const failures = (id: string, config: string): string[] =>
    runExample(ruleOf(id), 'junos', config)
        .filter((r) => !r.passed)
        .map((r) => `${r.level} ${r.message}`)
        .sort();

// ---- Messages, pinned (SARIF fingerprints hash them) -----------------------

const AES = 'Use AES (CBC or GCM).';
const VPN = {
    alg: (p: string, a: string, label: string) => `IPsec proposal "${p}" uses ${a} (${label}). ${AES}`,
    basic: (p: string) =>
        `IPsec policy "${p}" uses "proposal-set basic", whose proposals by name use DES (nopfs-esp-des-sha, nopfs-esp-des-md5). ${AES}`,
    compatible: (p: string) =>
        `IPsec policy "${p}" uses "proposal-set compatible", whose proposals by name use 3DES or DES (nopfs-esp-3des-sha, nopfs-esp-3des-md5, nopfs-esp-des-sha, nopfs-esp-des-md5). ${AES}`,
    standard: (p: string) =>
        `IPsec policy "${p}" uses "proposal-set standard", which by name includes a 3DES proposal (g2-esp-3des-sha) beside an AES-128 one (g2-esp-aes128-sha). ${AES}`,
    pass: 'No IPsec proposal or proposal set uses DES or 3DES.',
    none: 'IPsec not configured.',
};
const RPKI = {
    none: 'RPKI validation not configured. Consider implementing for BGP route origin validation.',
    empty:
        'The validation statement under routing-options has no RPKI cache server session ("group <name> session <address>") and no static record. Configure a session to an RPKI cache server.',
    session: (g: string, a: string) => `RPKI validation has a cache server session (group ${g} session ${a}).`,
    record: 'RPKI validation has static records ("validation static record").',
    noPeer: 'No eBGP peer in a public AS.',
};
const RID = {
    missing: 'Routing-options missing explicit router-id.',
    instance: (name: string, protocols: string) =>
        `Routing instance ${name} runs ${protocols} but has no router-id in its routing-options. Configure one in the instance.`,
    idle: (name: string) => `Routing instance ${name} runs no BGP, OSPF or OSPFv3, so its router-id is not judged.`,
    pass: 'Router-id is configured.',
    group: 'Configuration group content is not judged.',
};
const LOCAL_AS_ADVICE =
    "Juniper's local-as reference advises also setting routing-options autonomous-system, because some BGP features use that number even when the sessions take their AS from local-as.";
const ASN = {
    missing: 'BGP configured but autonomous-system not defined in routing-options.',
    viaInstances: (names: string) =>
        `BGP runs in routing instance ${names} without routing-options of its own, but autonomous-system is not defined in routing-options.`,
    instance: (name: string, outer: string) =>
        `BGP runs in routing instance ${name} but autonomous-system is set neither in its routing-options nor in ${outer}.`,
    inherited: (name: string, outer: string) => `Routing instance ${name} sets no autonomous-system; the one in ${outer} applies.`,
    pass: 'Autonomous-system is configured.',
    noBgp: 'BGP not configured.',
    instanceNoBgp: (name: string) => `Routing instance ${name} runs no BGP.`,
    elsewhere: 'BGP runs only in routing instances with routing-options of their own, which are judged there.',
    group: 'Configuration group content is not judged.',
    localOwn: `BGP takes its AS from local-as, and autonomous-system is not defined in routing-options. ${LOCAL_AS_ADVICE}`,
    localVia: (names: string) =>
        `BGP runs in routing instance ${names} without routing-options of its own and takes its AS from local-as, and autonomous-system is not defined in routing-options. ${LOCAL_AS_ADVICE}`,
    localInstance: (name: string, outer: string) =>
        `BGP in routing instance ${name} takes its AS from local-as, and autonomous-system is set neither in its routing-options nor in ${outer}. ${LOCAL_AS_ADVICE}`,
    localTenant: (name: string) =>
        `BGP in routing instance ${name} takes its AS from local-as, and its routing-options has no autonomous-system. ${LOCAL_AS_ADVICE}`,
    tenant: (name: string) => `BGP runs in routing instance ${name} but its routing-options has no autonomous-system.`,
};
const TOP = 'the top-level routing-options';
const SNMP = {
    plain: 'SNMP community (v1/v2c) configured without SNMPv3. Migrate to SNMPv3 with authPriv.',
    withV3:
        'SNMP community (v1/v2c) still configured although SNMPv3 is also configured; the community is sent in plain text. Remove it and use SNMPv3 with authPriv.',
    pass: 'No SNMPv1/v2c communities configured.',
    notTop: 'Not the top-level snmp stanza or a configuration group.',
};
const ROOT = {
    allow: 'SSH accepts root logins with a password ("root-login allow"). Configure "root-login deny".',
    unset:
        'SSH root-login is not set. The JunOS default is deny-password (deny on MX Series from 17.4R1), but MX240/MX480/MX960/MX2010/MX2020 before 17.4R1 allowed root password logins. Configure "root-login deny" explicitly.',
    denyPassword: 'SSH root password logins are denied (root-login deny-password); key logins remain possible.',
    deny: 'SSH root logins are denied (root-login deny).',
    noSsh: 'SSH service not configured.',
    notTop: 'Not the top-level system stanza.',
};
const LOG = {
    none: 'No security log stanza: no security log stream to a log host is configured.',
    disabled: 'Security logging is disabled for the device ("log disable").',
    event:
        'Security logs are in event mode: event mode keeps security logs on the device (stream hosts apply in stream mode), and no system syslog host is configured to receive them.',
    eventLs:
        "Security logs are in event mode: event mode keeps security logs on the device (stream hosts apply in stream mode). The device's system syslog hosts are not read for a logical system.",
    eventFilter: (hosts: string) =>
        `Security logs are in event mode. Juniper also sends them to external system log destinations, so they reach system syslog host ${hosts} only if its filter includes them.`,
    noHost: 'No security log stream sends to a host, so no security log stream to a log host is configured.',
    stream: (s: string, h: string) => `Security logs are streamed to a host (stream ${s}, host ${h}).`,
    streamNoMode: (s: string, h: string) =>
        `A security log stream has a host (stream ${s}, host ${h}). No mode is set, so the platform's default mode applies; Juniper names event mode as the default on some SRX models and vSRX.`,
    eventd: (h: string) => `Security logs are in event mode and system syslog host ${h} logs "any any", so eventd sends them to that host.`,
    notSrx: 'Not an SRX security stanza.',
};

// ---- Reproduction configs ---------------------------------------------------

const VPN_AES128_CBC = `security {
    ipsec {
        proposal P1 {
            protocol esp;
            authentication-algorithm hmac-sha-256-128;
            encryption-algorithm aes-128-cbc;
        }
    }
}`;
const VPN_AES128_GCM = `security {
    ipsec {
        proposal P1 {
            protocol esp;
            encryption-algorithm aes-128-gcm;
        }
    }
}`;
const VPN_3DES = VPN_AES128_CBC.replace('aes-128-cbc', '3des-cbc');
const BGP7_NO_SESSION = `routing-options {
    autonomous-system 65000;
    validation {
        traceoptions {
            file rpki.log;
        }
    }
}
protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 4000000000;
            neighbor 198.51.100.1;
        }
    }
}`;
const RI_RO = `routing-options {
    router-id 192.0.2.1;
    autonomous-system 65000;
}
routing-instances {
    CUST {
        instance-type vrf;
        routing-options {
            static {
                route 0.0.0.0/0 next-hop 192.0.2.254;
            }
        }
    }
}
protocols {
    bgp {
        group IBGP {
            type internal;
            neighbor 192.0.2.2;
        }
    }
}`;
const RI_RO_BGP = RI_RO.replace(
    '            }\n        }\n    }\n}\nprotocols',
    '            }\n        }\n        protocols { bgp { group X { neighbor 192.0.2.9; peer-as 65009; } } }\n    }\n}\nprotocols'
);
const COMMUNITY_PLUS_V3 = `snmp {
    community n0t-publ1c {
        authorization read-only;
    }
    v3 {
        usm {
            local-engine {
                user nms {
                    authentication-sha {
                        authentication-key "$9$abc";
                    }
                }
            }
        }
    }
}`;
const DENY_PASSWORD = `system {
    services {
        ssh {
            root-login deny-password;
        }
    }
}`;
const EVENT_MODE = `security {
    log {
        mode event;
    }
    zones {
        security-zone trust;
    }
}`;

// ---- More cases --------------------------------------------------------------

const cases: DefectCase[] = [
    { rule: 'JUN-VPN-002', vendor: 'junos', name: 'aes128-cbc', config: VPN_AES128_CBC, expect: 'pass' },
    { rule: 'JUN-VPN-002', vendor: 'junos', name: 'aes128-gcm', config: VPN_AES128_GCM, expect: 'pass' },
    // already red-green before the fix kept as a regression row
    { rule: 'JUN-VPN-002', vendor: 'junos', name: '3des', config: VPN_3DES, expect: { fail: 1, level: 'warning', message: /3des/, lines: [2] } },
    { rule: 'JUN-BGP-007', vendor: 'junos', name: 'validation-no-session', config: BGP7_NO_SESSION, expect: { fail: 1, level: 'info', message: exact(RPKI.empty), lines: [0], results: 1 } },
    { rule: 'JUN-BGP-001', vendor: 'junos', name: 'routing-instance-ro', config: RI_RO, expect: 'no-failure' },
    { rule: 'JUN-BGP-002', vendor: 'junos', name: 'routing-instance-ro', config: RI_RO, expect: 'no-failure' },
    // already failing before the fix kept as a regression row
    { rule: 'JUN-BGP-001', vendor: 'junos', name: 'routing-instance-ro with bgp in CUST', config: RI_RO_BGP, expect: { fail: 1, message: /router-id/, lines: [7] } },
    { rule: 'JUN-MGMT-005', vendor: 'junos', name: 'community-plus-v3', config: COMMUNITY_PLUS_V3, expect: { fail: 1, level: 'warning', message: /SNMPv3/, lines: [1], results: 1 } },
    { rule: 'JUN-MGMT-003', vendor: 'junos', name: 'deny-password', config: DENY_PASSWORD, expect: { pass: true, message: /key/ } },
    { rule: 'JUN-LOG-002', vendor: 'junos', name: 'event-mode', config: EVENT_MODE, expect: { fail: 1, level: 'warning', message: /event/, results: 1 } },
];
defectSuite('Junos rules: reproduction configs', cases);

// ---- JUN-VPN-002 -----------------------------------------------------------

const proposal = (name: string, alg: string): string =>
    conf('security {', '    ipsec {', `        proposal ${name} {`, '            protocol esp;', `            encryption-algorithm ${alg};`, '        }', '    }', '}');
const policySet = (set: string): string =>
    conf('security {', '    ipsec {', '        policy POL {', `            proposal-set ${set};`, '        }', '    }', '}');

describe('JUN-VPN-002: only DES and 3DES are weak', () => {
    const run = (config: string) => outcomes('JUN-VPN-002', config);
    test('AES of any size and mode passes', () => {
        for (const alg of ['aes-128-cbc', 'aes-128-gcm', 'aes-192-cbc', 'aes-192-gcm', 'aes-256-cbc', 'aes-256-gcm', 'chacha20-poly1305']) {
            expect(run(proposal('P1', alg))).toEqual([good(0, VPN.pass)]);
        }
        expect(run(VPN_AES128_CBC)).toEqual([good(0, VPN.pass)]);
        // values are looked up in a table, not as object keys
        expect(run(proposal('P1', 'constructor'))).toEqual([good(0, VPN.pass)]);
        expect(run(policySet('__proto__'))).toEqual([good(0, VPN.pass)]);
    });
    test('3des-cbc and des-cbc fail at the proposal line', () => {
        expect(run(VPN_3DES)).toEqual([bad('warning', 2, VPN.alg('P1', '3des-cbc', '3DES'))]);
        expect(run(proposal('P2', 'des-cbc'))).toEqual([bad('warning', 2, VPN.alg('P2', 'des-cbc', 'DES'))]);
    });
    test('each proposal set is named for what it holds', () => {
        expect(run(policySet('basic'))).toEqual([bad('warning', 3, VPN.basic('POL'))]);
        expect(run(policySet('compatible'))).toEqual([bad('warning', 3, VPN.compatible('POL'))]);
        expect(run(policySet('standard'))).toEqual([bad('warning', 3, VPN.standard('POL'))]);
        expect(run(policySet('suiteb-gcm-128'))).toEqual([good(0, VPN.pass)]);
        expect(run(policySet('suiteb-gcm-256'))).toEqual([good(0, VPN.pass)]);
    });
    test('one finding per offender, at its own line', () => {
        const config = conf(
            'security {',
            '    ipsec {',
            '        proposal A { encryption-algorithm 3des-cbc; }',
            '        proposal B { encryption-algorithm aes-256-gcm; }',
            '        proposal C { encryption-algorithm des-cbc; }',
            '        policy POL { proposal-set standard; }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([
            bad('warning', 2, VPN.alg('A', '3des-cbc', '3DES')),
            bad('warning', 4, VPN.alg('C', 'des-cbc', 'DES')),
            bad('warning', 5, VPN.standard('POL')),
        ]);
    });
    test('quoted names with spaces are read', () => {
        expect(run(proposal('"my p"', '3des-cbc'))).toEqual([bad('warning', 2, VPN.alg('my p', '3des-cbc', '3DES'))]);
        expect(run(conf('security {', '    ipsec {', '        policy "my pol" {', '            proposal-set standard;', '        }', '    }', '}'))).toEqual([
            bad('warning', 3, VPN.standard('my pol')),
        ]);
        expect(run(conf('set security ipsec proposal "my p" encryption-algorithm 3des-cbc', 'set security ipsec policy "my pol" proposal-set basic'))).toEqual([
            bad('warning', 0, VPN.alg('my p', '3des-cbc', '3DES')),
            bad('warning', 1, VPN.basic('my pol')),
        ]);
    });
    test('one-line statements are read in brace form', () => {
        expect(run(conf('security {', '    ipsec {', '        proposal P3 encryption-algorithm 3des-cbc;', '    }', '}'))).toEqual([
            bad('warning', 2, VPN.alg('P3', '3des-cbc', '3DES')),
        ]);
        expect(run(conf('security {', '    ipsec {', '        policy POL proposal-set standard;', '    }', '}'))).toEqual([
            bad('warning', 2, VPN.standard('POL')),
        ]);
    });
    test('protect: is read, inactive: is not', () => {
        expect(run(VPN_3DES.replace('proposal P1 {', 'protect: proposal P1 {'))).toEqual([bad('warning', 2, VPN.alg('P1', '3des-cbc', '3DES'))]);
        expect(run(VPN_3DES.replace('encryption-algorithm 3des-cbc;', 'protect: encryption-algorithm 3des-cbc;'))).toEqual([
            bad('warning', 2, VPN.alg('P1', '3des-cbc', '3DES')),
        ]);
        expect(run(VPN_3DES.replace('encryption-algorithm 3des-cbc;', 'inactive: encryption-algorithm 3des-cbc;'))).toEqual([good(0, VPN.pass)]);
        expect(run(VPN_3DES.replace('proposal P1 {', 'inactive: proposal P1 {'))).toEqual([good(0, VPN.pass)]);
    });
    test('set form: the last encryption-algorithm wins, deactivate hides it', () => {
        const set = (...lines: string[]) => conf(...lines);
        expect(run(set('set security ipsec proposal P1 encryption-algorithm 3des-cbc', 'set security ipsec proposal P1 encryption-algorithm aes-256-cbc'))).toEqual([
            good(0, VPN.pass),
        ]);
        expect(run(set('set security ipsec proposal P1 encryption-algorithm aes-256-cbc', 'set security ipsec proposal P1 encryption-algorithm 3des-cbc'))).toEqual([
            bad('warning', 0, VPN.alg('P1', '3des-cbc', '3DES')),
        ]);
        expect(run(set('set security ipsec proposal P1 encryption-algorithm 3des-cbc', 'deactivate security ipsec proposal P1 encryption-algorithm'))).toEqual([
            good(0, VPN.pass),
        ]);
        expect(run(set('set security ipsec policy POL proposal-set compatible', 'protect security ipsec policy POL'))).toEqual([bad('warning', 0, VPN.compatible('POL'))]);
        expect(run(set('set security ipsec policy POL proposal-set standard', 'set security ipsec policy POL proposal-set suiteb-gcm-256'))).toEqual([good(0, VPN.pass)]);
        expect(run(set('set security ipsec policy POL proposal-set suiteb-gcm-256', 'set security ipsec policy POL proposal-set basic'))).toEqual([bad('warning', 1, VPN.basic('POL'))]);
    });
    test('a group and a logical system are read too', () => {
        const grouped = conf('groups {', '    G {', '        security {', '            ipsec {', '                proposal P1 {', '                    encryption-algorithm 3des-cbc;', '                }', '            }', '        }', '    }', '}', 'apply-groups G;');
        expect(run(grouped)).toEqual([bad('warning', 4, VPN.alg('P1', '3des-cbc', '3DES'))]);
        const lsys = conf('logical-systems {', '    LS1 {', '        security {', '            ipsec {', '                policy POL {', '                    proposal-set basic;', '                }', '            }', '        }', '    }', '}');
        expect(run(lsys)).toEqual([bad('warning', 5, VPN.basic('POL'))]);
    });
});

// ---- JUN-BGP-007 -----------------------------------------------------------

const rpki = (validation: string[], groupType = 'type external;'): string =>
    conf(
        'routing-options {',
        '    autonomous-system 65000;',
        ...validation.map((row) => `    ${row}`),
        '}',
        'protocols {',
        '    bgp {',
        '        group TRANSIT {',
        `            ${groupType}`,
        '            peer-as 4000000000;',
        '            neighbor 198.51.100.1;',
        '        }',
        '    }',
        '}'
    );

describe('JUN-BGP-007: origin validation needs a cache session or static records', () => {
    const run = (config: string) => outcomes('JUN-BGP-007', config);
    test('no validation statement', () => expect(run(rpki([]))).toEqual([bad('info', 0, RPKI.none)]));
    test('validation with only traceoptions or an empty group', () => {
        expect(run(BGP7_NO_SESSION)).toEqual([bad('info', 0, RPKI.empty)]);
        expect(run(rpki(['validation {', '    group RPKI {', '        max-sessions 2;', '    }', '}']))).toEqual([bad('info', 0, RPKI.empty)]);
    });
    test('a session to a cache server passes', () => {
        expect(run(rpki(['validation {', '    group RPKI {', '        session 192.0.2.80 {', '            port 3323;', '        }', '    }', '}']))).toEqual([
            good(0, RPKI.session('RPKI', '192.0.2.80')),
        ]);
        expect(run(rpki(['validation {', '    group RPKI {', '        session 2001:db8::80;', '    }', '}']))).toEqual([good(0, RPKI.session('RPKI', '2001:db8::80'))]);
    });
    test('static records in the default database pass; a named database alone does not', () => {
        const record = 'record 192.0.2.0/24 { maximum-length 24 { origin-autonomous-system 64496 { validation-state valid; } } }';
        expect(run(rpki(['validation {', `    static { ${record} }`, '}']))).toEqual([good(0, RPKI.record)]);
        expect(run(rpki(['validation {', `    database DB1 { static { ${record} } }`, '}']))).toEqual([bad('info', 0, RPKI.empty)]);
    });
    test('protect: is read, inactive: is not', () => {
        expect(run(rpki(['protect: validation {', '    group RPKI {', '        session 192.0.2.80;', '    }', '}']))).toEqual([good(0, RPKI.session('RPKI', '192.0.2.80'))]);
        expect(run(rpki(['validation {', '    group RPKI {', '        inactive: session 192.0.2.80;', '    }', '}']))).toEqual([bad('info', 0, RPKI.empty)]);
    });
    test('a quoted group name with spaces is read', () => {
        expect(run(rpki(['validation {', '    group "rpki servers" {', '        session 192.0.2.80;', '    }', '}']))).toEqual([good(0, RPKI.session('"rpki servers"', '192.0.2.80'))]);
        const base = ['set routing-options autonomous-system 65000', 'set protocols bgp group TRANSIT type external', 'set protocols bgp group TRANSIT peer-as 4000000000', 'set protocols bgp group TRANSIT neighbor 198.51.100.1'];
        expect(run(conf(...base, 'set routing-options validation group "rpki servers" session 192.0.2.80'))).toEqual([good(0, RPKI.session('"rpki servers"', '192.0.2.80'))]);
    });
    test('one-line statements in brace form', () =>
        expect(run(rpki(['validation group RPKI session 192.0.2.80;']))).toEqual([good(0, RPKI.session('RPKI', '192.0.2.80'))]));
    test('set form: a session with options, and deactivate', () => {
        const base = ['set routing-options autonomous-system 65000', 'set protocols bgp group TRANSIT type external', 'set protocols bgp group TRANSIT peer-as 4000000000', 'set protocols bgp group TRANSIT neighbor 198.51.100.1'];
        expect(run(conf(...base, 'set routing-options validation group RPKI session 192.0.2.80 port 3323', 'set routing-options validation group RPKI session 192.0.2.81'))).toEqual([
            good(0, RPKI.session('RPKI', '192.0.2.80')),
        ]);
        expect(run(conf(...base, 'set routing-options validation group RPKI session 192.0.2.80', 'deactivate routing-options validation group RPKI session 192.0.2.80'))).toEqual([
            bad('info', 0, RPKI.empty),
        ]);
    });
    test('"type external" counts only as the group type, last statement wins', () => {
        expect(run(rpki([], 'type internal; description "type external transit";'))).toEqual([good(0, RPKI.noPeer)]);
        expect(run(rpki([], 'description "type external transit";'))).toEqual([good(0, RPKI.noPeer)]);
        expect(run(rpki([], 'protect: type external;'))).toEqual([bad('info', 0, RPKI.none)]);
        const base = ['set routing-options autonomous-system 65000', 'set protocols bgp group TRANSIT peer-as 4000000000', 'set protocols bgp group TRANSIT neighbor 198.51.100.1'];
        expect(run(conf(...base, 'set protocols bgp group TRANSIT type external', 'set protocols bgp group TRANSIT type internal'))).toEqual([good(0, RPKI.noPeer)]);
        expect(run(conf(...base, 'set protocols bgp group TRANSIT type internal', 'set protocols bgp group TRANSIT type external'))).toEqual([bad('info', 0, RPKI.none)]);
    });
});

// ---- JUN-BGP-001 / JUN-BGP-002 ---------------------------------------------

/** A configuration with a top-level routing-options and one routing instance. */
const instance = (top: string[], inst: string[], topProtocols: string[] = []): string =>
    conf(
        'routing-options {',
        ...top.map((row) => `    ${row}`),
        '}',
        'routing-instances {',
        '    CUST {',
        '        instance-type vrf;',
        ...inst.map((row) => `        ${row}`),
        '    }',
        '}',
        ...(topProtocols.length > 0 ? ['protocols {', ...topProtocols.map((row) => `    ${row}`), '}'] : [])
    );
const RO_STATIC = ['routing-options {', '    static { route 0.0.0.0/0 next-hop 192.0.2.1; }', '}'];
const RO_RID = ['routing-options {', '    router-id 192.0.2.2;', '}'];
const RO_AS = ['routing-options {', '    autonomous-system 65010;', '}'];
const BGP = ['protocols {', '    bgp {', '        group X {', '            neighbor 192.0.2.9;', '            peer-as 65009;', '        }', '    }', '}'];
const OSPF = ['protocols {', '    ospf {', '        area 0.0.0.0 { interface ge-0/0/1.0; }', '    }', '}'];
const OSPF3 = ['protocols {', '    ospf3 {', '        area 0.0.0.0 { interface ge-0/0/1.0; }', '    }', '}'];
const TOP_BGP = ['bgp {', '    group IBGP {', '        type internal;', '        neighbor 192.0.2.3;', '    }', '}'];

describe('JUN-BGP-001: an instance needs a router-id only when it runs BGP or OSPF', () => {
    const run = (config: string) => outcomes('JUN-BGP-001', config);
    test('the top-level stanza is always judged', () => {
        expect(run(conf('routing-options {', '    autonomous-system 64512;', '}'))).toEqual([bad('warning', 0, RID.missing)]);
        expect(run(RI_RO)).toEqual([good(0, RID.pass), good(7, RID.idle('CUST'))]);
    });
    test('BGP, OSPF or OSPFv3 in the instance', () => {
        expect(run(RI_RO_BGP)).toEqual([good(0, RID.pass), bad('warning', 7, RID.instance('CUST', 'BGP'))]);
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...OSPF]))).toEqual([good(0, RID.pass), bad('warning', 6, RID.instance('CUST', 'OSPF'))]);
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...OSPF3]))).toEqual([
            good(0, RID.pass),
            bad('warning', 6, RID.instance('CUST', 'OSPFv3')),
        ]);
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_RID, ...BGP]))).toEqual([good(0, RID.pass), good(6, RID.pass)]);
    });
    test('BGP elsewhere does not make the instance judged', () =>
        expect(run(instance(['router-id 192.0.2.1;'], RO_STATIC, TOP_BGP))).toEqual([good(0, RID.pass), good(6, RID.idle('CUST'))]));
    test('protect: and one-line protocols are read; inactive: is not', () => {
        const prot = instance(['router-id 192.0.2.1;'], [...RO_STATIC, 'protect: protocols {', '    protect: bgp { group X { neighbor 192.0.2.9; } }', '}']);
        expect(run(prot)).toEqual([good(0, RID.pass), bad('warning', 6, RID.instance('CUST', 'BGP'))]);
        const oneLine = instance(['router-id 192.0.2.1;'], [...RO_STATIC, 'protocols ospf area 0.0.0.0 interface ge-0/0/1.0;']);
        expect(run(oneLine)).toEqual([good(0, RID.pass), bad('warning', 6, RID.instance('CUST', 'OSPF'))]);
        const inactive = instance(['router-id 192.0.2.1;'], [...RO_STATIC, 'protocols {', '    inactive: bgp { group X { neighbor 192.0.2.9; } }', '}']);
        expect(run(inactive)).toEqual([good(0, RID.pass), good(6, RID.idle('CUST'))]);
    });
    test('a routing instance in a logical system; the logical system stanza is always judged', () => {
        const config = conf(
            'logical-systems {',
            '    LS1 {',
            '        routing-options { autonomous-system 65001; }',
            '        routing-instances {',
            '            CUST {',
            '                routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
            '                protocols { bgp { group X { neighbor 192.0.2.9; } } }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([bad('warning', 2, RID.missing), bad('warning', 5, RID.instance('CUST (logical system LS1)', 'BGP'))]);
    });
    test("a tenant system's routing instance is a routing instance; a dynamic profile's own routing-options is always judged", () => {
        const tenant = conf(
            'routing-options { router-id 192.0.2.1; }',
            'tenants {',
            '    T1 {',
            '        routing-instances {',
            '            CUST {',
            '                routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        expect(run(tenant)).toEqual([good(0, RID.pass), good(5, RID.idle('CUST (tenant system T1)'))]);
        const profile = conf('routing-options { router-id 192.0.2.1; }', 'dynamic-profiles {', '    PROF {', '        routing-options { access { route 0.0.0.0/0 next-hop 192.0.2.1; } }', '    }', '}');
        expect(run(profile)).toEqual([good(0, RID.pass), bad('warning', 3, RID.missing)]);
    });
    test('a dynamic profile routing instance is a routing instance', () => {
        const config = conf(
            'routing-options { router-id 192.0.2.1; autonomous-system 65000; }',
            'dynamic-profiles {',
            '    PROF {',
            '        routing-instances {',
            '            "$junos-routing-instance" {',
            '                routing-options { access { route $junos-framed-route-ip-address-prefix; } }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([good(0, RID.pass), good(5, RID.idle('"$junos-routing-instance" (dynamic profile PROF)'))]);
        const bgp = config.replace('access { route $junos-framed-route-ip-address-prefix; } }', 'static { route 0.0.0.0/0 discard; } }\n                protocols { bgp { group X { neighbor 192.0.2.9; } } }');
        expect(run(bgp)).toEqual([good(0, RID.pass), bad('warning', 5, RID.instance('"$junos-routing-instance" (dynamic profile PROF)', 'BGP'))]);
        expect(outcomes('JUN-BGP-002', bgp)).toEqual([good(0, ASN.elsewhere), good(5, ASN.inherited('"$junos-routing-instance" (dynamic profile PROF)', TOP))]);
        expect(outcomes('JUN-BGP-002', bgp.replace(' autonomous-system 65000;', ''))).toEqual([
            good(0, ASN.elsewhere),
            bad('error', 5, ASN.instance('"$junos-routing-instance" (dynamic profile PROF)', TOP)),
        ]);
    });
    test('unsupported routing-instance inheritance leaves the explicit instance intact', () => {
        const config = conf(
            'groups {',
            '    G {',
            '        routing-instances { <*> { protocols { bgp { group X { neighbor 192.0.2.9; } } } } }',
            '        routing-options { autonomous-system 65000; }',
            '    }',
            '}',
            'routing-options { router-id 192.0.2.1; }',
            'routing-instances {',
            '    CUST {',
            '        apply-groups G;',
            '        routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([good(6, RID.pass), good(10, RID.idle('CUST'))]);
        expect(run(config.replace('apply-groups G;', ''))).toEqual([good(3, RID.group), good(6, RID.pass), good(10, RID.idle('CUST'))]);
    });
    test('set form: deactivate removes the instance protocol', () => {
        const lines = [
            'set routing-options router-id 192.0.2.1',
            'set routing-instances CUST routing-options static route 0.0.0.0/0 next-hop 192.0.2.1',
            'set routing-instances CUST protocols bgp group X neighbor 192.0.2.9',
        ];
        expect(run(conf(...lines))).toEqual([good(0, RID.pass), bad('warning', 1, RID.instance('CUST', 'BGP'))]);
        expect(run(conf(...lines, 'deactivate routing-instances CUST protocols bgp'))).toEqual([good(0, RID.pass), good(1, RID.idle('CUST'))]);
    });
});

describe('JUN-BGP-002: autonomous-system where BGP runs', () => {
    const run = (config: string) => outcomes('JUN-BGP-002', config);
    test('top-level BGP needs the top-level number', () => {
        expect(run(instance(['router-id 192.0.2.1;'], [], TOP_BGP))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(instance(['autonomous-system 65000;'], [], TOP_BGP))).toEqual([good(0, ASN.pass)]);
    });
    test('reproduction config: an instance without BGP is not judged', () =>
        expect(run(RI_RO)).toEqual([good(0, ASN.pass), good(7, ASN.instanceNoBgp('CUST'))]));
    test('an instance running BGP uses the top-level number, or its own', () => {
        expect(run(RI_RO_BGP)).toEqual([good(0, ASN.pass), good(7, ASN.inherited('CUST', TOP))]);
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_AS, ...BGP]))).toEqual([good(0, ASN.elsewhere), good(6, ASN.pass)]);
    });
    test('an instance running BGP with no number anywhere is reported once, at the instance', () =>
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...BGP]))).toEqual([good(0, ASN.elsewhere), bad('error', 6, ASN.instance('CUST', TOP))]));
    test('an instance running BGP without routing-options is reported at the top-level stanza', () =>
        expect(run(instance(['router-id 192.0.2.1;'], BGP))).toEqual([bad('error', 0, ASN.viaInstances('CUST'))]));
    test('the SRX host-inbound-traffic protocols list is not BGP', () => {
        const config = conf(
            'routing-options {',
            '    static { route 0.0.0.0/0 next-hop 192.0.2.1; }',
            '}',
            'security {',
            '    zones {',
            '        security-zone untrust {',
            '            host-inbound-traffic {',
            '                protocols {',
            '                    bgp;',
            '                }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([good(0, ASN.noBgp)]);
        expect(failures('JUN-BGP-002', asSet(config))).toEqual([]);
    });
    test('a logical system: its instances use its number, not the device one', () => {
        const config = conf(
            'routing-options { autonomous-system 65000; }',
            'logical-systems {',
            '    LS1 {',
            '        routing-options { router-id 192.0.2.1; }',
            '        routing-instances {',
            '            CUST {',
            '                routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
            '                protocols { bgp { group X { neighbor 192.0.2.9; } } }',
            '            }',
            '        }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([
            good(0, ASN.noBgp),
            good(3, ASN.elsewhere),
            bad('error', 6, ASN.instance('CUST (logical system LS1)', 'the routing-options of logical system LS1')),
        ]);
        expect(run(config.replace('router-id 192.0.2.1;', 'autonomous-system 65001;'))).toEqual([
            good(0, ASN.noBgp),
            good(3, ASN.elsewhere),
            good(6, ASN.inherited('CUST (logical system LS1)', 'the routing-options of logical system LS1')),
        ]);
    });
    test('protect: and one-line forms are read; inactive: and deactivate are not', () => {
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, 'protect: protocols { bgp { group X { neighbor 192.0.2.9; } } }']))).toEqual([
            good(0, ASN.elsewhere),
            bad('error', 6, ASN.instance('CUST', TOP)),
        ]);
        expect(run(instance(['protect: autonomous-system 65000;'], [...RO_STATIC, 'protocols bgp group X neighbor 192.0.2.9;']))).toEqual([
            good(0, ASN.elsewhere),
            good(6, ASN.inherited('CUST', TOP)),
        ]);
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, 'protocols {', '    inactive: bgp { group X { neighbor 192.0.2.9; } }', '}']))).toEqual([
            good(0, ASN.noBgp),
            good(6, ASN.instanceNoBgp('CUST')),
        ]);
        const lines = ['set routing-options router-id 192.0.2.1', 'set routing-instances CUST protocols bgp group X neighbor 192.0.2.9'];
        expect(run(conf(...lines))).toEqual([bad('error', 0, ASN.viaInstances('CUST'))]);
        expect(run(conf(...lines, 'deactivate routing-instances CUST protocols bgp'))).toEqual([good(0, ASN.noBgp)]);
    });
    test('local-as on the bgp level, on every group or on every neighbour of a group is an info finding', () => {
        const top = (bgp: string[]) => instance(['router-id 192.0.2.1;'], [], ['bgp {', ...bgp.map((r) => `    ${r}`), '}']);
        expect(run(top(['local-as 65001;', 'group A { neighbor 192.0.2.3; }']))).toEqual([bad('info', 0, ASN.localOwn)]);
        expect(run(top(['group A { local-as 65001; neighbor 192.0.2.3; }', 'group B { local-as 65001; neighbor 192.0.2.4; }']))).toEqual([bad('info', 0, ASN.localOwn)]);
        expect(run(top(['group A { neighbor 192.0.2.3 { local-as 65001; } neighbor 192.0.2.4 { local-as 65002; } }']))).toEqual([bad('info', 0, ASN.localOwn)]);
        expect(run(top(['group A { local-as 65001; neighbor 192.0.2.3; }', 'group B { neighbor 192.0.2.4; }']))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(top(['group A { neighbor 192.0.2.3 { local-as 65001; } neighbor 192.0.2.4; }']))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(top(['group A { allow 192.0.2.0/24; }', 'local-as 65001;']))).toEqual([bad('info', 0, ASN.localOwn)]);
        // a group with no neighbour (dynamic peers) needs its own local-as
        expect(run(top(['group A { local-as 65001; neighbor 192.0.2.3; }', 'group B { allow 192.0.2.0/24; }']))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(top([]))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(top(['group "my group" { local-as 65001; neighbor 192.0.2.3; }']))).toEqual([bad('info', 0, ASN.localOwn)]);
        expect(run(top(['inactive: local-as 65001;', 'group A { neighbor 192.0.2.3; }']))).toEqual([bad('error', 0, ASN.missing)]);
        expect(run(top(['protect: local-as 65001;', 'group A { neighbor 192.0.2.3; }']))).toEqual([bad('info', 0, ASN.localOwn)]);
        const lines = ['set routing-options router-id 192.0.2.1', 'set protocols bgp group A neighbor 192.0.2.3', 'set protocols bgp group A local-as 65001'];
        expect(run(conf(...lines))).toEqual([bad('info', 0, ASN.localOwn)]);
        expect(run(conf(...lines, 'deactivate protocols bgp group A local-as'))).toEqual([bad('error', 0, ASN.missing)]);
    });
    test('local-as in a routing instance', () => {
        const groupLocal = ['protocols {', '    bgp {', '        group X {', '            local-as 65009;', '            neighbor 192.0.2.9;', '        }', '    }', '}'];
        expect(run(instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...groupLocal]))).toEqual([good(0, ASN.elsewhere), bad('info', 6, ASN.localInstance('CUST', TOP))]);
        expect(run(instance(['router-id 192.0.2.1;'], groupLocal))).toEqual([bad('info', 0, ASN.localVia('CUST'))]);
        expect(run(instance(['autonomous-system 65000;'], [...RO_STATIC, ...groupLocal]))).toEqual([good(0, ASN.elsewhere), good(6, ASN.inherited('CUST', TOP))]);
    });
    test('the top-level one-line autonomous-system is the one an instance uses', () => {
        const config = conf(
            'routing-options autonomous-system 65000;',
            'routing-instances {',
            '    CUST {',
            '        routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
            '        protocols { bgp { group X { neighbor 192.0.2.9; } } }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([good(0, ASN.elsewhere), good(3, ASN.inherited('CUST', TOP))]);
    });
    test("a tenant system's routing instance does not use the device's number", () => {
        const tenant = (bgp: string) =>
            conf(
                'routing-options { autonomous-system 65000; }',
                'tenants {',
                '    T1 {',
                '        routing-instances {',
                '            CUST {',
                '                routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }',
                `                protocols { bgp { group X { ${bgp}neighbor 192.0.2.9; } } }`,
                '            }',
                '        }',
                '    }',
                '}'
            );
        expect(run(tenant(''))).toEqual([good(0, ASN.noBgp), bad('error', 5, ASN.tenant('CUST (tenant system T1)'))]);
        expect(run(tenant('local-as 65009; '))).toEqual([good(0, ASN.noBgp), bad('info', 5, ASN.localTenant('CUST (tenant system T1)'))]);
    });
    test('an applied BGP group needs an autonomous system, an unused one does not', () => {
        const config = conf('groups {', '    G {', '        routing-options { router-id 192.0.2.1; }', '        protocols { bgp { group X { neighbor 192.0.2.9; } } }', '    }', '}', 'apply-groups G;', 'routing-options { router-id 192.0.2.1; }');
        expect(run(config)).toEqual([bad('error', 7, ASN.missing)]);
        expect(run(config.replace('apply-groups G;', ''))).toEqual([good(2, ASN.group), good(7, ASN.noBgp)]);
    });
});

// ---- JUN-MGMT-005 ----------------------------------------------------------

describe('JUN-MGMT-005: one finding per community', () => {
    const run = (config: string) => outcomes('JUN-MGMT-005', config);
    const two = conf('snmp {', '    community c0mm-one {', '        authorization read-only;', '    }', '    community c0mm-two;', '}');
    test('each community is reported at its line', () => {
        expect(run(two)).toEqual([bad('warning', 1, SNMP.plain), bad('warning', 4, SNMP.plain)]);
        expect(run(COMMUNITY_PLUS_V3)).toEqual([bad('warning', 1, SNMP.withV3)]);
        expect(run(conf('snmp {', '    location lab;', '}'))).toEqual([good(0, SNMP.pass)]);
    });
    test('protect: and one-line communities are read; inactive: is not', () => {
        expect(run(conf('snmp {', '    protect: community c0mm-one {', '        authorization read-only;', '    }', '}'))).toEqual([bad('warning', 1, SNMP.plain)]);
        expect(run(conf('snmp {', '    community c0mm-one authorization read-only;', '}'))).toEqual([bad('warning', 1, SNMP.plain)]);
        expect(run(conf('snmp {', '    inactive: community c0mm-one {', '        authorization read-only;', '    }', '}'))).toEqual([good(0, SNMP.pass)]);
        expect(run(COMMUNITY_PLUS_V3.replace('    v3 {', '    protect: v3 {'))).toEqual([bad('warning', 1, SNMP.withV3)]);
    });
    test('a community in a configuration group is reported', () => {
        const config = conf('groups {', '    G {', '        snmp {', '            community c0mm-one;', '        }', '    }', '}', 'apply-groups G;');
        expect(run(config)).toEqual([bad('warning', 3, SNMP.plain)]);
        // SNMPv3 in the top-level snmp stanza counts for a group's community
        expect(run(conf(config.trimEnd(), 'snmp {', '    v3 {', '        usm { local-engine { user nms; } }', '    }', '}'))).toEqual([bad('warning', 3, SNMP.withV3), good(8, SNMP.pass)]);
    });
    test('set form: one finding per community; deactivate hides one', () => {
        const lines = ['set snmp community c0mm-one authorization read-only', 'set snmp community c0mm-two authorization read-only'];
        expect(run(conf(...lines))).toEqual([bad('warning', 0, SNMP.plain), bad('warning', 1, SNMP.plain)]);
        expect(run(conf(...lines, 'deactivate snmp community c0mm-two'))).toEqual([bad('warning', 0, SNMP.plain)]);
        expect(run(conf(...lines, 'set snmp v3 usm local-engine user nms authentication-sha authentication-key "$9$abc"'))).toEqual([
            bad('warning', 0, SNMP.withV3),
            bad('warning', 1, SNMP.withV3),
        ]);
    });
});

// ---- JUN-MGMT-003 ----------------------------------------------------------

const ssh = (rows: string[]): string => conf('system {', '    services {', '        ssh {', ...rows.map((r) => `            ${r}`), '        }', '    }', '}');

describe('JUN-MGMT-003: root password logins', () => {
    const run = (config: string) => outcomes('JUN-MGMT-003', config);
    test('allow fails at its line; deny and deny-password pass with what they allow', () => {
        expect(run(ssh(['root-login allow;']))).toEqual([bad('error', 3, ROOT.allow)]);
        expect(run(DENY_PASSWORD)).toEqual([good(0, ROOT.denyPassword)]);
        expect(run(ssh(['root-login deny;']))).toEqual([good(0, ROOT.deny)]);
        expect(run(ssh(['protocol-version v2;']))).toEqual([bad('info', 0, ROOT.unset)]);
    });
    test('protect: and one-line forms are read; inactive: is not', () => {
        expect(run(ssh(['protect: root-login allow;']))).toEqual([bad('error', 3, ROOT.allow)]);
        expect(run(conf('system {', '    services {', '        protect: ssh {', '            root-login allow;', '        }', '    }', '}'))).toEqual([bad('error', 3, ROOT.allow)]);
        expect(run(conf('system {', '    services {', '        ssh root-login allow;', '    }', '}'))).toEqual([bad('error', 2, ROOT.allow)]);
        expect(run(conf('system {', '    services ssh root-login allow;', '}'))).toEqual([bad('error', 1, ROOT.allow)]);
        expect(run(conf('system {', '    protect: services {', '        ssh;', '    }', '}'))).toEqual([bad('info', 0, ROOT.unset)]);
        expect(run(ssh(['inactive: root-login allow;']))).toEqual([bad('info', 0, ROOT.unset)]);
    });
    test('set form: the last root-login wins; deactivate hides it', () => {
        expect(run(conf('set system services ssh root-login allow', 'set system services ssh root-login deny'))).toEqual([good(0, ROOT.deny)]);
        expect(run(conf('set system services ssh root-login deny', 'set system services ssh root-login allow'))).toEqual([bad('error', 1, ROOT.allow)]);
        expect(run(conf('set system services ssh root-login allow', 'deactivate system services ssh root-login'))).toEqual([bad('info', 0, ROOT.unset)]);
    });
    test('an applied root-login is judged at its source, an unused group is ignored', () => {
        const config = conf('groups {', '    G {', '        system {', '            services {', '                ssh {', '                    root-login allow;', '                }', '            }', '        }', '    }', '}', 'apply-groups G;');
        expect(run(config)).toEqual([bad('error', 5, ROOT.allow)]);
        expect(run(config.replace('apply-groups G;', ''))).toEqual([good(2, ROOT.notTop)]);
    });
});

// ---- JUN-LOG-002 -----------------------------------------------------------

const seclog = (log: string[], extra: string[] = []): string =>
    conf('security {', '    log {', ...log.map((r) => `        ${r}`), '    }', '    zones {', '        security-zone trust;', '    }', '}', ...extra);
const STREAM = ['stream SIEM {', '    host {', '        192.0.2.50;', '        port 514;', '    }', '}'];
const SYSLOG_ANY = ['system {', '    syslog {', '        host 192.0.2.60 {', '            any any;', '        }', '    }', '}'];

describe('JUN-LOG-002: security logs must reach a log host', () => {
    const run = (config: string) => outcomes('JUN-LOG-002', config);
    test('no log statement', () => expect(run(conf('security {', '    zones {', '        security-zone trust;', '    }', '}'))).toEqual([bad('warning', 0, LOG.none)]));
    test('a stream with a host passes in stream mode and stream-event mode, and without a mode (the platform default)', () => {
        expect(run(seclog(STREAM))).toEqual([good(0, LOG.streamNoMode('SIEM', '192.0.2.50'))]);
        expect(run(seclog(['mode stream;', ...STREAM]))).toEqual([good(0, LOG.stream('SIEM', '192.0.2.50'))]);
        expect(run(seclog(['mode stream-event;', ...STREAM]))).toEqual([good(0, LOG.stream('SIEM', '192.0.2.50'))]);
    });
    test('event mode keeps the logs on the device, with or without stream hosts', () => {
        expect(run(EVENT_MODE)).toEqual([bad('warning', 2, LOG.event)]);
        expect(run(seclog(['mode event;', ...STREAM]))).toEqual([bad('warning', 2, LOG.event)]);
    });
    test("event mode with a system syslog host for any any (Juniper's eventd setup) passes", () => {
        expect(run(seclog(['mode event;'], SYSLOG_ANY))).toEqual([good(0, LOG.eventd('192.0.2.60'))]);
        expect(run(seclog(['mode event;'], ['system syslog host 192.0.2.60 any any;']))).toEqual([good(0, LOG.eventd('192.0.2.60'))]);
    });
    test('event mode with a system syslog host that filters is an info finding naming the filter', () => {
        const host = (rows: string[]) => ['system {', '    syslog {', '        host 192.0.2.60 {', ...rows.map((r) => `            ${r}`), '        }', '    }', '}'];
        expect(run(seclog(['mode event;'], host(['any info;'])))).toEqual([bad('info', 2, LOG.eventFilter('192.0.2.60 (any info)'))]);
        expect(run(seclog(['mode event;'], host(['user any;'])))).toEqual([bad('info', 2, LOG.eventFilter('192.0.2.60 (user any)'))]);
        expect(run(seclog(['mode event;'], host(['user info;', 'match RT_FLOW_SESSION;', 'port 514;'])))).toEqual([
            bad('info', 2, LOG.eventFilter('192.0.2.60 (user info, match RT_FLOW_SESSION)')),
        ]);
        expect(run(seclog(['mode event;'], host(['port 514;'])))).toEqual([bad('info', 2, LOG.eventFilter('192.0.2.60 (no facility and severity)'))]);
        const two = ['system {', '    syslog {', '        host 192.0.2.60 { any error; }', '        host 192.0.2.61 { any any; }', '    }', '}'];
        expect(run(seclog(['mode event;'], two))).toEqual([good(0, LOG.eventd('192.0.2.61'))]);
        const twoFiltered = ['system {', '    syslog {', '        host 192.0.2.60 { any error; }', '        host 192.0.2.61 { user info; }', '    }', '}'];
        expect(run(seclog(['mode event;'], twoFiltered))).toEqual([bad('info', 2, LOG.eventFilter('192.0.2.60 (any error); 192.0.2.61 (user info)'))]);
    });
    test('disable fails at its line', () => {
        expect(run(seclog(['disable;']))).toEqual([bad('warning', 2, LOG.disabled)]);
        expect(run(seclog(['disable;', ...STREAM]))).toEqual([bad('warning', 2, LOG.disabled)]);
    });
    test('a stream without a host does not count', () => {
        expect(run(seclog(['stream LOCAL {', '    file {', '        name security.log;', '    }', '}']))).toEqual([bad('warning', 1, LOG.noHost)]);
        expect(run(seclog(['stream SIEM {', '    host {', '        port 514;', '    }', '}']))).toEqual([bad('warning', 1, LOG.noHost)]);
    });
    test('protect: and one-line forms are read; inactive: is not', () => {
        expect(run(seclog(['protect: stream SIEM {', '    host {', '        192.0.2.50;', '    }', '}']))).toEqual([good(0, LOG.streamNoMode('SIEM', '192.0.2.50'))]);
        expect(run(seclog(['mode stream;', 'stream SIEM host 192.0.2.50;']))).toEqual([good(0, LOG.stream('SIEM', '192.0.2.50'))]);
        expect(run(conf('security {', '    log mode event;', '    zones {', '        security-zone trust;', '    }', '}'))).toEqual([bad('warning', 1, LOG.event)]);
        expect(run(seclog(['inactive: stream SIEM {', '    host {', '        192.0.2.50;', '    }', '}']))).toEqual([bad('warning', 1, LOG.noHost)]);
        expect(run(seclog(['inactive: mode event;', ...STREAM]))).toEqual([good(0, LOG.streamNoMode('SIEM', '192.0.2.50'))]);
    });
    test('set form: the last mode wins; deactivate hides a stream', () => {
        const base = ['set security zones security-zone trust', 'set security log stream SIEM host 192.0.2.50'];
        expect(run(conf(...base, 'set security log mode event', 'set security log mode stream'))).toEqual([good(0, LOG.stream('SIEM', '192.0.2.50'))]);
        expect(run(conf(...base, 'set security log mode stream', 'set security log mode event'))).toEqual([bad('warning', 3, LOG.event)]);
        expect(run(conf(...base, 'deactivate security log stream SIEM'))).toEqual([bad('warning', 1, LOG.noHost)]);
    });
    test('quoted stream names with spaces are read', () => {
        expect(run(seclog(['mode stream;', 'stream "my siem" {', '    host {', '        192.0.2.50;', '    }', '}']))).toEqual([good(0, LOG.stream('"my siem"', '192.0.2.50'))]);
        expect(run(conf('set security zones security-zone trust', 'set security log mode stream', 'set security log stream "my siem" host 192.0.2.50'))).toEqual([
            good(0, LOG.stream('"my siem"', '192.0.2.50')),
        ]);
    });
    test('unsupported security-log inheritance leaves the explicit security stanza intact', () => {
        const config = conf(
            'groups {',
            '    G {',
            '        security {',
            '            log { stream SIEM { host { 192.0.2.50; } } }',
            '        }',
            '    }',
            '}',
            'apply-groups G;',
            'security {',
            '    zones {',
            '        security-zone trust;',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([bad('warning', 8, LOG.none)]);
        expect(run(config.replace('apply-groups G;', ''))).toEqual([good(2, LOG.notSrx), bad('warning', 8, LOG.none)]);
    });
    test('a logical system is judged on its own stanza', () => {
        const config = conf(
            'logical-systems {',
            '    LS1 {',
            '        security {',
            '            log { mode event; }',
            '            zones { security-zone trust; }',
            '        }',
            '    }',
            '}'
        );
        expect(run(config)).toEqual([bad('warning', 3, LOG.eventLs)]);
        // the device's system syslog host is not read for a logical system's event mode
        expect(run(conf(...SYSLOG_ANY, config.trimEnd()))).toEqual([bad('warning', 10, LOG.eventLs)]);
    });
});

// ---- display set gives the brace findings -----------------------------------

describe('Junos rules: set form gives the brace findings', () => {
    const configs: Record<string, string[]> = {
        'JUN-VPN-002': [proposal('"my p"', '3des-cbc'), VPN_AES128_CBC, VPN_AES128_GCM, VPN_3DES, proposal('P2', 'des-cbc'), policySet('basic'), policySet('compatible'), policySet('standard'), policySet('suiteb-gcm-128')],
        'JUN-BGP-007': [
            BGP7_NO_SESSION,
            rpki([]),
            rpki(['validation {', '    group RPKI {', '        session 192.0.2.80 {', '            port 3323;', '        }', '    }', '}']),
            rpki(['validation {', '    static { record 192.0.2.0/24 { maximum-length 24 { origin-autonomous-system 64496 { validation-state valid; } } } }', '}']),
            rpki([], 'type internal; description "type external transit";'),
        ],
        'JUN-BGP-001': [RI_RO, RI_RO_BGP, instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...OSPF]), instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...OSPF3]), instance(['router-id 192.0.2.1;'], RO_STATIC, TOP_BGP)],
        'JUN-BGP-002': [
            RI_RO,
            RI_RO_BGP,
            instance(['router-id 192.0.2.1;'], [...RO_STATIC, ...BGP]),
            instance(['router-id 192.0.2.1;'], BGP),
            instance(['router-id 192.0.2.1;'], [...RO_AS, ...BGP]),
            instance(['router-id 192.0.2.1;'], [], TOP_BGP),
            instance(['router-id 192.0.2.1;'], [], ['bgp {', '    group A { local-as 65001; neighbor 192.0.2.3; }', '    group B { neighbor 192.0.2.4 { local-as 65001; } }', '}']),
            instance(['router-id 192.0.2.1;'], ['protocols {', '    bgp {', '        group X {', '            local-as 65009;', '            neighbor 192.0.2.9;', '        }', '    }', '}']),
        ],
        'JUN-MGMT-005': [COMMUNITY_PLUS_V3, conf('snmp {', '    community c0mm-one {', '        authorization read-only;', '    }', '    community c0mm-two;', '}')],
        'JUN-MGMT-003': [DENY_PASSWORD, ssh(['root-login allow;']), ssh(['root-login deny;']), ssh(['protocol-version v2;'])],
        'JUN-LOG-002': [
            EVENT_MODE,
            seclog(STREAM),
            seclog(['mode event;', ...STREAM]),
            seclog(['mode event;'], SYSLOG_ANY),
            seclog(['mode event;'], ['system {', '    syslog {', '        host 192.0.2.60 {', '            user info;', '            match RT_FLOW_SESSION;', '        }', '    }', '}']),
            seclog(['mode stream;', 'stream "my siem" {', '    host {', '        192.0.2.50;', '    }', '}']),
            seclog(['disable;']),
            seclog(['stream LOCAL {', '    file {', '        name security.log;', '    }', '}']),
        ],
    };
    for (const [id, list] of Object.entries(configs)) {
        test(id, () => {
            for (const config of list) {
                const brace = failures(id, config);
                expect(failures(id, asSet(config)), `${id}\n${config}`).toEqual(brace);
            }
        });
    }
    test('the reproduction configs fail in set form as in brace form', () => {
        expect(failures('JUN-BGP-007', asSet(BGP7_NO_SESSION))).toEqual([`info ${RPKI.empty}`]);
        expect(failures('JUN-LOG-002', asSet(EVENT_MODE))).toEqual([`warning ${LOG.event}`]);
        expect(failures('JUN-MGMT-005', asSet(COMMUNITY_PLUS_V3))).toEqual([`warning ${SNMP.withV3}`]);
        expect(failures('JUN-BGP-001', asSet(RI_RO))).toEqual([]);
        expect(failures('JUN-BGP-002', asSet(RI_RO))).toEqual([]);
    });
});

// ---- Linear time -------------------------------------------------------------

describe('Junos routing-options rules scale linearly', () => {
    /** n routing instances running BGP, and n static routes in the top-level routing-options. */
    const big = (n: number): string => {
        const rows = ['routing-options {', '    autonomous-system 65000;'];
        for (let i = 0; i < n; i++) rows.push(`    static { route 198.51.${(i >> 8) & 255}.${i & 255}/32 next-hop 192.0.2.1; }`);
        rows.push('}', 'routing-instances {');
        for (let i = 0; i < n; i++) {
            rows.push(`    VRF${i} {`, '        routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }', '        protocols { bgp { group X { neighbor 192.0.2.9; } } }', '    }');
        }
        rows.push('}');
        return conf(...rows);
    };
    /** n top-level routing-options stanzas of one static route each, beside n routing instances with their own routing-options. */
    const stanzas = (n: number): string => {
        const rows: string[] = [];
        for (let i = 0; i < n; i++) rows.push('routing-options {', `    static { route 198.51.${(i >> 8) & 255}.${i & 255}/32 next-hop 192.0.2.1; }`, '}');
        rows.push('routing-instances {');
        for (let i = 0; i < n; i++) {
            rows.push(`    VRF${i} {`, '        routing-options { static { route 0.0.0.0/0 next-hop 192.0.2.1; } }', '        protocols { bgp { group X { neighbor 192.0.2.9; } } }', '    }');
        }
        rows.push('}');
        return conf(...rows);
    };
    /** n one-line top-level routing-options statements, beside n routing instances running BGP without routing-options. */
    const oneLine = (n: number): string => {
        const rows: string[] = [];
        for (let i = 0; i < n; i++) rows.push(`routing-options static route 198.51.${(i >> 8) & 255}.${i & 255}/32 next-hop 192.0.2.1;`);
        rows.push('protocols { bgp { group X { neighbor 192.0.2.9; } } }', 'routing-instances {');
        for (let i = 0; i < n; i++) rows.push(`    VRF${i} {`, '        protocols { bgp { group X { neighbor 192.0.2.9; } } }', '    }');
        rows.push('}');
        return conf(...rows);
    };
    // Built-in work is counted at a smaller n (builtinN), because counting every built-in call is slow,
    // but large enough that quadratic built-in work with no tree read (a string grown and searched once
    // per stanza) still fails three of the six; the quadratic 0.16.0 code fails all six.
    const shapes = [
        { name: 'one routing-options stanza of n routes', build: big, n: 500, builtinN: 400 },
        { name: 'n routing-options stanzas', build: stanzas, n: 250, builtinN: 100 },
        { name: 'n one-line routing-options statements', build: oneLine, n: 250, builtinN: 100 },
    ];
    for (const id of ['JUN-BGP-001', 'JUN-BGP-002']) {
        // The time check is in junos.timing.test.ts.
        test(`${id}: one result for each of the 501 routing-options stanzas`, () => {
            expect(runExample(ruleOf(id), 'junos', big(500)).length).toBe(501);
        });
        // Each ancestor lookup costs the depth of the node, and the outer
        // routing-options statements are read once per run, however many
        // there are, not once per instance or per stanza.
        for (const shape of shapes) {
            test(`${id}, ${shape.name}: 4N instances take at most 4.5 times the reads and built-in work of N`, () => {
                const rule = ruleOf(id);
                expectLinearWork((n) => {
                    const counted = countingTree(parseExample('junos', shape.build(n)));
                    new RuleEngine().run(counted.nodes, [rule]);
                    return counted.reads();
                }, shape.n);
                expectLinearWork((n) => {
                    const ast = parseExample('junos', shape.build(n));
                    return countBuiltinWork(() => new RuleEngine().run(ast, [rule])).work;
                }, shape.builtinN);
            }, 60_000);
        }
    }
});
