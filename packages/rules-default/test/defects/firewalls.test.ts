// packages/rules-default/test/defects/firewalls.test.ts
// PAN-OS and FortiOS rules: HA, management
// access and content updates on PAN-OS; Telnet on FortiOS interfaces and the
// admin lockout / strong crypto rule. Each rule has a reproduction config;
// the other cases pin the fixed behaviour with full messages, levels
// and lines. PAN-OS cases also run as XML and set display.

import { describe, expect, test } from 'bun:test';
import { allRules } from '../../src/index';
import { parseExample, runExample, type ExampleVendor } from '../../examples';
import { braceAstToSet } from '../../../core/test/helpers/brace-to-set';
import { braceAstToXml } from '../../../core/test/helpers/brace-to-xml';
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
const outcomes = (id: string, vendor: ExampleVendor, config: string): Outcome[] =>
    runExample(ruleOf(id), vendor, config).map((r) => ({
        ok: r.passed,
        level: r.passed ? undefined : r.level,
        line: r.loc?.startLine,
        message: r.message,
    }));
const bad = (level: string, line: number, message: string): Outcome => ({ ok: false, level, line, message });
const good = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, message });
const exact = (text: string): RegExp => new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`);

/** Failed count of a PAN-OS configuration as brace text, as XML and as set commands. */
const failedCounts = (id: string, config: string): { brace: number; xml: number; set: number } => {
    const ast = parseExample('paloalto', config);
    const xml = braceAstToXml(ast);
    expect(xml).not.toBeNull();
    const count = (text: string): number => runExample(ruleOf(id), 'paloalto', text).filter((r) => !r.passed).length;
    return { brace: count(config), xml: count(xml ?? ''), set: count(braceAstToSet(ast)) };
};

// ---- Messages, pinned (SARIF fingerprints hash them) -----------------------

const HA = {
    none: 'High Availability is not configured. Consider HA for production deployments.',
    off: 'High Availability is configured but disabled ("enabled no"). Consider HA for production deployments.',
    unset: 'High Availability is configured but "enabled yes" is not set, so HA is not confirmed on. Consider HA for production deployments.',
    peerless:
        'High Availability is enabled but no peer is set ("peer-ip" under "group", or "peer" > "ip-address" on Panorama), so there is no HA pair. Consider HA for production deployments.',
    pass: 'High Availability is enabled and a peer is configured.',
};
const open = (entry: string) =>
    `permitted-ip allows every address ("${entry}"), so management access is not restricted. List only the addresses of firewall administrators.`;
const SYS4_NONE = 'Management access is not restricted. Configure permitted-ip to limit access to trusted networks.';
const SYS4_PASS = 'Management access is restricted via permitted-ip.';
const TEMPLATE = 'Panorama template content is not judged as the device configuration.';
const downloadOnly = (labels: string) =>
    `Content updates are downloaded but not installed automatically ("action download-only") for: ${labels}. Use "download-and-install".`;
const noAction = (labels: string) =>
    `Content updates have no "action" set for: ${labels}. PAN-OS documents no default, so whether they are installed is not known. Set "download-and-install".`;
const TP = 'Threat Prevention (Apps + Threats)';
const AV = 'Antivirus';
const WF = 'WildFire';
const UPD_PASS = 'Content updates are properly scheduled.';

const fgtTelnet = (name: string, settings: string) =>
    `Interface "${name}" allows Telnet access ("${settings}"). Telnet is insecure and should be disabled.`;

// ---- Configurations --------------------------------------------------------

const haStanza = (body: string): string =>
    `deviceconfig {\n    system {\n        hostname fw-edge-01;\n    }\n    high-availability {\n${body}    }\n}\n`;
const HA_OFF = haStanza('        enabled no;\n'); // reproduction config: enabled-no
const HA_OK = haStanza('        enabled yes;\n        group {\n            group-id 1;\n            peer-ip 192.0.2.2;\n        }\n');
const HA_NO_PEER = haStanza('        enabled yes;\n        group {\n            group-id 1;\n        }\n');
const HA_NO_GROUP = haStanza('        enabled yes;\n        interface {\n            ha1 {\n                port ethernet1/15;\n            }\n        }\n');
const HA_NO_ENABLED = haStanza('        group {\n            group-id 1;\n            peer-ip 192.0.2.2;\n        }\n');
const HA_OLD_OK = haStanza('        enabled yes;\n        group {\n            1 {\n                peer-ip 192.0.2.2;\n            }\n        }\n');
const HA_OLD_ONE_BAD = haStanza(
    '        enabled yes;\n        group {\n            1 {\n                peer-ip 192.0.2.2;\n            }\n            2 {\n                description second;\n            }\n        }\n'
);
const HA_NONE = 'deviceconfig {\n    system {\n        hostname fw;\n    }\n}\n';
const HA_TEMPLATE = `template {\n    branch {\n        config {\n            devices {\n                localhost.localdomain {\n                    deviceconfig {\n                        high-availability {\n                            enabled no;\n                        }\n                    }\n                }\n            }\n        }\n    }\n}\n`;

const permitted = (entries: string[]): string =>
    `deviceconfig {\n    system {\n        hostname fw;\n        permitted-ip {\n${entries.map((e) => `            ${e};\n`).join('')}        }\n    }\n}\n`;
const SYS4_ANY = permitted(['0.0.0.0/0']); // reproduction config: any
const templateWith = (inner: string): string =>
    `template {\n    branch {\n        config {\n            devices {\n                localhost.localdomain {\n                    deviceconfig {\n                        system {\n${inner}                        }\n                    }\n                }\n            }\n        }\n    }\n}\n`;

const schedule = (threats: string, av: string, wf: string): string =>
    `deviceconfig {\n    system {\n        update-schedule {\n            threats { recurring { ${threats} } }\n            anti-virus { recurring { ${av} } }\n            wildfire { recurring { ${wf} } }\n        }\n    }\n}\n`;
const INSTALL_T = 'every-30-mins { at 5; action download-and-install; }';
const INSTALL_A = 'hourly { at 10; action download-and-install; }';
const DL_T = 'every-30-mins { at 5; action download-only; }';
const DL_A = 'hourly { at 10; action download-only; }';
const UPD_DL = schedule(DL_T, DL_A, 'real-time;'); // reproduction config: download-only

const fgtIface = (body: string, name = 'port1'): string =>
    `config system interface\n    edit "${name}"\n${body}    next\nend\n`;
const FGT_IP6_TELNET = fgtIface(
    '        set allowaccess ping https ssh\n        config ipv6\n            set ip6-allowaccess ping telnet\n        end\n'
); // reproduction config: ip6-telnet
const FGT_HTTP = fgtIface('        set allowaccess ping http\n'); // reproduction config: http
const GLOBAL = (body: string): string => `config system global\n    set hostname "fw"\n${body}end\n`;
const FGT_NO_POLICY = GLOBAL(''); // reproduction config: no-password-policy

// ---- Reproduction configs ---------------------------------------------------

const cases: DefectCase[] = [
    { rule: 'PAN-HA-001', vendor: 'paloalto', name: 'enabled-no', config: HA_OFF, expect: { fail: 1, level: 'info', message: exact(HA.off), lines: [4], results: 1 } },
    { rule: 'PAN-SYS-004', vendor: 'paloalto', name: 'any', config: SYS4_ANY, expect: { fail: 1, level: 'error', message: exact(open('0.0.0.0/0')), lines: [4], results: 1 } },
    { rule: 'PAN-UPD-001', vendor: 'paloalto', name: 'download-only', config: UPD_DL, expect: { fail: 1, level: 'warning', message: exact(downloadOnly(`${TP}, ${AV}`)), lines: [2], results: 1 } },
    { rule: 'FGT-IF-001', vendor: 'fortinet', name: 'ip6-telnet', config: FGT_IP6_TELNET, expect: { fail: 1, level: 'error', message: exact(fgtTelnet('port1', 'ip6-allowaccess')), lines: [1], results: 1 } },
    { rule: 'FGT-IF-001', vendor: 'fortinet', name: 'http', config: FGT_HTTP, expect: { pass: true, message: exact('No interfaces have Telnet access enabled.') } },
    { rule: 'FGT-SYS-005', vendor: 'fortinet', name: 'no-password-policy', config: FGT_NO_POLICY, expect: { pass: true, message: exact('Admin lockout threshold is 3 (FortiOS default); strong crypto is enabled (FortiOS default).'), notMessage: /password policy/i } },
];
defectSuite('Firewall rules: reproduction configs', cases);

// ---- PAN-HA-001 ------------------------------------------------------------

describe('PAN-HA-001: HA passes only when enabled with a peer', () => {
    const run = (config: string) => outcomes('PAN-HA-001', 'paloalto', config);
    test('no HA block', () => expect(run(HA_NONE)).toEqual([bad('info', 0, HA.none)]));
    test('enabled yes with a group peer passes', () => expect(run(HA_OK)).toEqual([good(0, HA.pass)]));
    test('enabled no fails at the HA block', () => expect(run(HA_OFF)).toEqual([bad('info', 4, HA.off)]));
    test('group without peer-ip fails', () => expect(run(HA_NO_PEER)).toEqual([bad('info', 4, HA.peerless)]));
    test('no group (links only) fails', () => expect(run(HA_NO_GROUP)).toEqual([bad('info', 4, HA.peerless)]));
    test('enabled not set is not confirmed on', () => expect(run(HA_NO_ENABLED)).toEqual([bad('info', 4, HA.unset)]));
    test('per-id groups (before PAN-OS 8.1): every group needs a peer', () => {
        expect(run(HA_OLD_OK)).toEqual([good(0, HA.pass)]);
        expect(run(HA_OLD_ONE_BAD)).toEqual([bad('info', 4, HA.peerless)]);
    });
    test('an empty HA block is not configured', () =>
        expect(run('deviceconfig {\n    system {\n        hostname fw;\n    }\n    high-availability {\n    }\n}\n')).toEqual([bad('info', 4, HA.none)]));
    test('a Panorama template is not judged', () => expect(run(HA_TEMPLATE)).toEqual([good(5, TEMPLATE)]));
    test('XML and set display give the brace failed count', () => {
        for (const c of [HA_NONE, HA_OK, HA_OFF, HA_NO_PEER, HA_NO_GROUP, HA_NO_ENABLED, HA_OLD_OK, HA_OLD_ONE_BAD]) {
            const n = failedCounts('PAN-HA-001', c);
            expect(n.xml).toBe(n.brace);
            expect(n.set).toBe(n.brace);
        }
        expect(failedCounts('PAN-HA-001', HA_OFF).xml).toBe(1);
    });
});

// ---- PAN-SYS-004 -----------------------------------------------------------

describe('PAN-SYS-004: an all-addresses permitted-ip entry is not a restriction', () => {
    const run = (config: string) => outcomes('PAN-SYS-004', 'paloalto', config);
    test('0.0.0.0/0', () => expect(run(SYS4_ANY)).toEqual([bad('error', 4, open('0.0.0.0/0'))]));
    test('::/0', () => expect(run(permitted(['::/0']))).toEqual([bad('error', 4, open('::/0'))]));
    test('any', () => expect(run(permitted(['any']))).toEqual([bad('error', 4, open('any'))]));
    test('the open entry among restricted ones fails at its own line', () =>
        expect(run(permitted(['192.0.2.0/24', '0.0.0.0/0', '198.51.100.0/24']))).toEqual([bad('error', 5, open('0.0.0.0/0'))]));
    test('an IPv6 entry spelled in full', () =>
        expect(run(permitted(['0:0:0:0:0:0:0:0/0']))).toEqual([bad('error', 4, open('0:0:0:0:0:0:0:0/0'))]));
    test('narrow entries pass', () =>
        expect(run(permitted(['192.0.2.0/24', '2001:db8::/32', '0.0.0.0/32']))).toEqual([good(0, SYS4_PASS)]));
    test('no permitted-ip stays the unrestricted default', () =>
        expect(run('deviceconfig {\n    system {\n        hostname fw;\n    }\n}\n')).toEqual([bad('error', 0, SYS4_NONE)]));
    test('a template that writes an open entry is reported; one without permitted-ip is not judged', () => {
        expect(run(templateWith('                            permitted-ip {\n                                0.0.0.0/0;\n                            }\n'))).toEqual([
            bad('error', 8, open('0.0.0.0/0')),
        ]);
        expect(run(templateWith('                            hostname fw;\n')).map((o) => o.message)).toEqual([TEMPLATE]);
    });
    test('XML and set display give the brace failed count', () => {
        for (const e of [['0.0.0.0/0'], ['::/0'], ['any'], ['192.0.2.0/24', '0.0.0.0/0'], ['192.0.2.0/24']]) {
            const n = failedCounts('PAN-SYS-004', permitted(e));
            expect(n.xml).toBe(n.brace);
            expect(n.set).toBe(n.brace);
        }
        expect(failedCounts('PAN-SYS-004', SYS4_ANY).xml).toBe(1);
    });
});

// ---- PAN-UPD-001 -----------------------------------------------------------

describe('PAN-UPD-001: download-only is not an installed schedule', () => {
    const run = (config: string) => outcomes('PAN-UPD-001', 'paloalto', config);
    const OK = schedule(INSTALL_T, INSTALL_A, 'real-time;');
    test('download-and-install on every type passes', () => expect(run(OK)).toEqual([good(0, UPD_PASS)]));
    test('threats and anti-virus download-only', () => expect(run(UPD_DL)).toEqual([bad('warning', 2, downloadOnly(`${TP}, ${AV}`))]));
    test('threats only', () => expect(run(schedule(DL_T, INSTALL_A, 'real-time;'))).toEqual([bad('warning', 2, downloadOnly(TP))]));
    test('anti-virus only', () => expect(run(schedule(INSTALL_T, DL_A, 'real-time;'))).toEqual([bad('warning', 2, downloadOnly(AV))]));
    test('wildfire on a recurrence with download-only', () =>
        expect(run(schedule(INSTALL_T, INSTALL_A, 'every-15-mins { action download-only; }'))).toEqual([
            bad('warning', 2, downloadOnly(WF)),
        ]));
    test('a missing schedule and a download-only one are reported together', () =>
        expect(run(schedule(DL_T, 'none;', 'real-time;'))).toEqual([
            bad(
                'warning',
                2,
                `Content updates are not scheduled for: ${AV}. ${downloadOnly(TP)}`
            ),
        ]));
    test('a template that sets download-only is reported', () =>
        expect(
            run(
                `template {\n    t1 {\n        config {\n            devices {\n                localhost.localdomain {\n                    deviceconfig {\n                        system {\n                            update-schedule {\n                                threats { recurring { ${DL_T} } }\n                                anti-virus { recurring { ${INSTALL_A} } }\n                                wildfire { recurring { real-time; } }\n                            }\n                        }\n                    }\n                }\n            }\n        }\n    }\n}\n`
            )
        ).toEqual([bad('warning', 7, downloadOnly(TP))]));
    test('XML and set display give the brace failed count', () => {
        for (const c of [OK, UPD_DL, schedule(DL_T, INSTALL_A, 'real-time;'), schedule(INSTALL_T, DL_A, 'real-time;'), schedule(INSTALL_T, INSTALL_A, 'every-15-mins { action download-only; }')]) {
            const n = failedCounts('PAN-UPD-001', c);
            expect(n.xml).toBe(n.brace);
            expect(n.set).toBe(n.brace);
        }
        expect(failedCounts('PAN-UPD-001', UPD_DL).xml).toBe(1);
    });
});

// ---- FGT-IF-001 ------------------------------------------------------------

describe('FGT-IF-001: Telnet in any management-access list of an interface', () => {
    const run = (config: string) => outcomes('FGT-IF-001', 'fortinet', config);
    const PASS = 'No interfaces have Telnet access enabled.';
    test('IPv4 allowaccess', () =>
        expect(run(fgtIface('        set allowaccess ping https ssh telnet\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('IPv4 and IPv6 are one finding naming both', () =>
        expect(run(fgtIface('        set allowaccess telnet\n        config ipv6\n            set ip6-allowaccess telnet\n        end\n'))).toEqual([
            bad('error', 1, fgtTelnet('port1', 'allowaccess", "ip6-allowaccess')),
        ]));
    test('IPv6 list without telnet passes', () =>
        expect(run(fgtIface('        set allowaccess ping\n        config ipv6\n            set ip6-allowaccess ping https\n        end\n'))).toEqual([good(0, PASS)]));
    test('upper case and a comma list', () =>
        expect(run(fgtIface('        set allowaccess PING, TELNET\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('append adds Telnet', () =>
        expect(run(fgtIface('        set allowaccess ping\n        append allowaccess telnet\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('unset, a later set and unselect remove it', () => {
        expect(run(fgtIface('        set allowaccess ping telnet\n        unset allowaccess\n'))).toEqual([good(0, PASS)]);
        expect(run(fgtIface('        set allowaccess ping telnet\n        set allowaccess ping ssh\n'))).toEqual([good(0, PASS)]);
        expect(run(fgtIface('        set allowaccess ping telnet\n        unselect allowaccess telnet\n'))).toEqual([good(0, PASS)]);
    });
    test('a secondary address allowing Telnet', () =>
        expect(
            run(fgtIface('        set allowaccess ping\n        config secondaryip\n            edit 1\n                set ip 192.0.2.9 255.255.255.0\n                set allowaccess telnet\n            next\n        end\n'))
        ).toEqual([bad('error', 1, fgtTelnet('port1', 'secondaryip allowaccess'))]));
    test('one finding per offending interface, at its own line', () =>
        expect(
            run(
                'config system interface\n    edit "port1"\n        set allowaccess ping\n    next\n    edit "port2"\n        config ipv6\n            set ip6-allowaccess telnet\n        end\n    next\n    edit "port3"\n        set allowaccess telnet\n    next\nend\n'
            )
        ).toEqual([bad('error', 4, fgtTelnet('port2', 'ip6-allowaccess')), bad('error', 9, fgtTelnet('port3', 'allowaccess'))]));
    test('an interface inside config global (multi-VDOM)', () =>
        expect(
            run('config global\nconfig system interface\n    edit "port2"\n        set vdom "root"\n        config ipv6\n            set ip6-allowaccess telnet\n        end\n    next\nend\nend\n')
        ).toEqual([bad('error', 2, fgtTelnet('port2', 'ip6-allowaccess'))]));
});

// ---- FGT-SYS-005 -----------------------------------------------------------

describe('FGT-SYS-005: names the lockout threshold and strong crypto, not the password policy', () => {
    const run = (config: string) => outcomes('FGT-SYS-005', 'fortinet', config);
    const LOCK = (v: string) => `Admin lockout threshold is ${v}; it should be 5 or less failed attempts.`;
    const CRYPTO = 'Strong crypto should be enabled ("set strong-crypto enable") for secure communications.';
    test('defaults pass without claiming a password policy', () => {
        expect(run(FGT_NO_POLICY)).toEqual([good(0, 'Admin lockout threshold is 3 (FortiOS default); strong crypto is enabled (FortiOS default).')]);
    });
    test('explicit good values pass', () =>
        expect(run(GLOBAL('    set admin-lockout-threshold 5\n    set strong-crypto enable\n'))).toEqual([
            good(0, 'Admin lockout threshold is 5; strong crypto is enabled.'),
        ]));
    test('weak threshold', () => expect(run(GLOBAL('    set admin-lockout-threshold 10\n'))).toEqual([bad('error', 0, LOCK('10'))]));
    test('strong-crypto disable', () => expect(run(GLOBAL('    set strong-crypto disable\n'))).toEqual([bad('error', 0, CRYPTO)]));
    test('both are one finding with two lines', () =>
        expect(run(GLOBAL('    set admin-lockout-threshold 10\n    set strong-crypto disable\n'))).toEqual([
            bad('error', 0, `${LOCK('10')}\n${CRYPTO}`),
        ]));
});

// ---- Fix round 1 -----------------------------------------------------------

describe('PAN-HA-001, PAN-HA-002 and PAN-HA-003 share one "HA is on" state', () => {
    const run = (id: string, config: string) => outcomes(id, 'paloalto', config);
    const OFF_NO = 'High Availability is disabled ("enabled no"); not judged.';
    const OFF_UNSET = 'High Availability is not enabled ("enabled yes" is not set); not judged.';
    const NONE = 'High Availability is not configured; not judged.';
    const NO_GROUP = 'High Availability has no "group" block; not judged.';
    const ha = (body: string) => haStanza(body);
    const group = '        group {\n            group-id 1;\n            peer-ip 192.0.2.2;\n        }\n';

    test('enabled yes is on for all three rules', () => {
        expect(run('PAN-HA-001', ha(`        enabled yes;\n${group}`))).toEqual([good(0, HA.pass)]);
        for (const id of ['PAN-HA-002', 'PAN-HA-003']) {
            expect(run(id, ha(`        enabled yes;\n${group}`)).map((o) => o.ok)).toEqual([false]);
        }
    });
    test('enabled no, enabled absent and no HA block are not on for any of them', () => {
        for (const id of ['PAN-HA-002', 'PAN-HA-003']) {
            expect(run(id, ha(`        enabled no;\n${group}`))).toEqual([good(0, OFF_NO)]);
            expect(run(id, ha(group))).toEqual([good(0, OFF_UNSET)]);
            expect(run(id, HA_NONE)).toEqual([good(0, NONE)]);
        }
        expect(run('PAN-HA-001', ha(group))).toEqual([bad('info', 4, HA.unset)]);
    });
    test('the last enabled statement wins, in brace text and in a set script', () => {
        const yesNo = ha(`        enabled yes;\n        enabled no;\n${group}`);
        const noYes = ha(`        enabled no;\n        enabled yes;\n${group}`);
        expect(run('PAN-HA-001', yesNo)).toEqual([bad('info', 4, HA.off)]);
        expect(run('PAN-HA-001', noYes)).toEqual([good(0, HA.pass)]);
        for (const id of ['PAN-HA-002', 'PAN-HA-003']) {
            expect(run(id, yesNo)).toEqual([good(0, OFF_NO)]);
            expect(run(id, noYes).map((o) => o.ok)).toEqual([false]);
        }
        const set = (a: string, b: string) =>
            `set deviceconfig high-availability enabled ${a}\nset deviceconfig high-availability enabled ${b}\nset deviceconfig high-availability group group-id 1\nset deviceconfig high-availability group peer-ip 192.0.2.2\n`;
        expect(run('PAN-HA-001', set('yes', 'no')).map((o) => o.ok)).toEqual([false]);
        expect(run('PAN-HA-001', set('no', 'yes'))).toEqual([good(0, HA.pass)]);
    });
    test('HA on without a group (Panorama) is not judged for links and monitoring', () => {
        const panorama = ha('        enabled yes;\n        peer {\n            ip-address 192.0.2.2;\n        }\n');
        expect(run('PAN-HA-002', panorama)).toEqual([good(0, NO_GROUP)]);
        expect(run('PAN-HA-003', panorama)).toEqual([good(0, NO_GROUP)]);
    });
});

describe('PAN-HA-001: a Panorama HA pair has no group', () => {
    const run = (config: string) => outcomes('PAN-HA-001', 'paloalto', config);
    const ha = (body: string) => haStanza(body);
    // The lines of a community Panorama export (nihole/PAY device/example1/device.txt), documentation addresses.
    const PANORAMA_SET = [
        'set deviceconfig system hostname panorama1',
        'set deviceconfig high-availability peer ip-address 192.0.2.29',
        'set deviceconfig high-availability peer encryption enabled yes',
        'set deviceconfig high-availability enabled yes',
        'set deviceconfig high-availability election-option priority primary',
        '',
    ].join('\n');
    const PANORAMA_BRACE = ha(
        '        peer {\n            ip-address 192.0.2.29;\n            encryption {\n                enabled yes;\n            }\n        }\n        enabled yes;\n        election-option {\n            priority primary;\n        }\n'
    );
    test('the Panorama export passes in set, brace and XML form', () => {
        expect(run(PANORAMA_SET).map((o) => [o.ok, o.message])).toEqual([[true, HA.pass]]);
        expect(run(PANORAMA_BRACE)).toEqual([good(0, HA.pass)]);
        const xml = braceAstToXml(parseExample('paloalto', PANORAMA_BRACE));
        expect(xml).toContain('<peer>');
        expect(xml).toContain('<ip-address>192.0.2.29</ip-address>');
        expect(run(xml ?? '').map((o) => [o.ok, o.message])).toEqual([[true, HA.pass]]);
    });
    test('the same export without the peer fails in all three forms', () => {
        const set = PANORAMA_SET.replace('set deviceconfig high-availability peer ip-address 192.0.2.29\n', '');
        const brace = ha('        peer {\n            encryption {\n                enabled yes;\n            }\n        }\n        enabled yes;\n');
        expect(run(set).map((o) => o.ok)).toEqual([false]);
        expect(run(brace)).toEqual([bad('info', 4, HA.peerless)]);
        expect(failedCounts('PAN-HA-001', brace)).toEqual({ brace: 1, xml: 1, set: 1 });
        expect(failedCounts('PAN-HA-001', PANORAMA_BRACE)).toEqual({ brace: 0, xml: 0, set: 0 });
    });
    test('a one-line peer ip-address statement names the peer; without a value it does not', () => {
        expect(run(ha('        enabled yes;\n        peer ip-address 192.0.2.2;\n'))).toEqual([good(0, HA.pass)]);
        expect(run(ha('        enabled yes;\n        peer ip-address;\n'))).toEqual([bad('info', 4, HA.peerless)]);
        expect(run(ha('        enabled yes;\n        peer ip-address "";\n'))).toEqual([bad('info', 4, HA.peerless)]);
    });
    test('an empty ip-address is no peer', () =>
        expect(run(ha('        enabled yes;\n        peer {\n            ip-address "";\n        }\n'))).toEqual([bad('info', 4, HA.peerless)]));
    test('peer forms no source shows do not count', () => {
        expect(run(ha('        enabled yes;\n        peer-ip 192.0.2.2;\n'))).toEqual([bad('info', 4, HA.peerless)]);
        expect(run(ha('        enabled yes;\n        peer-ip-address 192.0.2.2;\n'))).toEqual([bad('info', 4, HA.peerless)]);
        expect(run(ha('        enabled yes;\n        interface {\n            ha1 {\n                peer-ip-address 192.0.2.2;\n            }\n        }\n'))).toEqual([
            bad('info', 4, HA.peerless),
        ]);
    });
    test('election options alone are no peer', () =>
        expect(run(ha('        enabled yes;\n        election-option {\n            priority primary;\n        }\n'))).toEqual([bad('info', 4, HA.peerless)]));
    test('with a group, a Panorama-style peer outside it does not count', () =>
        expect(run(ha('        enabled yes;\n        peer {\n            ip-address 192.0.2.2;\n        }\n        group {\n            group-id 1;\n        }\n'))).toEqual([
            bad('info', 4, HA.peerless),
        ]));
    test('a group with no group-id, peer or group block is reported', () => {
        expect(run(ha('        enabled yes;\n        group {\n            description x;\n        }\n'))).toEqual([bad('info', 4, HA.peerless)]);
        expect(run(ha('        enabled yes;\n        group {\n            group-id 1;\n            peer-ip "";\n        }\n'))).toEqual([
            bad('info', 4, HA.peerless),
        ]);
    });
});

describe('PAN-SYS-004: any /0 prefix is every address', () => {
    const run = (config: string) => outcomes('PAN-SYS-004', 'paloalto', config);
    for (const entry of ['192.0.2.1/0', '2001:db8::/0', '0.0.0.0/00', '198.51.100.0/0']) {
        test(entry, () => expect(run(permitted([entry]))).toEqual([bad('error', 4, open(entry))]));
    }
    test('a prefix that only looks open stays a restriction', () =>
        expect(run(permitted(['0.0.0.0/10', '198.51.100.0/8', '2001:db8::/32']))).toEqual([good(0, SYS4_PASS)]));
    test('a bracket list holding an open entry', () =>
        expect(run('deviceconfig {\n    system {\n        hostname fw;\n        permitted-ip [ 192.0.2.0/24 0.0.0.0/0 ];\n    }\n}\n')).toEqual([
            bad('error', 3, open('0.0.0.0/0')),
        ]));
    test('a bracket list of narrow entries passes', () =>
        expect(run('deviceconfig {\n    system {\n        hostname fw;\n        permitted-ip [ 192.0.2.0/24 198.51.100.0/24 ];\n    }\n}\n')).toEqual([
            good(0, SYS4_PASS),
        ]));
});

describe('PAN-UPD-001: the action decides whether content is installed', () => {
    const run = (config: string) => outcomes('PAN-UPD-001', 'paloalto', config);
    test('the action is read case-insensitively', () =>
        expect(run(schedule('every-30-mins { at 5; action DOWNLOAD-ONLY; }', INSTALL_A, 'real-time;'))).toEqual([bad('warning', 2, downloadOnly(TP))]));
    test('the last action of a recurrence wins', () => {
        expect(run(schedule('every-30-mins { at 5; action download-only; action download-and-install; }', INSTALL_A, 'real-time;'))).toEqual([
            good(0, UPD_PASS),
        ]);
        expect(run(schedule('every-30-mins { at 5; action download-and-install; action download-only; }', INSTALL_A, 'real-time;'))).toEqual([
            bad('warning', 2, downloadOnly(TP)),
        ]);
    });
    test('a set script statement carries the action on the recurrence itself', () => {
        const set = (type: string, action: string) =>
            `set deviceconfig system update-schedule ${type} recurring weekly day-of-week wednesday at 01:02 action ${action}\n`;
        const base = `${set('anti-virus', 'download-and-install')}set deviceconfig system update-schedule wildfire recurring real-time\n`;
        expect(run(`${set('threats', 'download-only')}${base}`)).toEqual([bad('warning', 0, downloadOnly(TP))]);
        expect(run(`${set('threats', 'download-and-install')}${base}`)).toEqual([good(0, UPD_PASS)]);
    });
    test('a recurrence written as one statement carries the action', () =>
        expect(
            run(
                'deviceconfig {\n    system {\n        update-schedule {\n            threats { recurring weekly at 01:02 action download-only; }\n            anti-virus { recurring { hourly { at 10; action download-and-install; } } }\n            wildfire { recurring { real-time; } }\n        }\n    }\n}\n'
            )
        ).toEqual([bad('warning', 2, downloadOnly(TP))]));
    test('recurring none with an action line is one missing schedule, not download-only', () =>
        expect(run(schedule('none; action download-only;', INSTALL_A, 'real-time;'))).toEqual([
            bad('warning', 2, `Content updates are not scheduled for: ${TP}.`),
        ]));
    test('a recurrence with no action line is reported, WildFire real-time is not', () => {
        expect(run(schedule('every-30-mins { at 5; }', INSTALL_A, 'real-time;'))).toEqual([bad('warning', 2, noAction(TP))]);
        expect(run(schedule(INSTALL_T, 'hourly { at 10; }', 'every-15-mins { }'))).toEqual([bad('warning', 2, noAction(`${AV}, ${WF}`))]);
    });
    test('missing, download-only and no action are one finding', () =>
        expect(run(schedule('none;', DL_A, 'every-15-mins { }'))).toEqual([
            bad('warning', 2, `Content updates are not scheduled for: ${TP}. ${downloadOnly(AV).replace('Content updates are downloaded', 'Content updates are downloaded')} ${noAction(WF)}`),
        ]));
    test('threshold and sync-to-peer siblings do not hide the action', () =>
        expect(run(schedule('hourly { at 5; action download-only; } threshold 2;', INSTALL_A, 'real-time;'))).toEqual([bad('warning', 2, downloadOnly(TP))]));
});

describe('FGT-IF-001: interfaces after a table nested in config ipv6', () => {
    const run = (config: string) => outcomes('FGT-IF-001', 'fortinet', config);
    // The shape of oxidized FortiGate-501E_vdomHAdown output, with Telnet on the next interface.
    const AFTER_TABLE =
        'config system interface\n    edit "port1"\n        set vdom "root"\n        set allowaccess ping\n        config ipv6\n            set ip6-address 2001:db8:cafe::/64\n            config ip6-extra-addr\n                edit fe80::42/64\n                next\n            end\n        end\n    next\n    edit "port3"\n        set vdom "root"\n        set allowaccess ping telnet\n    next\nend\n';
    test('Telnet on the interface that follows an ip6-extra-addr table', () =>
        expect(run(AFTER_TABLE)).toEqual([bad('error', 12, fgtTelnet('port3', 'allowaccess'))]));
    test('Telnet in the IPv6 list of the interface with the table, and on the next one', () =>
        expect(
            run(AFTER_TABLE.replace('set ip6-address 2001:db8:cafe::/64', 'set ip6-allowaccess ping telnet'))
        ).toEqual([bad('error', 1, fgtTelnet('port1', 'ip6-allowaccess')), bad('error', 12, fgtTelnet('port3', 'allowaccess'))]));
    test('ip6-prefix-list followed by a second table', () =>
        expect(
            run(
                'config system interface\n    edit "internal"\n        set vdom "root"\n        config ipv6\n            config ip6-prefix-list\n                edit 2001:db8:1::/64\n                next\n            end\n            config ip6-extra-addr\n                edit 2001:db8:2::1/64\n                next\n            end\n        end\n    next\n    edit "wan1"\n        set allowaccess ping telnet\n    next\nend\n'
            )
        ).toEqual([bad('error', 14, fgtTelnet('wan1', 'allowaccess'))]));
});

describe('FGT-IF-001: list statements and the secondary address', () => {
    const run = (config: string) => outcomes('FGT-IF-001', 'fortinet', config);
    test('select replaces the list', () =>
        expect(run(fgtIface('        set allowaccess ping\n        select allowaccess telnet\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('a comma list with telnet first', () =>
        expect(run(fgtIface('        set allowaccess telnet, ping\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('the verb and key in capitals', () =>
        expect(run(fgtIface('        SET ALLOWACCESS telnet\n'))).toEqual([bad('error', 1, fgtTelnet('port1', 'allowaccess'))]));
    test('the second secondary address allows Telnet', () =>
        expect(
            run(fgtIface('        set allowaccess ping\n        config secondaryip\n            edit 1\n                set ip 192.0.2.9 255.255.255.0\n            next\n            edit 2\n                set ip 192.0.2.10 255.255.255.0\n                set allowaccess telnet\n            next\n        end\n'))
        ).toEqual([bad('error', 1, fgtTelnet('port1', 'secondaryip allowaccess'))]));
});

describe('FGT-SYS-005: each value says whether it is set or the default', () => {
    const run = (config: string) => outcomes('FGT-SYS-005', 'fortinet', config);
    test('only the threshold set', () =>
        expect(run(GLOBAL('    set admin-lockout-threshold 5\n'))).toEqual([
            good(0, 'Admin lockout threshold is 5; strong crypto is enabled (FortiOS default).'),
        ]));
    test('only strong-crypto set', () =>
        expect(run(GLOBAL('    set strong-crypto enable\n'))).toEqual([
            good(0, 'Admin lockout threshold is 3 (FortiOS default); strong crypto is enabled.'),
        ]));
});
