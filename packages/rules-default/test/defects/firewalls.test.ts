// packages/rules-default/test/defects/firewalls.test.ts
// PAN-OS and FortiOS rules from the rule defect register: HA, management
// access and content updates on PAN-OS; Telnet on FortiOS interfaces and the
// admin lockout / strong crypto rule. The register's reproductions are kept
// verbatim; the other cases pin the fixed behaviour with full messages, levels
// and lines. PAN-OS cases also run as XML and set display (Review Focus 3).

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
        'High Availability is enabled but no peer is set ("peer-ip" under "group"), so there is no HA pair. Consider HA for production deployments.',
    pass: 'High Availability is enabled and a peer is configured.',
};
const open = (entry: string) =>
    `permitted-ip allows every address ("${entry}"), so management access is not restricted. List only the addresses of firewall administrators.`;
const SYS4_NONE = 'Management access is not restricted. Configure permitted-ip to limit access to trusted networks.';
const SYS4_PASS = 'Management access is restricted via permitted-ip.';
const TEMPLATE = 'Panorama template content is not judged as the device configuration.';
const downloadOnly = (labels: string) =>
    `Content updates are downloaded but not installed ("action download-only") for: ${labels}. Use "download-and-install".`;
const TP = 'Threat Prevention (Apps + Threats)';
const AV = 'Antivirus';
const WF = 'WildFire';
const UPD_PASS = 'Content updates are properly scheduled.';

const fgtTelnet = (name: string, settings: string) =>
    `Interface "${name}" allows Telnet access ("${settings}"). Telnet is insecure and should be disabled.`;

// ---- Configurations --------------------------------------------------------

const haStanza = (body: string): string =>
    `deviceconfig {\n    system {\n        hostname fw-edge-01;\n    }\n    high-availability {\n${body}    }\n}\n`;
const HA_OFF = haStanza('        enabled no;\n'); // register: enabled-no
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
const SYS4_ANY = permitted(['0.0.0.0/0']); // register: any
const templateWith = (inner: string): string =>
    `template {\n    branch {\n        config {\n            devices {\n                localhost.localdomain {\n                    deviceconfig {\n                        system {\n${inner}                        }\n                    }\n                }\n            }\n        }\n    }\n}\n`;

const schedule = (threats: string, av: string, wf: string): string =>
    `deviceconfig {\n    system {\n        update-schedule {\n            threats { recurring { ${threats} } }\n            anti-virus { recurring { ${av} } }\n            wildfire { recurring { ${wf} } }\n        }\n    }\n}\n`;
const INSTALL_T = 'every-30-mins { at 5; action download-and-install; }';
const INSTALL_A = 'hourly { at 10; action download-and-install; }';
const DL_T = 'every-30-mins { at 5; action download-only; }';
const DL_A = 'hourly { at 10; action download-only; }';
const UPD_DL = schedule(DL_T, DL_A, 'real-time;'); // register: download-only

const fgtIface = (body: string, name = 'port1'): string =>
    `config system interface\n    edit "${name}"\n${body}    next\nend\n`;
const FGT_IP6_TELNET = fgtIface(
    '        set allowaccess ping https ssh\n        config ipv6\n            set ip6-allowaccess ping telnet\n        end\n'
); // register: ip6-telnet
const FGT_HTTP = fgtIface('        set allowaccess ping http\n'); // register: http
const GLOBAL = (body: string): string => `config system global\n    set hostname "fw"\n${body}end\n`;
const FGT_NO_POLICY = GLOBAL(''); // register: no-password-policy

// ---- Register reproductions and the brief's table --------------------------

const cases: DefectCase[] = [
    { rule: 'PAN-HA-001', vendor: 'paloalto', name: 'enabled-no', config: HA_OFF, expect: { fail: 1, level: 'info', message: exact(HA.off), lines: [4], results: 1 } },
    { rule: 'PAN-SYS-004', vendor: 'paloalto', name: 'any', config: SYS4_ANY, expect: { fail: 1, level: 'error', message: exact(open('0.0.0.0/0')), lines: [4], results: 1 } },
    { rule: 'PAN-UPD-001', vendor: 'paloalto', name: 'download-only', config: UPD_DL, expect: { fail: 1, level: 'warning', message: exact(downloadOnly(`${TP}, ${AV}`)), lines: [2], results: 1 } },
    { rule: 'FGT-IF-001', vendor: 'fortinet', name: 'ip6-telnet', config: FGT_IP6_TELNET, expect: { fail: 1, level: 'error', message: exact(fgtTelnet('port1', 'ip6-allowaccess')), lines: [1], results: 1 } },
    { rule: 'FGT-IF-001', vendor: 'fortinet', name: 'http', config: FGT_HTTP, expect: { pass: true, message: exact('No interfaces have Telnet access enabled.') } },
    { rule: 'FGT-SYS-005', vendor: 'fortinet', name: 'no-password-policy', config: FGT_NO_POLICY, expect: { pass: true, message: exact('Admin lockout threshold is 3 (FortiOS default); strong crypto is enabled (FortiOS default).'), notMessage: /password policy/i } },
];
defectSuite('Firewall defects: register reproductions', cases);

// ---- PAN-HA-001 ------------------------------------------------------------

describe('PAN-HA-001: HA passes only when enabled with a peer', () => {
    const run = (config: string) => outcomes('PAN-HA-001', 'paloalto', config);
    test('no HA block', () => expect(run(HA_NONE)).toEqual([bad('info', 0, HA.none)]));
    test('enabled yes with a group peer passes', () => expect(run(HA_OK)).toEqual([good(0, HA.pass)]));
    test('enabled no fails at the HA block', () => expect(run(HA_OFF)).toEqual([bad('info', 4, HA.off)]));
    test('group without peer-ip fails', () => expect(run(HA_NO_PEER)).toEqual([bad('info', 4, HA.peerless)]));
    test('no group (links only) fails', () => expect(run(HA_NO_GROUP)).toEqual([bad('info', 4, HA.peerless)]));
    test('enabled not set is not confirmed on', () => expect(run(HA_NO_ENABLED)).toEqual([bad('info', 4, HA.unset)]));
    test('per-id groups (before PAN-OS 9.0): every group needs a peer', () => {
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
