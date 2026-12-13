// packages/rules-default/test/defects/wan-description.test.ts
// The seven rules that judge an interface only when its description marks it as
// WAN or external. The logic is unchanged: an undescribed
// interface is not judged, and its pass message says so and names the words
// the rule reads. Every case asserts the full message and the line.

import { describe, expect, test } from 'bun:test';
import { allRules } from '../../src/index';
import { runExample, type ExampleVendor } from '../../examples';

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
const pass = (line: number, message: string): Outcome => ({ ok: true, level: undefined, line, message });
const warn = (line: number, message: string): Outcome => ({ ok: false, level: 'warning', line, message });
const info = (line: number, message: string): Outcome => ({ ok: false, level: 'info', line, message });

const notJudged = (words: string): string =>
    `Not judged: the description does not mark this interface as WAN or external (words: ${words})`;

const DATA_001_WORDS = 'wan, internet, isp, external, outside, border, edge';
const EXTERNAL_WORDS = 'wan, internet, isp, external, outside, border, edge, dmz, perimeter';
const SVC_006_WORDS = 'wan, external, internet, isp, dmz, perimeter';
const ARISTA_WORDS = 'wan, internet, isp, external, peering';
const HUAWEI_WORDS = 'wan, isp, external, uplink, internet';

const ios = (description: string | undefined, extra = ''): string =>
    `interface GigabitEthernet0/0
${description === undefined ? '' : ` description ${description}\n`} ip address 203.0.113.2 255.255.255.252
${extra}`;
const eos = (description: string | undefined, extra = ''): string =>
    `interface Ethernet1
${description === undefined ? '' : `   description ${description}\n`}   no switchport
   ip address 203.0.113.2/30
${extra}`;
const vrp = (description: string | undefined, extra = ''): string =>
    `interface GigabitEthernet0/0/1
${description === undefined ? '' : ` description ${description}\n`} ip address 203.0.113.2 255.255.255.252
${extra}`;

describe('CISCO-DATA-001 judges only interfaces described as WAN', () => {
    const id = 'CISCO-DATA-001';
    test('reproduction config: undescribed public interface is not judged', () => {
        expect(outcomes(id, 'cisco', ios(undefined))).toEqual([pass(0, notJudged(DATA_001_WORDS))]);
    });
    test('a description without a marker word is not judged', () => {
        expect(outcomes(id, 'cisco', ios('core link'))).toEqual([pass(0, notJudged(DATA_001_WORDS))]);
    });
    test('described WAN without uRPF fails at the interface line', () => {
        expect(outcomes(id, 'cisco', ios('WAN uplink to ISP'))).toEqual([
            warn(0, 'WAN interface "GigabitEthernet0/0" should have uRPF enabled for anti-spoofing protection.'),
        ]);
    });
    test('described WAN with uRPF passes', () => {
        expect(outcomes(id, 'cisco', ios('WAN uplink', ' ip verify unicast source reachable-via rx\n'))).toEqual([
            pass(0, 'uRPF is enabled on WAN interface.'),
        ]);
    });
    test('words not listed by the rule are not judged ("dmz" marks only the other rules)', () => {
        expect(outcomes(id, 'cisco', ios('dmz'))).toEqual([pass(0, notJudged(DATA_001_WORDS))]);
    });
    test('NX-OS with markers: undescribed routed port is not judged, described one fails', () => {
        const head = 'feature bgp\nvrf context management\n';
        const undescribed = `${head}interface Ethernet1/1\n  no switchport\n  ip address 203.0.113.2/30\n  no shutdown\n`;
        const described = `${head}interface Ethernet1/1\n  description WAN to ISP\n  no switchport\n  ip address 203.0.113.2/30\n  no shutdown\n`;
        expect(outcomes(id, 'nxos', undescribed)).toEqual([pass(2, notJudged(DATA_001_WORDS))]);
        expect(outcomes(id, 'nxos', described)).toEqual([
            warn(2, 'WAN interface "Ethernet1/1" should have uRPF enabled for anti-spoofing protection.'),
        ]);
    });
    test('NX-OS with markers: a switchport stays "Not applicable." even when described', () => {
        const config = 'feature bgp\ninterface Ethernet1/1\n  description WAN to ISP\n  switchport\n  no shutdown\n';
        expect(outcomes(id, 'nxos', config)).toEqual([pass(1, 'Not applicable.')]);
    });
    test('without NX-OS markers the same switchport lines are judged as IOS', () => {
        const config = 'interface Ethernet1/1\n  description WAN to ISP\n  switchport\n  no shutdown\n';
        expect(outcomes(id, 'cisco', config)).toEqual([
            warn(0, 'WAN interface "Ethernet1/1" should have uRPF enabled for anti-spoofing protection.'),
        ]);
    });
    test('without NX-OS markers an undescribed interface is not judged', () => {
        const config = 'interface Ethernet1/1\n  no switchport\n  ip address 203.0.113.2/30\n  no shutdown\n';
        expect(outcomes(id, 'cisco', config)).toEqual([pass(0, notJudged(DATA_001_WORDS))]);
    });
});

describe('CISCO-DATA-002, -003 and -004 judge only interfaces described as WAN or external', () => {
    const cases: Array<[id: string, command: string, ok: string, missingMessage?: string]> = [
        ['CISCO-DATA-002', 'no ip redirects', 'IP redirects disabled.'],
        [
            'CISCO-DATA-003', 'no ip unreachables', 'IP unreachables disabled.',
            'External interface "GigabitEthernet0/0" does not explicitly disable ICMP unreachables. Review the interface policy and keep the default unless the impact on IPv4 Path MTU Discovery has been assessed.',
        ],
        ['CISCO-DATA-004', 'no ip proxy-arp', 'Proxy ARP disabled.'],
    ];
    for (const [id, command, ok, missingMessage] of cases) {
        test(`${id} reproduction config: undescribed public interface is not judged`, () => {
            expect(outcomes(id, 'cisco', ios(undefined))).toEqual([pass(0, notJudged(EXTERNAL_WORDS))]);
        });
        test(`${id} described interface without the command fails`, () => {
            expect(outcomes(id, 'cisco', ios('Internet edge'))).toEqual([
                warn(0, missingMessage ?? `External interface "GigabitEthernet0/0" should have "${command}" configured.`),
            ]);
        });
        test(`${id} described interface with the command passes`, () => {
            expect(outcomes(id, 'cisco', ios('DMZ', ` ${command}\n`))).toEqual([pass(0, ok)]);
        });
        test(`${id} shut down or loopback interfaces stay "Not applicable."`, () => {
            expect(outcomes(id, 'cisco', ios('WAN', ' shutdown\n'))).toEqual([pass(0, 'Not applicable.')]);
        });
    }
});

describe('NET-SVC-006 states which interfaces it judges', () => {
    const id = 'NET-SVC-006';
    const notJudgedPort = `${notJudged(SVC_006_WORDS)} and it is not an endpoint port.`;
    test('reproduction config: undescribed public interface is not judged', () => {
        const config = `lldp run\n${ios(undefined)}`;
        expect(outcomes(id, 'cisco', config)).toEqual([pass(1, notJudgedPort)]);
    });
    test('described external interface without both commands fails', () => {
        const config = `lldp run\n${ios('WAN to ISP')}`;
        expect(outcomes(id, 'cisco', config)).toEqual([
            warn(1, 'External interface "GigabitEthernet0/0" should have LLDP disabled.'),
        ]);
    });
    test('described external interface with both commands passes', () => {
        const config = `lldp run\n${ios('WAN to ISP', ' no lldp transmit\n no lldp receive\n')}`;
        expect(outcomes(id, 'cisco', config)).toEqual([pass(1, 'LLDP configuration is appropriate.')]);
    });
    test('an endpoint port is still judged without a description marker', () => {
        const config = 'lldp run\ninterface GigabitEthernet1/0/5\n switchport mode access\n';
        expect(outcomes(id, 'cisco', config)).toEqual([
            warn(1, 'Endpoint port "GigabitEthernet1/0/5" should have LLDP disabled.'),
        ]);
    });
    test('NX-OS with markers: undescribed port is not judged, described one fails', () => {
        const head = 'feature lldp\nfeature bgp\n';
        expect(outcomes(id, 'nxos', `${head}interface Ethernet1/1\n  no switchport\n  no shutdown\n`)).toEqual([
            pass(2, notJudgedPort),
        ]);
        expect(
            outcomes(id, 'nxos', `${head}interface Ethernet1/1\n  description WAN to ISP\n  no switchport\n  no shutdown\n`)
        ).toEqual([warn(2, 'External interface "Ethernet1/1" should have LLDP disabled.')]);
    });
    test('NX-OS-like port without NX-OS markers is read as IOS: not judged, or info when described', () => {
        const port = 'interface Ethernet1/1\n  no switchport\n  no shutdown\n';
        const described = 'interface Ethernet1/1\n  description WAN to ISP\n  no switchport\n  no shutdown\n';
        expect(outcomes(id, 'nxos', port)).toEqual([pass(0, notJudgedPort)]);
        expect(outcomes(id, 'nxos', described)).toEqual([
            info(
                0,
                'External interface "Ethernet1/1" should have LLDP disabled. LLDP is not configured globally ("lldp run" or "no lldp run" is absent), and whether it is on by default depends on the platform (off on the Catalyst 9500, on on the Cisco IE3500): check your platform.'
            ),
        ]);
    });
});

describe('ARISTA-CTRL-002 and ARISTA-SPOOF-001 judge only interfaces described as WAN or external', () => {
    const cases: Array<[string, string, Outcome, Outcome]> = [
        [
            'ARISTA-CTRL-002',
            '   no ip redirects\n',
            warn(0, 'External interface should have ICMP redirects disabled: no ip redirects'),
            pass(0, 'ICMP redirects are disabled.'),
        ],
        [
            'ARISTA-SPOOF-001',
            '   ip verify unicast source reachable-via rx\n',
            warn(0, 'External interface should have uRPF (unicast RPF) configured for anti-spoofing.'),
            pass(0, 'uRPF is enabled in strict mode.'),
        ],
    ];
    for (const [id, fix, failure, ok] of cases) {
        test(`${id} reproduction config: undescribed routed interface is not judged`, () => {
            expect(outcomes(id, 'arista', eos(undefined))).toEqual([pass(0, notJudged(ARISTA_WORDS))]);
        });
        test(`${id} "uplink" is not a marker word on EOS`, () => {
            expect(outcomes(id, 'arista', eos('uplink to spine'))).toEqual([pass(0, notJudged(ARISTA_WORDS))]);
        });
        test(`${id} described interface fails`, () => {
            expect(outcomes(id, 'arista', eos('Internet transit'))).toEqual([failure]);
        });
        test(`${id} described interface with the setting passes`, () => {
            expect(outcomes(id, 'arista', eos('Peering with AS64500', fix))).toEqual([ok]);
        });
        test(`${id} shut down interface stays "Interface is shutdown."`, () => {
            expect(outcomes(id, 'arista', eos('WAN', '   shutdown\n'))).toEqual([pass(0, 'Interface is shutdown.')]);
        });
    }
});

describe('HUAWEI-IF-009 judges only interfaces described as WAN or external', () => {
    const id = 'HUAWEI-IF-009';
    test('reproduction config: undescribed interface is not judged', () => {
        expect(outcomes(id, 'huawei', vrp(undefined))).toEqual([pass(0, notJudged(HUAWEI_WORDS))]);
    });
    test('"SWAN" is not "WAN"', () => {
        expect(outcomes(id, 'huawei', vrp('SWAN-LAKE-OFFICE'))).toEqual([pass(0, notJudged(HUAWEI_WORDS))]);
    });
    test('described external interface without undo lldp enable is reported', () => {
        expect(outcomes(id, 'huawei', vrp('To-ISP-A'))).toEqual([
            info(0, 'External interface GigabitEthernet0/0/1 does not have LLDP disabled. Add "undo lldp enable".'),
        ]);
    });
    test('described external interface with undo lldp enable passes', () => {
        expect(outcomes(id, 'huawei', vrp('To-ISP-A', ' undo lldp enable\n'))).toEqual([
            pass(0, 'LLDP is disabled on this interface.'),
        ]);
    });
});

describe('the words in the messages are the words the helpers read', () => {
    // Probe a wide candidate list: a word is listed in a message if and only if it marks an interface.
    const candidates = [
        'wan', 'internet', 'isp', 'external', 'outside', 'border', 'edge', 'dmz', 'perimeter', 'peering', 'uplink',
        'inside', 'lan', 'core', 'transit', 'upstream', 'internal',
    ];
    const marked = (id: string, vendor: ExampleVendor, config: (d: string) => string, word: string): boolean => {
        const results = runExample(ruleOf(id), vendor, config(word));
        return !results.some((r) => r.passed && /^Not judged/.test(r.message));
    };
    const listed = (words: string): string[] => words.split(', ');
    const table: Array<[string, ExampleVendor, (d: string) => string, string]> = [
        ['CISCO-DATA-001', 'cisco', (d) => ios(d), DATA_001_WORDS],
        ['CISCO-DATA-002', 'cisco', (d) => ios(d), EXTERNAL_WORDS],
        ['CISCO-DATA-003', 'cisco', (d) => ios(d), EXTERNAL_WORDS],
        ['CISCO-DATA-004', 'cisco', (d) => ios(d), EXTERNAL_WORDS],
        ['NET-SVC-006', 'cisco', (d) => `lldp run\n${ios(d)}`, SVC_006_WORDS],
        ['ARISTA-CTRL-002', 'arista', (d) => eos(d), ARISTA_WORDS],
        ['ARISTA-SPOOF-001', 'arista', (d) => eos(d), ARISTA_WORDS],
        ['HUAWEI-IF-009', 'huawei', (d) => vrp(d), HUAWEI_WORDS],
    ];
    for (const [id, vendor, config, words] of table) {
        test(`${id} lists exactly the words that mark an interface`, () => {
            const reads = candidates.filter((w) => marked(id, vendor, config, w));
            expect(reads.sort()).toEqual(listed(words).sort());
        });
    }
});
