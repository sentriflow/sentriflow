// Fixture coverage meta-test.
//
// A rule that nothing ever exercises can be silently dead (wrong selector,
// wrong helper argument) while its schema/compile tests stay green. This file
// owns a small registry of ruleId -> { vendor, fail, pass } config snippets and
// enforces:
//
//  1. JSON rules: EVERY JSON rule must be in the registry. Its `fail` config must
//     produce a failing result for that rule, and its `pass` config must be
//     evaluated by that rule (at least one result) with no failure.
//  2. TS rules: a ratchet. Rules still lacking fixtures are listed in
//     fixture-coverage-baseline.json. The test fails when a rule WITHOUT fixtures
//     is not in the baseline (new rules must ship fixtures), and when a baseline
//     entry now HAS fixtures (delete it, so the baseline only shrinks).
//
// To add coverage for a TS rule: add a registry entry below and remove its ID
// from fixture-coverage-baseline.json.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { RuleEngine } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allJsonRules, getRulesByVendor } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';
import { braceAstToSet } from '../../core/test/helpers/brace-to-set';
import { braceAstToXml } from '../../core/test/helpers/brace-to-xml';
import { RULE_EXAMPLES as FIXTURES, parseExample as parse, runExample } from '../examples';
import type { ExampleVendor as FixtureVendor, RuleExample as Fixture } from '../examples';

const runRule = (rule: IRule, fixture: Fixture, config: string): RuleResult[] =>
    runExample(rule, fixture.vendor, config);

describe('Fixture coverage: registry fixtures behave', () => {
    const rulesPromise = collectAllExportedRules();

    for (const [ruleId, fixture] of Object.entries(FIXTURES)) {
        test(`${ruleId} fires on fail fixture and accepts pass fixture`, async () => {
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!rule) return;

            const failResults = runRule(rule, fixture, fixture.fail);
            expect(failResults.some((r) => !r.passed)).toBe(true);
            if (fixture.failCount !== undefined) {
                const failures = failResults.filter((r) => !r.passed);
                expect(failures).toHaveLength(fixture.failCount);
                // ...each at its own line
                expect(new Set(failures.map((r) => r.loc?.startLine)).size).toBe(fixture.failCount);
            }

            const passResults = runRule(rule, fixture, fixture.pass);
            expect(passResults.length).toBeGreaterThan(0); // rule actually evaluated
            expect(passResults.filter((r) => !r.passed)).toEqual([]);
        });
    }
});

describe('Fixture coverage: JSON rules', () => {
    test('every JSON rule has registered fail and pass fixtures', () => {
        const missing = allJsonRules.map((r) => r.id).filter((id) => !(id in FIXTURES));
        expect(missing).toEqual([]);
    });
});

describe('Fixture coverage: TS rules ratchet', () => {
    const baselinePath = join(import.meta.dir, 'fixture-coverage-baseline.json');
    const baseline: string[] = JSON.parse(readFileSync(baselinePath, 'utf8'));

    test('baseline is sorted and unique', () => {
        expect(baseline).toEqual([...new Set(baseline)].sort());
    });

    test('new TS rules ship fixtures; baseline only shrinks', async () => {
        const jsonIds = new Set(allJsonRules.map((r) => r.id));
        const tsIds = [
            ...new Set((await collectAllExportedRules()).map((r) => r.id).filter((id) => !jsonIds.has(id))),
        ];

        const withoutFixtures = tsIds.filter((id) => !(id in FIXTURES));
        const inBaseline = new Set(baseline);

        const newlyUncovered = withoutFixtures.filter((id) => !inBaseline.has(id)).sort();
        expect(newlyUncovered).toEqual([]); // add fixtures to FIXTURES

        const noLongerNeeded = baseline.filter((id) => id in FIXTURES || !tsIds.includes(id));
        expect(noLongerNeeded).toEqual([]); // remove from fixture-coverage-baseline.json
    });
});

describe('Fixture coverage: JunOS set format', () => {
    // `show configuration | display set` of each JunOS fixture must give the
    // same findings as the brace display.
    const rulesPromise = collectAllExportedRules();
    const summarize = (results: RuleResult[]) =>
        results.map((r) => `${r.passed ? 'PASS' : 'FAIL'} ${r.level} [${r.nodeId}] ${r.message}`).sort();

    for (const [ruleId, fixture] of Object.entries(FIXTURES)) {
        if (fixture.vendor !== 'junos') continue;
        test(`${ruleId}: set-format fixtures give the brace-format findings`, async () => {
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!rule) return;
            for (const config of [fixture.fail, fixture.pass]) {
                const setConfig = braceAstToSet(parse('junos', config), { expandLists: true });
                expect(setConfig.startsWith('set ')).toBe(true);
                expect(summarize(runRule(rule, fixture, setConfig))).toEqual(
                    summarize(runRule(rule, fixture, config))
                );
            }
        });
    }
});

describe('Fixture coverage: PAN-OS set format', () => {
    // The set display (`set cli config-output-format set`) of each PAN-OS
    // fixture must give the same findings as the brace display. PAN-OS keeps
    // member lists in brackets on one set line.
    const rulesPromise = collectAllExportedRules();
    const summarize = (results: RuleResult[]) =>
        results.map((r) => `${r.passed ? 'PASS' : 'FAIL'} ${r.level} [${r.nodeId}] ${r.message}`).sort();

    for (const [ruleId, fixture] of Object.entries(FIXTURES)) {
        if (fixture.vendor !== 'paloalto') continue;
        test(`${ruleId}: set-format fixtures give the brace-format findings`, async () => {
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!rule) return;
            for (const config of [fixture.fail, fixture.pass]) {
                const setConfig = braceAstToSet(parse('paloalto', config));
                expect(setConfig.startsWith('set ')).toBe(true);
                expect(summarize(runRule(rule, fixture, setConfig))).toEqual(
                    summarize(runRule(rule, fixture, config))
                );
            }
        });
    }
});

describe('Fixture coverage: PAN-OS XML format', () => {
    // The XML export of each PAN-OS fixture must give the same findings as
    // the brace display (gecko#48).
    const rulesPromise = collectAllExportedRules();
    const summarize = (results: RuleResult[]) =>
        results.map((r) => `${r.passed ? 'PASS' : 'FAIL'} ${r.level} [${r.nodeId}] ${r.message}`).sort();

    for (const [ruleId, fixture] of Object.entries(FIXTURES)) {
        if (fixture.vendor !== 'paloalto') continue;
        test(`${ruleId}: XML fixtures give the brace-format findings`, async () => {
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!rule) return;
            for (const config of [fixture.fail, fixture.pass]) {
                const xmlConfig = braceAstToXml(parse('paloalto', config));
                expect(xmlConfig).not.toBeNull();
                if (xmlConfig === null) continue;
                expect(summarize(runRule(rule, fixture, xmlConfig))).toEqual(
                    summarize(runRule(rule, fixture, config))
                );
            }
        });
    }
});

// Duplicate guard for rules opened from the former commercial set (gecko#60).
// Each id's `fail` fixture, run through every rule of that vendor, must not
// produce a second finding on the same line with an equivalent message. To
// guard a new port, add its id here (it must also have a FIXTURES entry).
const PORTED_DUPLICATE_GUARD_IDS = [
    'CISCO-SNMP-001',
    'CISCO-CTRL-003',
    'JUN-CTRL-001',
    'JUN-CTRL-004',
    'JUN-BGP-004',
    'JUN-ZONE-001',
    'JUN-ZONE-002',
    'JUN-LOG-001',
    'JUN-LOG-002',
    'ARISTA-MGMT-014',
    'ARU-WIFI-002',
];

const normaliseMessage = (message: string): string =>
    message.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

describe('Fixture coverage: ported rules do not duplicate open rules', () => {
    const rulesPromise = collectAllExportedRules();

    for (const ruleId of PORTED_DUPLICATE_GUARD_IDS) {
        test(`${ruleId} fail fixture yields no equivalent finding from another rule`, async () => {
            const fixture = FIXTURES[ruleId];
            expect(fixture).toBeDefined();
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!fixture || !rule) return;

            const vendorId = Array.isArray(rule.vendor) ? rule.vendor[0] : rule.vendor;
            expect(vendorId).toBeDefined();
            if (!vendorId) return;

            const results = new RuleEngine()
                .run(parse(fixture.vendor, fixture.fail), getRulesByVendor(vendorId))
                .filter((r) => !r.passed);
            const own = results.filter((r) => r.ruleId === ruleId);
            expect(own.length).toBeGreaterThan(0);

            const dupes = results
                .filter((r) => r.ruleId !== ruleId)
                .filter((other) =>
                    own.some(
                        (mine) =>
                            mine.loc?.startLine === other.loc?.startLine &&
                            normaliseMessage(mine.message) === normaliseMessage(other.message)
                    )
                )
                .map((r) => `${r.ruleId}@${r.loc?.startLine}: ${r.message}`);
            expect(dupes).toEqual([]);
        });
    }
});

describe('Fixture coverage: partial ports keep to their boundary (gecko#60)', () => {
    const rulesPromise = collectAllExportedRules();
    const run = async (id: string, config: string) => {
        const rule = (await rulesPromise).find((r) => r.id === id);
        if (!rule) throw new Error(`missing rule ${id}`);
        return runRule(rule, { vendor: 'cisco', fail: '', pass: '' }, config);
    };

    test('CISCO-SNMP-001 leaves public/private to NET-SNMP-002', async () => {
        const results = await run(
            'CISCO-SNMP-001',
            'snmp-server community public RO\nsnmp-server community private RW\nsnmp-server community test RO\n'
        );
        expect(results.filter((r) => !r.passed)).toHaveLength(1);
    });

    test('CISCO-CTRL-003 judges a group with standby ip and no address (address learned from the peer)', async () => {
        for (const config of [
            'interface Vlan10\n ip address 10.0.10.3 255.255.255.0\n standby 1 ip\n standby 1 authentication text k\n',
            'interface Vlan10\n ip address 10.0.10.3 255.255.255.0\n standby ip\n standby authentication text k\n',
        ]) {
            const results = await run('CISCO-CTRL-003', config);
            expect(results.filter((r) => !r.passed)).toHaveLength(1);
        }
    });

    test('CISCO-CTRL-003 does not read a word that only starts with ip as standby ip', async () => {
        const results = await run('CISCO-CTRL-003', 'interface Vlan10\n standby 1 iprange\n standby 1 authentication text k\n');
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('CISCO-CTRL-003 leaves missing HSRP authentication to NET-FHRP-002', async () => {
        const results = await run(
            'CISCO-CTRL-003',
            'interface Vlan10\n ip address 10.0.10.2 255.255.255.0\n standby 1 ip 10.0.10.1\n'
        );
        expect(results.length).toBeGreaterThan(0);
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });
});

describe('Fixture coverage: Juniper and Arista partial ports keep to their boundary (gecko#60)', () => {
    const rulesPromise = collectAllExportedRules();
    const run = async (id: string, vendor: FixtureVendor, config: string) => {
        const rule = (await rulesPromise).find((r) => r.id === id);
        if (!rule) throw new Error(`missing rule ${id}`);
        return runRule(rule, { vendor, fail: '', pass: '' }, config);
    };
    const failures = async (id: string, vendor: FixtureVendor, config: string) =>
        (await run(id, vendor, config)).filter((r) => !r.passed);

    const OSPF_NO_AUTH_AREA = `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
            interface ge-0/0/1.0;
        }
    }
}`;

    test('JUN-CTRL-001 skips loopback interfaces, passive or not', async () => {
        const config = `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "ospfkey";
                }
            }
            interface lo0.1;
            interface lo0.0;
        }
    }
}`;
        expect(await failures('JUN-CTRL-001', 'junos', config)).toEqual([]);
    });

    test('JUN-CTRL-001 remediation does not mention OSPFv3', async () => {
        const rule = (await rulesPromise).find((r) => r.id === 'JUN-CTRL-001');
        expect(rule?.metadata.remediation).toBeDefined();
        expect(rule?.metadata.remediation).not.toMatch(/ospfv3|ospf3/i);
    });

    test('JUN-CTRL-001 leaves an area with no authentication to JSON-JUNOS-004', async () => {
        expect(await failures('JSON-JUNOS-004', 'junos', OSPF_NO_AUTH_AREA)).toHaveLength(1);
        expect(await failures('JUN-CTRL-001', 'junos', OSPF_NO_AUTH_AREA)).toEqual([]);
    });

    test('JUN-CTRL-001 reports each unauthenticated interface of a partly authenticated area, and JSON-JUNOS-004 does not', async () => {
        const config = `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "ospfkey";
                }
            }
            interface ge-0/0/1.0;
            interface ge-0/0/2.0;
            interface lo0.0 {
                passive;
            }
        }
    }
}`;
        expect(await failures('JSON-JUNOS-004', 'junos', config)).toEqual([]);
        const own = await failures('JUN-CTRL-001', 'junos', config);
        expect(own).toHaveLength(2);
        expect(own.map((r) => r.message).join(' ')).toContain('ge-0/0/1.0');
        expect(own.map((r) => r.message).join(' ')).toContain('ge-0/0/2.0');
    });

    test('JUN-LOG-001 leaves missing syslog to JUN-SYS-003', async () => {
        const config = 'system {\n    host-name r1;\n}';
        expect(await failures('JUN-SYS-003', 'junos', config)).toHaveLength(1);
        expect(await failures('JUN-LOG-001', 'junos', config)).toEqual([]);
    });

    test('JUN-LOG-001 leaves a missing remote host to JSON-JUNOS-005', async () => {
        const config = `system {
    syslog {
        file messages {
            any notice;
            archive size 1m files 10;
        }
    }
}`;
        expect(await failures('JSON-JUNOS-005', 'junos', config)).toHaveLength(1);
        expect(await failures('JUN-LOG-001', 'junos', config)).toEqual([]);
    });

    test('JUN-LOG-001 leaves a syslog with no host and no file to JUN-SYS-003', async () => {
        const config = `system {
    syslog {
        user * {
            any emergency;
        }
    }
}`;
        expect(await failures('JUN-SYS-003', 'junos', config)).toHaveLength(1);
        const own = await failures('JUN-LOG-001', 'junos', config);
        expect(own.map((r) => r.message).join(' ')).not.toMatch(/local/i);
    });

    test('JUN-LOG-001 reports a missing local file when a host exists, and nothing about archive', async () => {
        const config = `system {
    syslog {
        host 192.0.2.10 {
            any notice;
        }
    }
}`;
        expect(await failures('JUN-SYS-003', 'junos', config)).toEqual([]);
        expect(await failures('JSON-JUNOS-005', 'junos', config)).toEqual([]);
        const own = await failures('JUN-LOG-001', 'junos', config);
        expect(own).toHaveLength(1);
        expect(own[0]?.message).not.toMatch(/archive/i);
        expect(own[0]?.message).toMatch(/local/i);
    });

    test('JUN-LOG-001 accepts a local file without an archive statement (Junos archives by default)', async () => {
        const config = `system {
    syslog {
        host 192.0.2.10 {
            any notice;
        }
        file messages {
            any notice;
        }
    }
}`;
        expect(await failures('JUN-LOG-001', 'junos', config)).toEqual([]);
    });

    test('JUN-LOG-001 accepts an archive set on the file', async () => {
        const config = `system {
    syslog {
        host 192.0.2.10 {
            any notice;
        }
        file messages {
            any notice;
            archive size 1m files 10;
        }
    }
}`;
        expect(await failures('JUN-LOG-001', 'junos', config)).toEqual([]);
    });

    const EAPI_HTTP_ONLY = 'management api http-commands\n   protocol http\n   no shutdown\n';
    const EAPI_HTTP_AND_HTTPS = 'management api http-commands\n   protocol https\n   protocol http\n   no shutdown\n';
    const EAPI_DEFAULT = 'management api http-commands\n   no shutdown\n';

    test('ARISTA-MGMT-014 leaves HTTP without HTTPS to ARI-API-001', async () => {
        expect(await failures('ARI-API-001', 'arista', EAPI_HTTP_ONLY)).toHaveLength(1);
        expect(await failures('ARISTA-MGMT-014', 'arista', EAPI_HTTP_ONLY)).toEqual([]);
    });

    test('ARISTA-MGMT-014 reports HTTP alongside HTTPS, and ARI-API-001 does not', async () => {
        expect(await failures('ARI-API-001', 'arista', EAPI_HTTP_AND_HTTPS)).toEqual([]);
        expect(await failures('ARISTA-MGMT-014', 'arista', EAPI_HTTP_AND_HTTPS)).toHaveLength(1);
    });

    test('ARISTA-MGMT-014 does not report the default transport (no protocol line)', async () => {
        const results = await run('ARISTA-MGMT-014', 'arista', EAPI_DEFAULT);
        expect(results.length).toBeGreaterThan(0);
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('ARISTA-MGMT-014 accepts HTTP that is switched off', async () => {
        const config = 'management api http-commands\n   protocol https\n   protocol http\n   no protocol http\n   no shutdown\n';
        expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
    });

    test('ARI-API-001 reports protocol http port N without HTTPS', async () => {
        const config = 'management api http-commands\n   protocol http port 8080\n   no shutdown\n';
        expect(await failures('ARI-API-001', 'arista', config)).toHaveLength(1);
        expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
    });

    test('ARISTA-MGMT-014 reports protocol http port N alongside HTTPS', async () => {
        const config = 'management api http-commands\n   protocol https\n   protocol http port 8080\n   no shutdown\n';
        expect(await failures('ARI-API-001', 'arista', config)).toEqual([]);
        const own = await failures('ARISTA-MGMT-014', 'arista', config);
        expect(own).toHaveLength(1);
        expect(own[0]?.nodeId).toBe('protocol http port 8080');
    });

    test('neither eAPI rule reports protocol http localhost port N', async () => {
        for (const config of [
            'management api http-commands\n   protocol http localhost port 8080\n   no shutdown\n',
            'management api http-commands\n   protocol https\n   protocol http localhost port 8080\n   no shutdown\n',
        ]) {
            expect(await failures('ARI-API-001', 'arista', config)).toEqual([]);
            expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
        }
    });

    test('neither eAPI rule reports protocol http port N switched off by no protocol http', async () => {
        for (const config of [
            'management api http-commands\n   protocol http port 8080\n   no protocol http\n   no shutdown\n',
            'management api http-commands\n   protocol https\n   protocol http port 8080\n   no protocol http\n   no shutdown\n',
        ]) {
            expect(await failures('ARI-API-001', 'arista', config)).toEqual([]);
            expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
        }
    });

    test('ARI-API-001 reports HTTP when HTTPS is switched off (no protocol https)', async () => {
        const config = 'management api http-commands\n   protocol http\n   no protocol https\n   no shutdown\n';
        expect(await failures('ARI-API-001', 'arista', config)).toHaveLength(1);
        expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
    });

    const bgpGroup = (body: string) => `protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 64999;
${body}
            neighbor 198.51.100.1;
        }
    }
}`;

    const MULTIHOP_MESSAGE =
        'TTL security (GTSM) does not apply to multihop sessions; restrict BGP with a TTL-aware firewall filter or suppress';

    test('JUN-BGP-004 warns on a single-hop eBGP group without ttl 255', async () => {
        for (const body of ['            ttl 1;', '            ttl 254;', '            description "transit";']) {
            const own = await failures('JUN-BGP-004', 'junos', bgpGroup(body));
            expect(own).toHaveLength(1);
            expect(own[0]?.level).toBe('warning');
            expect(own[0]?.message).toContain('no TTL security (ttl 255)');
        }
    });

    test('JUN-BGP-004 reports a multihop group at info with its own message', async () => {
        for (const body of ['            multihop {\n                ttl 2;\n            }', '            multihop;']) {
            const own = await failures('JUN-BGP-004', 'junos', bgpGroup(body));
            expect(own).toHaveLength(1);
            expect(own[0]?.level).toBe('info');
            expect(own[0]?.message).toContain(MULTIHOP_MESSAGE);
            expect(own[0]?.message).not.toContain('ttl 255');
        }
    });

    test('JUN-BGP-004 reports a multihop neighbor at info and its single-hop sibling as a warning', async () => {
        const config = `protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 64999;
            neighbor 198.51.100.1 {
                multihop {
                    ttl 3;
                }
            }
            neighbor 198.51.100.2;
        }
    }
}`;
        const own = await failures('JUN-BGP-004', 'junos', config);
        expect(own).toHaveLength(2);
        const byNode = new Map(own.map((r) => [r.nodeId.trim(), r]));
        expect(byNode.get('neighbor 198.51.100.1')?.level).toBe('info');
        expect(byNode.get('neighbor 198.51.100.1')?.message).toContain(MULTIHOP_MESSAGE);
        expect(byNode.get('neighbor 198.51.100.2')?.level).toBe('warning');
    });

    test('JUN-BGP-004 accepts ttl 255 and apply-macro ttl-security', async () => {
        for (const body of [
            '            ttl 255;',
            '            apply-macro ttl-security {\n                enabled;\n            }',
        ]) {
            expect(await failures('JUN-BGP-004', 'junos', bgpGroup(body))).toEqual([]);
        }
    });

    test('JUN-BGP-004 accepts ttl 255 set at the bgp level', async () => {
        const config = `protocols {
    bgp {
        ttl 255;
        group TRANSIT {
            type external;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
    }
}`;
        expect(await failures('JUN-BGP-004', 'junos', config)).toEqual([]);
    });

    test('ARISTA-MGMT-014 accepts loopback-only HTTP (protocol http localhost) with HTTPS', async () => {
        const config = 'management api http-commands\n   protocol https\n   protocol http localhost\n   no shutdown\n';
        expect(await failures('ARISTA-MGMT-014', 'arista', config)).toEqual([]);
        expect(await failures('ARI-API-001', 'arista', config)).toEqual([]);
    });

    test('ARISTA-MGMT-014 and ARI-API-001 are exact complements for protocol http + transport https', async () => {
        const config = 'management api http-commands\n   protocol http\n   transport https\n   no shutdown\n';
        const a = await failures('ARISTA-MGMT-014', 'arista', config);
        const b = await failures('ARI-API-001', 'arista', config);
        expect(a.length + b.length).toBe(1);
        expect(a).toHaveLength(1);
    });

    // SRX-only rules never evaluate a router or switch config.
    const ROUTER = `system {
    host-name mx1;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
}`;
    const ROUTER_WITH_SECURITY_STANZA = `${ROUTER}
security {
    authentication-key-chains {
        key-chain KC {
            key 1 {
                secret "x";
            }
        }
    }
}`;

    // A router in packet mode has security forwarding-options and nothing else.
    const PACKET_MODE_ROUTER = `${ROUTER}
security {
    forwarding-options {
        family {
            mpls {
                mode packet-based;
            }
        }
    }
}`;

    for (const id of ['JUN-ZONE-001', 'JUN-ZONE-002', 'JUN-LOG-002']) {
        test(`${id} does not fire on a packet-mode router (security forwarding-options only)`, async () => {
            const results = await run(id, 'junos', PACKET_MODE_ROUTER);
            expect(results.filter((r) => !r.passed)).toEqual([]);
        });

        test(`${id} does not fire on a router config without a security stanza`, async () => {
            expect(await run(id, 'junos', ROUTER)).toEqual([]);
        });

        test(`${id} does not fire on a router whose security stanza holds no SRX statements`, async () => {
            const results = await run(id, 'junos', ROUTER_WITH_SECURITY_STANZA);
            expect(results.filter((r) => !r.passed)).toEqual([]);
        });
    }
});

describe('Fixture coverage: JUN-LOG-002 says what the missing stanza means (gecko#60)', () => {
    const rulesPromise = collectAllExportedRules();

    test('JUN-LOG-002 says no log stream is configured, without claiming logs never leave the device', async () => {
        const rule = (await rulesPromise).find((r) => r.id === 'JUN-LOG-002');
        if (!rule) throw new Error('missing rule JUN-LOG-002');
        const results = await runRule(
            rule,
            { vendor: 'junos', fail: '', pass: '' },
            'security {\n    zones {\n        security-zone trust;\n    }\n}'
        );
        const failed = results.filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.message).toMatch(/no security log stream to a log host is configured/i);
        expect(failed[0]?.message).not.toMatch(/not sent|never|off the device/i);
        expect(failed[0]?.message).not.toMatch(/logging not configured/i);
    });
});

describe('Fixture coverage: SRX rules evaluate logical systems (gecko#60)', () => {
    const rulesPromise = collectAllExportedRules();
    const run = async (id: string, config: string) => {
        const rule = (await rulesPromise).find((r) => r.id === id);
        if (!rule) throw new Error(`missing rule ${id}`);
        return runRule(rule, { vendor: 'junos', fail: '', pass: '' }, config);
    };

    // Lines are 0-based: line 2 is LS1's `security`.
    const LOGICAL_SYSTEMS = `logical-systems {
    LS1 {
        security {
            zones {
                security-zone trust;
            }
        }
    }
    LS2 {
        interfaces {
            ge-0/0/1;
        }
        security {
            zones {
                security-zone trust;
            }
            policies {
                from-zone trust to-zone trust {
                    policy allow-all {
                        then {
                            permit;
                        }
                    }
                }
            }
            log {
                mode stream;
                stream SIEM {
                    host {
                        192.0.2.50;
                    }
                }
            }
        }
    }
}`;

    test('JUN-ZONE-002 fails the logical system with zones and no policies, on its security node', async () => {
        const failed = (await run('JUN-ZONE-002', LOGICAL_SYSTEMS)).filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.loc?.startLine).toBe(2);
    });

    test('JUN-ZONE-001 passes both logical systems (each has zones)', async () => {
        expect((await run('JUN-ZONE-001', LOGICAL_SYSTEMS)).filter((r) => !r.passed)).toEqual([]);
    });

    test('JUN-LOG-002 fails the logical system without a security log, and passes the one with it', async () => {
        const failed = (await run('JUN-LOG-002', LOGICAL_SYSTEMS)).filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.loc?.startLine).toBe(2);
    });

    test('a logical system is judged on its own, not by the top-level security stanza', async () => {
        const config = `security {
    zones {
        security-zone trust;
    }
    policies {
        from-zone trust to-zone trust {
            policy allow-all {
                then {
                    permit;
                }
            }
        }
    }
    log {
        mode event;
    }
}
${LOGICAL_SYSTEMS}`;
        for (const id of ['JUN-ZONE-002', 'JUN-LOG-002']) {
            const failed = (await run(id, config)).filter((r) => !r.passed);
            expect(failed).toHaveLength(1);
            expect(failed[0]?.loc?.startLine).toBe(19);
        }
    });

    for (const id of ['JUN-ZONE-001', 'JUN-ZONE-002', 'JUN-LOG-002']) {
        test(`${id} is silent on a router with logical systems and no security`, async () => {
            const config = `system {
    host-name mx1;
}
logical-systems {
    CUST-A {
        interfaces {
            ge-0/0/1 {
                unit 0 {
                    family inet {
                        address 198.51.100.1/24;
                    }
                }
            }
        }
        protocols {
            ospf {
                area 0.0.0.0 {
                    interface ge-0/0/1.0;
                }
            }
        }
    }
}`;
            expect(await run(id, config)).toEqual([]);
        });

        test(`${id} does not judge a logical-system security stanza that holds no SRX statements`, async () => {
            const config = `logical-systems {
    CUST-A {
        security {
            authentication-key-chains {
                key-chain KC {
                    key 1 {
                        secret "x";
                    }
                }
            }
        }
    }
}`;
            expect((await run(id, config)).filter((r) => !r.passed)).toEqual([]);
        });
    }
});

describe('Fixture coverage: CISCO-CTRL-003 checks each HSRP group (gecko#60)', () => {
    const rulesPromise = collectAllExportedRules();
    const run = async (config: string) => {
        const rule = (await rulesPromise).find((r) => r.id === 'CISCO-CTRL-003');
        if (!rule) throw new Error('missing rule CISCO-CTRL-003');
        return runRule(rule, { vendor: 'cisco', fail: '', pass: '' }, config);
    };

    test('md5 on one group and text on another is one finding, on the text group line', async () => {
        const failed = (
            await run(
                `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby 1 ip 10.0.10.1
 standby 1 authentication md5 key-string k1
 standby 2 ip 10.0.10.254
 standby 2 authentication text k2
`
            )
        ).filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.loc?.startLine).toBe(5);
    });

    test('md5 on every group passes', async () => {
        const results = await run(
            `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby 1 ip 10.0.10.1
 standby 1 authentication md5 key-string k1
 standby 2 ip 10.0.10.254
 standby 2 authentication md5 key-chain KC
`
        );
        expect(results.length).toBeGreaterThan(0);
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('a group with no authentication line is NET-FHRP-002\'s, not reported here', async () => {
        const results = await run(
            `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby 1 ip 10.0.10.1
 standby 1 authentication md5 key-string k1
 standby 2 ip 10.0.10.254
`
        );
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('a line with no group number belongs to group 0', async () => {
        const failed = (
            await run(
                `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby ip 10.0.10.1
 standby authentication k0
 standby 1 ip 10.0.10.254
 standby 1 authentication md5 key-string k1
`
            )
        ).filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.loc?.startLine).toBe(3);
    });

    test('each non-md5 group is its own finding', async () => {
        const failed = (
            await run(
                `interface Vlan10
 standby 1 ip 10.0.10.1
 standby 1 authentication text a
 standby 2 ip 10.0.10.2
 standby 2 authentication b
`
            )
        ).filter((r) => !r.passed);
        expect(failed.map((r) => r.loc?.startLine)).toEqual([2, 4]);
    });

    test('a later md5 line for the same group replaces an earlier text line', async () => {
        const results = await run(
            `interface Vlan10
 standby 1 ip 10.0.10.1
 standby 1 authentication text a
 standby 1 authentication md5 key-string k
`
        );
        expect(results.filter((r) => !r.passed)).toEqual([]);
    });
});
