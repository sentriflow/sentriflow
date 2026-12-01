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
import { FortinetFortiGateSchema, JuniperJunOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allJsonRules } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';

type FixtureVendor = 'cisco' | 'junos' | 'fortinet';

interface Fixture {
    vendor: FixtureVendor;
    /** Config that must make the rule report a failure. */
    fail: string;
    /** Config the rule must evaluate and accept. */
    pass: string;
}

const parse = (vendor: FixtureVendor, config: string) =>
    vendor === 'junos'
        ? new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config)
        : vendor === 'fortinet'
          ? new SchemaAwareParser({ vendor: FortinetFortiGateSchema }).parse(config)
          : new SchemaAwareParser().parse(config);

const runRule = (rule: IRule, fixture: Fixture, config: string): RuleResult[] =>
    new RuleEngine()
        .run(parse(fixture.vendor, config), [rule])
        .filter((r) => r.ruleId === rule.id);

const FIXTURES: Record<string, Fixture> = {
    // ---- JSON: Cisco ------------------------------------------------------
    'JSON-CISCO-001': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/1
 switchport mode trunk
`,
        pass: `interface GigabitEthernet1/0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20
`,
    },
    'JSON-CISCO-002': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 10
`,
        pass: `interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
`,
    },
    'JSON-CISCO-003': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/3
 switchport mode access
`,
        pass: `interface GigabitEthernet1/0/3
 description uplink
 switchport mode access
`,
    },
    'JSON-CISCO-004': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/4
 switchport mode trunk
`,
        pass: `interface GigabitEthernet1/0/4
 switchport mode trunk
 switchport nonegotiate
`,
    },
    'JSON-CISCO-005': {
        vendor: 'cisco',
        fail: `line vty 0 4
 transport input ssh
`,
        pass: `line vty 0 4
 access-class MGMT in
 transport input ssh
`,
    },
    // ---- JSON: common -----------------------------------------------------
    'JSON-COMMON-001': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/5
 ip address 10.0.0.1 255.255.255.0
`,
        pass: `interface GigabitEthernet1/0/5
 description core link
 ip address 10.0.0.1 255.255.255.0
`,
    },
    // ---- JSON: JunOS ------------------------------------------------------
    'JSON-JUNOS-001': {
        vendor: 'junos',
        fail: `system {
    services {
        ssh {
            root-login deny;
        }
    }
}`,
        pass: `system {
    services {
        ssh {
            protocol-version v2;
        }
    }
}`,
    },
    'JSON-JUNOS-002': {
        vendor: 'junos',
        fail: `system {
    services {
        telnet;
        ssh {
            protocol-version v2;
        }
    }
}`,
        pass: `system {
    services {
        ssh {
            protocol-version v2;
        }
    }
}`,
    },
    'JSON-JUNOS-003': {
        vendor: 'junos',
        fail: `system {
    host-name r1;
}`,
        pass: `system {
    host-name r1;
    login {
        message "Authorized use only";
    }
}`,
    },
    'JSON-JUNOS-004': {
        vendor: 'junos',
        fail: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                passive;
            }
        }
    }
}`,
        // The policy "from { area ... }" must not be mistaken for an OSPF area.
        pass: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "secret";
                }
            }
        }
    }
}
policy-options {
    policy-statement EXPORT {
        term 1 {
            from {
                area 0.0.0.0;
            }
        }
    }
}`,
    },
    'JSON-JUNOS-005': {
        vendor: 'junos',
        fail: `system {
    syslog {
        file messages {
            any notice;
        }
    }
}`,
        pass: `system {
    syslog {
        host 10.0.0.9 {
            any notice;
        }
    }
}`,
    },
    // ---- TS: Cisco routing ------------------------------------------------
    'NET-ROUTE-001': {
        vendor: 'cisco',
        fail: `router ospf 1
 network 10.0.0.0 0.0.0.255 area 0
`,
        pass: `router ospf 1
 router-id 10.255.0.1
 network 10.0.0.0 0.0.0.255 area 0
`,
    },
    'NET-ROUTE-006': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.168.1.1 remote-as 65001
`,
        pass: `router bgp 65000
 bgp router-id 10.255.0.1
 neighbor 192.168.1.1 remote-as 65001
`,
    },
    // ---- TS: Cisco password storage ---------------------------------------
    'NET-SEC-001': {
        vendor: 'cisco',
        fail: `line vty 0 4
 password 7 070C285F4D06
 login
`,
        pass: `line vty 0 4
 password 6 CGDHEGWEbXEabcdef
 login
`,
    },
    'NET-SEC-004': {
        vendor: 'cisco',
        fail: `username admin privilege 15 password 7 0822455D0A16
`,
        pass: `username admin privilege 15 algorithm-type scrypt secret cisco123
`,
    },
    'FGT-POL-001': {
        vendor: 'fortinet',
        fail: `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set logtraffic disable
    next
end
`,
        // `show` export: defaults (logtraffic utm) are omitted and must not fail.
        pass: `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
`,
    },
};

describe('Fixture coverage: registry fixtures behave', () => {
    const rulesPromise = collectAllExportedRules();

    for (const [ruleId, fixture] of Object.entries(FIXTURES)) {
        test(`${ruleId} fires on fail fixture and accepts pass fixture`, async () => {
            const rule = (await rulesPromise).find((r) => r.id === ruleId);
            expect(rule).toBeDefined();
            if (!rule) return;

            const failResults = runRule(rule, fixture, fixture.fail);
            expect(failResults.some((r) => !r.passed)).toBe(true);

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
