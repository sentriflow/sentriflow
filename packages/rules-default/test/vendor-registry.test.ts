// The vendor registry decides which default rules run on a file of a given
// vendor. Decision 0002 point 5: NX-OS reuses the Cisco IOS rule array, so a
// rule written for IOS-only syntax must not run on NX-OS configs.

import { describe, expect, test } from 'bun:test';
import { CiscoNXOSSchema, RuleEngine, SchemaAwareParser, getAvailableVendors, ruleAppliesToVendor } from '@sentriflow/core';
import { getRulesByVendor } from '../src/index';

describe('Vendor registry', () => {
    test('every registry rule declares the vendor it runs on', () => {
        const mismatches: string[] = [];
        for (const vendor of getAvailableVendors()) {
            for (const rule of getRulesByVendor(vendor)) {
                if (!ruleAppliesToVendor(rule, vendor)) mismatches.push(`${vendor}: ${rule.id}`);
            }
        }
        expect(mismatches).toEqual([]);
    });
});

describe('Cisco NX-OS rule set (decision 0002 point 5)', () => {
    const nxosIds = new Set(getRulesByVendor('cisco-nxos').map((r) => r.id));

    // Each of these checks IOS-only syntax (DTP, "transport input", "ip http",
    // IOS-style BGP neighbor lines, OSPF network statements, "standby", ...).
    const iosOnly = [
        'NET-AAA-003',
        'NET-ACCESS-001',
        'NET-ACCESS-004',
        'NET-FHRP-002',
        'NET-MGMT-001',
        'NET-MGMT-005',
        'NET-OSPF-001',
        'NET-ROUTE-005',
        'NET-SVC-002',
        'NET-TRUNK-001',
    ];

    test.each(iosOnly)('%s does not run on NX-OS', (id) => {
        expect(nxosIds.has(id)).toBe(false);
        expect(getRulesByVendor('cisco-ios').some((r) => r.id === id)).toBe(true);
    });

    test.each([
        'NET-ACCESS-002',
        'NET-MGMT-003',
        'NET-ROUTE-001',
        'NET-ROUTE-006',
        'NET-SEC-001',
        'NET-SEC-004',
        'NET-SNMP-002',
        'NET-SNMP-004',
        'NET-SVC-005',
        'NET-SVC-006',
        'NET-TRUNK-002',
        'NET-TRUNK-003',
        'NET-VLAN-001',
        'NET-VLAN-004',
    ])('%s runs on NX-OS', (id) => {
        expect(nxosIds.has(id)).toBe(true);
    });

    test('CISCO-SNMP-001 runs on NX-OS and IOS', () => {
        expect(nxosIds.has('CISCO-SNMP-001')).toBe(true);
        expect(getRulesByVendor('cisco-ios').some((r) => r.id === 'CISCO-SNMP-001')).toBe(true);
    });

    test('a hardened NX-OS config raises no Cisco rule findings', () => {
        const config = `hostname n9k-1
feature bgp
snmp-server community Xy7-monitoring group network-operator
vlan 10
  name SERVERS
interface Ethernet1/1
  description Server A
  switchport
  switchport access vlan 10
  spanning-tree port type edge
interface Ethernet1/2
  description Uplink to spine
  switchport
  switchport mode trunk
  switchport trunk native vlan 999
  switchport trunk allowed vlan 10,20
router ospf UNDERLAY
  router-id 10.255.0.1
router bgp 65001
  router-id 10.255.0.1
  neighbor 10.0.0.1
    remote-as 65000
line vty
  exec-timeout 10
`;
        const nodes = new SchemaAwareParser({ vendor: CiscoNXOSSchema }).parse(config);
        const cisco = getRulesByVendor('cisco-nxos').filter((r) => r.id.startsWith('NET-') && r.id !== 'NET-DOC-001');
        const failures = new RuleEngine()
            .run(nodes, cisco)
            .filter((r) => !r.passed)
            .map((r) => `${r.ruleId} ${r.nodeId}`);
        expect(failures).toEqual([]);
    });
});
