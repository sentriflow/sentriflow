// Each concern is owned by exactly one shipped rule: a single undocumented
// interface must not be reported by several rules (gecko#78).

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import { allRules } from '../src/index';

const config = `
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet0/2
 description Uplink to core
 switchport mode trunk
!
interface GigabitEthernet0/3
 no shutdown
 ip address 10.0.0.1 255.255.255.0
!
`;

describe('Duplicate findings', () => {
    const nodes = new SchemaAwareParser().parse(config);
    // Cisco IOS configuration: consider only rules that apply to it.
    const applicable = allRules.filter((r) => {
        const v = r.vendor;
        const vendors = Array.isArray(v) ? v : v ? [v] : ['common'];
        return vendors.some((x) => x === 'common' || x === 'cisco-ios' || x === 'cisco');
    });
    const failures = new RuleEngine().run(nodes, applicable).filter((r) => !r.passed);

    test('a missing interface description is reported by exactly one rule', () => {
        const descriptionFailures = failures.filter((r) => /description/i.test(r.message));
        const byNode = new Map<string, Set<string>>();
        for (const f of descriptionFailures) {
            const ids = byNode.get(f.nodeId) ?? new Set<string>();
            ids.add(f.ruleId);
            byNode.set(f.nodeId, ids);
        }
        expect(byNode.size).toBeGreaterThan(0);
        for (const [nodeId, ids] of byNode) {
            expect({ nodeId, rules: [...ids] }).toEqual({ nodeId, rules: ['NET-DOC-001'] });
        }
    });

    test('NET-DOC-001 flags each undocumented interface once', () => {
        const doc = failures.filter((r) => r.ruleId === 'NET-DOC-001');
        expect(doc.map((r) => r.nodeId).sort()).toEqual(['interface GigabitEthernet0/1', 'interface GigabitEthernet0/3']);
    });

    test('no two Documentation rules fail on the same node', () => {
        const documentation = new Set(allRules.filter((r) => r.category === 'Documentation').map((r) => r.id));
        const seen = new Map<string, string>();
        for (const f of failures.filter((r) => documentation.has(r.ruleId))) {
            const prior = seen.get(f.nodeId);
            expect({ nodeId: f.nodeId, rule: prior ?? f.ruleId }).toEqual({ nodeId: f.nodeId, rule: f.ruleId });
            seen.set(f.nodeId, f.ruleId);
        }
    });
});

describe('Duplicate findings on Arista EOS', () => {
    const eosConfig = `
interface Ethernet1
   no switchport
   ip address 10.0.0.1/30
!
interface Ethernet2
   description Uplink to spine
   no switchport
   ip address 10.0.1.1/30
!
interface Port-Channel10
   switchport mode trunk
   mlag 10
!
`;
    const nodes = new SchemaAwareParser({ vendor: AristaEOSSchema }).parse(eosConfig);
    const applicable = allRules.filter((r) => {
        const v = r.vendor;
        const vendors = Array.isArray(v) ? v : v ? [v] : ['common'];
        return vendors.some((x) => x === 'common' || x === 'arista-eos');
    });
    const failures = new RuleEngine().run(nodes, applicable).filter((r) => !r.passed);

    test('a missing interface description is reported by exactly one rule', () => {
        const byNode = new Map<string, Set<string>>();
        for (const f of failures.filter((r) => /description/i.test(r.message))) {
            const ids = byNode.get(f.nodeId) ?? new Set<string>();
            ids.add(f.ruleId);
            byNode.set(f.nodeId, ids);
        }
        expect(byNode.size).toBeGreaterThan(0);
        for (const [nodeId, ids] of byNode) {
            expect({ nodeId, rules: [...ids] }).toEqual({ nodeId, rules: ['NET-DOC-001'] });
        }
    });

    test('NET-DOC-001 flags each undocumented EOS interface once', () => {
        const doc = failures.filter((r) => r.ruleId === 'NET-DOC-001');
        expect(doc.map((r) => r.nodeId).sort()).toEqual(['interface Ethernet1', 'interface Port-Channel10']);
    });

    test('no two Documentation rules fail on the same node', () => {
        const documentation = new Set(allRules.filter((r) => r.category === 'Documentation').map((r) => r.id));
        const seen = new Map<string, string>();
        for (const f of failures.filter((r) => documentation.has(r.ruleId))) {
            const prior = seen.get(f.nodeId);
            expect({ nodeId: f.nodeId, rule: prior ?? f.ruleId }).toEqual({ nodeId: f.nodeId, rule: f.ruleId });
            seen.set(f.nodeId, f.ruleId);
        }
    });
});
