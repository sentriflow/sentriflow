// Cisco IOS reference rules on the symbol table.

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, RuleEngine, CiscoIOSSchema } from '@sentriflow/core';
import type { ConfigNode, IRule, RuleResult } from '@sentriflow/core';
import { countBuiltinWork, countingTree, expectLinearWork } from '../../core/test/helpers/work-counter';
import {
    CiscoUndefinedFilterAcl,
    CiscoUndefinedAclReference,
    CiscoUndefinedRouteMap,
    CiscoUndefinedPrefixList,
    CiscoUnusedObject,
    allCiscoRules,
} from '../src/cisco/ios-rules';

const REFERENCE_RULES = [
    CiscoUndefinedFilterAcl,
    CiscoUndefinedAclReference,
    CiscoUndefinedRouteMap,
    CiscoUndefinedPrefixList,
    CiscoUnusedObject,
];

const run = (rules: IRule[], config: string, timeoutProtection = false): RuleResult[] =>
    new RuleEngine({ enableTimeoutProtection: timeoutProtection }).run(
        new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(config),
        rules
    );

const failures = (rule: IRule, config: string): RuleResult[] => run([rule], config).filter((r) => !r.passed);

const summary = (results: RuleResult[]) => results.map((r) => `${r.ruleId} ${r.level} L${r.loc?.startLine}`);

describe('CISCO-REF-001 pilot evidence', () => {
    const fixtures = [
        {
            label: 'matching named interface ACL',
            lines: [
                'ip access-list extended EDGE-IN',
                ' permit tcp 192.0.2.0 0.0.0.255 any eq 443',
                '!',
                'interface GigabitEthernet0/1',
                ' ip access-group EDGE-IN in',
            ],
            findingLines: [],
        },
        {
            label: 'missing named interface ACL',
            lines: ['interface GigabitEthernet0/1', ' ip access-group EDGE-IN in'],
            findingLines: [3],
        },
        {
            label: 'explicitly removed interface ACL attachment',
            lines: ['interface GigabitEthernet0/1', ' no ip access-group EDGE-IN in'],
            findingLines: [],
        },
        {
            label: 'matching numbered VTY ACL',
            lines: ['access-list 10 permit 192.0.2.0 0.0.0.255', '!', 'line vty 0 4', ' access-class 10 in'],
            findingLines: [],
        },
        {
            label: 'missing numbered VTY ACL',
            lines: ['line vty 0 4', ' access-class 10 in'],
            findingLines: [3],
        },
    ];

    for (const { label, lines, findingLines } of fixtures) {
        test(label, () => {
            const config = ['hostname pilot-router', ...lines].join('\n') + '\n';
            const results = run([CiscoUndefinedFilterAcl], config);
            expect(results).toHaveLength(1);
            const findings = results.filter((result) => !result.passed);
            expect(findings.map((finding) => ({
                ruleId: finding.ruleId,
                level: finding.level,
                line: (finding.loc?.startLine ?? -1) + 1,
            }))).toEqual(findingLines.map((line) => ({ ruleId: 'CISCO-REF-001', level: 'error', line })));
        });
    }
});

const CONFIG = `hostname edge-1
!
access-list 10 permit 192.0.2.0 0.0.0.255
ip access-list extended Inbound
 permit tcp any any eq 443
ip access-list extended UNUSED-ACL
 permit ip any any
ip prefix-list PEER-IN seq 5 permit 198.51.100.0/24
route-map PEER-OUT permit 10
 match ip address prefix-list LOCAL-NETS
!
interface GigabitEthernet0/1
 description uplink filtered by INBOUND
 ip access-group INBOUND in
!
router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4
  neighbor 192.0.2.1 prefix-list PEER-IN in
  neighbor 192.0.2.1 route-map PEER-OUT out
  neighbor 192.0.2.1 route-map PEER-IN-RM in
 exit-address-family
!
line vty 0 4
 access-class 10 in
!
snmp-server community s3cret RO 98
`;

describe('Cisco reference rules', () => {
    test('are exported in allCiscoRules for cisco-ios only, with no selector', () => {
        for (const rule of REFERENCE_RULES) {
            expect(allCiscoRules).toContain(rule);
            expect(rule.vendor).toBe('cisco-ios');
            expect(rule.selector).toBeUndefined();
            expect(rule.selectors).toBeUndefined();
        }
    });

    test('report each offender once, at its own line, with the rule level', () => {
        const results = run(REFERENCE_RULES, CONFIG).filter((r) => !r.passed);
        expect(summary(results)).toEqual([
            'CISCO-REF-001 error L13',
            'CISCO-REF-002 warning L26',
            'CISCO-REF-003 warning L20',
            'CISCO-REF-004 warning L9',
            'CISCO-REF-005 info L3',
            'CISCO-REF-005 info L5',
        ]);
    });

    test('CISCO-REF-001 names the reference and hints at a case-only difference', () => {
        const [finding] = failures(CiscoUndefinedFilterAcl, CONFIG);
        expect(finding?.nodeId).toBe('ip access-group INBOUND in');
        expect(finding?.message).toContain('"ip access-group INBOUND in" refers to ACL "INBOUND", which is not defined');
        expect(finding?.message).toContain('all traffic passes');
        expect(finding?.message).toContain('ACL "Inbound" differs only in case');
    });

    test('CISCO-REF-002 explains an undefined management-plane ACL', () => {
        const [finding] = failures(CiscoUndefinedAclReference, CONFIG);
        expect(finding?.message).toContain('ACL "98"');
        expect(finding?.message).toContain(
            "Cisco's ACL guide says all packets pass when an access list referenced by name does not exist. It does not say so for this command or for numbered ACLs, so assume this filter admits every host."
        );
    });

    test('CISCO-REF-005 reports unused objects once, with their definition count', () => {
        const findings = failures(
            CiscoUnusedObject,
            `access-list 50 permit 10.0.0.0 0.255.255.255
access-list 50 deny any
`
        );
        expect(findings).toHaveLength(1);
        expect(findings[0]?.message).toBe('ACL "50" (2 definition lines) is defined but nothing refers to it.');
    });

    test('a clean configuration gives one pass per rule, at the first statement', () => {
        const results = run(
            REFERENCE_RULES,
            `! comment first
hostname clean
access-list 10 permit 192.0.2.0 0.0.0.255
line vty 0 4
 access-class 10 in
`
        );
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results).toHaveLength(REFERENCE_RULES.length);
        expect(new Set(results.map((r) => r.nodeId))).toEqual(new Set(['hostname clean']));
    });

    test('gives the same findings with timeout protection (RuleExecutor)', () => {
        expect(summary(run(REFERENCE_RULES, CONFIG, true))).toEqual(summary(run(REFERENCE_RULES, CONFIG)));
    });

    test('a BGP peer-policy template with an undefined route-map is reported', () => {
        const findings = failures(
            CiscoUndefinedRouteMap,
            `router bgp 65000
 template peer-policy EDGE
  route-map EDGE-IN in
 exit-peer-policy
`
        );
        expect(findings.map((f) => f.nodeId)).toEqual(['route-map EDGE-IN in']);
    });

    test('a snippet (editor selection) is not judged', () => {
        const nodes = new SchemaAwareParser({ vendor: CiscoIOSSchema, source: 'snippet' }).parse(
            `interface GigabitEthernet0/1
 ip access-group DEFINED-ELSEWHERE in
`
        );
        expect(new RuleEngine().run(nodes, REFERENCE_RULES)).toEqual([]);
    });

    test('valid IKEv2, GETVPN, OSPFv3, QoS and free-text lines give no warnings', () => {
        const results = run(
            REFERENCE_RULES,
            `hostname edge-2
ip access-list extended GET-ACL
 10 remark see route-map OLD-RM
 20 permit ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255
ipv6 prefix-list V6PL seq 5 permit 2001:db8::/32
route-map ISP-OUT permit 10
crypto ikev2 policy IKEV2-POL
 match address local 192.0.2.1
crypto ikev2 profile IKEV2-PROF
 match address local interface GigabitEthernet0/0/0
crypto gdoi group GETVPN
 identity number 1
 server local
  sa ipsec 1
   match address ipv4 GET-ACL
interface GigabitEthernet0/0/0
 description ISP uplink - route-map ISP-IN applied
table-map DSCP-TO-COS
 map from 46 to 5
router ospfv3 1
 address-family ipv6 unicast
  area 1 filter-list prefix V6PL in
 exit-address-family
router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 route-map ISP-OUT out
`
        );
        expect(summary(results.filter((r) => !r.passed))).toEqual([]);
    });

    test('stay linear on many definitions and many undefined references', () => {
        // N lines of prefix lists (4 per list) and N/4 undefined references, half of
        // them differing from a defined list only in case. Work at N against 4N:
        // linear work gives a ratio near 4, quadratic work near 16. The work is
        // the tree reads plus the elements and characters the built-ins visit,
        // which sees the symbol table's own lists (a copy or a scan of the
        // definitions per reference). cisco-reference-rules.timing.test.ts
        // times it too.
        const build = (n: number): ConfigNode[] => {
            const lines = ['hostname big'];
            for (let i = 0; i < n; i++) {
                lines.push(`ip prefix-list PL-${Math.floor(i / 4)} seq ${((i % 4) + 1) * 5} permit 10.${(i >> 8) & 255}.${i & 255}.0/24`);
            }
            lines.push('router bgp 65000', ' address-family ipv4');
            for (let i = 0; i < n / 4; i++) lines.push(`  neighbor 192.0.2.1 prefix-list ${i % 2 ? 'MISSING-' : 'pl-'}${i} in`);
            return new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(lines.join('\n'));
        };
        const N = 5000;
        const engine = new RuleEngine({ enableTimeoutProtection: false });
        let results: RuleResult[] = [];
        // Results at 4N
        expectLinearWork((n) => {
            const counted = countingTree(build(n));
            const run = countBuiltinWork(() => engine.run(counted.nodes, REFERENCE_RULES));
            results = run.result;
            return counted.reads() + run.work;
        }, N);
        const failed = results.filter((r) => !r.passed);
        expect(failed.filter((r) => r.ruleId === 'CISCO-REF-004')).toHaveLength(N);
        expect(failed.filter((r) => r.ruleId === 'CISCO-REF-005')).toHaveLength(N);
        expect(failed.find((r) => r.nodeId.includes(' pl-0 '))?.message).toContain('prefix-list "PL-0" differs only in case');
    }, 30_000); // large configurations; slow under load

    test('an empty configuration gives no results', () => {
        expect(run(REFERENCE_RULES, '')).toEqual([]);
    });
});
