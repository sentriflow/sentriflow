// packages/core/test/symbols-cisco-ios.test.ts
// Cisco IOS symbol table: definitions and references of named objects (gecko#59).

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors';
import { RuleEngine } from '../src/engine/Runner';
import { buildCiscoIosSymbolTable } from '../src/symbols';
import type { SymbolKind, SymbolReference, SymbolTable } from '../src/symbols';
import type { IRule, Context, RuleCheckResult, RuleResult } from '../src/types/IRule';
import type { ConfigNode } from '../src/types/ConfigNode';
import { locOf } from '../src/helpers/common';

const symbolsOf = (config: string): SymbolTable =>
    buildCiscoIosSymbolTable(new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(config));

const refs = (table: SymbolTable, kind?: SymbolKind) =>
    table.references
        .filter((r) => kind === undefined || r.kind === kind)
        .map((r) => `${r.kind}:${r.name}:${r.usage}`);

const defNames = (table: SymbolTable, kind: SymbolKind) => [...new Set(table.definitionsOf(kind).map((d) => d.name))];

const names = (list: readonly { kind: SymbolKind; name: string }[]) => list.map((e) => `${e.kind}:${e.name}`);

describe('Cisco IOS symbol table: definitions', () => {
    test('numbered and named IPv4 ACLs, IPv6 ACLs, prefix-lists and route-maps', () => {
        const t = symbolsOf(`access-list 10 permit 10.0.0.0 0.255.255.255
access-list 10 deny any
access-list 2000 permit ip any any
access-list 700 permit 0000.0000.0000 ffff.ffff.ffff
ip access-list standard MGMT
 permit 10.1.1.0 0.0.0.255
ip access-list extended 101
 10 permit tcp any any eq 22
ipv6 access-list V6-IN
 permit ipv6 any any
ipv6 access-list log-update threshold 10
ip prefix-list PL seq 5 permit 10.0.0.0/8
ip prefix-list PL seq 10 deny 0.0.0.0/0 le 32
ip prefix-list PL-DESC description only a description
ip prefix-list sequence-number
ipv6 prefix-list PL6 seq 5 permit 2001:db8::/32
route-map RM permit 10
 match ip address 10
route-map RM deny 20
route-map RM-BARE
`);
        expect(defNames(t, 'acl')).toEqual(['10', '2000', 'MGMT', '101']);
        expect(t.definitionsOf('acl', '10')).toHaveLength(2);
        expect(defNames(t, 'ipv6-acl')).toEqual(['V6-IN']);
        expect(defNames(t, 'prefix-list')).toEqual(['PL', 'PL-DESC']);
        expect(defNames(t, 'ipv6-prefix-list')).toEqual(['PL6']);
        expect(defNames(t, 'route-map')).toEqual(['RM', 'RM-BARE']);
        const first = t.definitionsOf('route-map', 'RM')[0];
        expect(first?.node.id).toBe('route-map RM permit 10');
        expect(first?.loc.startLine).toBe(16);
    });

    test('typed IPv6 ACLs and named "access-list NAME standard|extended" lines', () => {
        const t = symbolsOf(`ipv6 access-list standard V6STD permit ::/0
ipv6 access-list extended V6EXT
  deny ipv6 any any
access-list AL extended permit ip any any
access-list AL_STD standard
  permit any
access-list ETH ethertype permit bpdu
`);
        expect(defNames(t, 'ipv6-acl')).toEqual(['V6STD', 'V6EXT']);
        expect(defNames(t, 'acl')).toEqual(['AL', 'AL_STD']);
    });

    test('NX-OS/EOS style headers in mixed exports: "ip access-list NAME", bare "ip prefix-list NAME", MAC ACLs', () => {
        const t = symbolsOf(`ip access-list VTY_ACL
  10 permit ip 10.0.0.0/8 any
ip access-list logging interval 10
ip prefix-list PREFIX_LIST_IN
  seq 10 permit 10.0.0.0/8
mac access-list extended MAC-FILTER
 permit any any
mac access-list acl1
interface Gi0/1
 mac access-group MAC-FILTER in
class-map CM
 match access-group name acl1
`);
        expect(defNames(t, 'acl')).toEqual(['VTY_ACL']);
        expect(defNames(t, 'prefix-list')).toEqual(['PREFIX_LIST_IN']);
        expect(defNames(t, 'mac-acl')).toEqual(['MAC-FILTER', 'acl1']);
        expect(refs(t)).toEqual(['mac-acl:MAC-FILTER:interface-filter', 'acl:acl1:class-map-match']);
        expect(t.undefinedReferences()).toEqual([]);
    });

    test('community, extcommunity and as-path lists; class-maps and policy-maps', () => {
        const t = symbolsOf(`ip community-list standard C1 permit 65000:1
ip community-list 100 permit 65000:2
ip extcommunity-list standard X1 permit rt 65000:1
ip as-path access-list 1 permit ^$
class-map match-any VOICE
 match dscp ef
class-map type inspect match-all INSPECT-WEB
 match protocol http
policy-map WAN-OUT
 class VOICE
  priority percent 10
policy-map type inspect ZP
 class type inspect INSPECT-WEB
  inspect
`);
        expect(defNames(t, 'community-list')).toEqual(['C1', '100']);
        expect(defNames(t, 'extcommunity-list')).toEqual(['X1']);
        expect(defNames(t, 'as-path-list')).toEqual(['1']);
        expect(defNames(t, 'class-map')).toEqual(['VOICE', 'INSPECT-WEB']);
        expect(defNames(t, 'policy-map')).toEqual(['WAN-OUT', 'ZP']);
        expect(refs(t, 'class-map')).toEqual([
            'class-map:VOICE:policy-map-class',
            'class-map:INSPECT-WEB:policy-map-class',
        ]);
    });
});

describe('Cisco IOS symbol table: references', () => {
    test('interface, line and management-plane filters', () => {
        const t = symbolsOf(`interface GigabitEthernet0/1
 ip access-group WEB in
 ip access-group 101 out
 ipv6 traffic-filter V6-IN in
line vty 0 4
 access-class MGMT in vrf-also
 ipv6 access-class V6-MGMT in
snmp-server community public RO 99
snmp-server community private view V1 RW ipv6 V6-SNMP SNMP-ACL
snmp-server community nolist RO
snmp-server group G3 v3 priv read V1 access ipv6 V6-G 98
snmp-server user U1 G3 v3 auth sha secret priv aes 128 secret access 97
ntp access-group peer 20
ntp access-group ipv6 serve-only NTP6
ip http access-class 30
`);
        expect(refs(t)).toEqual([
            'acl:WEB:interface-filter',
            'acl:101:interface-filter',
            'ipv6-acl:V6-IN:interface-filter',
            'acl:MGMT:line-filter',
            'ipv6-acl:V6-MGMT:line-filter',
            'acl:99:management-filter',
            'ipv6-acl:V6-SNMP:management-filter',
            'acl:SNMP-ACL:management-filter',
            'ipv6-acl:V6-G:management-filter',
            'acl:98:management-filter',
            'acl:97:management-filter',
            'acl:20:management-filter',
            'ipv6-acl:NTP6:management-filter',
            'acl:30:management-filter',
        ]);
        const web = t.references[0];
        expect(web?.node.id).toBe('ip access-group WEB in');
        expect(web?.loc.startLine).toBe(1);
    });

    test('route-map matches, with several names on one line', () => {
        const t = symbolsOf(`route-map RM permit 10
 match ip address 10 20 NAMED
 match ip address prefix-list PL1 PL2
 match ip next-hop prefix-list NH
 match ip route-source 30
 match ipv6 address prefix-list PL6
 match ipv6 address V6ACL
 match community C1 C2 exact-match
 match extcommunity X1
 match as-path 5
`);
        expect(refs(t)).toEqual([
            'acl:10:route-map-match',
            'acl:20:route-map-match',
            'acl:NAMED:route-map-match',
            'prefix-list:PL1:route-map-match',
            'prefix-list:PL2:route-map-match',
            'prefix-list:NH:route-map-match',
            'acl:30:route-map-match',
            'ipv6-prefix-list:PL6:route-map-match',
            'ipv6-acl:V6ACL:route-map-match',
            'community-list:C1:route-map-match',
            'community-list:C2:route-map-match',
            'extcommunity-list:X1:route-map-match',
            'as-path-list:5:route-map-match',
        ]);
    });

    test('BGP neighbors in the process, in address families and in peer-policy templates', () => {
        const t = symbolsOf(`router bgp 65000
 template peer-policy PP
  route-map RM-T in
  prefix-list PL-T out
  filter-list 7 in
  distribute-list 40 out
 exit-peer-policy
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 route-map RM-IN in
 neighbor 192.0.2.1 capability orf prefix-list both
 neighbor PEERS prefix-list PL-OUT out
 address-family ipv4 vrf A
  neighbor 192.0.2.2 route-map RM-AF out
  neighbor 192.0.2.2 distribute-list 50 in
  neighbor 192.0.2.2 filter-list 8 out
  neighbor 192.0.2.2 default-originate route-map RM-DEF
  neighbor 192.0.2.2 advertise-map ADV non-exist-map NONEX
  neighbor 192.0.2.2 unsuppress-map UNSUP
  redistribute connected route-map RM-RED
  aggregate-address 10.0.0.0 255.0.0.0 attribute-map ATTR
 exit-address-family
`);
        expect(refs(t)).toEqual([
            'route-map:RM-T:bgp-neighbor',
            'prefix-list:PL-T:bgp-neighbor',
            'as-path-list:7:bgp-neighbor',
            'acl:40:distribute-list',
            'route-map:RM-IN:bgp-neighbor',
            'prefix-list:PL-OUT:bgp-neighbor',
            'route-map:RM-AF:bgp-neighbor',
            'acl:50:bgp-neighbor',
            'as-path-list:8:bgp-neighbor',
            'route-map:RM-DEF:bgp-neighbor',
            'route-map:ADV:bgp-neighbor',
            'route-map:NONEX:bgp-neighbor',
            'route-map:UNSUP:bgp-neighbor',
            'route-map:RM-RED:redistribute',
            'route-map:ATTR:other',
        ]);
        // A template's "route-map NAME in" is a reference, not a definition.
        expect(t.definitionsOf('route-map')).toEqual([]);
        // A neighbor prefix-list may name an IPv4 or an IPv6 prefix-list.
        const plOut = t.references.find((r) => r.name === 'PL-OUT');
        expect(plOut?.kinds).toEqual(['prefix-list', 'ipv6-prefix-list']);
    });

    test('IGP distribute-lists, OSPF area filters, default-information and PBR', () => {
        const t = symbolsOf(`router ospf 1
 distribute-list 1 out GigabitEthernet0/0
 distribute-list prefix PL-IN gateway PL-GW in
 distribute-list gateway PL-GW2 in
 distribute-list route-map RM-DL in
 area 1 filter-list prefix PL-AREA in
 default-information originate always route-map RM-DEF
router eigrp 10
 distribute-list ACL-E in
interface GigabitEthernet0/2
 ip policy route-map PBR
ip local policy route-map LOCAL-PBR
`);
        expect(refs(t)).toEqual([
            'acl:1:distribute-list',
            'prefix-list:PL-IN:distribute-list',
            'prefix-list:PL-GW:distribute-list',
            'prefix-list:PL-GW2:distribute-list',
            'route-map:RM-DL:distribute-list',
            'prefix-list:PL-AREA:distribute-list',
            'route-map:RM-DEF:redistribute',
            'acl:ACL-E:distribute-list',
            'route-map:PBR:policy-routing',
            'route-map:LOCAL-PBR:policy-routing',
        ]);
    });

    test('NAT, crypto maps, class-maps, service policies and VRF import/export maps', () => {
        const t = symbolsOf(`ip nat inside source list NAT-ACL interface GigabitEthernet0/0 overload
ip nat inside source route-map NAT-RM pool P1
ip nat inside source static 1.1.1.1 2.2.2.2 route-map NAT-STATIC
crypto map CMAP 10 ipsec-isakmp
 set peer 192.0.2.9
 match address CRYPTO-ACL
class-map match-any CM
 match access-group name CM-ACL
 match access-group 120
 match class-map OTHER-CM
policy-map PARENT
 class class-default
  service-policy CHILD
interface GigabitEthernet0/3
 service-policy output PARENT
control-plane
 service-policy input COPP
zone-pair security IN-OUT source in destination out
 service-policy type inspect ZP
interface GigabitEthernet0/4
 service-policy type control subscriber SUB-POLICY
vrf definition V
 address-family ipv4
  import map IMP
  export map EXP
`);
        expect(refs(t)).toEqual([
            'acl:NAT-ACL:nat',
            'route-map:NAT-RM:nat',
            'route-map:NAT-STATIC:nat',
            'acl:CRYPTO-ACL:crypto-match',
            'acl:CM-ACL:class-map-match',
            'acl:120:class-map-match',
            'class-map:OTHER-CM:class-map-match',
            'policy-map:CHILD:service-policy',
            'policy-map:PARENT:service-policy',
            'policy-map:COPP:service-policy',
            'policy-map:ZP:service-policy',
            'policy-map:SUB-POLICY:service-policy',
            'route-map:IMP:vrf-import-export',
            'route-map:EXP:vrf-import-export',
        ]);
        const cm = t.references.find((r) => r.name === 'CM-ACL');
        expect(cm?.kinds).toEqual(['acl', 'ipv6-acl', 'mac-acl']);
    });

    test('ignores "no" lines, comments, descriptions and remarks', () => {
        const t = symbolsOf(`! ip access-group COMMENTED in
interface GigabitEthernet0/1
 description ip access-group DESC in
 no ip access-group OLD in
ip access-list extended X
 remark match ip address REMARKED
`);
        expect(refs(t)).toEqual([]);
    });
});

describe('Cisco IOS symbol table: no false references (0.10.0 review)', () => {
    test('IKEv2 "match address local" names a local address, not an ACL', () => {
        const t = symbolsOf(`crypto ikev2 policy P
 match address local 192.0.2.1
crypto ikev2 profile PR
 match address local interface GigabitEthernet0/0/0
 match address local 192.0.2.1
 match identity remote address 198.51.100.1 255.255.255.255
`);
        expect(refs(t)).toEqual([]);
    });

    test('"match address" names an ACL in crypto maps and dynamic maps only', () => {
        const t = symbolsOf(`crypto dynamic-map DYN 5
 match address DYN-ACL
crypto map CMAP 10 ipsec-isakmp
 match address CRYPTO-ACL
crypto map CMAP 20 gdoi
 match address GM-DENY
crypto ipsec profile PROF
 match address NOT-AN-ACL
`);
        expect(refs(t)).toEqual(['acl:DYN-ACL:crypto-match', 'acl:CRYPTO-ACL:crypto-match', 'acl:GM-DENY:crypto-match']);
    });

    test('GETVPN key server "match address ipv4|ipv6 ACL" skips the address family', () => {
        const t = symbolsOf(`crypto gdoi group G
 identity number 1
 server local
  sa ipsec 1
   profile GDOI-P
   match address ipv4 GET-ACL
  sa ipsec 2
   match address ipv6 GET6-ACL
ip access-list extended GET-ACL
 permit ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255
`);
        expect(refs(t)).toEqual(['acl:GET-ACL:crypto-match', 'ipv6-acl:GET6-ACL:crypto-match']);
        expect(names(t.undefinedReferences())).toEqual(['ipv6-acl:GET6-ACL']);
    });

    test('no references in descriptions, remarks, aliases, SNMP location, EEM actions or kron commands', () => {
        const t = symbolsOf(`interface GigabitEthernet0/1
 description ISP uplink - route-map ISP-IN applied
ip access-list extended X
 10 remark see route-map OLD-RM
 remark route-map OLD-RM2 and table-map TM
 20 permit ip any any
ipv6 access-list V6
 sequence 10 remark route-map OLD-RM3
route-map RM permit 10
 description replaces route-map OLD-RM4
alias exec srm show route-map ALIAS-RM
snmp-server location rack 4, route-map LOC
snmp-server contact noc (see route-map CONTACT)
event manager applet SAVE
 action 1.0 cli command "neighbor 192.0.2.1 route-map EEM-RM in"
kron policy-list BACKUP
 cli show route-map KRON-RM
`);
        expect(refs(t)).toEqual([]);
    });

    test('BGP-only map keywords outside BGP are not route-map references', () => {
        const t = symbolsOf(`table-map QOS-TM
 map from 46 to 5
 default copy
ldap attribute-map LDAP-MAP
 map type memberOf group-policy
router bgp 65000
 address-family ipv4
  table-map BGP-TM filter
  aggregate-address 10.0.0.0 255.0.0.0 attribute-map ATTR suppress-map SUP
  bgp dampening route-map DAMP
`);
        expect(refs(t)).toEqual(['route-map:BGP-TM:other', 'route-map:ATTR:other', 'route-map:SUP:other', 'route-map:DAMP:other']);
    });

    test('OSPFv3 "area filter-list prefix" names a prefix-list of the address family', () => {
        const t = symbolsOf(`ipv6 prefix-list V6PL seq 5 permit 2001:db8::/32
ip prefix-list V4PL seq 5 permit 10.0.0.0/8
router ospfv3 1
 area 2 filter-list prefix ANY-PL out
 address-family ipv6 unicast
  area 1 filter-list prefix V6PL in
 exit-address-family
 address-family ipv4 unicast
  area 1 filter-list prefix V4PL in
 exit-address-family
ipv6 router ospf 2
 area 3 filter-list prefix V6PL-LEGACY out
router ospf 3
 area 4 filter-list prefix V4PL in
`);
        expect(t.references.map((r) => `${r.kinds.join('|')}:${r.name}`)).toEqual([
            'ipv6-prefix-list|prefix-list:ANY-PL',
            'ipv6-prefix-list:V6PL',
            'prefix-list:V4PL',
            'ipv6-prefix-list:V6PL-LEGACY',
            'prefix-list:V4PL',
        ]);
        expect(names(t.undefinedReferences())).toEqual(['ipv6-prefix-list:ANY-PL', 'ipv6-prefix-list:V6PL-LEGACY']);
    });
});

describe('Cisco IOS symbol table: resolution', () => {
    test('numbered ACLs resolve whichever syntax defines them', () => {
        const t = symbolsOf(`ip access-list standard 10
 permit 10.0.0.0 0.255.255.255
access-list 20 permit any
line vty 0 4
 access-class 10 in
interface Gi0/1
 ip access-group 20 in
`);
        expect(t.isDefined('acl', '10')).toBe(true);
        expect(t.undefinedReferences()).toEqual([]);
        expect(t.unusedDefinitions()).toEqual([]);
    });

    test('names are case-sensitive', () => {
        const t = symbolsOf(`ip access-list extended Web
 permit tcp any any eq 80
interface Gi0/1
 ip access-group WEB in
`);
        expect(t.isDefined('acl', 'Web')).toBe(true);
        expect(t.isDefined('acl', 'WEB')).toBe(false);
        expect(names(t.undefinedReferences())).toEqual(['acl:WEB']);
    });

    test('a reference resolves against any kind it accepts', () => {
        const t = symbolsOf(`ipv6 access-list V6
 permit ipv6 any any
ipv6 prefix-list PL6 seq 5 permit ::/0
class-map CM
 match access-group name V6
router bgp 1
 neighbor 2001:db8::1 prefix-list PL6 in
`);
        expect(t.undefinedReferences()).toEqual([]);
        expect(t.referencesTo('ipv6-acl', 'V6')).toHaveLength(1);
        expect(t.unusedDefinitions(['ipv6-acl', 'ipv6-prefix-list'])).toEqual([]);
    });

    test('undefinedReferences filters by primary kind', () => {
        const t = symbolsOf(`interface Gi0/1
 ip access-group MISSING in
router bgp 1
 neighbor 192.0.2.1 route-map NOPE in
 neighbor 192.0.2.1 prefix-list NOPL out
`);
        expect(names(t.undefinedReferences())).toEqual(['acl:MISSING', 'route-map:NOPE', 'prefix-list:NOPL']);
        expect(names(t.undefinedReferences(['route-map']))).toEqual(['route-map:NOPE']);
    });

    test('unused objects are reported once, at their first definition', () => {
        const t = symbolsOf(`access-list 50 permit 10.0.0.0 0.255.255.255
access-list 50 deny any
ip prefix-list UNUSED-PL seq 5 permit 10.0.0.0/8
ip prefix-list UNUSED-PL seq 10 deny 0.0.0.0/0
route-map UNUSED-RM permit 10
route-map UNUSED-RM permit 20
ip access-list extended USED
 permit ip any any
interface Gi0/1
 description filtered by UNUSED-RM (not a use)
 ip access-group USED in
`);
        const unused = t.unusedDefinitions();
        expect(names(unused)).toEqual(['acl:50', 'prefix-list:UNUSED-PL', 'route-map:UNUSED-RM']);
        expect(unused.map((d) => d.loc.startLine)).toEqual([0, 2, 4]);
        expect(names(t.unusedDefinitions(['route-map']))).toEqual(['route-map:UNUSED-RM']);
    });

    test('a name used by a command the resolver does not know is not unused', () => {
        const t = symbolsOf(`access-list 55 permit 10.0.0.0 0.255.255.255
ip access-list standard PIM-RP
 permit 239.0.0.0 0.255.255.255
ip pim rp-address 192.0.2.1 PIM-RP
ip wccp web-cache redirect-list 55
`);
        expect(t.unusedDefinitions()).toEqual([]);
    });

    test('an unindented line the parser nests under an empty ACL still counts as a use', () => {
        const t = symbolsOf(`ip access-list standard MPLS_ACL
!
mpls ldp password required for MPLS_ACL
`);
        expect(t.unusedDefinitions()).toEqual([]);
    });

    test('definitionsOf() and referencesTo() return the indexed lists without copying', () => {
        const t = symbolsOf(`ip prefix-list PL seq 5 permit 10.0.0.0/8
ip prefix-list PL seq 10 deny 0.0.0.0/0
router bgp 1
 neighbor 192.0.2.1 prefix-list PL in
`);
        for (const list of [
            t.definitionsOf('prefix-list'),
            t.definitionsOf('prefix-list', 'PL'),
            t.definitionsOf('route-map'),
            t.referencesTo('prefix-list'),
            t.referencesTo('prefix-list', 'PL'),
            t.referencesTo('route-map', 'NONE'),
        ]) {
            expect(Object.isFrozen(list)).toBe(true);
        }
        expect(t.definitionsOf('prefix-list')).toBe(t.definitionsOf('prefix-list'));
        expect(t.definitionsOf('prefix-list', 'PL')).toBe(t.definitionsOf('prefix-list', 'PL'));
        expect(t.referencesTo('prefix-list')).toBe(t.referencesTo('prefix-list'));
        expect(t.referencesTo('prefix-list', 'PL')).toBe(t.referencesTo('prefix-list', 'PL'));
        expect(t.definitionsOf('prefix-list', 'PL')).toHaveLength(2);
        expect(t.referencesTo('ipv6-prefix-list')).toHaveLength(1);
        expect(t.definitionsOf('prefix-list', 'pl')).toEqual([]);
    });

    test('an ACL used only inside an (unused) route-map is used', () => {
        const t = symbolsOf(`access-list 10 permit any
route-map RM permit 10
 match ip address 10
`);
        expect(names(t.unusedDefinitions())).toEqual(['route-map:RM']);
    });
});

describe('Context.getSymbols()', () => {
    const ast = new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(`interface Gi0/1
 ip access-group MISSING in
`);

    test('the engine builds the table lazily, once per run', () => {
        const seen: SymbolTable[] = [];
        const rule: IRule = {
            id: 'TEST-SYM-001',
            metadata: { level: 'info', obu: 'test', owner: 'test' },
            check: (node, context: Context) => {
                const table = context.getSymbols?.();
                if (table) seen.push(table);
                return { passed: true, message: 'ok', ruleId: 'TEST-SYM-001', nodeId: node.id, level: 'info' };
            },
        };
        new RuleEngine().run(ast, [rule]);
        expect(seen.length).toBeGreaterThan(1);
        expect(new Set(seen).size).toBe(1);
        const table = seen[0];
        expect(table?.vendor).toBe('cisco-ios');
        expect(table?.undefinedReferences().map((r: SymbolReference) => r.name)).toEqual(['MISSING']);
        expect(table && Object.isFrozen(table.references)).toBe(true);
    });
});

describe('documentation example (authoring/typescript-rules.mdx, Symbol Table)', () => {
    // Every SNMP community must name an ACL that exists.
    const SnmpAclDefined: IRule = {
        id: 'ORG-SNMP-ACL',
        selector: 'snmp-server community',
        vendor: 'cisco-ios',
        metadata: { level: 'error', obu: 'Security', owner: 'SecOps' },
        check(node: ConfigNode, context: Context): RuleCheckResult {
            const symbols = context.getSymbols?.('cisco-ios');
            const missing = (symbols?.undefinedReferences(['acl', 'ipv6-acl']) ?? []).filter((ref) => ref.node === node);
            if (missing.length === 0) {
                return { passed: true, message: 'Community ACL is defined', ruleId: 'ORG-SNMP-ACL', nodeId: node.id, level: 'info' };
            }
            return missing.map((ref): RuleResult => ({
                passed: false,
                message: `ACL "${ref.name}" is not defined`,
                ruleId: 'ORG-SNMP-ACL',
                nodeId: node.id,
                level: 'error',
                loc: locOf(node),
            }));
        },
    };

    test('reports only the community whose ACL is missing', () => {
        const ast = new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(`access-list 10 permit 192.0.2.10
snmp-server community ok RO 10
snmp-server community broken RO 20
`);
        const results = new RuleEngine().run(ast, [SnmpAclDefined]);
        expect(results.map((r) => `${r.passed} ${r.nodeId}`)).toEqual([
            // The engine masks the community (gecko#85)
            'true snmp-server community ****',
            'false snmp-server community ****',
        ]);
        expect(results[1]?.message).toBe('ACL "20" is not defined');
    });
});
