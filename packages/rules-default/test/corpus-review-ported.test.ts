// Regression tests for the corpus review (decision 0002 point 4, gecko#43) of the
// Cisco IOS and Arista EOS rules ported from the former commercial set
// (decision 0001 S3a). Each case is reduced from a corpus file whose finding was
// noise before the fix.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { CiscoBgpTtlSecurity, CiscoLoginBannerNoDisclosure } from '../src/cisco/ios-rules';
import {
    EosAaaAccounting,
    EosBgpMaxRoutes,
    EosBgpTtlSecurity,
    EosEvpnPeerAuthentication,
    EosExternalUrpf,
    EosMlagDualPrimaryDetection,
    EosNoIcmpRedirects,
    EosRpkiOriginValidation,
} from '../src/arista/eos-rules';

const run = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const nodes = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
    return new RuleEngine().run(nodes, [rule]).filter((r) => r.ruleId === rule.id);
};
const failures = (rule: IRule, config: string, vendor?: VendorSchema) =>
    run(rule, config, vendor).filter((r) => !r.passed);
const eos = (rule: IRule, config: string) => failures(rule, config, AristaEOSSchema);

describe('Cisco IOS (ported)', () => {
    test('CISCO-BGP-003: iBGP and ebgp-multihop peers are not asked for GTSM', () => {
        const config = `router bgp 65000
 neighbor 10.0.0.2 remote-as 65000
 neighbor 198.51.100.1 remote-as 65010
 neighbor 198.51.100.1 ebgp-multihop 2
`;
        expect(failures(CiscoBgpTtlSecurity, config)).toEqual([]);
        const singleHop = `${config} neighbor 192.0.2.1 remote-as 65001\n`;
        expect(failures(CiscoBgpTtlSecurity, singleHop).map((r) => r.message)).toEqual([
            'eBGP peer 192.0.2.1 has no TTL security (GTSM). Configure "neighbor 192.0.2.1 ttl-security hops 1".',
        ]);
    });

    test('CISCO-MGMT-008: the IOSv evaluation banner names the platform', () => {
        const config = `banner login ^C
* IOSv is strictly limited to use for evaluation, demonstration and IOS  *
* education. IOSv is provided as-is and is not supported by Cisco's      *
^C
`;
        expect(failures(CiscoLoginBannerNoDisclosure, config)).toHaveLength(1);
    });
});

describe('Arista EOS (ported)', () => {
    test('ARISTA-SPOOF-001 / ARISTA-CTRL-002: a leaf uplink to a spine is not external', () => {
        const uplink = `interface Ethernet1
   description P2P_UPLINK_TO_DC1-SPINE1_Ethernet6
   no switchport
   ip address 172.31.255.21/31
`;
        expect(eos(EosExternalUrpf, uplink)).toEqual([]);
        expect(eos(EosNoIcmpRedirects, uplink)).toEqual([]);
        const wan = uplink.replace('P2P_UPLINK_TO_DC1-SPINE1_Ethernet6', 'P2P_WAN_Ethernet1');
        expect(eos(EosExternalUrpf, wan)).toHaveLength(1);
        expect(eos(EosNoIcmpRedirects, wan)).toHaveLength(1);
    });

    test('ARISTA-BGP-003: "maximum-routes 0" on EVPN overlay peers is the recommended design', () => {
        // AVD output; "encapsulation path-selection" makes the parser re-parent the
        // second activation line out of "address-family evpn".
        const config = `router bgp 65000
   neighbor WAN-OVERLAY-PEERS peer group
   neighbor WAN-OVERLAY-PEERS remote-as 65000
   neighbor WAN-OVERLAY-PEERS maximum-routes 0
   neighbor WAN-RR-OVERLAY-PEERS peer group
   neighbor WAN-RR-OVERLAY-PEERS remote-as 65000
   neighbor WAN-RR-OVERLAY-PEERS maximum-routes 0
   neighbor 192.168.42.2 peer group WAN-RR-OVERLAY-PEERS
   neighbor 192.168.42.3 peer group WAN-OVERLAY-PEERS
   !
   address-family evpn
      neighbor WAN-OVERLAY-PEERS activate
      neighbor WAN-OVERLAY-PEERS encapsulation path-selection
      neighbor WAN-RR-OVERLAY-PEERS activate
   !
   address-family ipv4
      no neighbor WAN-OVERLAY-PEERS activate
`;
        expect(eos(EosBgpMaxRoutes, config)).toEqual([]);
        const underlay = config.replace(
            '   !\n   address-family evpn',
            '   neighbor 172.31.255.0 remote-as 65100\n   neighbor 172.31.255.0 maximum-routes 0\n   !\n   address-family evpn'
        );
        expect(eos(EosBgpMaxRoutes, underlay)).toHaveLength(1);
    });

    test('ARISTA-BGP-003: VPN-IPv4 overlay sessions are exempt too', () => {
        const config = `router bgp 65001
   neighbor MPLS-OVERLAY-PEERS peer group
   neighbor MPLS-OVERLAY-PEERS remote-as 65001
   neighbor MPLS-OVERLAY-PEERS maximum-routes 0
   neighbor 10.255.2.1 peer group MPLS-OVERLAY-PEERS
   !
   address-family vpn-ipv4
      neighbor MPLS-OVERLAY-PEERS activate
`;
        expect(eos(EosBgpMaxRoutes, config)).toEqual([]);
    });

    test('ARISTA-BGP-002: an ebgp-multihop overlay session is not asked for a one-hop TTL check', () => {
        const config = `router bgp 65104
   neighbor EVPN-OVERLAY-PEERS peer group
   neighbor EVPN-OVERLAY-PEERS remote-as 65001
   neighbor EVPN-OVERLAY-PEERS ebgp-multihop 3
   neighbor 192.168.255.1 peer group EVPN-OVERLAY-PEERS
`;
        expect(eos(EosBgpTtlSecurity, config)).toEqual([]);
    });

    test('ARISTA-VXLAN-002: an activation re-parented out of "address-family evpn" is still found', () => {
        const config = `router bgp 65000
   neighbor WAN-OVERLAY-PEERS peer group
   neighbor WAN-OVERLAY-PEERS password 7 abc
   neighbor WAN-RR-OVERLAY-PEERS peer group
   !
   address-family evpn
      neighbor WAN-OVERLAY-PEERS activate
      neighbor WAN-OVERLAY-PEERS encapsulation path-selection
      neighbor WAN-RR-OVERLAY-PEERS activate
`;
        const messages = eos(EosEvpnPeerAuthentication, config).map((r) => r.message);
        expect(messages).toEqual(['EVPN overlay peers should have authentication configured: WAN-RR-OVERLAY-PEERS']);
    });

    test('ARISTA-MGMT-008: local-only AAA and dot1x RADIUS do not require command accounting', () => {
        const local = `aaa authorization exec default local
aaa authentication dot1x default group radius
aaa accounting dot1x default start-stop group radius
`;
        expect(eos(EosAaaAccounting, local)).toEqual([]);
        expect(eos(EosAaaAccounting, `${local}aaa authentication login default group tacacs+ local\n`)).toHaveLength(1);
    });

    test('ARISTA-MLAG-002: info without a heartbeat path, warning with one', () => {
        const noHeartbeat = 'mlag configuration\n   domain-id MLAG1\n   peer-address 10.255.252.1\n';
        expect(eos(EosMlagDualPrimaryDetection, noHeartbeat).map((r) => r.level)).toEqual(['info']);
        const heartbeat = `${noHeartbeat}   peer-address heartbeat 192.168.0.12 vrf MGMT\n`;
        expect(eos(EosMlagDualPrimaryDetection, heartbeat).map((r) => r.level)).toEqual(['warning']);
    });

    test('ARISTA-RPKI-001: a private-AS fabric is not checked; a public-AS peer is', () => {
        const fabric = 'router bgp 65101\n   neighbor 172.31.255.0 remote-as 65001\n   neighbor 10.0.0.1 remote-as 4200000001\n';
        expect(eos(EosRpkiOriginValidation, fabric)).toEqual([]);
        const transit = 'router bgp 65101\n   neighbor 203.0.113.1 remote-as 1299\n';
        expect(eos(EosRpkiOriginValidation, transit)).toHaveLength(1);
        const asdot = 'router bgp 65101\n   neighbor 203.0.113.1 remote-as 3.10\n';
        expect(eos(EosRpkiOriginValidation, asdot)).toHaveLength(1);
    });
});
