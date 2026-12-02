// Regression tests for the 0.7.0 review of the Cisco IOS and Arista EOS rules
// ported from the former commercial set (decision 0001 S3a). Each case is
// reduced from a reviewer reproduction whose finding was a false positive.

import { describe, expect, test } from 'bun:test';
import { AristaEOSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import {
    CdpDisabledOnExternal,
    CiscoBgpMaxPrefix,
    CiscoBgpNeighborAuthentication,
    CiscoBgpTtlSecurity,
    CiscoLoginBannerNoDisclosure,
    CiscoNoDangerousServices,
    CiscoSnmpv3AuthPriv,
    CiscoWanNoIpRedirects,
    CiscoWanNoIpUnreachables,
    CiscoWanNoProxyArp,
    CiscoWanUrpf,
    LldpDisabledOnExternal,
} from '../src/cisco/ios-rules';
import { EosBgpLogNeighborChanges } from '../src/arista/eos-rules';

const run = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const nodes = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
    return new RuleEngine().run(nodes, [rule]).filter((r) => r.ruleId === rule.id);
};
const failures = (rule: IRule, config: string, vendor?: VendorSchema) =>
    run(rule, config, vendor).filter((r) => !r.passed);

describe('Cisco IOS BGP peer templates and IPv6 neighbors', () => {
    const config = `router bgp 65001
 template peer-session EBGP
  password 7 0822455D0A16
  ttl-security hops 1
 exit-peer-session
 template peer-policy EBGP-POL
  maximum-prefix 1000
 exit-peer-policy
 neighbor 198.51.100.1 remote-as 65002
 neighbor 198.51.100.1 inherit peer-session EBGP
 neighbor 2001:DB8::2 remote-as 65003
 neighbor 2001:DB8::2 password 7 0822455D0A16
 neighbor 2001:DB8::2 ttl-security hops 1
 !
 address-family ipv4
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 inherit peer-policy EBGP-POL
 exit-address-family
 !
 address-family ipv6
  neighbor 2001:db8::2 activate
  neighbor 2001:db8::2 maximum-prefix 100
 exit-address-family
`;

    test('CISCO-BGP-002/003/004: settings from inherited templates count', () => {
        expect(failures(CiscoBgpNeighborAuthentication, config)).toEqual([]);
        expect(failures(CiscoBgpTtlSecurity, config)).toEqual([]);
        expect(failures(CiscoBgpMaxPrefix, config)).toEqual([]);
    });

    test('CISCO-BGP-002/003/004: a neighbor without the template still fails', () => {
        const bare = config.replace(' neighbor 198.51.100.1 inherit peer-session EBGP\n', '');
        expect(failures(CiscoBgpNeighborAuthentication, bare).map((r) => r.message)).toEqual([
            'eBGP neighbor 198.51.100.1 (AS 65002) has no session authentication. Configure TCP-AO ("neighbor 198.51.100.1 ao <key-chain>") or TCP MD5 ("neighbor 198.51.100.1 password <key>") on the neighbor, its peer-group or peer-session template.',
        ]);
        expect(failures(CiscoBgpTtlSecurity, bare)).toHaveLength(1);
        const noPolicy = config.replace('  neighbor 198.51.100.1 inherit peer-policy EBGP-POL\n', '');
        expect(failures(CiscoBgpMaxPrefix, noPolicy).map((r) => r.message)).toEqual([
            'BGP peer 198.51.100.1 has no maximum-prefix limit. Configure one to prevent route table exhaustion.',
        ]);
    });
});

describe('Cisco IOS external/WAN interface detection', () => {
    const rules = [
        CiscoWanUrpf,
        CiscoWanNoIpRedirects,
        CiscoWanNoIpUnreachables,
        CiscoWanNoProxyArp,
        CdpDisabledOnExternal,
        LldpDisabledOnExternal,
    ];

    test('CISCO-DATA-001..004, NET-SVC-005/006: "display" and "knowledge" are not "isp" and "edge"', () => {
        const lan = `interface GigabitEthernet0/0
 description Uplink to DISPLAY-WALL controller (knowledge base lan)
 ip address 10.0.0.1 255.255.255.0
`;
        for (const rule of rules) expect(failures(rule, lan)).toEqual([]);
        const wan = lan.replace('DISPLAY-WALL controller (knowledge base lan)', 'ISP-A');
        for (const rule of rules) expect(failures(rule, wan)).toHaveLength(1);
    });

    test('CISCO-DATA-001..004, NET-SVC-005/006: numbered descriptions ("WAN1 - Comcast", "ISP2 backup") are external', () => {
        for (const description of ['WAN1 - Comcast circuit 12345', 'ISP2 backup']) {
            const wan = `interface GigabitEthernet0/0
 description ${description}
 ip address 203.0.113.2 255.255.255.252
`;
            for (const rule of rules) expect(failures(rule, wan)).toHaveLength(1);
        }
    });
});

describe('Arista EOS defaults', () => {
    test('ARISTA-BGP-005: neighbor-change logging is on by default; only "no bgp log-neighbor-changes" fails', () => {
        const base = 'router bgp 65101\n   router-id 10.255.0.1\n   neighbor 198.51.100.3 remote-as 3356\n';
        expect(failures(EosBgpLogNeighborChanges, base, AristaEOSSchema)).toEqual([]);
        expect(failures(EosBgpLogNeighborChanges, `${base}   bgp log-neighbor-changes\n`, AristaEOSSchema)).toEqual([]);
        const off = failures(EosBgpLogNeighborChanges, `${base}   no bgp log-neighbor-changes\n`, AristaEOSSchema);
        expect(off).toHaveLength(1);
        expect(off[0]?.level).toBe('info');
    });
});

describe('Cisco IOS SNMP users', () => {
    test('CISCO-SNMP-003: only SNMPv3 user lines are judged', () => {
        expect(failures(CiscoSnmpv3AuthPriv, 'snmp-server user legacy ROGRP v2c\n')).toEqual([]);
        expect(failures(CiscoSnmpv3AuthPriv, 'snmp-server user old ROGRP v1 access 10\n')).toEqual([]);
        expect(failures(CiscoSnmpv3AuthPriv, 'snmp-server user nms NMSGRP v3 auth sha AAAA priv aes 128 BBBB\n')).toEqual([]);
        expect(failures(CiscoSnmpv3AuthPriv, 'snmp-server user nms NMSGRP v3 auth sha AAAA\n')).toHaveLength(1);
        expect(failures(CiscoSnmpv3AuthPriv, 'snmp-server user nms NMSGRP remote 192.0.2.9 v3\n')).toHaveLength(1);
    });
});

describe('Cisco IOS login banner', () => {
    const banner = (text: string) => `banner login ^C\n${text}\n^C\n`;

    test('CISCO-MGMT-008: the word "version" alone is not a software version', () => {
        expect(
            failures(
                CiscoLoginBannerNoDisclosure,
                banner('Authorized access only. Previous sessions are logged.\nThis system is monitored; see policy version 3.')
            )
        ).toEqual([]);
    });

    test('CISCO-MGMT-008: a software version number or the platform name is disclosure', () => {
        expect(failures(CiscoLoginBannerNoDisclosure, banner('Running version 15.2(4)M3'))).toHaveLength(1);
        expect(failures(CiscoLoginBannerNoDisclosure, banner('Software Version 17.3.4a'))).toHaveLength(1);
        expect(failures(CiscoLoginBannerNoDisclosure, banner('Cisco router, authorized use only'))).toHaveLength(1);
    });
});

describe('Cisco IOS dangerous services', () => {
    test('CISCO-SVC-002 reaches services that do not start with "service"', () => {
        const config = `service tcp-small-servers
service password-encryption
ip finger rfc-compliant
ip bootp server
boot network tftp://192.0.2.1/net.cfg
ip http server
`;
        const ids = failures(CiscoNoDangerousServices, config).map((r) => r.nodeId);
        // "ip http server" is reported by NET-MGMT-005 only (one rule per concern).
        expect(ids).toEqual([
            'service tcp-small-servers',
            'ip finger rfc-compliant',
            'ip bootp server',
            'boot network tftp://192.0.2.1/net.cfg',
        ]);
    });

    test('CISCO-SVC-002 has selectors, so it does not run on every node (review 0.8.0)', () => {
        expect(CiscoNoDangerousServices.selector).toBeUndefined();
        expect(CiscoNoDangerousServices.selectors).toEqual(['service', 'ip finger', 'ip bootp server', 'boot network']);
        const seen: string[] = [];
        const spy: IRule = {
            ...CiscoNoDangerousServices,
            check: (node, ctx) => {
                seen.push(node.id);
                return CiscoNoDangerousServices.check(node, ctx);
            },
        };
        failures(spy, 'interface Gi1\n ip address 192.0.2.1 255.255.255.0\nhostname r1\nip finger\n');
        expect(seen).toEqual(['ip finger']);
    });
});
