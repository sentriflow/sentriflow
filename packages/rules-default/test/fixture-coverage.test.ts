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
import {
    AristaEOSSchema,
    FortinetFortiGateSchema,
    JuniperJunOSSchema,
    RuleEngine,
    SchemaAwareParser,
} from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allJsonRules } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';

type FixtureVendor = 'cisco' | 'junos' | 'fortinet' | 'arista';

interface Fixture {
    vendor: FixtureVendor;
    /** Config that must make the rule report a failure. */
    fail: string;
    /** Config the rule must evaluate and accept. */
    pass: string;
}

const SCHEMAS = {
    junos: JuniperJunOSSchema,
    fortinet: FortinetFortiGateSchema,
    arista: AristaEOSSchema,
} as const;

const parse = (vendor: FixtureVendor, config: string) =>
    vendor === 'cisco'
        ? new SchemaAwareParser().parse(config)
        : new SchemaAwareParser({ vendor: SCHEMAS[vendor] }).parse(config);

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
    // ---- TS: Cisco IOS, ported from the former commercial set (0001 S3a) ---
    'CISCO-MGMT-004': {
        vendor: 'cisco',
        fail: `ip ssh version 1
`,
        pass: `ip ssh version 2
`,
    },
    'CISCO-MGMT-008': {
        vendor: 'cisco',
        fail: `banner login ^C
Cisco IOS version 15.2 - authorized access only
^C
`,
        // "previous" and "various" must not count as "ios".
        pass: `banner login ^C
Authorized access only. All previous and various sessions are logged.
^C
`,
    },
    'CISCO-SNMP-003': {
        vendor: 'cisco',
        fail: `snmp-server user monitor authors v3 auth sha AuthPass1
`,
        pass: `snmp-server user monitor OPS v3 auth sha AuthPass1 priv aes 256 PrivPass1
`,
    },
    'CISCO-SVC-002': {
        vendor: 'cisco',
        fail: `service tcp-small-servers
`,
        pass: `service timestamps log datetime msec
`,
    },
    'CISCO-CTRL-002': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.252
 ip ospf network point-to-point
`,
        pass: `interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.252
 ip ospf network point-to-point
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 OspfKey1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf network point-to-point
`,
    },
    'CISCO-BGP-002': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
`,
        // The member inherits the password of its peer-group.
        pass: `router bgp 65000
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65001
 neighbor EBGP password BgpKey1
 neighbor 192.0.2.1 peer-group EBGP
`,
    },
    'CISCO-BGP-003': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
`,
        // iBGP peers (same AS) need no GTSM.
        pass: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 ttl-security hops 1
 neighbor 10.0.0.2 remote-as 65000
`,
    },
    'CISCO-BGP-004': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
`,
        // maximum-prefix is set under the address family.
        pass: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4
  neighbor 192.0.2.1 activate
  neighbor 192.0.2.1 maximum-prefix 1000 80 restart 5
 exit-address-family
`,
    },
    'CISCO-BGP-005': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
`,
        pass: `router bgp 65000
 bgp log-neighbor-changes
 neighbor 192.0.2.1 remote-as 65001
`,
    },
    'CISCO-DATA-001': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/0
 description WAN uplink to ISP
 ip address 203.0.113.2 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0
 description WAN uplink to ISP
 ip address 203.0.113.2 255.255.255.252
 ip verify unicast source reachable-via rx
`,
    },
    'CISCO-DATA-002': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
 no ip redirects
`,
    },
    'CISCO-DATA-003': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
 no ip unreachables
`,
    },
    'CISCO-DATA-004': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0
 description Internet edge
 ip address 203.0.113.2 255.255.255.252
 no ip proxy-arp
`,
    },
    'CISCO-DATA-005': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/1
 ip address 10.1.1.1 255.255.255.0
 ip directed-broadcast
`,
        pass: `interface GigabitEthernet0/1
 ip address 10.1.1.1 255.255.255.0
 no ip directed-broadcast
`,
    },
    // ---- TS: Arista --------------------------------------------------------
    // gecko#79: interface-level spanning-tree lines must not count as a missing mode.
    'ARI-STP-001': {
        vendor: 'arista',
        fail: `spanning-tree mst 0 priority 4096
interface Ethernet1
   spanning-tree portfast
`,
        pass: `spanning-tree mode mstp
spanning-tree mst 0 priority 4096
interface Ethernet1
   spanning-tree portfast
   spanning-tree bpduguard enable
`,
    },
    // ---- TS: Arista EOS, ported from the former commercial set (0001 S3a) --
    'ARISTA-MGMT-001': {
        vendor: 'arista',
        fail: `username admin privilege 15 secret 0 Cleartext1
`,
        // ssh-key and nopassword lines store no password.
        pass: `username admin privilege 15 role network-admin secret sha512 $6$abcdefgh$0123456789
username admin ssh-key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample admin@host
`,
    },
    'ARISTA-MGMT-002': {
        vendor: 'arista',
        fail: `enable password 0 Cleartext1
`,
        // EOS writes the hashed enable password as "enable password sha512 ...".
        pass: `enable password sha512 $6$abcdefgh$0123456789
`,
    },
    'ARISTA-MGMT-003': {
        vendor: 'arista',
        fail: `ip http server
`,
        pass: `ip http client source-interface Management1
`,
    },
    'ARISTA-MGMT-004': {
        vendor: 'arista',
        fail: `ip ssh version 1
`,
        pass: `ip ssh version 2
`,
    },
    'ARISTA-MGMT-005': {
        vendor: 'arista',
        fail: `management ssh
   cipher aes256-cbc aes256-ctr
`,
        pass: `management ssh
   cipher aes256-ctr aes256-gcm@openssh.com
`,
    },
    'ARISTA-MGMT-006': {
        vendor: 'arista',
        fail: `management telnet
   no shutdown
`,
        // Telnet is shut down by default.
        pass: `management telnet
   idle-timeout 5
`,
    },
    'ARISTA-MGMT-007': {
        vendor: 'arista',
        fail: `aaa authentication login default local
`,
        pass: `aaa authentication login default group TACACS-SERVERS local
`,
    },
    'ARISTA-MGMT-008': {
        vendor: 'arista',
        fail: `aaa authentication login default group tacacs+ local
`,
        pass: `aaa authentication login default group tacacs+ local
aaa accounting commands all default start-stop group tacacs+
`,
    },
    'ARISTA-MGMT-009': {
        vendor: 'arista',
        fail: `snmp-server community public ro
`,
        pass: `snmp-server group OPS v3 priv
`,
    },
    'ARISTA-MGMT-010': {
        vendor: 'arista',
        fail: `ntp server vrf MGMT 192.0.2.10 iburst
`,
        pass: `ntp server vrf MGMT 192.0.2.10 iburst key 1
`,
    },
    'ARISTA-MGMT-011': {
        vendor: 'arista',
        fail: `interface Management1
   ip address 192.0.2.5/24
`,
        pass: `interface Management1
   vrf MGMT
   ip address 192.0.2.5/24
`,
    },
    'ARISTA-MGMT-012': {
        vendor: 'arista',
        fail: `banner login
Arista EOS 4.30 - contact noc@example.com
EOF
`,
        // "videos" must not count as "eos".
        pass: `banner login
Authorized access only. Sessions, including videos and screenshots, are logged.
EOF
`,
    },
    'ARISTA-MGMT-013': {
        vendor: 'arista',
        fail: `management console
   idle-timeout 60
`,
        pass: `management console
   idle-timeout 10
`,
    },
    'ARISTA-CTRL-001': {
        vendor: 'arista',
        fail: `system control-plane
   tcp mss ceiling ipv4 1344
`,
        pass: `system control-plane
   ip access-group CPP-ACL vrf MGMT in
`,
    },
    'ARISTA-CTRL-002': {
        vendor: 'arista',
        fail: `interface Ethernet1
   description Internet transit
   no switchport
   ip address 203.0.113.2/30
`,
        pass: `interface Ethernet1
   description Internet transit
   no switchport
   ip address 203.0.113.2/30
   no ip redirects
`,
    },
    'ARISTA-CTRL-003': {
        vendor: 'arista',
        fail: `router ospf 1
   router-id 10.255.0.1
`,
        // Interface-level authentication counts.
        pass: `interface Ethernet1
   no switchport
   ip ospf authentication message-digest
   ip ospf message-digest-key 1 md5 7 OspfKey1
router ospf 1
   router-id 10.255.0.1
`,
    },
    'ARISTA-CTRL-004': {
        vendor: 'arista',
        fail: `router isis CORE
   net 49.0001.0000.0000.0001.00
`,
        pass: `router isis CORE
   net 49.0001.0000.0000.0001.00
   authentication mode sha key-id 1
`,
    },
    'ARISTA-CTRL-005': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
`,
        pass: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
   neighbor 192.0.2.1 bfd
`,
    },
    'ARISTA-DATA-001': {
        vendor: 'arista',
        fail: `interface Ethernet10
   switchport mode access
   switchport access vlan 10
`,
        pass: `interface Ethernet10
   switchport mode access
   switchport access vlan 10
   storm-control broadcast level 1
   storm-control multicast level 1
`,
    },
    'ARISTA-DATA-004': {
        vendor: 'arista',
        fail: `interface Ethernet10
   switchport mode access
   switchport access vlan 10
`,
        pass: `interface Ethernet10
   switchport mode access
   switchport access vlan 10
   switchport port-security
`,
    },
    'ARISTA-BGP-001': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
`,
        // The member inherits the password of its peer group.
        pass: `router bgp 65000
   neighbor UNDERLAY peer group
   neighbor UNDERLAY remote-as 65001
   neighbor UNDERLAY password 7 BgpKey1
   neighbor 192.0.2.1 peer group UNDERLAY
`,
    },
    'ARISTA-BGP-002': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
`,
        pass: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
   neighbor 192.0.2.1 ttl maximum-hops 1
   neighbor 10.0.0.2 remote-as 65000
`,
    },
    'ARISTA-BGP-003': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
   neighbor 192.0.2.1 maximum-routes 0
`,
        // No maximum-routes line keeps the EOS default limit (12,000).
        pass: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
   neighbor 10.0.0.2 remote-as 65002
   neighbor 10.0.0.2 maximum-routes 12000 warning-limit 80 percent
`,
    },
    'ARISTA-BGP-005': {
        vendor: 'arista',
        fail: `router bgp 65000
   router-id 10.255.0.1
`,
        pass: `router bgp 65000
   router-id 10.255.0.1
   bgp log-neighbor-changes
`,
    },
    'ARISTA-BGP-006': {
        vendor: 'arista',
        fail: `router bgp 65000
   router-id 10.255.0.1
`,
        pass: `router bgp 65000
   router-id 10.255.0.1
   graceful-restart restart-time 300
   graceful-restart
`,
    },
    'ARISTA-RPKI-001': {
        vendor: 'arista',
        // Only routers with an eBGP peer in a public AS are checked.
        fail: `router bgp 65000
   neighbor 203.0.113.1 remote-as 1299
`,
        pass: `router bgp 65000
   neighbor 203.0.113.1 remote-as 1299
   rpki cache RTR1
      host 192.0.2.50
   rpki origin-validation
      ebgp local
`,
    },
    'ARISTA-SPOOF-001': {
        vendor: 'arista',
        fail: `interface Ethernet1
   description Internet transit
   no switchport
   ip address 203.0.113.2/30
`,
        pass: `interface Ethernet1
   description Internet transit
   no switchport
   ip address 203.0.113.2/30
   ip verify unicast source reachable-via rx
`,
    },
    'ARISTA-MLAG-002': {
        vendor: 'arista',
        fail: `mlag configuration
   domain-id MLAG1
`,
        pass: `mlag configuration
   domain-id MLAG1
   dual-primary detection delay 5 action errdisable all-interfaces
`,
    },
    'ARISTA-MLAG-003': {
        vendor: 'arista',
        fail: `mlag configuration
   domain-id MLAG1
   reload-delay mlag 300
`,
        pass: `mlag configuration
   domain-id MLAG1
   reload-delay mlag 300
   reload-delay non-mlag 330
`,
    },
    'ARISTA-VXLAN-002': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor EVPN-OVERLAY peer group
   neighbor EVPN-OVERLAY remote-as 65100
   address-family evpn
      neighbor EVPN-OVERLAY activate
`,
        pass: `router bgp 65000
   neighbor EVPN-OVERLAY peer group
   neighbor EVPN-OVERLAY remote-as 65100
   neighbor EVPN-OVERLAY password 7 EvpnKey1
   address-family evpn
      neighbor EVPN-OVERLAY activate
`,
    },
    'ARISTA-LOG-002': {
        vendor: 'arista',
        fail: `logging trap errors
`,
        // The buffer size is not a severity.
        pass: `logging buffered 10000 informational
logging buffered 20000
`,
    },
    'ARISTA-LOG-003': {
        vendor: 'arista',
        fail: `logging vrf MGMT host 192.0.2.20
`,
        pass: `logging vrf MGMT host 192.0.2.20
logging vrf MGMT source-interface Management1
`,
    },
    'ARISTA-HA-001': {
        vendor: 'arista',
        fail: `interface Vlan10
   ip address 10.10.0.2/24
   vrrp 1 ipv4 10.10.0.1
`,
        pass: `interface Vlan10
   ip address 10.10.0.2/24
   vrrp 1 ipv4 10.10.0.1
   vrrp 1 peer authentication text VrrpKey1
`,
    },
    'ARISTA-HA-002': {
        vendor: 'arista',
        fail: `interface Vlan10
   ip address virtual 10.10.0.1/24
`,
        pass: `ip virtual-router mac-address 00:1c:73:00:00:99
interface Vlan10
   ip address virtual 10.10.0.1/24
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
