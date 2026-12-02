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
    CumulusLinuxSchema,
    ArubaAOSCXSchema,
    ArubaAOSSwitchSchema,
    ArubaWLCSchema,
    ExtremeEXOSSchema,
    ExtremeVOSSSchema,
    FortinetFortiGateSchema,
    HuaweiVRPSchema,
    JuniperJunOSSchema,
    MikroTikRouterOSSchema,
    NokiaSROSSchema,
    PaloAltoPANOSSchema,
    RuleEngine,
    SchemaAwareParser,
    VyOSSchema,
} from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allJsonRules, getRulesByVendor } from '../src/index';
import { collectAllExportedRules } from './helpers/collect-rules';
import { braceAstToSet } from '../../core/test/helpers/brace-to-set';
import { braceAstToXml } from '../../core/test/helpers/brace-to-xml';

type FixtureVendor =
    | 'cisco'
    | 'junos'
    | 'fortinet'
    | 'arista'
    | 'mikrotik'
    | 'paloalto'
    | 'vyos'
    | 'huawei'
    | 'cumulus'
    | 'aoscx'
    | 'aosswitch'
    | 'arubawlc'
    | 'nokia'
    | 'exos'
    | 'voss';

interface Fixture {
    vendor: FixtureVendor;
    /** Config that must make the rule report a failure. */
    fail: string;
    /**
     * Number of failed results `fail` must produce. Set it for rules that
     * report one finding per offending entry (gecko#62).
     */
    failCount?: number;
    /** Config the rule must evaluate and accept. */
    pass: string;
}

const SCHEMAS = {
    junos: JuniperJunOSSchema,
    fortinet: FortinetFortiGateSchema,
    arista: AristaEOSSchema,
    mikrotik: MikroTikRouterOSSchema,
    paloalto: PaloAltoPANOSSchema,
    vyos: VyOSSchema,
    huawei: HuaweiVRPSchema,
    cumulus: CumulusLinuxSchema,
    aoscx: ArubaAOSCXSchema,
    aosswitch: ArubaAOSSwitchSchema,
    arubawlc: ArubaWLCSchema,
    nokia: NokiaSROSSchema,
    exos: ExtremeEXOSSchema,
    voss: ExtremeVOSSSchema,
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
            protocol-version v1;
        }
    }
}`,
        // No protocol-version: v2 only is the default since Junos OS 11.4.
        pass: `system {
    services {
        ssh {
            root-login deny;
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
    // ---- TS: JunOS (ported from the former commercial set) ----------------
    // ---- TS: Juniper, opened from the former commercial set (gecko#60) -----
    // Partial port: an interface without authentication in an area where other
    // interfaces have it. An area with none stays with JSON-JUNOS-004.
    'JUN-CTRL-001': {
        vendor: 'junos',
        fail: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "ospfkey";
                }
            }
            interface ge-0/0/1.0;
        }
    }
}`,
        failCount: 1,
        pass: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "ospfkey";
                }
            }
            interface ge-0/0/1.0 {
                authentication {
                    md5 1 key "ospfkey";
                }
            }
            interface lo0.0 {
                passive;
            }
        }
    }
}`,
    },
    'JUN-CTRL-004': {
        vendor: 'junos',
        fail: `system {
    internet-options {
        no-source-quench;
        tcp-drop-synfin-set;
    }
}`,
        pass: `system {
    internet-options {
        icmpv4-rate-limit packet-rate 500;
        icmpv6-rate-limit packet-rate 500;
    }
}`,
    },
    'JUN-BGP-004': {
        vendor: 'junos',
        fail: `protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
    }
}`,
        failCount: 1,
        pass: `protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 64999;
            ttl 255;
            neighbor 198.51.100.1;
        }
        group CORE {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`,
    },
    // SRX only: evaluated when the security stanza has SRX statements.
    'JUN-ZONE-001': {
        vendor: 'junos',
        fail: `security {
    policies {
        from-zone trust to-zone untrust {
            policy allow-web {
                match {
                    source-address any;
                }
                then {
                    permit;
                }
            }
        }
    }
}`,
        pass: `security {
    zones {
        security-zone trust;
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-web {
                match {
                    source-address any;
                }
                then {
                    permit;
                }
            }
        }
    }
}`,
    },
    'JUN-ZONE-002': {
        vendor: 'junos',
        fail: `security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
            }
        }
    }
}`,
        pass: `security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
            }
        }
    }
    policies {
        from-zone trust to-zone trust {
            policy allow-all {
                match {
                    source-address any;
                }
                then {
                    permit;
                }
            }
        }
    }
}`,
    },
    // Partial port: no local file when syslog sends to a remote host. A
    // missing archive is not reported (Junos archives its files by default).
    // A missing remote host stays with JUN-SYS-003 and JSON-JUNOS-005.
    'JUN-LOG-001': {
        vendor: 'junos',
        fail: `system {
    syslog {
        host 192.0.2.10 {
            any notice;
        }
    }
}`,
        pass: `system {
    syslog {
        host 192.0.2.10 {
            any notice;
        }
        file messages {
            any notice;
            archive size 1m files 10;
        }
    }
}`,
    },
    'JUN-LOG-002': {
        vendor: 'junos',
        fail: `security {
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
}`,
        pass: `security {
    log {
        mode stream;
        stream SIEM {
            host {
                192.0.2.50;
            }
        }
    }
    zones {
        security-zone trust;
    }
}`,
    },
    'JUN-MGMT-002': {
        vendor: 'junos',
        fail: `system {
    services {
        ssh;
        ftp;
        web-management {
            http;
        }
    }
}`,
        pass: `system {
    services {
        ssh;
        netconf {
            ssh;
        }
        web-management {
            https {
                system-generated-certificate;
            }
        }
    }
}`,
    },
    'JUN-MGMT-003': {
        vendor: 'junos',
        // explicit "root-login allow" (unset is an info hint: default deny-password)
        fail: `system {
    services {
        ssh {
            root-login allow;
            protocol-version v2;
        }
    }
}`,
        pass: `system {
    services {
        ssh {
            root-login deny;
            protocol-version v2;
        }
    }
}`,
    },
    'JUN-MGMT-004': {
        vendor: 'junos',
        // without authentication-order only local passwords are used
        fail: `system {
    tacplus-server {
        192.0.2.10 {
            secret "$9$abc";
            source-address 192.0.2.1;
        }
    }
}`,
        pass: `system {
    authentication-order [ tacplus password ];
    tacplus-server {
        192.0.2.10 {
            secret "$9$abc";
            source-address 192.0.2.1;
        }
    }
}`,
    },
    'JUN-MGMT-005': {
        vendor: 'junos',
        fail: `snmp {
    community n0t-publ1c {
        authorization read-only;
    }
}`,
        pass: `snmp {
    v3 {
        usm {
            local-engine {
                user nms {
                    authentication-sha {
                        authentication-key "$9$abc";
                    }
                    privacy-aes128 {
                        privacy-key "$9$def";
                    }
                }
            }
        }
    }
}`,
    },
    'JUN-MGMT-006': {
        vendor: 'junos',
        fail: `system {
    ntp {
        server 192.0.2.1;
    }
}`,
        pass: `system {
    ntp {
        authentication-key 1 type sha256 value "$9$abc";
        server 192.0.2.1 key 1 prefer;
        trusted-key 1;
    }
}`,
    },
    'JUN-MGMT-008': {
        vendor: 'junos',
        fail: `system {
    ports {
        auxiliary {
            type vt100;
        }
    }
}`,
        pass: `system {
    ports {
        console {
            log-out-on-disconnect;
        }
        auxiliary {
            disable;
        }
    }
}`,
    },
    'JUN-MGMT-009': {
        vendor: 'junos',
        fail: `system {
    login {
        message "Authorized access only";
    }
}`,
        pass: `system {
    login {
        retry-options {
            tries-before-disconnect 3;
            lockout-period 10;
        }
    }
}`,
    },
    'JUN-CTRL-002': {
        vendor: 'junos',
        fail: `protocols {
    isis {
        interface ge-0/0/0.0 {
            point-to-point;
        }
        interface ge-0/0/1.0 {
            point-to-point;
        }
        interface lo0.0 {
            passive;
        }
    }
}`,
        failCount: 2,
        // the passive loopback forms no adjacency
        pass: `protocols {
    isis {
        interface ge-0/0/0.0 {
            point-to-point;
            level 2 {
                hello-authentication-key "$9$abc";
                hello-authentication-type md5;
            }
        }
        interface lo0.0 {
            passive;
        }
    }
}`,
    },
    'JUN-CTRL-003': {
        vendor: 'junos',
        fail: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
}`,
        pass: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                bfd-liveness-detection {
                    minimum-interval 300;
                }
            }
        }
    }
}`,
    },
    'JUN-DATA-002': {
        vendor: 'junos',
        fail: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 192.0.2.1/30;
            }
        }
    }
}`,
        pass: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                rpf-check;
                address 192.0.2.1/30;
            }
        }
    }
}`,
    },
    'JUN-DATA-003': {
        vendor: 'junos',
        fail: `system {
    internet-options {
        no-source-quench;
    }
}`,
        pass: `system {
    internet-options {
        no-source-quench;
        tcp-drop-synfin-set;
    }
}`,
    },
    'JUN-BGP-003': {
        vendor: 'junos',
        fail: `protocols {
    bgp {
        group IBGP {
            type internal;
            local-address 10.255.0.1;
            neighbor 10.255.0.2;
            neighbor 10.255.0.3 {
                authentication-key "$9$abc";
            }
            neighbor 10.255.0.4;
        }
    }
}`,
        failCount: 2,
        // group-level key is inherited by its neighbors
        pass: `protocols {
    bgp {
        group IBGP {
            type internal;
            local-address 10.255.0.1;
            authentication-key "$9$abc";
            neighbor 10.255.0.2;
        }
    }
}`,
    },
    'JUN-BGP-005': {
        vendor: 'junos',
        fail: `protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
        group PEERING {
            type external;
            peer-as 64998;
            neighbor 203.0.113.1;
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    bgp {
        group TRANSIT {
            type external;
            family inet {
                unicast {
                    prefix-limit {
                        maximum 1000000;
                        teardown 80;
                    }
                }
            }
            peer-as 64999;
            neighbor 198.51.100.1;
        }
    }
}`,
    },
    'JUN-BGP-006': {
        vendor: 'junos',
        // without an import policy every eBGP route is accepted
        fail: `protocols {
    bgp {
        group TRANSIT {
            type external;
            export TRANSIT-OUT;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
        group PEERING {
            type external;
            export PEERING-OUT;
            peer-as 64998;
            neighbor 203.0.113.1;
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    bgp {
        group TRANSIT {
            type external;
            import TRANSIT-IN;
            export TRANSIT-OUT;
            peer-as 64999;
            neighbor 198.51.100.1;
        }
    }
}`,
    },
    'JUN-BGP-007': {
        vendor: 'junos',
        fail: `routing-options {
    autonomous-system 65000;
}
protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 3356;
            neighbor 198.51.100.1;
        }
    }
}`,
        pass: `routing-options {
    autonomous-system 65000;
    validation {
        group RPKI {
            session 192.0.2.80;
        }
    }
}
protocols {
    bgp {
        group TRANSIT {
            type external;
            peer-as 3356;
            neighbor 198.51.100.1;
        }
    }
}`,
    },
    'JUN-BGP-008': {
        vendor: 'junos',
        fail: `routing-options {
    autonomous-system 65000;
}
protocols {
    bgp {
        group IBGP {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`,
        pass: `routing-options {
    graceful-restart;
    autonomous-system 65000;
}
protocols {
    bgp {
        group IBGP {
            type internal;
            neighbor 10.255.0.2;
        }
    }
}`,
    },
    'JUN-RE-001': {
        vendor: 'junos',
        fail: `interfaces {
    lo0 {
        unit 0 {
            family inet {
                address 10.255.0.1/32;
            }
        }
    }
}`,
        pass: `interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input PROTECT-RE;
                }
                address 10.255.0.1/32;
            }
        }
    }
}`,
    },
    'JUN-ZONE-003': {
        vendor: 'junos',
        fail: `security {
    zones {
        security-zone untrust {
            interfaces {
                ge-0/0/0.0;
            }
        }
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
            }
        }
        security-zone internet {
            interfaces {
                ge-0/0/2.0;
            }
        }
    }
}`,
        failCount: 2,
        pass: `security {
    zones {
        security-zone untrust {
            screen untrust-screen;
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}`,
    },
    'JUN-VPN-001': {
        vendor: 'junos',
        fail: `security {
    ike {
        proposal IKE-P1 {
            authentication-method pre-shared-keys;
            dh-group group2;
            encryption-algorithm aes-256-cbc;
        }
        proposal IKE-P2 {
            authentication-method pre-shared-keys;
            dh-group group14;
            encryption-algorithm aes-256-cbc;
        }
        proposal IKE-P3 {
            authentication-method pre-shared-keys;
            dh-group group5;
            encryption-algorithm aes-256-cbc;
        }
    }
}`,
        failCount: 2,
        pass: `security {
    ike {
        proposal IKE-P1 {
            authentication-method pre-shared-keys;
            dh-group group14;
            encryption-algorithm aes-256-cbc;
        }
    }
}`,
    },
    'JUN-VPN-002': {
        vendor: 'junos',
        fail: `security {
    ipsec {
        proposal IPSEC-P1 {
            protocol esp;
            authentication-algorithm hmac-sha-256-128;
            encryption-algorithm 3des-cbc;
        }
    }
}`,
        pass: `security {
    ipsec {
        proposal IPSEC-P1 {
            protocol esp;
            encryption-algorithm aes-256-gcm;
        }
    }
}`,
    },
    'JUN-VPN-003': {
        vendor: 'junos',
        fail: `security {
    ike {
        gateway GW-A {
            ike-policy IKE-POL;
            address 203.0.113.1;
            external-interface ge-0/0/0.0;
        }
    }
}`,
        pass: `security {
    ike {
        gateway GW-A {
            ike-policy IKE-POL;
            address 203.0.113.1;
            dead-peer-detection {
                interval 10;
                threshold 3;
            }
            external-interface ge-0/0/0.0;
        }
    }
}`,
    },
    'JUN-LOG-003': {
        vendor: 'junos',
        fail: `forwarding-options {
    helpers {
        bootp {
            server 192.0.2.5;
        }
    }
}`,
        pass: `forwarding-options {
    sampling {
        input {
            rate 1000;
        }
    }
}`,
    },
    'JUN-HA-001': {
        vendor: 'junos',
        fail: `chassis {
    redundancy {
        graceful-switchover;
    }
}
routing-options {
    autonomous-system 65000;
}`,
        pass: `chassis {
    redundancy {
        graceful-switchover;
    }
}
routing-options {
    nonstop-routing;
    autonomous-system 65000;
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
    'CISCO-SNMP-001': {
        vendor: 'cisco',
        fail: `snmp-server community cisco RO
`,
        pass: `snmp-server community Xk9vQ2mLpR7 RO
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
    'CISCO-CTRL-003': {
        vendor: 'cisco',
        fail: `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby 1 ip 10.0.10.1
 standby 1 authentication text hsrpkey
`,
        pass: `interface Vlan10
 ip address 10.0.10.2 255.255.255.0
 standby 1 ip 10.0.10.1
 standby 1 authentication md5 key-string hsrpkey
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
    'NET-OSPF-001': {
        vendor: 'cisco',
        fail: `interface Loopback0
 ip address 1.1.1.1 255.255.255.255
router ospf 1
 network 1.1.1.1 0.0.0.0 area 0
 network 2.2.2.2 0.0.0.0 area 0
 network 10.0.0.0 0.0.0.7 area 1
`,
        failCount: 2,
        pass: `interface Loopback0
 ip address 1.1.1.1 255.255.255.255
router ospf 1
 network 1.1.1.1 0.0.0.0 area 0
`,
    },
    'CISCO-BGP-002': {
        vendor: 'cisco',
        // Two eBGP peers without authentication (errors) and an iBGP peer (info hint).
        fail: `router bgp 65000
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65001
 neighbor 192.0.2.1 peer-group EBGP
 neighbor 192.0.2.5 remote-as 65002
 neighbor 192.0.2.5 password BgpKey2
 neighbor 192.0.2.9 remote-as 65003
 neighbor 10.0.0.2 remote-as 65000
`,
        failCount: 3,
        // The member inherits the password of its peer-group; TCP-AO counts as authentication.
        pass: `router bgp 65000
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65001
 neighbor EBGP password BgpKey1
 neighbor 192.0.2.1 peer-group EBGP
 neighbor 192.0.2.9 remote-as 65003
 neighbor 192.0.2.9 ao BGP-KEYS include-tcp-options
`,
    },
    'CISCO-BGP-003': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.5 remote-as 65002
 neighbor 192.0.2.5 ttl-security hops 1
 neighbor 192.0.2.9 remote-as 65003
`,
        failCount: 2,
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
 neighbor 192.0.2.5 remote-as 65002
 neighbor 192.0.2.9 remote-as 65003
 address-family ipv4
  neighbor 192.0.2.5 maximum-prefix 1000 80 restart 5
 exit-address-family
`,
        failCount: 2,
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
    // gecko#59: reference rules on the Cisco IOS symbol table.
    'CISCO-REF-001': {
        vendor: 'cisco',
        fail: `ip access-list extended Web
 permit tcp any any eq 80
interface GigabitEthernet0/1
 ip access-group WEB in
line vty 0 4
 access-class 10 in
`,
        failCount: 2,
        pass: `ip access-list extended WEB
 permit tcp any any eq 80
access-list 10 permit 192.0.2.0 0.0.0.255
interface GigabitEthernet0/1
 ip access-group WEB in
line vty 0 4
 access-class 10 in
`,
    },
    'CISCO-REF-002': {
        vendor: 'cisco',
        fail: `snmp-server community s3cret RO 99
route-map RM permit 10
 match ip address MISSING
`,
        failCount: 2,
        pass: `access-list 99 permit 192.0.2.10
ip access-list standard PRESENT
 permit 10.0.0.0 0.255.255.255
snmp-server community s3cret RO 99
route-map RM permit 10
 match ip address PRESENT
`,
    },
    'CISCO-REF-003': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4
  neighbor 192.0.2.1 route-map FROM-PEER in
  redistribute connected route-map CONNECTED
 exit-address-family
`,
        failCount: 2,
        pass: `route-map FROM-PEER permit 10
route-map CONNECTED permit 10
router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4
  neighbor 192.0.2.1 route-map FROM-PEER in
  redistribute connected route-map CONNECTED
 exit-address-family
`,
    },
    'CISCO-REF-004': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 prefix-list PEER-IN in
`,
        pass: `ip prefix-list PEER-IN seq 5 permit 198.51.100.0/24
router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 prefix-list PEER-IN in
`,
    },
    'CISCO-REF-005': {
        vendor: 'cisco',
        fail: `ip access-list extended OLD-FILTER
 permit ip any any
ip prefix-list STALE seq 5 permit 10.0.0.0/8
route-map ORPHAN permit 10
 match ip address prefix-list STALE
`,
        failCount: 2,
        pass: `ip access-list extended FILTER
 permit ip any any
interface GigabitEthernet0/1
 ip access-group FILTER in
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
    // ---- TS: Arista, opened from the former commercial set (gecko#60) -----
    // Partial port: eAPI HTTP enabled alongside HTTPS. HTTP without HTTPS
    // stays with ARI-API-001.
    'ARISTA-MGMT-014': {
        vendor: 'arista',
        fail: `management api http-commands
   protocol https
   protocol http
   no shutdown
`,
        pass: `management api http-commands
   protocol https
   no shutdown
`,
    },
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
   neighbor UNDERLAY peer group
   neighbor UNDERLAY remote-as 65001
   neighbor 192.0.2.1 peer group UNDERLAY
   neighbor 192.0.2.5 remote-as 65002
   neighbor 192.0.2.5 password 7 BgpKey2
   neighbor 192.0.2.9 remote-as 65003
   neighbor 10.0.0.2 remote-as 65000
`,
        // Two eBGP peers without authentication (errors) and an iBGP peer (info hint).
        failCount: 3,
        // The member inherits the password of its peer group; TCP-AO counts as authentication.
        pass: `router bgp 65000
   neighbor UNDERLAY peer group
   neighbor UNDERLAY remote-as 65001
   neighbor UNDERLAY password 7 BgpKey1
   neighbor 192.0.2.1 peer group UNDERLAY
   neighbor 192.0.2.9 remote-as 65003
   neighbor 192.0.2.9 password shared-secret profile BGP algorithm aes-128-cmac-96
`,
    },
    'ARISTA-BGP-002': {
        vendor: 'arista',
        fail: `router bgp 65000
   neighbor 192.0.2.1 remote-as 65001
   neighbor 192.0.2.5 remote-as 65002
   neighbor 192.0.2.5 ttl maximum-hops 1
   neighbor 192.0.2.9 remote-as 65003
`,
        failCount: 2,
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
   neighbor 192.0.2.5 remote-as 65002
   neighbor 192.0.2.9 remote-as 65003
   neighbor 192.0.2.9 maximum-routes 0
`,
        failCount: 2,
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
   no bgp log-neighbor-changes
`,
        // EOS logs neighbor changes by default and omits the line from running-config.
        pass: `router bgp 65000
   router-id 10.255.0.1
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
   neighbor EVPN-RR peer group
   neighbor EVPN-RR remote-as 65200
   neighbor EVPN-SECURE peer group
   neighbor EVPN-SECURE remote-as 65300
   neighbor EVPN-SECURE password 7 EvpnKey1
   address-family evpn
      neighbor EVPN-OVERLAY activate
      neighbor EVPN-RR activate
      neighbor EVPN-SECURE activate
`,
        failCount: 2,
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
    edit 2
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
    edit 3
        set srcintf "dmz"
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
        failCount: 2,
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
    'FGT-SYS-002': {
        vendor: 'fortinet',
        fail: `config system ntp
    set ntpsync disable
end
`,
        // ntpsync defaults to disable (show prints the enable); type fortiguard needs no servers
        pass: `config system ntp
    set ntpsync enable
end
`,
    },
    'FGT-SYS-004': {
        vendor: 'fortinet',
        fail: `config system global
    set admintimeout 480
end
`,
        // default admintimeout is 5 minutes
        pass: `config system global
    set hostname "fw01"
end
`,
    },
    'FGT-SYS-005': {
        vendor: 'fortinet',
        fail: `config system global
    set admin-lockout-threshold 10
end
`,
        // defaults: admin-lockout-threshold 3, strong-crypto enable
        pass: `config system global
    set hostname "fw01"
end
`,
    },
    // ---- FortiGate rules ported from the former commercial set (0001 S3b) --
    // Plain `show` omits defaults: absent settings are judged by their FortiOS default.
    'FGT-HARD-002': {
        vendor: 'fortinet',
        // both default to disable, so plain show prints an enabled one
        fail: `config system auto-install
    set auto-install-image enable
end
`,
        pass: `config system auto-install
    set auto-install-config disable
end
`,
    },
    'FGT-HARD-004': {
        vendor: 'fortinet',
        // absent: info hint (default enable up to 7.2.3, account removed in 7.2.4)
        fail: `config system global
    set admin-maintainer enable
end
`,
        pass: `config system global
    set admin-maintainer disable
end
`,
    },
    'FGT-HARD-006': {
        vendor: 'fortinet',
        fail: `config system global
    set hostname "fw01"
end
`,
        pass: `config system global
    set private-data-encryption enable
end
`,
    },
    'FGT-MGMT-004': {
        vendor: 'fortinet',
        // status enabled, but minimum-length is the default 8
        fail: `config system password-policy
    set status enable
    set min-lower-case-letter 1
    set min-upper-case-letter 1
    set min-non-alphanumeric 1
    set min-number 1
end
`,
        pass: `config system password-policy
    set status enable
    set minimum-length 12
    set min-lower-case-letter 1
    set min-upper-case-letter 1
    set min-non-alphanumeric 1
    set min-number 1
end
`,
    },
    'FGT-MGMT-005': {
        vendor: 'fortinet',
        fail: `config system global
    set admin-lockout-threshold 3
    set admin-lockout-duration 10
end
`,
        // default admin-lockout-duration is 60 seconds
        pass: `config system global
    set hostname "fw01"
end
`,
    },
    'FGT-MGMT-006': {
        vendor: 'fortinet',
        fail: `config system admin
    edit "admin"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.0.0.0
    next
    edit "ops"
        set accprofile "prof_admin"
        set two-factor fortitoken
        set fortitoken "FTKMOB0000000002"
    next
    edit "audit"
        set accprofile "prof_admin"
    next
end
`,
        failCount: 2,
        pass: `config system admin
    edit "admin"
        set accprofile "super_admin"
        set two-factor fortitoken
        set fortitoken "FTKMOB0000000001"
    next
end
`,
    },
    'FGT-MGMT-009': {
        vendor: 'fortinet',
        fail: `config system snmp community
    edit 1
        set name "public"
    next
    edit 2
        set name "x7-mon-ro"
    next
    edit 3
        set name "private"
    next
end
`,
        failCount: 2,
        pass: `config system snmp community
    edit 1
        set name "x7-mon-ro"
    next
end
`,
    },
    'FGT-MGMT-009B': {
        vendor: 'fortinet',
        // default security-level is no-auth-no-priv
        fail: `config system snmp user
    edit "nms"
        set notify-hosts 10.0.0.5
    next
    edit "nms-secure"
        set security-level auth-priv
    next
    edit "nms-auth"
        set security-level auth-no-priv
    next
end
`,
        failCount: 2,
        pass: `config system snmp user
    edit "nms"
        set notify-hosts 10.0.0.5
        set security-level auth-priv
        set auth-proto sha256
        set priv-proto aes256
    next
end
`,
    },
    'FGT-SSL-002': {
        vendor: 'fortinet',
        fail: `config firewall ssl-ssh-profile
    edit "custom-deep"
        config https
            set ports 443
            set status deep-inspection
            set min-allowed-ssl-version tls-1.0
        end
    next
end
`,
        pass: `config firewall ssl-ssh-profile
    edit "custom-deep"
        config https
            set ports 443
            set status deep-inspection
            set min-allowed-ssl-version tls-1.2
        end
    next
end
`,
    },
    'FGT-DOS-001': {
        vendor: 'fortinet',
        // default anomaly action is pass
        fail: `config firewall DoS-policy
    edit 1
        set interface "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set log enable
            next
            edit "udp_flood"
                set status enable
            next
        end
    next
    edit 2
        set interface "wan2"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set action block
            next
        end
    next
    edit 3
        set interface "wan3"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "icmp_flood"
                set status enable
            next
        end
    next
end
`,
        failCount: 2,
        pass: `config firewall DoS-policy
    edit 1
        set interface "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set log enable
                set action block
            next
        end
    next
end
`,
    },
    'FGT-SDW-002': {
        vendor: 'fortinet',
        fail: `config system sdwan
    set status enable
    config members
        edit 1
            set interface "wan1"
        next
        edit 2
            set interface "wan2"
        next
    end
end
`,
        pass: `config system sdwan
    set status enable
    config members
        edit 1
            set interface "wan1"
        next
    end
    config health-check
        edit "ping-check"
            set server "192.0.2.10"
            set members 1
        next
    end
end
`,
    },
    'FGT-VPN-003': {
        vendor: 'fortinet',
        // default ike-version is 1
        fail: `config vpn ipsec phase1-interface
    edit "to-branch"
        set interface "wan1"
        set remote-gw 198.51.100.7
    next
    edit "to-hq"
        set interface "wan1"
        set ike-version 2
        set remote-gw 198.51.100.8
    next
    edit "to-dc"
        set interface "wan1"
        set ike-version 1
        set remote-gw 198.51.100.9
    next
end
`,
        failCount: 2,
        pass: `config vpn ipsec phase1-interface
    edit "to-branch"
        set interface "wan1"
        set ike-version 2
        set remote-gw 198.51.100.7
    next
end
`,
    },
    'FGT-VPN-004': {
        vendor: 'fortinet',
        fail: `config vpn ipsec phase1-interface
    edit "to-branch"
        set interface "wan1"
        set dhgrp 14 5
    next
    edit "to-dc"
        set interface "wan1"
        set dhgrp 20 21
    next
    edit "to-lab"
        set interface "wan1"
        set dhgrp 2
    next
end
`,
        failCount: 2,
        pass: `config vpn ipsec phase1-interface
    edit "to-branch"
        set interface "wan1"
        set dhgrp 20 21
    next
end
`,
    },
    'FGT-VPN-005': {
        vendor: 'fortinet',
        fail: `config vpn ipsec phase2-interface
    edit "to-branch-p2"
        set phase1name "to-branch"
        set pfs disable
    next
    edit "to-hq-p2"
        set phase1name "to-hq"
    next
    edit "to-dc-p2"
        set phase1name "to-dc"
        set pfs disable
    next
end
`,
        failCount: 2,
        // default pfs is enable
        pass: `config vpn ipsec phase2-interface
    edit "to-branch-p2"
        set phase1name "to-branch"
    next
end
`,
    },
    'FGT-VPN-006': {
        vendor: 'fortinet',
        fail: `config vpn ssl settings
    set servercert "Fortinet_Factory"
    set ssl-min-proto-ver tls1-0
    set source-interface "wan1"
end
`,
        // defaults: login-attempt-limit 2, idle-timeout 300
        pass: `config vpn ssl settings
    set servercert "Fortinet_Factory"
    set ssl-min-proto-ver tls1-2
    set source-interface "wan1"
end
`,
    },
    'FGT-NET-003': {
        vendor: 'fortinet',
        fail: `config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.252
        set allowaccess ping https ssh
        set role wan
    next
    edit "wan2"
        set ip 198.51.100.2 255.255.255.252
        set allowaccess ping
        set role wan
    next
    edit "wan3"
        set ip 192.0.2.2 255.255.255.252
        set allowaccess http
        set role wan
    next
end
`,
        failCount: 2,
        pass: `config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.252
        set allowaccess ping
        set role wan
    next
end
`,
    },
    'FGT-POL-006': {
        vendor: 'fortinet',
        // default ssl-ssh-profile is no-inspection
        fail: `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set utm-status enable
        set av-profile "default"
    next
    edit 2
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set utm-status enable
        set ssl-ssh-profile "certificate-inspection"
        set av-profile "default"
    next
    edit 3
        set srcintf "dmz"
        set dstintf "wan1"
        set action accept
        set utm-status enable
        set ssl-ssh-profile "no-inspection"
        set webfilter-profile "default"
    next
end
`,
        failCount: 2,
        pass: `config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set utm-status enable
        set ssl-ssh-profile "certificate-inspection"
        set av-profile "default"
    next
end
`,
    },
    // ---- TS: MikroTik RouterOS (S3a port, decision 0001) -------------------
    // Compact `/export` omits default values, so a missing property means the
    // RouterOS default. Some pass fixtures use `/export terse` or wrapped lines.
    'MIK-SYS-001': {
        vendor: 'mikrotik',
        fail: `/system identity
set name=MikroTik
`,
        // terse export: one line per command, path included
        pass: `/system identity set name=edge-rtr-01
`,
    },
    'MIK-SYS-002': {
        vendor: 'mikrotik',
        fail: `/system ntp client
set mode=unicast
`,
        pass: `/system ntp client
set enabled=yes
/system ntp client servers
add address=pool.ntp.org
`,
    },
    'MIK-SYS-003': {
        vendor: 'mikrotik',
        fail: `/ip dns
set cache-size=4096KiB
`,
        // no static servers, but the DHCP client learns them (use-peer-dns defaults to yes)
        pass: `/ip dhcp-client
add interface=ether1
/ip dns
set allow-remote-requests=yes
`,
    },
    'MIK-SEC-001': {
        vendor: 'mikrotik',
        fail: `/ip service
set telnet disabled=no
set ssh port=2222
set ftp disabled=no
set www disabled=yes
set api disabled=yes
`,
        // a service without a line keeps its default (enabled): see mikrotik-rules.test.ts
        failCount: 2,
        // api-ssl and www-ssl are separate services from api and www
        pass: `/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set api disabled=yes
set api-ssl certificate=router-cert
set www-ssl certificate=router-cert disabled=no
`,
    },
    'MIK-SEC-002': {
        vendor: 'mikrotik',
        // ssh has no line: default port 22
        fail: `/ip service
set telnet disabled=yes
`,
        pass: `/ip service
set telnet disabled=yes
set ssh port=2222
`,
    },
    'MIK-SEC-003': {
        vendor: 'mikrotik',
        // `/export verbose` prints an unrestricted winbox as address=""
        fail: `/ip service
set winbox address="" disabled=no port=8291
`,
        pass: `/ip service
set winbox address=192.168.88.0/24
`,
    },
    'MIK-SEC-004': {
        vendor: 'mikrotik',
        fail: `/user
set admin password=changeme
`,
        pass: `/user
add group=full name=netadmin
set [ find name=admin ] disabled=yes
`,
    },
    'MIK-SEC-005': {
        vendor: 'mikrotik',
        fail: `/ip ssh
set host-key-type=ed25519
`,
        pass: `/ip ssh
set host-key-type=ed25519 strong-crypto=yes
`,
    },
    'MIK-SEC-006': {
        vendor: 'mikrotik',
        fail: `/snmp
set enabled=yes
/snmp community
add addresses=10.0.0.0/8 name=public
add addresses=10.0.0.0/8 authentication-protocol=SHA1 encryption-protocol=AES name=monitor security=private
add addresses=10.0.0.0/8 name=legacy
`,
        failCount: 2,
        pass: `/snmp
set enabled=yes
/snmp community
set [ find default=yes ] disabled=yes
add addresses=10.0.0.0/8 authentication-protocol=SHA1 encryption-protocol=AES name=nms security=private
`,
    },
    'MIK-SEC-007': {
        vendor: 'mikrotik',
        fail: `/tool mac-server mac-winbox
set allowed-interface-list=all
`,
        pass: `/tool mac-server mac-winbox
set allowed-interface-list=LAN
`,
    },
    'MIK-SEC-008': {
        vendor: 'mikrotik',
        fail: `/tool mac-server ping
set enabled=yes
`,
        pass: `/tool mac-server ping
set enabled=no
`,
    },
    'MIK-SEC-009': {
        vendor: 'mikrotik',
        fail: `/ip neighbor discovery-settings
set discover-interface-list=all
`,
        pass: `/ip neighbor discovery-settings
set discover-interface-list=LAN
`,
    },
    'MIK-SEC-010': {
        vendor: 'mikrotik',
        fail: `/ip cloud
set ddns-enabled=yes
`,
        pass: `/ip cloud
set ddns-enabled=no update-time=no
`,
    },
    'MIK-SEC-011': {
        vendor: 'mikrotik',
        fail: `/ip proxy
set enabled=yes port=8080
`,
        pass: `/ip proxy
set port=8080
`,
    },
    'MIK-SEC-012': {
        vendor: 'mikrotik',
        fail: `/ip socks
set enabled=yes
`,
        pass: `/ip socks
set enabled=no
`,
    },
    'MIK-SEC-013': {
        vendor: 'mikrotik',
        fail: `/ip upnp
set enabled=yes
`,
        pass: `/ip upnp
set enabled=no
`,
    },
    'MIK-SEC-014': {
        vendor: 'mikrotik',
        fail: `/ip dns
set allow-remote-requests=yes servers=192.0.2.53
`,
        // a LAN resolver behind the default configuration's input-chain default drop
        pass: `/ip dns
set allow-remote-requests=yes servers=192.0.2.53
/ip firewall filter
add action=accept chain=input connection-state=established,related,untracked
add action=drop chain=input comment="defconf: drop all not coming from LAN" \\
    in-interface-list=!LAN
`,
    },
    'MIK-SEC-015': {
        vendor: 'mikrotik',
        fail: `/system note
set note="MikroTik RouterOS 7.16 lab router"
`,
        // show-at-login defaults to yes
        pass: `/system note
set note="Authorized access only. Activity is logged."
`,
    },
    'MIK-FW-001': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=accept chain=input protocol=icmp
`,
        // terse export
        pass: `/ip firewall filter add action=accept chain=input connection-state=established,related
/ip firewall filter add action=drop chain=input in-interface-list=!LAN
`,
    },
    'MIK-FW-002': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
`,
        pass: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
add action=drop chain=forward connection-state=invalid
`,
    },
    'MIK-FW-003': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=accept chain=input connection-state=established,related
add chain=input protocol=icmp
add chain=forward protocol=udp
`,
        failCount: 2,
        pass: `/ip firewall filter
add action=accept chain=input protocol=icmp
`,
    },
    'MIK-FW-004': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
add action=accept chain=input connection-state=established,related
add action=drop chain=forward
add action=accept chain=forward connection-state=established,related
`,
        failCount: 2,
        // a targeted blocklist drop and an invalid drop may come first
        pass: `/ip firewall filter
add action=drop chain=input src-address-list=blocklist
add action=drop chain=input connection-state=invalid
add action=accept chain=input connection-state=established,related
add action=drop chain=input in-interface-list=!LAN
`,
    },
    'MIK-FW-005': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
`,
        // connection-state on a wrapped line
        pass: `/ip firewall filter
add action=drop chain=input comment="defconf: drop invalid" \\
    connection-state=invalid
`,
    },
    'MIK-FW-006': {
        vendor: 'mikrotik',
        fail: `/ip firewall raw
add action=notrack chain=prerouting dst-address=10.0.0.0/8
`,
        // MikroTik's own examples name the list bad_ipv4
        pass: `/ip firewall raw
add action=drop chain=prerouting src-address-list=bad_ipv4
`,
    },
    'MIK-FW-007': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=accept chain=forward connection-state=established,related
`,
        pass: `/ip firewall filter
add action=accept chain=forward connection-state=established,related
add action=drop chain=forward connection-nat-state=!dstnat connection-state=new in-interface-list=WAN
`,
    },
    'MIK-FW-008': {
        vendor: 'mikrotik',
        fail: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
add action=drop chain=forward log=yes
add action=drop chain=forward in-interface-list=WAN
`,
        failCount: 2,
        pass: `/ip firewall filter
add action=drop chain=input connection-state=invalid
add action=drop chain=input in-interface-list=!LAN log=yes log-prefix=INPUT-DROP
`,
    },
    'MIK-NAT-001': {
        vendor: 'mikrotik',
        fail: `/ip firewall nat
add action=masquerade chain=srcnat
add action=masquerade chain=srcnat out-interface-list=WAN
add action=masquerade chain=srcnat src-address=10.0.0.0/8
`,
        failCount: 2,
        // the default configuration masquerades on the WAN interface list
        pass: `/ip firewall nat
add action=masquerade chain=srcnat comment="defconf: masquerade" \\
    ipsec-policy=out,none out-interface-list=WAN
`,
    },
    'MIK-NAT-002': {
        vendor: 'mikrotik',
        fail: `/ip firewall nat
add action=dst-nat chain=dstnat to-addresses=192.168.88.10
add action=dst-nat chain=dstnat dst-port=443 protocol=tcp to-addresses=192.168.88.20
add action=dst-nat chain=dstnat to-addresses=192.168.88.30
`,
        failCount: 2,
        pass: `/ip firewall nat
add action=dst-nat chain=dstnat dst-port=443 in-interface-list=WAN protocol=tcp to-addresses=192.168.88.10
`,
    },
    'MIK-IF-001': {
        vendor: 'mikrotik',
        fail: `/interface ethernet
set [ find default-name=ether1 ] name=wan
set [ find default-name=ether2 ] comment="LAN uplink" name=lan
set [ find default-name=ether3 ] name=dmz
`,
        failCount: 2,
        pass: `/interface ethernet
set [ find default-name=ether1 ] comment="ISP uplink" name=wan
set [ find default-name=ether8 ] disabled=yes
`,
    },
    'MIK-IF-002': {
        vendor: 'mikrotik',
        fail: `/interface bridge
add name=bridge1 protocol-mode=none
add name=bridge2
add name=bridge3 protocol-mode=none
`,
        failCount: 2,
        // protocol-mode defaults to rstp; bridge ports are not bridges
        pass: `/interface bridge
add name=bridge1
/interface bridge port
add bridge=bridge1 interface=ether2
`,
    },
    'MIK-RTR-001': {
        vendor: 'mikrotik',
        fail: `/ip route
add dst-address=0.0.0.0/0 gateway=192.0.2.1
add comment="Lab" dst-address=10.10.0.0/16 gateway=10.0.0.1
add dst-address=10.20.0.0/16 gateway=10.0.0.2
`,
        failCount: 2,
        pass: `/ip route
add comment="Default via ISP" disabled=no distance=1 dst-address=0.0.0.0/0 \\
    gateway=192.0.2.1 routing-table=main
`,
    },
    'MIK-RTR-002': {
        vendor: 'mikrotik',
        fail: `/routing bgp connection
add as=65000 local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add as=65000 comment="ISP B" local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002
add as=65000 local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp connection
add as=65000 comment="ISP-A transit" local.role=ebgp name=isp-a \\
    remote.address=192.0.2.1 .as=65001
`,
    },
    'MIK-RTR-003': {
        vendor: 'mikrotik',
        fail: `/routing ospf instance
add disabled=no name=default-v2
`,
        // RouterOS 6 terse form
        pass: `/routing ospf instance set [ find default=yes ] router-id=10.255.0.1
`,
    },
    'MIK-ADDR-001': {
        vendor: 'mikrotik',
        fail: `/ip address
add address=192.168.88.1/24 interface=bridge network=192.168.88.0
add address=192.0.2.2/30 comment="WAN" interface=ether1 network=192.0.2.0
add address=10.0.0.1/24 interface=ether2 network=10.0.0.0
`,
        failCount: 2,
        pass: `/ip address
add address=192.168.88.1/24 comment=defconf interface=bridge network=\\
    192.168.88.0
`,
    },
    'MIK-TOOL-001': {
        vendor: 'mikrotik',
        fail: `/tool bandwidth-server
set authenticate=no
`,
        pass: `/tool bandwidth-server
set enabled=no
`,
    },
    'MIK-TOOL-002': {
        vendor: 'mikrotik',
        fail: `/tool mac-server
set allowed-interface-list=all
`,
        pass: `/tool mac-server
set allowed-interface-list=LAN
/tool mac-server ping
set enabled=no
`,
    },
    'MIK-BGP-001': {
        vendor: 'mikrotik',
        fail: `/routing bgp connection
add as=65000 local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add as=65000 local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002 tcp-md5-key=s3cret
add as=65000 local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp connection
add as=65000 local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001 \\
    tcp-md5-key=s3cr3t-key
`,
    },
    'MIK-BGP-002': {
        vendor: 'mikrotik',
        fail: `/routing bgp connection
add as=65000 local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add as=65000 input.limit-process-routes-ipv4=1000000 local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002
add as=65000 local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        // RouterOS 7 prints input.limit-process-routes-ipv4 as .limit-... after input.filter
        pass: `/routing bgp connection
add as=65000 input.filter=bgp-in .limit-process-routes-ipv4=1000 \\
    local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
`,
    },
    'MIK-BGP-003': {
        vendor: 'mikrotik',
        fail: `/routing bgp connection
add as=65000 input.filter=bgp-in local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add as=65000 input.filter=bgp-in local.role=ebgp name=isp-b output.filter-chain=bgp-out remote.address=192.0.2.5 .as=65002
add as=65000 local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp connection
add as=65000 input.filter=bgp-in local.role=ebgp name=isp-a \\
    output.filter-chain=bgp-out remote.address=192.0.2.1 .as=65001
`,
    },
    'MIK-VPN-001': {
        vendor: 'mikrotik',
        fail: `/ip ipsec profile
set [ find default=yes ] enc-algorithm=aes-128,3des
add enc-algorithm=aes-256 hash-algorithm=sha256 name=strong
add enc-algorithm=des hash-algorithm=md5 name=legacy
`,
        failCount: 2,
        pass: `/ip ipsec profile
add dh-group=ecp256 enc-algorithm=aes-256 hash-algorithm=sha256 name=site-b
`,
    },
    'MIK-VPN-002': {
        vendor: 'mikrotik',
        fail: `/ip ipsec proposal
add auth-algorithms=md5 enc-algorithms=aes-256-cbc name=legacy
add auth-algorithms=sha256 enc-algorithms=aes-256-cbc name=strong
add auth-algorithms=sha1 enc-algorithms=3des name=old
`,
        failCount: 2,
        // GCM needs no separate auth algorithm
        pass: `/ip ipsec proposal
add auth-algorithms=null enc-algorithms=aes-256-gcm name=site-b pfs-group=ecp256
`,
    },
    'MIK-VLAN-001': {
        vendor: 'mikrotik',
        fail: `/interface bridge
add name=bridge1
add name=bridge2 vlan-filtering=yes
add name=bridge3
/interface bridge port
add bridge=bridge1 interface=ether2 pvid=20
add bridge=bridge2 interface=ether3 pvid=30
add bridge=bridge3 interface=ether4 pvid=40
`,
        failCount: 2,
        // a bridge without VLANs has nothing to filter
        pass: `/interface bridge
add name=bridge-trunk vlan-filtering=yes
add name=bridge-lan
/interface bridge vlan
add bridge=bridge-trunk tagged=bridge-trunk,ether1 vlan-ids=20
`,
    },
    'MIK-HA-001': {
        vendor: 'mikrotik',
        fail: `/interface vrrp
add interface=bridge name=vrrp1 version=2 vrid=10
add authentication=ah interface=bridge name=vrrp2 password=s3cret version=2 vrid=20
add interface=bridge name=vrrp3 version=2 vrid=30
`,
        failCount: 2,
        // VRRPv3 (the default version) has no authentication
        pass: `/interface vrrp
add interface=bridge name=vrrp1 vrid=10
`,
    },
    'MIK-HA-002': {
        vendor: 'mikrotik',
        fail: `/routing ospf interface-template
add area=backbone-v2 interfaces=ether5 type=ptp
add area=backbone-v2 auth=md5 auth-id=1 auth-key=s3cret interfaces=ether6 type=ptp
add area=backbone-v2 interfaces=ether7 type=ptp
`,
        failCount: 2,
        // a passive interface forms no adjacency
        pass: `/routing ospf interface-template
add area=backbone-v2 interfaces=lo passive
add area=backbone-v2 auth=sha256 auth-id=1 auth-key=ospf-key interfaces=ether5
`,
    },
    'MIK-LOG-001': {
        vendor: 'mikrotik',
        fail: `/system logging action
set 0 memory-lines=5000
`,
        // the factory "remote" action is number 3
        pass: `/system logging action
set 3 remote=192.0.2.50
`,
    },
    // ---- FortiGate (one finding per offending entry, gecko#62) ------------
    'FGT-ADMIN-001': {
        vendor: 'fortinet',
        fail: `config system admin
    edit "netops"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
    next
    edit "admin"
        set accprofile "super_admin"
    next
    edit "audit"
        set accprofile "prof_admin"
    next
end
`,
        failCount: 2,
        pass: `config system admin
    edit "netops"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
    next
end
`,
    },
    'FGT-IF-001': {
        vendor: 'fortinet',
        fail: `config system interface
    edit "port1"
        set alias "lan"
        set allowaccess ping https ssh
    next
    edit "port2"
        set alias "wan"
        set allowaccess ping telnet
    next
    edit "port3"
        set alias "dmz"
        set allowaccess telnet
    next
end
`,
        failCount: 2,
        pass: `config system interface
    edit "port1"
        set alias "lan"
        set allowaccess ping https ssh
    next
end
`,
    },
    'FGT-IF-002': {
        vendor: 'fortinet',
        fail: `config system interface
    edit "port1"
        set alias "lan"
        set allowaccess ping https ssh
    next
    edit "port2"
        set alias "wan"
        set allowaccess ping http
    next
    edit "port3"
        set alias "dmz"
        set allowaccess http https
    next
end
`,
        failCount: 2,
        pass: `config system interface
    edit "port1"
        set alias "lan"
        set allowaccess ping https ssh
    next
end
`,
    },
    'FGT-IF-003': {
        vendor: 'fortinet',
        fail: `config system interface
    edit "port1"
        set alias "lan"
    next
    edit "port2"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "port3"
        set ip 198.51.100.1 255.255.255.0
    next
end
`,
        failCount: 2,
        pass: `config system interface
    edit "port1"
        set description "LAN uplink"
    next
end
`,
    },
    'FGT-POL-002': {
        vendor: 'fortinet',
        fail: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
        set av-profile "default"
    next
    edit 2
        set name "dns"
        set srcaddr "LAN"
        set dstaddr "DNS"
        set action accept
        set service "DNS"
    next
    edit 3
        set name "ntp"
        set srcaddr "LAN"
        set dstaddr "NTP"
        set action accept
        set service "NTP"
    next
    edit 4
        set name "block"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
    next
end
`,
        failCount: 2,
        pass: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
        set av-profile "default"
    next
end
`,
    },
    'FGT-POL-003': {
        vendor: 'fortinet',
        fail: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
    next
    edit 2
        set name "any-any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 3
        set name "any-web"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
    next
end
`,
        failCount: 2,
        pass: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
    next
end
`,
    },
    'FGT-POL-004': {
        vendor: 'fortinet',
        fail: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
    next
    edit 2
        set srcaddr "LAN"
        set dstaddr "DNS"
        set action accept
        set service "DNS"
    next
    edit 3
        set srcaddr "LAN"
        set dstaddr "NTP"
        set action accept
        set service "NTP"
    next
end
`,
        failCount: 2,
        pass: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
    next
    edit 2
        set srcaddr "LAN"
        set dstaddr "DNS"
        set action accept
        set service "DNS"
        set comments "Resolvers"
    next
end
`,
    },
    'FGT-POL-005': {
        vendor: 'fortinet',
        fail: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
    next
    edit 2
        set name "lan-out"
        set srcaddr "LAN"
        set dstaddr "WAN"
        set action accept
        set service "ALL"
    next
    edit 3
        set name "dmz-out"
        set srcaddr "DMZ"
        set dstaddr "WAN"
        set action accept
        set service "ALL"
    next
end
`,
        failCount: 2,
        pass: `config firewall policy
    edit 1
        set name "web"
        set srcaddr "LAN"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
    next
end
`,
    },
    'FGT-VPN-001': {
        vendor: 'fortinet',
        fail: `config vpn ipsec phase1-interface
    edit "hq"
        set interface "wan1"
        set proposal aes256-sha256
        set remote-gw 192.0.2.10
    next
    edit "legacy-a"
        set interface "wan1"
        set proposal des-md5 3des-sha1
        set remote-gw 192.0.2.20
    next
    edit "legacy-b"
        set interface "wan1"
        set proposal 3des-sha256
        set remote-gw 192.0.2.30
    next
end
`,
        failCount: 2,
        pass: `config vpn ipsec phase1-interface
    edit "hq"
        set interface "wan1"
        set proposal aes256-sha256
        set remote-gw 192.0.2.10
    next
end
`,
    },
    'FGT-VPN-002': {
        vendor: 'fortinet',
        fail: `config vpn ipsec phase1-interface
    edit "hq"
        set interface "wan1"
        set dpd on-idle
        set remote-gw 192.0.2.10
    next
    edit "branch-a"
        set interface "wan1"
        set dpd disable
        set remote-gw 192.0.2.20
    next
    edit "branch-b"
        set interface "wan1"
        set dpd disable
        set remote-gw 192.0.2.30
    next
end
`,
        failCount: 2,
        // dpd defaults to on-demand, so an absent dpd passes
        pass: `config vpn ipsec phase1-interface
    edit "hq"
        set interface "wan1"
        set dpd on-idle
        set remote-gw 192.0.2.10
    next
    edit "branch-a"
        set interface "wan1"
        set remote-gw 192.0.2.20
    next
end
`,
    },
    // ---- JunOS (one finding per offending entry, gecko#62) ----------------
    'JUN-IF-001': {
        vendor: 'junos',
        fail: `interfaces {
    ge-0/0/0 {
        description "Uplink";
        unit 0;
    }
    ge-0/0/1 {
        unit 0;
    }
    ge-0/0/2 {
        unit 0;
    }
    lo0 {
        unit 0;
    }
}`,
        failCount: 2,
        pass: `interfaces {
    ge-0/0/0 {
        description "Uplink";
        unit 0;
    }
    lo0 {
        unit 0;
    }
}`,
    },
    'JUN-OSPF-001': {
        vendor: 'junos',
        fail: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
        area 0.0.0.1 {
            stub;
        }
        area 0.0.0.2 {
            nssa;
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
}`,
    },
    'JUN-POL-001': {
        vendor: 'junos',
        fail: `policy-options {
    policy-statement EXPORT {
        term STATIC {
            from protocol static;
            then accept;
        }
        term DIRECT {
            from protocol direct;
        }
    }
    policy-statement EMPTY {
        from protocol bgp;
    }
}`,
        failCount: 2,
        pass: `policy-options {
    policy-statement EXPORT {
        term STATIC {
            from protocol static;
            then accept;
        }
        term REST {
            then reject;
        }
    }
}`,
    },
    'JUN-FW-001': {
        vendor: 'junos',
        fail: `firewall {
    family inet {
        filter PROTECT-RE {
            term SSH {
                from protocol tcp;
                then accept;
            }
            term DENY {
                then discard;
            }
        }
        filter MGMT {
            term SNMP {
                then accept;
            }
        }
        filter EDGE {
            term BGP {
                then accept;
            }
        }
    }
}`,
        failCount: 2,
        pass: `firewall {
    family inet {
        filter PROTECT-RE {
            term SSH {
                from protocol tcp;
                then accept;
            }
            term DENY {
                then discard;
            }
        }
    }
}`,
    },
    'JUN-SNMP-001': {
        vendor: 'junos',
        fail: `snmp {
    community s3cr3t-ro {
        authorization read-only;
    }
    community public {
        authorization read-only;
    }
    community private {
        authorization read-write;
    }
}`,
        failCount: 2,
        pass: `snmp {
    community s3cr3t-ro {
        authorization read-only;
    }
}`,
    },
    // ---- VyOS (one finding per offending entry, gecko#62) -----------------
    'VYOS-SYS-004': {
        vendor: 'vyos',
        fail: `system {
    login {
        user vyos {
            authentication {
                encrypted-password $6$abc
            }
        }
        user ops {
            full-name "Operations"
        }
        user dev {
            authentication {
                otp-key ABC
            }
        }
    }
}`,
        failCount: 2,
        pass: `system {
    login {
        user vyos {
            authentication {
                public-keys admin@host {
                    type ssh-ed25519
                }
            }
        }
    }
}`,
    },
    'VYOS-IF-001': {
        vendor: 'vyos',
        fail: `interfaces {
    ethernet eth0 {
        address 192.0.2.1/24
        description "WAN"
    }
    ethernet eth1 {
        address 10.0.1.1/24
    }
    ethernet eth2 {
        address 10.0.2.1/24
    }
}`,
        failCount: 2,
        pass: `interfaces {
    ethernet eth0 {
        address 192.0.2.1/24
        description "WAN"
    }
}`,
    },
    'VYOS-IF-002': {
        vendor: 'vyos',
        fail: `interfaces {
    ethernet eth0 {
        address 192.0.2.1/24
        description "WAN"
    }
    ethernet eth1 {
        description "spare one"
    }
    ethernet eth2 {
        description "spare two"
    }
}`,
        failCount: 2,
        pass: `interfaces {
    ethernet eth0 {
        address 192.0.2.1/24
        description "WAN"
    }
}`,
    },
    'VYOS-FW-001': {
        vendor: 'vyos',
        fail: `firewall {
    name WAN_IN {
        default-action drop
    }
    name LAN_IN {
        rule 10 {
            action accept
        }
    }
    name DMZ_IN {
        rule 10 {
            action accept
        }
    }
}`,
        failCount: 2,
        pass: `firewall {
    name WAN_IN {
        default-action drop
    }
}`,
    },
    'VYOS-FW-002': {
        vendor: 'vyos',
        fail: `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
            state established enable
        }
        rule 20 {
            protocol icmp
        }
        rule 30 {
            protocol tcp
        }
    }
}`,
        failCount: 2,
        pass: `firewall {
    name WAN_IN {
        default-action drop
        rule 10 {
            action accept
            state established enable
        }
    }
}`,
    },
    'VYOS-NAT-001': {
        vendor: 'vyos',
        fail: `nat {
    source {
        rule 100 {
            outbound-interface eth0
            translation {
                address masquerade
            }
        }
        rule 110 {
            translation {
                address masquerade
            }
        }
        rule 120 {
            translation {
                address 192.0.2.10
            }
        }
    }
}`,
        failCount: 2,
        pass: `nat {
    source {
        rule 100 {
            outbound-interface eth0
            translation {
                address masquerade
            }
        }
    }
}`,
    },
    'VYOS-NAT-002': {
        vendor: 'vyos',
        fail: `nat {
    source {
        rule 100 {
            outbound-interface eth0
            translation {
                address masquerade
            }
        }
        rule 110 {
            outbound-interface eth0
        }
    }
    destination {
        rule 10 {
            inbound-interface eth0
        }
    }
}`,
        failCount: 2,
        pass: `nat {
    source {
        rule 100 {
            outbound-interface eth0
            translation {
                address masquerade
            }
        }
    }
}`,
    },
    'VYOS-VPN-001': {
        vendor: 'vyos',
        fail: `vpn {
    ipsec {
        ike-group IKE-OK {
            proposal 1 {
                encryption aes256
            }
        }
        ike-group IKE-OLD {
            proposal 1 {
                encryption 3des
            }
        }
        esp-group ESP-OLD {
            proposal 1 {
                encryption des
            }
        }
    }
}`,
        failCount: 2,
        pass: `vpn {
    ipsec {
        ike-group IKE-OK {
            proposal 1 {
                encryption aes256
            }
        }
    }
}`,
    },
    'VYOS-VPN-002': {
        vendor: 'vyos',
        fail: `interfaces {
    wireguard wg0 {
        address 10.10.0.1/24
        description "VPN"
        peer site-a {
            allowed-ips 10.20.0.0/24
        }
        peer site-b {
            public-key abc
        }
        peer site-c {
            public-key def
        }
    }
}`,
        failCount: 2,
        pass: `interfaces {
    wireguard wg0 {
        address 10.10.0.1/24
        description "VPN"
        peer site-a {
            allowed-ips 10.20.0.0/24
        }
    }
}`,
    },
    'VYOS-BGP-002': {
        vendor: 'vyos',
        fail: `protocols {
    bgp {
        system-as 65000
        neighbor 192.0.2.1 {
            description "ISP A"
            remote-as 64500
        }
        neighbor 192.0.2.2 {
            remote-as 64501
        }
        neighbor 192.0.2.3 {
            remote-as 64502
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    bgp {
        system-as 65000
        neighbor 192.0.2.1 {
            description "ISP A"
            remote-as 64500
        }
    }
}`,
    },
    'VYOS-OSPF-001': {
        vendor: 'vyos',
        fail: `protocols {
    ospf {
        area 0 {
            network 10.0.0.0/24
        }
        area 1 {
            area-type stub
        }
        area 2 {
            area-type nssa
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    ospf {
        area 0 {
            network 10.0.0.0/24
        }
    }
}`,
    },
    'VYOS-HA-001': {
        vendor: 'vyos',
        fail: `high-availability {
    vrrp {
        group LAN {
            interface eth1
            preempt-delay 180
            vrid 10
        }
        group DMZ {
            interface eth2
            vrid 20
        }
        group MGMT {
            interface eth3
            vrid 30
        }
    }
}`,
        failCount: 2,
        pass: `high-availability {
    vrrp {
        group LAN {
            interface eth1
            preempt-delay 180
            vrid 10
        }
    }
}`,
    },
    // ---- Huawei VRP (one finding per offending entry, gecko#62) -----------
    'HUAWEI-SYS-003': {
        vendor: 'huawei',
        fail: `snmp-agent
 community read public
 community write private
`,
        failCount: 2,
        pass: `snmp-agent
 sys-info version v3
`,
    },
    'HUAWEI-BGP-002': {
        vendor: 'huawei',
        fail: `bgp 65000
 router-id 10.255.0.1
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 description ISP-A
 peer 192.0.2.5 as-number 65002
 peer 192.0.2.9 as-number 65003
`,
        failCount: 2,
        pass: `bgp 65000
 router-id 10.255.0.1
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 description ISP-A
`,
    },
    // ---- Huawei VRP: ported from the former commercial set (decision 0001 S3b)
    'HUAWEI-BGP-003': {
        vendor: 'huawei',
        fail: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 password cipher %^%#key%^%#
 peer 192.0.2.5 as-number 65002
 peer 10.255.0.2 as-number 65000
`,
        failCount: 2,
        // 192.0.2.10 has no key of its own but inherits the group's.
        pass: `bgp 65000
 group EBGP external
 peer EBGP as-number 65001
 peer EBGP password cipher %^%#key%^%#
 peer 192.0.2.10 group EBGP
 peer 10.255.0.2 as-number 65000
 peer 10.255.0.2 keychain IBGP-KEYS
`,
    },
    'HUAWEI-BGP-004': {
        vendor: 'huawei',
        fail: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.5 as-number 65002
 peer 192.0.2.5 valid-ttl-hops 1
 peer 192.0.2.9 as-number 65003
`,
        failCount: 2,
        // iBGP peers over loopbacks are multi-hop; GTSM is required of eBGP peers only.
        pass: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 valid-ttl-hops 1
 peer 10.255.0.2 as-number 65000
`,
    },
    'HUAWEI-BGP-005': {
        vendor: 'huawei',
        fail: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.5 as-number 65002
 #
 ipv4-family unicast
  peer 192.0.2.1 enable
  peer 192.0.2.5 enable
`,
        failCount: 2,
        // route-limit is set in the address family view.
        pass: `bgp 65000
 peer 192.0.2.1 as-number 65001
 #
 ipv4-family unicast
  peer 192.0.2.1 enable
  peer 192.0.2.1 route-limit 1000 80
`,
    },
    'HUAWEI-BGP-006': {
        vendor: 'huawei',
        fail: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.5 as-number 65002
 #
 ipv4-family unicast
  peer 192.0.2.1 enable
  peer 192.0.2.5 enable
`,
        failCount: 2,
        pass: `bgp 65000
 peer 192.0.2.1 as-number 65001
 #
 ipv4-family unicast
  peer 192.0.2.1 enable
  peer 192.0.2.1 route-policy ISP-IN import
`,
    },
    'HUAWEI-BGP-007': {
        vendor: 'huawei',
        fail: `bgp 65000
 router-id 10.255.0.1
`,
        pass: `bgp 65000
 router-id 10.255.0.1
 graceful-restart
`,
    },
    'HUAWEI-OSPF-003': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
#
ospf 1 router-id 10.255.0.1
 area 0.0.0.0
  network 10.0.0.0 0.0.0.3
`,
        // Interface authentication on every interface in the area counts.
        pass: `interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
 ospf authentication-mode hmac-sha256 1 cipher %^%#key%^%#
#
ospf 1 router-id 10.255.0.1
 area 0.0.0.0
  network 10.0.0.0 0.0.0.3
`,
    },
    'HUAWEI-ISIS-001': {
        vendor: 'huawei',
        fail: `isis 1
 network-entity 49.0001.0100.0000.0001.00
`,
        pass: `isis 1
 is-level level-1
 network-entity 49.0001.0100.0000.0001.00
 area-authentication-mode md5 cipher %^%#key%^%#
`,
    },
    'HUAWEI-ISIS-002': {
        vendor: 'huawei',
        fail: `isis 1
 network-entity 49.0001.0100.0000.0001.00
 domain-authentication-mode simple cipher %^%#key%^%#
`,
        pass: `isis 1
 network-entity 49.0001.0100.0000.0001.00
 domain-authentication-mode hmac-sha256 key-id 1 cipher %^%#key%^%#
`,
    },
    'HUAWEI-VRRP-001': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 10.1.10.2 255.255.255.0
 vrrp vrid 1 virtual-ip 10.1.10.1
 vrrp vrid 1 authentication-mode md5 %^%#key%^%#
 vrrp vrid 2 virtual-ip 10.1.10.254
 vrrp vrid 3 virtual-ip 10.1.10.253
 vrrp vrid 3 authentication-mode simple %^%#key%^%#
`,
        failCount: 2,
        pass: `interface Vlanif10
 ip address 10.1.10.2 255.255.255.0
 vrrp vrid 1 virtual-ip 10.1.10.1
 vrrp vrid 1 authentication-mode md5 %^%#key%^%#
`,
    },
    'HUAWEI-IF-005': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
 icmp redirect send
`,
        // Disabled in the system view for every interface.
        pass: `undo icmp redirect send
#
interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
`,
    },
    'HUAWEI-IF-006': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 10.1.10.1 255.255.255.0
 ip directed-broadcast enable
`,
        pass: `interface Vlanif10
 ip address 10.1.10.1 255.255.255.0
 undo ip directed-broadcast enable
`,
    },
    'HUAWEI-IF-007': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 10.1.10.1 255.255.255.0
 arp-proxy enable
`,
        // A Layer 2 port has no ARP proxy.
        pass: `interface GigabitEthernet0/0/2
 port link-type access
#
interface Vlanif10
 ip address 10.1.10.1 255.255.255.0
 undo arp proxy enable
`,
    },
    'HUAWEI-IF-008': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
 urpf strict
`,
    },
    'HUAWEI-IF-009': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 description To-ISP-A
 ip address 192.0.2.1 255.255.255.252
`,
        // "SWAN" is not "WAN": descriptions are matched by whole word.
        pass: `interface GigabitEthernet0/0/1
 description To-ISP-A
 undo lldp enable
#
interface GigabitEthernet0/0/2
 description SWAN-LAKE-OFFICE
`,
    },
    'HUAWEI-NTP-001': {
        vendor: 'huawei',
        fail: `ntp-service authentication enable
ntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher %^%#key%^%#
ntp-service reliable authentication-keyid 1
ntp-service unicast-server 10.0.0.1 authentication-keyid 1
ntp-service unicast-server 10.0.0.2
ntp-service unicast-server 10.0.0.3
`,
        failCount: 2,
        pass: `ntp-service authentication enable
ntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher %^%#key%^%#
ntp-service reliable authentication-keyid 1
ntp-service unicast-server 10.0.0.1 authentication-keyid 1
`,
    },
    'HUAWEI-CTRL-001': {
        vendor: 'huawei',
        fail: `cpu-defend policy POLICY1
 undo auto-defend enable
`,
        pass: `cpu-defend policy POLICY1
 auto-defend enable
`,
    },
    'HUAWEI-AAA-003': {
        vendor: 'huawei',
        fail: `hwtacacs-server template TAC
 hwtacacs-server authentication 10.1.1.1
 hwtacacs-server authentication 10.1.1.2 secondary shared-key cipher %^%#key%^%#
 hwtacacs-server authorization 10.1.1.1
`,
        failCount: 2,
        pass: `hwtacacs-server template TAC
 hwtacacs-server authentication 10.1.1.1
 hwtacacs-server authentication 10.1.1.2 secondary
 hwtacacs-server shared-key cipher %^%#key%^%#
`,
    },
    'HUAWEI-AAA-004': {
        vendor: 'huawei',
        fail: `hwtacacs-server template TAC
 hwtacacs-server authentication 10.1.1.1
 hwtacacs-server shared-key cipher %^%#key%^%#
`,
        pass: `hwtacacs-server template TAC
 hwtacacs-server authentication 10.1.1.1
 hwtacacs-server authentication 10.1.1.2 secondary
 hwtacacs-server shared-key cipher %^%#key%^%#
`,
    },
    'HUAWEI-SYS-005': {
        vendor: 'huawei',
        fail: `sysname CORE-RT01
`,
        pass: `sysname CORE-RT01
#
header login information "Authorized access only"
`,
    },
    'HUAWEI-SYS-006': {
        vendor: 'huawei',
        fail: `snmp-agent usm-user v3 monitor authentication-mode sha cipher %^%#key%^%# privacy-mode aes128 cipher %^%#key%^%#
`,
        // "sha2-256" is not SHA-1.
        pass: `snmp-agent usm-user v3 monitor authentication-mode sha2-256 cipher %^%#key%^%# privacy-mode aes256 cipher %^%#key%^%#
`,
    },
    // ---- Nokia SR OS: ported from the former commercial set (decision 0001 S3b)
    'NOKIA-MGMT-001': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            ssh {
                preserve-key true
            }
        }
    }
}`,
        pass: `configure {
    system {
        security {
            aaa {
                remote-servers {
                    tacplus {
                        server 1 {
                            address 10.0.0.5
                            secret "x" hash2
                        }
                    }
                }
            }
        }
    }
}`,
    },
    'NOKIA-MGMT-002': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            ssh {
                server-cipher-list-v2 {
                    cipher 190 {
                        name aes256-ctr
                    }
                    cipher 205 {
                        name 3des-cbc
                    }
                    cipher 210 {
                        name blowfish-cbc
                    }
                }
            }
        }
    }
}`,
        failCount: 2,
        pass: `configure {
    system {
        security {
            ssh {
                server-cipher-list-v2 {
                    cipher 190 {
                        name aes256-ctr
                    }
                    cipher 192 {
                        name aes192-ctr
                    }
                }
            }
        }
    }
}`,
    },
    'NOKIA-MGMT-003': {
        vendor: 'nokia',
        fail: `configure
    system
        security
            snmp
                community "public" r version both
            exit
        exit
    exit
exit`,
        // A BGP policy community is not an SNMP community.
        pass: `configure
    system
        security
            snmp
                access group "NMS" security-model usm security-level privacy read "iso" write "no-security"
                community "Xk9#monitor" r version both
            exit
        exit
    exit
    router
        policy-options
            community "public" members "65000:100"
        exit
    exit
exit`,
    },
    'NOKIA-MGMT-004': {
        vendor: 'nokia',
        fail: `configure {
    system {
        time {
            ntp {
                admin-state enable
                authentication-key 1 {
                    key "x" hash2
                    type message-digest
                }
                server 10.0.0.1 router-instance "Base" {
                    key-id 1
                }
                server 10.0.0.2 router-instance "Base" {
                }
                server 10.0.0.3 router-instance "Base" {
                    prefer true
                }
            }
        }
    }
}`,
        failCount: 2,
        pass: `configure {
    system {
        time {
            ntp {
                admin-state enable
                authentication-key 1 {
                    key "x" hash2
                    type message-digest
                }
                server 10.0.0.1 router-instance "Base" {
                    key-id 1
                }
            }
        }
    }
}`,
    },
    'NOKIA-MGMT-005': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            ssh {
                preserve-key true
            }
        }
    }
}`,
        pass: `configure {
    system {
        security {
            management-access-filter {
                ip-filter {
                    default-action drop
                    entry 10 {
                        match {
                            src-ip {
                                address 10.10.0.0/16
                            }
                        }
                        action accept
                    }
                }
            }
        }
    }
}`,
    },
    'NOKIA-CTRL-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        ospf 0 {
            admin-state enable
            area 0.0.0.0 {
                interface "system" {
                    passive true
                }
                interface "to-r2" {
                    interface-type point-to-point
                }
                interface "to-r3" {
                    interface-type point-to-point
                }
                interface "to-r4" {
                    authentication-keychain "OSPF-KEYS"
                }
            }
        }
    }
}`,
        failCount: 2,
        pass: `configure {
    router "Base" {
        ospf 0 {
            admin-state enable
            area 0.0.0.0 {
                interface "system" {
                    passive true
                }
                interface "to-r2" {
                    authentication-keychain "OSPF-KEYS"
                }
            }
        }
    }
}`,
    },
    'NOKIA-CTRL-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        isis 0 {
            admin-state enable
            level 2 {
                wide-metrics-only true
            }
        }
    }
}`,
        pass: `configure {
    router "Base" {
        isis 0 {
            admin-state enable
            level 2 {
                authentication-keychain "ISIS-KEYS"
            }
        }
    }
}`,
    },
    'NOKIA-CTRL-003': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        ldp {
            interface-parameters {
                interface "to-r2" {
                }
            }
        }
    }
}`,
        pass: `configure {
    router "Base" {
        ldp {
            interface-parameters {
                interface "to-r2" {
                }
            }
            tcp-session-parameters {
                authentication-keychain "LDP-KEYS"
            }
        }
    }
}`,
    },
    'NOKIA-CTRL-004': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        rsvp {
            admin-state enable
            interface "system" {
            }
            interface "to-r2" {
            }
            interface "to-r3" {
            }
        }
    }
}`,
        failCount: 2,
        pass: `configure {
    router "Base" {
        rsvp {
            admin-state enable
            interface "to-r2" {
                authentication-keychain "RSVP-KEYS"
            }
        }
    }
}`,
    },
    'NOKIA-BGP-005': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        bgp {
            router-id 10.255.0.1
        }
    }
}`,
        pass: `configure {
    router "Base" {
        bgp {
            router-id 10.255.0.1
            graceful-restart {
                restart-time 120
            }
        }
    }
}`,
    },
    'NOKIA-BGP-006': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                peer-as 65001
            }
            group "IBGP" {
                peer-as 65000
                authentication-keychain "IBGP-KEYS"
            }
            neighbor "192.0.2.1" {
                group "ISP"
            }
            neighbor "192.0.2.5" {
                group "ISP"
            }
            neighbor "10.255.0.2" {
                group "IBGP"
            }
        }
    }
}`,
        failCount: 2,
        // Classic CLI: neighbors inside the group inherit its keychain.
        pass: `configure
    router
        autonomous-system 65000
        bgp
            group "ISP"
                peer-as 65001
                auth-keychain "ISP-KEYS"
                neighbor 192.0.2.1
                exit
            exit
            no shutdown
        exit
    exit
exit`,
    },
    'NOKIA-BGP-007': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                peer-as 65001
            }
            neighbor "192.0.2.1" {
                group "ISP"
            }
            neighbor "192.0.2.5" {
                group "ISP"
            }
            neighbor "192.0.2.9" {
                group "ISP"
                ttl-security 255
            }
        }
    }
}`,
        failCount: 2,
        // Internal neighbors are multi-hop and need no GTSM.
        pass: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                peer-as 65001
                ttl-security 255
            }
            group "IBGP" {
                peer-as 65000
            }
            neighbor "192.0.2.1" {
                group "ISP"
            }
            neighbor "10.255.0.2" {
                group "IBGP"
            }
        }
    }
}`,
    },
    'NOKIA-BGP-008': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            ebgp-default-reject-policy {
                import false
            }
            group "ISP" {
                type external
            }
            neighbor "192.0.2.1" {
                group "ISP"
                peer-as 65001
            }
            neighbor "192.0.2.5" {
                group "ISP"
                peer-as 65002
            }
        }
    }
}`,
        failCount: 2,
        pass: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                type external
                import {
                    policy ["ISP-IN"]
                }
            }
            neighbor "192.0.2.1" {
                group "ISP"
                peer-as 65001
            }
        }
    }
}`,
    },
    'NOKIA-BGP-009': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                peer-as 65001
            }
            neighbor "192.0.2.1" {
                group "ISP"
            }
            neighbor "192.0.2.5" {
                group "ISP"
            }
        }
    }
}`,
        failCount: 2,
        // A group-level prefix-limit covers its neighbors.
        pass: `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "ISP" {
                peer-as 65001
                prefix-limit ipv4 {
                    maximum 1000
                }
            }
            neighbor "192.0.2.1" {
                group "ISP"
            }
        }
    }
}`,
    },
    'NOKIA-CPM-001': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            cpm-filter {
                ip-filter {
                    entry 10 {
                        action {
                            accept
                        }
                    }
                }
            }
        }
    }
}`,
        pass: `configure {
    system {
        security {
            cpm-filter {
                default-action drop
                ip-filter {
                    admin-state enable
                    entry 10 {
                        action {
                            accept
                        }
                    }
                }
            }
        }
    }
}`,
    },
    'NOKIA-CPM-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        interface "to-isp" {
            port 1/1/1
        }
    }
}`,
        pass: `configure {
    router "Base" {
        interface "system" {
        }
        interface "to-isp" {
            port 1/1/1
            cpu-protection 10
        }
    }
}`,
    },
    'NOKIA-CPM-003': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            cpm-filter {
                ip-filter {
                    admin-state enable
                }
            }
        }
    }
}`,
        pass: `configure {
    system {
        security {
            cpm-filter {
                default-action drop
            }
        }
    }
}`,
    },
    'NOKIA-DATA-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        interface "to-isp" {
            port 1/1/1
        }
    }
}`,
        pass: `configure {
    router "Base" {
        interface "to-isp" {
            port 1/1/1
            ingress {
                filter {
                    ip "10"
                }
            }
        }
    }
}`,
    },
    'NOKIA-URPF-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        interface "to-isp" {
            port 1/1/1
        }
    }
}`,
        // OSPF's reference to the interface is not the interface itself.
        pass: `configure {
    router "Base" {
        interface "to-isp" {
            port 1/1/1
            ipv4 {
                urpf-check {
                    mode strict
                }
            }
        }
        ospf 0 {
            area 0.0.0.0 {
                interface "to-isp" {
                }
            }
        }
    }
}`,
    },
    'NOKIA-VPRN-001': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vprn "CUST-A" {
            customer "1"
            interface "lan" {
            }
        }
    }
}`,
        pass: `configure {
    service {
        vprn "CUST-A" {
            customer "1"
            bgp-ipvpn {
                mpls {
                    route-distinguisher "65000:100"
                    vrf-target {
                        community "target:65000:100"
                    }
                }
            }
        }
    }
}`,
    },
    'NOKIA-VPRN-002': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vprn "CUST-A" {
            customer "1"
            grt-leaking {
                grt-lookup true
            }
        }
    }
}`,
        pass: `configure {
    service {
        vprn "CUST-A" {
            customer "1"
            grt-leaking {
                grt-lookup true
                export-grt ["LEAK-OUT"]
            }
        }
    }
}`,
    },
    'NOKIA-HA-001': {
        vendor: 'nokia',
        fail: `configure {
    redundancy {
        multi-chassis {
            peer 10.0.0.2 {
                admin-state enable
                mc-lag {
                    admin-state enable
                }
            }
        }
    }
}`,
        pass: `configure {
    redundancy {
        multi-chassis {
            peer 10.0.0.2 {
                admin-state enable
                authentication-key "x" hash2
                mc-lag {
                    admin-state enable
                }
            }
        }
    }
}`,
    },
    'NOKIA-HA-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        bgp {
            group "ISP" {
                peer-as 65001
            }
        }
    }
}`,
        pass: `configure {
    router "Base" {
        bgp {
            group "ISP" {
                peer-as 65001
                bfd-liveness true
            }
        }
    }
}`,
    },
    'NOKIA-LOG-002': {
        vendor: 'nokia',
        fail: `configure {
    log {
        syslog "1" {
            address 10.0.0.9
        }
    }
}`,
        pass: `configure {
    log {
        snmp-trap-group "90" {
            trap-target "nms" {
                address 10.0.0.10
            }
        }
    }
}`,
    },
    'NOKIA-LOG-003': {
        vendor: 'nokia',
        fail: `configure {
    log {
        syslog "1" {
            address 10.0.0.9
        }
    }
}`,
        pass: `configure {
    log {
        log-events {
            security event 2001 {
                generate true
            }
        }
    }
}`,
    },
    'NOKIA-LOG-004': {
        vendor: 'nokia',
        fail: `configure {
    log {
        syslog "1" {
            address 10.0.0.9
        }
    }
}`,
        pass: `configure {
    log {
        accounting-policy 10 {
            record service-ingress-octets
        }
    }
}`,
    },
    'NOKIA-LAG-003': {
        vendor: 'nokia',
        fail: `configure {
    lag "lag-1" {
        admin-state enable
        port 1/1/1 {
        }
    }
}`,
        // A disabled LAG (the MD-CLI default) is not judged.
        pass: `configure {
    lag "lag-1" {
        admin-state enable
        lacp {
            mode active
        }
    }
    lag "lag-2" {
        port 1/1/2 {
        }
    }
}`,
    },
    // ---- PAN-OS (one finding per offending entry, gecko#62) ---------------
    'PAN-SEC-001': {
        vendor: 'paloalto',
        fail: `rulebase {
    security {
        rules {
            good { action allow; log-end yes; }
            bad-one { action allow; log-end no; }
            bad-two { action deny; log-end no; }
            default-log-end { action allow; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    security {
        rules {
            good { action allow; log-end yes; }
        }
    }
}`,
    },
    'PAN-SEC-002': {
        vendor: 'paloalto',
        fail: `rulebase {
    security {
        rules {
            web { action allow; profile-setting { group best-practices; } }
            dns { action allow; }
            ntp { action allow; }
            block { action deny; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    security {
        rules {
            web { action allow; profile-setting { group best-practices; } }
            block { action deny; }
        }
    }
}`,
    },
    'PAN-SEC-003': {
        vendor: 'paloalto',
        fail: `rulebase {
    security {
        rules {
            web { application web-browsing; action allow; }
            any-one { application any; action allow; }
            any-two { application any; action allow; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    security {
        rules {
            web { application web-browsing; action allow; }
            block { application any; action deny; }
        }
    }
}`,
    },
    'PAN-SEC-004': {
        vendor: 'paloalto',
        fail: `rulebase {
    security {
        rules {
            narrow { source 10.0.0.0/8; destination any; service any; action allow; }
            any-any { source any; destination any; service any; action allow; }
            any-web { source any; destination any; service service-http; action allow; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    security {
        rules {
            narrow { source 10.0.0.0/8; destination any; service any; action allow; }
        }
    }
}`,
    },
    'PAN-SEC-005': {
        vendor: 'paloalto',
        fail: `rulebase {
    security {
        rules {
            web { description "Web access"; action allow; }
            dns { action allow; }
            ntp { action allow; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    security {
        rules {
            web { description "Web access"; action allow; }
        }
    }
}`,
    },
    'PAN-ZONE-001': {
        vendor: 'paloalto',
        fail: `zone {
    trust { network { layer3 ethernet1/3; zone-protection-profile strict; } }
    untrust { network { layer3 ethernet1/1; } }
    dmz { network { layer3 ethernet1/2; } }
}`,
        failCount: 2,
        pass: `zone {
    trust { network { layer3 [ ethernet1/2 ]; zone-protection-profile strict; } }
    untrust { network { layer3 [ ethernet1/1 ]; zone-protection-profile strict; } }
}`,
    },
    'PAN-NAT-001': {
        vendor: 'paloalto',
        fail: `rulebase {
    nat {
        rules {
            outbound { description "Internet egress"; }
            dmz-web { to dmz; }
            dmz-mail { to dmz; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    nat {
        rules {
            outbound { description "Internet egress"; }
        }
    }
}`,
    },
    'PAN-NET-001': {
        vendor: 'paloalto',
        fail: `network {
    virtual-router {
        default {
            routing-table { ip { static-route { default-route { destination 0.0.0.0/0; } } } }
        }
        lab {
            interface ethernet1/3;
        }
        guest {
            routing-table { ip { static-route { internal { destination 10.0.0.0/8; } } } }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    virtual-router {
        default {
            routing-table { ip { static-route { default-route { destination 0.0.0.0/0; } } } }
        }
    }
}`,
    },
    'PAN-PROF-001': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`,
        failCount: 1,
        pass: `profiles {
    wildfire-analysis {
        wf-forward { rules { all { application any; file-type any; direction both; analysis public-cloud; } } }
    }
}
profile-group {
    builtin { wildfire-analysis [ default ]; }
}`,
    },
    'PAN-PROF-002': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`,
        failCount: 1,
        pass: `profiles {
    url-filtering {
        corp-web { block [ malware phishing command-and-control ]; }
    }
}
profile-group {
    builtin { url-filtering [ default ]; }
}`,
    },
    'PAN-PROF-003': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`,
        failCount: 1,
        pass: `profiles {
    virus {
        corp-av { decoder { http { action reset-both; wildfire-action reset-both; } } }
    }
}
profile-group {
    builtin { virus [ default ]; }
}`,
    },
    'PAN-PROF-004': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`,
        failCount: 1,
        pass: `profiles {
    spyware {
        corp-as { rules { critical { severity [ critical high ]; action { reset-both; } } } }
    }
}
profile-group {
    builtin { spyware [ strict ]; }
}`,
    },
    'PAN-PROF-005': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile { mgmt { https yes; } }
    }
}
profiles {
    data-filtering { pci { rules { cc { data-object credit-card; } } } }
}`,
        failCount: 1,
        pass: `profiles {
    vulnerability {
        corp-vp { rules { critical { severity [ critical high ]; action { reset-both; } } } }
    }
}
profile-group {
    builtin { vulnerability [ strict ]; }
}`,
    },
    // ---- PAN-OS rules ported from the former commercial set (decision 0001 S3b)
    'PAN-MGMT-001': {
        vendor: 'paloalto',
        fail: `mgt-config {
    password-complexity {
        enabled no;
        minimum-length 12;
    }
}`,
        pass: `mgt-config {
    password-complexity {
        enabled yes;
        minimum-length 12;
        minimum-uppercase-letters 1;
    }
}`,
    },
    'PAN-MGMT-002': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        snmp-setting {
            access-setting {
                version {
                    v2c {
                        snmp-community-string public;
                    }
                }
            }
        }
    }
}`,
        pass: `deviceconfig {
    system {
        snmp-setting {
            access-setting {
                version {
                    v3 {
                        users {
                            monitor { view all-view; authpwd "-AQ==hash"; privpwd "-AQ==hash"; }
                        }
                    }
                }
            }
        }
    }
}`,
    },
    'PAN-MGMT-003': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        interface-management-profile {
            mgmt-secure { https yes; ssh yes; ping yes; }
            legacy-web { http yes; https yes; }
            legacy-cli { telnet yes; ssh yes; }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    profiles {
        interface-management-profile {
            mgmt-secure { https yes; ssh yes; ping yes; }
            ping-only { ping yes; http no; telnet no; }
        }
    }
}`,
    },
    'PAN-DEC-001': {
        vendor: 'paloalto',
        fail: `profiles {
    decryption {
        strict { ssl-protocol-settings { min-version tls1-2; max-version max; } }
        legacy-tls { ssl-protocol-settings { min-version tls1-0; enc-algo-rc4 no; enc-algo-3des no; } }
        cli-made { ssl-forward-proxy { block-expired-certificate yes; } }
    }
}`,
        failCount: 2,
        pass: `profiles {
    decryption {
        strict { ssl-protocol-settings { min-version tls1-2; max-version max; enc-algo-rc4 no; enc-algo-3des no; } }
        gui-made { ssl-protocol-settings { min-version tls1-2; max-version max; enc-algo-rc4 yes; enc-algo-3des yes; } }
        tls13 { ssl-protocol-settings { min-version tls1-3; } }
    }
}`,
    },
    'PAN-DEC-002': {
        vendor: 'paloalto',
        fail: `rulebase {
    decryption {
        rules {
            decrypt-web { description "Outbound web"; action decrypt; }
            decrypt-all { action decrypt; }
            no-decrypt-finance { action no-decrypt; }
        }
    }
}`,
        failCount: 2,
        pass: `rulebase {
    decryption {
        rules {
            decrypt-web { description "Outbound web"; action decrypt; }
        }
    }
}`,
    },
    'PAN-VPN-001': {
        vendor: 'paloalto',
        fail: `network {
    ike {
        crypto-profiles {
            ike-crypto-profiles {
                default { encryption [ aes-128-cbc 3des ]; hash sha1; dh-group group2; }
                strong { encryption aes-256-cbc; hash sha256; dh-group group14; }
                legacy { encryption aes-256-cbc; hash [ sha256 md5 ]; dh-group group5; }
                unused-weak { encryption des; hash md5; dh-group group1; }
            }
        }
        gateway {
            branch-a { protocol { ikev1 { ike-crypto-profile legacy; } } peer-address { ip 198.51.100.1; } }
            branch-b { peer-address { ip 198.51.100.2; } }
            branch-c { protocol { version ikev2; ikev2 { ike-crypto-profile strong; } } peer-address { ip 198.51.100.3; } }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    ike {
        crypto-profiles {
            ike-crypto-profiles {
                default { encryption [ aes-128-cbc 3des ]; hash sha1; dh-group group2; }
                strong { encryption aes-256-cbc; hash sha256; dh-group group14; }
            }
        }
        gateway {
            branch-a { protocol { ikev1 { ike-crypto-profile strong; } } peer-address { ip 198.51.100.1; } }
        }
    }
}`,
    },
    'PAN-VPN-002': {
        vendor: 'paloalto',
        fail: `network {
    ike {
        crypto-profiles {
            ipsec-crypto-profiles {
                default { esp { encryption [ aes-128-cbc 3des ]; authentication sha1; } dh-group group2; }
                strong { esp { encryption aes-256-gcm; authentication none; } dh-group group14; }
                legacy { esp { encryption [ aes-256-cbc des ]; authentication sha256; } dh-group group14; }
            }
        }
    }
    tunnel {
        ipsec {
            branch-a { auto-key { ike-gateway { branch-a; } ipsec-crypto-profile legacy; } }
            branch-b { auto-key { ike-gateway { branch-b; } } }
            branch-c { auto-key { ike-gateway { branch-c; } ipsec-crypto-profile strong; } }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    ike {
        crypto-profiles {
            ipsec-crypto-profiles {
                default { esp { encryption [ aes-128-cbc 3des ]; authentication sha1; } dh-group group2; }
                strong { esp { encryption aes-256-gcm; authentication none; } dh-group group14; }
            }
        }
    }
    tunnel {
        ipsec {
            branch-a { auto-key { ike-gateway { branch-a; } ipsec-crypto-profile strong; } }
        }
    }
}`,
    },
    'PAN-DOS-001': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        zone-protection-profile {
            strict { flood { tcp-syn { enable yes; syn-cookies { alarm-rate 10000; activate-rate 0; maximal-rate 1000000; } } } }
            syn-off { flood { tcp-syn { enable no; } udp { enable yes; } } }
            all-off { flood { tcp-syn { enable no; } udp { enable no; } icmp { enable no; } } }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    profiles {
        zone-protection-profile {
            strict { flood { tcp-syn { enable yes; syn-cookies { alarm-rate 10000; activate-rate 0; maximal-rate 1000000; } } } }
            red { flood { tcp-syn { enable yes; red { alarm-rate 10000; activate-rate 10000; maximal-rate 40000; } } udp { enable yes; } } }
        }
    }
}`,
    },
    'PAN-DOS-002': {
        vendor: 'paloalto',
        fail: `network {
    profiles {
        zone-protection-profile {
            strict {
                scan {
                    8001 { action { block-ip { track-by source; duration 3600; } } interval 2; threshold 100; }
                    8002 { action { alert; } }
                }
            }
            flood-only { flood { tcp-syn { enable yes; } } }
            scan-allowed { scan { 8003 { action { allow; } } } }
        }
    }
}`,
        failCount: 2,
        pass: `network {
    profiles {
        zone-protection-profile {
            strict {
                scan {
                    8001 { action { block-ip { track-by source; duration 3600; } } interval 2; threshold 100; }
                }
            }
            alert-default { scan { 8002 { interval 10; threshold 100; } } }
        }
    }
}`,
    },
    'PAN-UID-001': {
        vendor: 'paloalto',
        fail: `zone {
    trust { network { layer3 [ ethernet1/2 ]; } enable-user-identification yes; }
    untrust { network { layer3 [ ethernet1/1 ]; } enable-user-identification yes; }
    wan2 { network { layer3 [ ethernet1/3 ]; } enable-user-identification yes; }
    outside-dmz { network { layer3 [ ethernet1/4 ]; } enable-user-identification no; }
}`,
        failCount: 2,
        pass: `zone {
    trust { network { layer3 [ ethernet1/2 ]; } enable-user-identification yes; }
    untrust { network { layer3 [ ethernet1/1 ]; } }
    software { network { layer3 [ ethernet1/5 ]; } enable-user-identification yes; }
}`,
    },
    'PAN-HA-002': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    high-availability {
        enabled yes;
        group {
            group-id 1;
            peer-ip 10.255.0.2;
            mode { active-passive; }
            election-option { device-priority 100; heartbeat-backup no; }
        }
        interface {
            ha1 { port ethernet1/7; ip-address 10.255.0.1; netmask 255.255.255.252; }
            ha2 { port ethernet1/8; }
        }
    }
}`,
        pass: `deviceconfig {
    high-availability {
        enabled yes;
        group {
            group-id 1;
            peer-ip 10.255.0.2;
            mode { active-passive; }
        }
        interface {
            ha1 { port ethernet1/7; ip-address 10.255.0.1; netmask 255.255.255.252; }
            ha1-backup { port ethernet1/9; ip-address 10.255.1.1; netmask 255.255.255.252; }
            ha2 { port ethernet1/8; }
        }
    }
}`,
    },
    'PAN-HA-003': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    high-availability {
        enabled yes;
        group {
            group-id 1;
            peer-ip 10.255.0.2;
            monitoring {
                link-monitoring { enabled no; link-group { uplinks { interface [ ethernet1/1 ethernet1/2 ]; } } }
            }
        }
    }
}`,
        pass: `deviceconfig {
    high-availability {
        enabled yes;
        group {
            group-id 1;
            peer-ip 10.255.0.2;
            monitoring {
                link-monitoring { enabled yes; link-group { uplinks { interface [ ethernet1/1 ethernet1/2 ]; failure-condition any; } } }
            }
        }
    }
}`,
    },
    'PAN-LOG-001': {
        vendor: 'paloalto',
        fail: `shared {
    log-settings {
        syslog {
            siem { server { siem-1 { server 192.0.2.10; transport UDP; port 514; } } }
        }
        profiles {
            local-only { match-list { traffic { log-type traffic; filter "All Logs"; send-to-panorama no; } } }
        }
    }
}`,
        pass: `shared {
    log-settings {
        syslog {
            siem { server { siem-1 { server 192.0.2.10; transport UDP; port 514; } } }
        }
        profiles {
            default { match-list { traffic { log-type traffic; filter "All Logs"; send-syslog siem; } } }
        }
    }
}`,
    },
    'PAN-UPD-001': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        update-schedule {
            threats { recurring { daily { at 01:00; action download-and-install; } } }
            anti-virus { recurring { none; } }
        }
    }
}`,
        pass: `deviceconfig {
    system {
        update-schedule {
            threats { recurring { every-30-mins { at 5; action download-and-install; } } }
            anti-virus { recurring { hourly { at 10; action download-and-install; } } }
            wildfire { recurring { real-time; } }
        }
    }
}`,
    },
    'PAN-PROF-006': {
        vendor: 'paloalto',
        fail: `profiles {
    virus {
        strict-av { decoder { http { action reset-both; } } }
    }
}`,
        pass: `profiles {
    file-blocking {
        block-risky {
            rules { block-exe { application any; file-type [ exe dll bat ]; direction both; action block; } }
        }
    }
}`,
    },
    // ---- Cumulus Linux rules ported from the former commercial set (decision 0001 S3b)
    'CUM-MGMT-001': {
        vendor: 'cumulus',
        fail: `auto eth0
iface eth0 inet dhcp
`,
        pass: `auto eth0
iface eth0 inet dhcp
    vrf mgmt
`,
    },
    'CUM-IF-004': {
        vendor: 'cumulus',
        fail: `auto swp51
iface swp51
    alias Uplink-to-Spine1
    mtu 1500
`,
        // No mtu line: ifupdown2 applies its 9216 default.
        pass: `auto swp51
iface swp51
    alias Uplink-to-Spine1
`,
    },
    'CUM-IF-005': {
        vendor: 'cumulus',
        fail: `auto swp10
iface swp10
    bridge-access 100
`,
        pass: `auto swp10
iface swp10
    bridge-access 100
    mstpctl-portrestrrole yes
`,
    },
    'CUM-VLAN-003': {
        vendor: 'cumulus',
        fail: `auto swp10
iface swp10
    bridge-access 1

auto br_default
iface br_default
    bridge-ports swp10 swp11
    bridge-vids 1 10-20
    bridge-vlan-aware yes
`,
        failCount: 2,
        pass: `auto swp10
iface swp10
    bridge-access 10

auto br_default
iface br_default
    bridge-ports swp10 swp11
    bridge-vids 10 20
    bridge-pvid 1
    bridge-vlan-aware yes
`,
    },
    'CUM-MLAG-002': {
        vendor: 'cumulus',
        fail: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal
`,
        pass: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal
    clagd-backup-ip 10.10.10.2 vrf mgmt
    clagd-sys-mac 44:38:39:FF:00:AA
`,
    },
    'CUM-MLAG-003': {
        vendor: 'cumulus',
        fail: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal
    clagd-sys-mac 00:11:22:33:44:55
`,
        pass: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal
    clagd-sys-mac 44:38:39:FF:00:AA
`,
    },
    'CUM-MLAG-004': {
        vendor: 'cumulus',
        fail: `auto bond1
iface bond1
    bond-slaves swp1
    clag-id 70000
`,
        pass: `auto bond1
iface bond1
    bond-slaves swp1
    clag-id 1
`,
    },
    'CUM-MLAG-005': {
        vendor: 'cumulus',
        fail: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal

auto vlan10
iface vlan10
    address 10.1.10.2/24
    vlan-raw-device br_default
    vlan-id 10
`,
        pass: `auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal

auto vlan10
iface vlan10
    address 10.1.10.2/24
    address-virtual 00:00:5e:00:01:01 10.1.10.1/24
    vlan-raw-device br_default
    vlan-id 10
`,
    },
    'CUM-BGP-004': {
        vendor: 'cumulus',
        fail: `router bgp 65101
 bgp router-id 10.0.0.11
 neighbor swp51 interface remote-as external
 neighbor swp52 interface remote-as external
`,
        failCount: 2,
        pass: `router bgp 65101
 bgp router-id 10.0.0.11
 neighbor fabric peer-group
 neighbor fabric remote-as external
 neighbor fabric bfd
 neighbor swp51 interface peer-group fabric
 neighbor swp52 interface peer-group fabric
`,
    },
    'CUM-BGP-005': {
        vendor: 'cumulus',
        fail: `router bgp 65101
 bgp bestpath as-path multipath-relax
 neighbor swp51 interface remote-as external
 address-family ipv4 unicast
  maximum-paths 1
 exit-address-family
`,
        pass: `router bgp 65101
 bgp bestpath as-path multipath-relax
 neighbor swp51 interface remote-as external
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
`,
    },
    'CUM-EVPN-001': {
        vendor: 'cumulus',
        fail: `auto lo
iface lo inet loopback
    address 10.0.0.11/32

auto vni10
iface vni10
    bridge-access 10
    vxlan-id 10
`,
        pass: `auto lo
iface lo inet loopback
    address 10.0.0.11/32
    vxlan-local-tunnelip 10.0.0.11

auto vni10
iface vni10
    bridge-access 10
    vxlan-id 10
`,
    },
    'CUM-EVPN-002': {
        vendor: 'cumulus',
        fail: `auto vni10
iface vni10
    bridge-access 10
    bridge-arp-nd-suppress off
    bridge-learning on
    mstpctl-bpduguard yes
    vxlan-id 10
`,
        failCount: 2,
        pass: `auto vni10
iface vni10
    bridge-access 10
    bridge-arp-nd-suppress on
    bridge-learning off
    mstpctl-bpduguard yes
    vxlan-id 10
`,
    },
    'CUM-EVPN-003': {
        vendor: 'cumulus',
        fail: `auto vni10
iface vni10
    bridge-access 10
    mstpctl-portbpdufilter no
    vxlan-id 10
`,
        pass: `auto vni10
iface vni10
    bridge-access 10
    mstpctl-portbpdufilter yes
    vxlan-id 10
`,
    },
    'CUM-EVPN-004': {
        vendor: 'cumulus',
        fail: `auto vni10
iface vni10
    bridge-access 10
`,
        pass: `auto vni10
iface vni10
    bridge-access 10
    vxlan-id 10
`,
    },
    'CUM-EVPN-005': {
        vendor: 'cumulus',
        fail: `auto lo
iface lo inet loopback
    address 10.0.0.11/32
    vxlan-local-tunnelip 10.0.0.11

auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal

auto vni10
iface vni10
    vxlan-id 10
`,
        pass: `auto lo
iface lo inet loopback
    address 10.0.0.11/32
    vxlan-local-tunnelip 10.0.0.11
    clagd-vxlan-anycast-ip 10.0.0.112

auto peerlink.4094
iface peerlink.4094
    clagd-peer-ip linklocal

auto vni10
iface vni10
    vxlan-id 10
`,
    },
    'CUM-DATA-001': {
        vendor: 'cumulus',
        fail: `nv set interface swp1 bridge domain br_default access 10
nv set interface swp2 bridge domain br_default access 20
nv set interface swp2 storm-control broadcast 400
`,
        pass: `nv set interface swp1-2 bridge domain br_default access 10
nv set interface swp1-2 storm-control broadcast 400
`,
    },
    // ---- Aruba AOS-CX: ported from the former commercial set (decision 0001 S3b)
    'ARU-HARD-001': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
no usb
interface 1/1/1
    no shutdown
`,
    },
    'ARU-HARD-002': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
password complexity
    enable
    minimum-length 8
    lowercase-count 0
interface 1/1/1
    no shutdown
`,
        failCount: 2,
        pass: `hostname core-sw-01
password complexity
    enable
    minimum-length 14
interface 1/1/1
    no shutdown
`,
    },
    'ARU-HARD-003': {
        vendor: 'aoscx',
        fail: `hostname switch
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
interface 1/1/1
    no shutdown
`,
    },
    'ARU-HARD-004': {
        vendor: 'aoscx',
        fail: `ntp server 10.0.0.1 iburst
ntp server 10.0.0.2
ntp enable
interface 1/1/1
    no shutdown
`,
        failCount: 2,
        pass: `ntp authentication
ntp authentication-key 1 sha1 ciphertext AQBapQ==
ntp trusted-key 1
ntp server 10.0.0.1 key 1 iburst
ntp enable
interface 1/1/1
    no shutdown
`,
    },
    'ARU-HARD-006': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
banner motd !
Authorized access only
!
interface 1/1/1
    no shutdown
`,
    },
    'ARU-MGMT-001': {
        vendor: 'aoscx',
        fail: `ssh server vrf default
ssh server vrf mgmt
`,
        failCount: 1,
        pass: `ssh server vrf mgmt
`,
    },
    'ARU-MGMT-004': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
aaa authentication limit-login-attempts 10 lockout-time 60
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
aaa authentication limit-login-attempts 3 lockout-time 300
interface 1/1/1
    no shutdown
`,
    },
    'ARU-MGMT-005': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
cli-session
    timeout 0
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
cli-session
    timeout 15
interface 1/1/1
    no shutdown
`,
    },
    'ARU-L2-001': {
        vendor: 'aoscx',
        fail: `dhcpv4-snooping
vlan 10
vlan 20
    dhcpv4-snooping
vlan 30
interface 1/1/1
    no shutdown
    vlan access 10
interface 1/1/2
    no shutdown
    vlan access 20
interface 1/1/3
    no shutdown
    vlan access 30
`,
        failCount: 2,
        pass: `dhcp-snooping
vlan 10
    dhcp-snooping
vlan 20
    dhcpv4-snooping
interface 1/1/1
    no shutdown
    vlan access 10
interface 1/1/2
    no shutdown
    vlan access 20
`,
    },
    'ARU-L2-002': {
        vendor: 'aoscx',
        fail: `vlan 10
vlan 20
interface 1/1/1
    no shutdown
    vlan access 10
interface 1/1/2
    no shutdown
    vlan access 20
`,
        failCount: 2,
        pass: `vlan 10
    arp inspection
interface 1/1/1
    no shutdown
    vlan access 10
`,
    },
    'ARU-L2-003': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    vlan access 10
interface 1/1/2
    no shutdown
    vlan access 10
`,
        failCount: 2,
        pass: `interface 1/1/1
    no shutdown
    vlan access 10
    port-access port-security
        enable
interface 1/1/2
    no shutdown
    vlan access 10
    aaa authentication port-access mac-auth
        enable
`,
    },
    'ARU-STP-001': {
        vendor: 'aoscx',
        fail: `spanning-tree
spanning-tree mode mstp
interface 1/1/1
    no shutdown
`,
        pass: `spanning-tree
spanning-tree config-name REGION1
spanning-tree config-revision 1
interface 1/1/1
    no shutdown
`,
    },
    'ARU-STP-003': {
        vendor: 'aoscx',
        fail: `interface 1/1/49
    no shutdown
    vlan trunk native 99
    vlan trunk allowed 10,20
`,
        pass: `interface 1/1/49
    no shutdown
    vlan trunk native 99
    vlan trunk allowed 10,20
    spanning-tree root-guard
`,
    },
    'ARU-STP-004': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    vlan access 10
`,
        pass: `interface 1/1/1
    no shutdown
    vlan access 10
    loop-protect
`,
    },
    'ARU-STP-005': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    vlan access 10
`,
        pass: `interface 1/1/1
    no shutdown
    vlan access 10
    rate-limit broadcast 1000 kbps
`,
    },
    'ARU-DOT1X-001': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    vlan access 10
`,
        pass: `interface 1/1/1
    no shutdown
    vlan access 10
    aaa authentication port-access dot1x authenticator
        enable
`,
    },
    'ARU-RTG-001': {
        vendor: 'aoscx',
        fail: `interface vlan 20
    ip address 10.2.0.1/24
    ip ospf 1 area 0.0.0.0
interface 1/1/49
    no shutdown
    ip address 10.9.0.1/31
    ip ospf 1 area 0
    ip ospf authentication simple-text
`,
        failCount: 2,
        pass: `router ospf 1
    area 0.0.0.0 authentication message-digest
interface vlan 20
    ip address 10.2.0.1/24
    ip ospf 1 area 0
interface 1/1/49
    no shutdown
    ip address 10.9.0.1/31
    ip ospf 1 area 0.0.0.1
    ip ospf authentication message-digest
    ip ospf message-digest-key 1 md5 ciphertext AQBapQ==
interface loopback 0
    ip address 10.255.0.1/32
    ip ospf 1 area 0.0.0.0
`,
    },
    'ARU-RTG-002': {
        vendor: 'aoscx',
        fail: `router bgp 65000
    bgp router-id 10.255.0.1
    neighbor PG peer-group
    neighbor PG password ciphertext AQBapQ==
    neighbor 10.0.0.1 remote-as 65001
    neighbor 10.0.0.1 peer-group PG
    neighbor 10.0.0.2 remote-as 65002
    vrf RED
        neighbor 10.1.0.1 remote-as 65003
`,
        failCount: 2,
        pass: `router bgp 65000
    bgp router-id 10.255.0.1
    neighbor 10.0.0.2 remote-as 65002
    neighbor 10.0.0.2 password ciphertext AQBapQ==
    address-family ipv4 unicast
        neighbor 10.0.0.2 activate
    exit-address-family
`,
    },
    'ARU-HA-001': {
        vendor: 'aoscx',
        fail: `vsx
    inter-switch-link lag 256
    role primary
    keepalive peer 10.0.0.2 source 10.0.0.1
`,
        pass: `vsx
    inter-switch-link lag 256
    role primary
    keepalive peer 10.0.0.2 source 10.0.0.1 vrf KA
`,
    },
    'ARU-MACSEC-001': {
        vendor: 'aoscx',
        fail: `macsec policy P1
    cipher-suite gcm-aes-128
`,
        pass: `macsec policy P1
    cipher-suite gcm-aes-xpn-256
`,
    },
    'ARU-LOG-003': {
        vendor: 'aoscx',
        fail: `snmp-server vrf mgmt
snmp-server community ops-ro
snmp-server community monitoring
interface 1/1/1
    no shutdown
`,
        failCount: 2,
        pass: `hostname core-sw-01
snmpv3 user monitor auth sha auth-pass ciphertext AQBapQ== priv aes priv-pass ciphertext AQBapQ==
interface 1/1/1
    no shutdown
`,
    },
    'ARU-LOG-002': {
        vendor: 'aoscx',
        fail: `snmpv3 user monitor auth sha auth-pass ciphertext AQBapQ==
`,
        pass: `snmpv3 user monitor auth sha auth-pass ciphertext AQBapQ== priv aes priv-pass ciphertext AQBapQ==
`,
    },
    'ARU-AAA-003': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
aaa authentication login default group tacacs local
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
aaa authentication login default group tacacs local
aaa accounting all-mgmt default start-stop group tacacs local
interface 1/1/1
    no shutdown
`,
    },
    // ---- Aruba AOS-Switch: ported from the former commercial set (decision 0001 S3b)
    'ARU-HTTP-001': {
        vendor: 'aosswitch',
        fail: `; J9729A Configuration Editor; Created on release #WC.16.10.0010
hostname "SW1"
module 1 type j9729a
web-management ssl
`,
        pass: `; J9729A Configuration Editor; Created on release #WC.16.10.0010
hostname "SW1"
module 1 type j9729a
web-management ssl
no web-management plaintext
`,
    },
    // ---- Aruba WLC (ArubaOS): ported from the former commercial set (decision 0001 S3b)
    'ARU-WLC-001': {
        vendor: 'arubawlc',
        fail: `control-plane-security
   no cpsec-enable
!
`,
        pass: `control-plane-security
   auto-cert-prov
!
`,
    },
    'ARU-WLC-004': {
        vendor: 'arubawlc',
        fail: `user-role contractor
   vlan 30
!
user-role guest
   access-list session guest-acl position 1
!
user-role iot
!
`,
        failCount: 2,
        pass: `user-role guest
   access-list session guest-acl position 1
!
`,
    },
    'ARU-WLC-005': {
        vendor: 'arubawlc',
        fail: `ap-group "campus"
   virtual-ap "corp"
   virtual-ap "guest"
   virtual-ap "iot"
   virtual-ap "voice"
   virtual-ap "byod"
!
`,
        pass: `ap-group "campus"
   virtual-ap "corp"
   virtual-ap "guest"
!
`,
    },
    'ARU-WIFI-001': {
        vendor: 'arubawlc',
        fail: `wlan ssid-profile "corp"
   essid "Corp"
   opmode wpa2-aes
!
wlan ssid-profile "staff"
   essid "Staff"
   opmode wpa2-psk-aes
!
`,
        failCount: 2,
        pass: `wlan ssid-profile "corp"
   essid "Corp"
   opmode wpa3-aes-ccm-128
!
`,
    },
    'ARU-WIFI-002': {
        vendor: 'arubawlc',
        fail: `wlan ssid-profile "corp-sae"
   essid "Corp SAE"
   opmode wpa3-sae-aes
!
`,
        pass: `wlan ssid-profile "corp-sae"
   essid "Corp SAE"
   opmode wpa3-sae-aes
   wpa-passphrase ********
!
`,
    },
    'ARUWLC-WLAN-004': {
        vendor: 'arubawlc',
        fail: `wlan ssid-profile "corp"
   essid "Corp"
   opmode wpa3-aes-ccm-128
!
`,
        pass: `wlan ssid-profile "corp"
   essid "Corp"
   opmode wpa3-aes-ccm-128
   max-clients 100
!
`,
    },
    // ---- Extreme EXOS rules ported from the former commercial set (decision 0001 S3b)
    'EXOS-MGMT-004': {
        vendor: 'exos',
        fail: `configure snmp sysname "sw1"
configure cli idle-timeout 30
configure ssh2 idletimeout none
`,
        failCount: 2,
        pass: `configure snmp sysname "sw1"
configure cli idle-timeout 10
`,
    },
    'EXOS-MGMT-007': {
        vendor: 'exos',
        fail: `configure snmpv3 add user "monitor"
configure snmpv3 add user "noc" authentication encrypted sha "x1"
`,
        failCount: 2,
        pass: `configure snmpv3 add user "noc" authentication encrypted sha "x1" privacy encrypted aes 128 "x2"
`,
    },
    'EXOS-MGMT-008': {
        vendor: 'exos',
        fail: `configure snmp sysname "sw1"
enable snmp access snmp-v1v2c
`,
        pass: `configure snmp sysname "sw1"
enable snmp access
disable snmp access snmp-v1v2c
`,
    },
    'EXOS-MGMT-009': {
        vendor: 'exos',
        fail: `configure snmp sysname "sw1"
`,
        pass: `configure account all password-policy lockout-on-login-failures on
`,
    },
    'EXOS-MGMT-010': {
        vendor: 'exos',
        fail: `configure banner after-login
Welcome
`,
        pass: `configure banner before-login save-to-configuration
Authorized access only
`,
    },
    'EXOS-CTRL-001': {
        vendor: 'exos',
        fail: `configure snmp sysname "sw1"
enable dos-protect simulated
`,
        pass: `enable dos-protect
`,
    },
    'EXOS-CTRL-003': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`,
        pass: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
configure ports 1:1-1:24 vlan Users limit-learning 4 action blackhole
`,
    },
    'EXOS-CTRL-004': {
        vendor: 'exos',
        fail: `enable mac-locking ports 1:1-1:12
enable mac-locking ports 1:13-1:24
`,
        failCount: 2,
        pass: `enable mac-locking
enable mac-locking ports 1:1-1:24
`,
    },
    'EXOS-DATA-002': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`,
        pass: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
enable ip-security dhcp-snooping vlan Users ports 1:1-1:24 violation-action drop-packet
`,
    },
    'EXOS-DATA-003': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
enable ip-security dhcp-snooping vlan Users ports 1:1-1:24 violation-action drop-packet
`,
        pass: `create vlan "Users" tag 20
enable ip-security dhcp-snooping vlan Users ports 1:1-1:24 violation-action drop-packet
configure trusted-ports 1:49 trust-for dhcp-server
`,
    },
    'EXOS-DATA-004': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`,
        pass: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
enable ip-security arp validation vlan Users ports 1:1-1:24 violation-action drop-packet
`,
    },
    'EXOS-DATA-005': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`,
        pass: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
enable ip-security source-ip-lockdown ports 1:1-1:24
`,
    },
    'EXOS-BGP-001': {
        vendor: 'exos',
        fail: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
create bgp neighbor 192.0.2.5 remote-AS-number 65002
configure bgp neighbor 192.0.2.5 password none
`,
        failCount: 2,
        pass: `configure bgp AS-number 65000
create bgp peer-group transit
configure bgp peer-group transit remote-AS-number 65001
configure bgp peer-group transit password encrypted "x1"
create bgp neighbor 192.0.2.1 peer-group transit
`,
    },
    'EXOS-BGP-002': {
        vendor: 'exos',
        fail: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
create bgp neighbor 192.0.2.5 remote-AS-number 65002
configure bgp neighbor 192.0.2.5 maximum-prefix 0
`,
        failCount: 2,
        pass: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
configure bgp neighbor 192.0.2.1 maximum-prefix 1000 threshold 80
create bgp neighbor 10.0.0.2 remote-AS-number 65000
`,
    },
    'EXOS-BGP-003': {
        vendor: 'exos',
        fail: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
create bgp neighbor 192.0.2.5 remote-AS-number 65002
configure bgp neighbor 192.0.2.5 route-policy out export-only
`,
        failCount: 2,
        pass: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
configure bgp neighbor 192.0.2.1 route-policy in transit-in
create bgp neighbor 10.0.0.2 remote-AS-number 65000
`,
    },
    'EXOS-BGP-004': {
        vendor: 'exos',
        fail: `configure bgp AS-number 65000
create bgp neighbor 192.0.2.1 remote-AS-number 65001
`,
        pass: `configure bgp AS-number 65000
configure bgp routerid 10.255.0.1
create bgp neighbor 192.0.2.1 remote-AS-number 65001
`,
    },
    'EXOS-BGP-005': {
        vendor: 'exos',
        fail: `configure bgp AS-number 65000
configure bgp restart none
`,
        pass: `configure bgp AS-number 65000
configure bgp restart both
`,
    },
    'EXOS-OSPF-001': {
        vendor: 'exos',
        fail: `configure ospf add vlan core1 area 0.0.0.0
configure ospf add vlan core2 area 0.0.0.0
configure ospf vlan core2 authentication simple-password secret
configure ospf add vlan users area 0.0.0.0 passive
`,
        failCount: 2,
        pass: `configure ospf add vlan core1 area 0.0.0.0
configure ospf vlan core1 authentication encrypted md5 1 "x1"
configure ospf add vlan users area 0.0.0.0 passive
`,
    },
    'EXOS-OSPF-002': {
        vendor: 'exos',
        fail: `configure ospf routerid automatic
configure ospf add vlan core1 area 0.0.0.0
`,
        pass: `configure ospf routerid 10.255.0.1
configure ospf add vlan core1 area 0.0.0.0
`,
    },
    'EXOS-OSPF-003': {
        vendor: 'exos',
        fail: `configure ospf add vlan all area 0.0.0.0
`,
        pass: `configure ospf add vlan core1 area 0.0.0.0
configure ospf add vlan users area 0.0.0.0 passive
`,
    },
    'EXOS-SYS-005': {
        vendor: 'exos',
        fail: `enable sflow
`,
        pass: `configure sflow collector 10.0.0.50 port 6343 vr VR-Default
enable sflow
`,
    },
    'EXOS-NAC-001': {
        vendor: 'exos',
        fail: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
`,
        pass: `create vlan "Users" tag 20
configure vlan Users add ports 1:1-1:24 untagged
enable netlogin dot1x
enable netlogin ports 1:1-1:24 dot1x
`,
    },
    'EXOS-NAC-002': {
        vendor: 'exos',
        fail: `enable netlogin ports 1:1-1:12 dot1x
enable netlogin ports 1:13-1:24 dot1x mac
`,
        failCount: 2,
        pass: `enable netlogin dot1x
enable netlogin ports 1:1-1:24 dot1x
`,
    },
    // ---- Extreme VOSS rules ported from the former commercial set (decision 0001 S3b)
    'VOSS-MGMT-001': {
        vendor: 'voss',
        fail: `boot config flags sshd
boot config flags telnetd
`,
        // No telnetd flag: the Telnet server is disabled by default.
        pass: `boot config flags sshd
`,
    },
    'VOSS-MGMT-003': {
        vendor: 'voss',
        fail: `ssh
cli timeout 1800
`,
        pass: `ssh
cli timeout 600
`,
    },
    'VOSS-MGMT-004': {
        vendor: 'voss',
        fail: `web-server enable
no web-server secure-only
`,
        // secure-only is on by default.
        pass: `web-server enable
`,
    },
    'VOSS-MGMT-005': {
        vendor: 'voss',
        fail: `radius server host 10.0.0.5 key secret used-by cli
`,
        pass: `radius enable
radius server host 10.0.0.5 key secret used-by cli
`,
    },
    'VOSS-MGMT-008': {
        vendor: 'voss',
        fail: `snmp-server user "noauth" group "grp"
snmp-server user "authonly" group "grp" sha
snmp-server user "good" group "grp" sha aes
`,
        failCount: 2,
        pass: `snmp-server user "good" group "grp" sha aes
`,
    },
    'VOSS-MGMT-009': {
        vendor: 'voss',
        fail: `snmp-server name "vsp-01"
`,
        pass: `snmp-server name "vsp-01"
boot config flags block-snmp
`,
    },
    'VOSS-MGMT-010': {
        vendor: 'voss',
        fail: `password default-lockout-retries 10
`,
        // Absent: VOSS locks out after 3 failed attempts by default.
        pass: `password default-lockout-time 300
`,
    },
    'VOSS-MGMT-011': {
        vendor: 'voss',
        fail: `banner motd "Authorized use only"
`,
        pass: `banner custom
banner "Authorized use only. Activity is monitored."
`,
    },
    'VOSS-DATA-002': {
        vendor: 'voss',
        fail: `ip dhcp-snooping enable
interface Vlan 10
ip address 192.0.2.1 255.255.255.0 0
exit
`,
        pass: `ip dhcp-snooping enable
interface Vlan 10
ip dhcp-snooping enable
exit
`,
    },
    'VOSS-DATA-003': {
        vendor: 'voss',
        fail: `ip dhcp-snooping enable
interface Vlan 10
ip dhcp-snooping enable
exit
interface GigabitEthernet 1/1
no shutdown
exit
`,
        pass: `ip dhcp-snooping enable
interface Vlan 10
ip dhcp-snooping enable
exit
interface GigabitEthernet 1/1
ip source verify enable
exit
`,
    },
    'VOSS-DATA-004': {
        vendor: 'voss',
        fail: `interface GigabitEthernet 1/1
no shutdown
exit
`,
        pass: `interface GigabitEthernet 1/1
mac-security limit-learning enable
exit
`,
    },
    'VOSS-ISIS-003': {
        vendor: 'voss',
        fail: `interface mlt 2
isis
isis spbm 1
isis enable
exit
interface GigabitEthernet 1/1
isis
isis spbm 1
isis hello-auth type simple key k1
isis enable
exit
`,
        failCount: 2,
        pass: `interface GigabitEthernet 1/1
isis
isis spbm 1
isis hello-auth type hmac-sha-256 key k1
isis enable
exit
`,
    },
    'VOSS-ISIS-005': {
        vendor: 'voss',
        fail: `interface GigabitEthernet 1/1
auto-sense enable
exit
interface GigabitEthernet 1/2
auto-sense enable
exit
`,
        failCount: 2,
        pass: `auto-sense isis hello-auth type hmac-sha-256 key k1
interface GigabitEthernet 1/1
auto-sense enable
exit
`,
    },
    'VOSS-HA-001': {
        vendor: 'voss',
        fail: `interface Vlan 100
ip vrrp address 1 192.0.2.254
ip vrrp 1 enable
exit
`,
        pass: `interface Vlan 100
ip vrrp address 1 192.0.2.254
ip vrrp 1 critical-ip-addr 192.0.2.2
ip vrrp 1 critical-ip enable
ip vrrp 1 enable
exit
`,
    },
    'VOSS-HA-002': {
        vendor: 'voss',
        fail: `interface mlt 1
smlt
exit
interface mlt 3
smlt
exit
`,
        failCount: 2,
        pass: `virtual-ist peer-ip 192.0.2.1 vlan 100
interface mlt 1
smlt
exit
`,
    },
    'VOSS-LOG-002': {
        vendor: 'voss',
        fail: `sflow enable
`,
        pass: `sflow enable
sflow collector 1 address 10.0.0.7
`,
    },
    'VOSS-LOG-003': {
        vendor: 'voss',
        fail: `syslog enable
`,
        pass: `clilog enable
`,
    },
    'VOSS-LOG-004': {
        vendor: 'voss',
        fail: `syslog enable
`,
        pass: `snmplog enable
`,
    },
    'VOSS-NAC-001': {
        vendor: 'voss',
        fail: `interface GigabitEthernet 1/1
eapol status auto
exit
`,
        pass: `eapol enable
interface GigabitEthernet 1/1
eapol status auto
exit
`,
    },
    // ---- Extreme VOSS original open rules, unindented running-config (gecko#60)
    'VOSS-SYS-001': {
        vendor: 'voss',
        fail: `ssh
`,
        pass: `snmp-server name "VSP-CORE-01"
`,
    },
    'VOSS-SYS-002': {
        vendor: 'voss',
        fail: `ntp server 10.0.0.10 enable
`,
        // NTP is disabled by default: servers alone fail.
        pass: `ntp
ntp server 10.0.0.10 enable
`,
    },
    'VOSS-SYS-003': {
        vendor: 'voss',
        fail: `syslog host 1 address 10.0.0.20
`,
        // Syslog hosts are disabled by default.
        pass: `syslog host 1 address 10.0.0.20
syslog host 1 enable
`,
    },
    'VOSS-SEC-001': {
        vendor: 'voss',
        fail: `ssh timeout 60
`,
        pass: `ssh
`,
    },
    'VOSS-VLAN-001': {
        vendor: 'voss',
        fail: `router isis
spbm 1
spbm 1 b-vid 4051 primary 4051
exit
vlan create 10 type port-mstprstp 0
`,
        pass: `router isis
spbm 1
spbm 1 b-vid 4051 primary 4051
exit
vlan create 10 type port-mstprstp 0
vlan i-sid 10 20010
`,
    },
    'VOSS-VLAN-002': {
        vendor: 'voss',
        fail: `vlan i-sid 10 16777215
`,
        pass: `vlan i-sid 10 20010
`,
    },
    'VOSS-INT-001': {
        vendor: 'voss',
        fail: `interface GigabitEthernet 1/1
no shutdown
exit
`,
        pass: `interface GigabitEthernet 1/1
default-vlan-id 10
no shutdown
exit
`,
    },
    'VOSS-INT-002': {
        vendor: 'voss',
        fail: `interface GigabitEthernet 1/1
shutdown
exit
`,
        pass: `interface GigabitEthernet 1/1
no shutdown
exit
`,
    },
    'VOSS-MLT-001': {
        vendor: 'voss',
        fail: `interface mlt 1
lacp key 1
exit
`,
        pass: `interface mlt 1
lacp enable key 1
exit
`,
    },
    'VOSS-SPBM-001': {
        vendor: 'voss',
        fail: `router isis
spbm 1
spbm 1 nick-name 1.00.01
exit
`,
        pass: `router isis
spbm 1
spbm 1 b-vid 4051-4052 primary 4051
exit
`,
    },
    'VOSS-SPBM-002': {
        vendor: 'voss',
        fail: `router isis
spbm 1 nick-name 10.00.01
exit
`,
        // Nicknames are hexadecimal x.xx.xx.
        pass: `router isis
spbm 1 nick-name f.30.13
exit
`,
    },
    'VOSS-ISIS-001': {
        vendor: 'voss',
        fail: `router isis
spbm 1
exit
`,
        // IS-IS is disabled by default.
        pass: `router isis
spbm 1
exit
router isis enable
`,
    },
    'VOSS-ISIS-002': {
        vendor: 'voss',
        fail: `router isis
is-type l1
exit
router isis enable
`,
        pass: `router isis
spbm 1
exit
router isis enable
`,
    },
    'VOSS-DVR-001': {
        vendor: 'voss',
        fail: `boot config flags dvr-leaf-mode
`,
        pass: `boot config flags dvr-leaf-mode
dvr leaf 1
`,
    },
    // ---- Extreme EXOS original open rules, judged once per configuration (gecko#60)
    'EXOS-SYS-001': {
        vendor: 'exos',
        fail: `enable ssh2
`,
        pass: `configure snmp sysname "CORE-SW01"
`,
    },
    'EXOS-SYS-002': {
        vendor: 'exos',
        fail: `configure sntp-client update-interval 1200
`,
        pass: `configure sntp-client primary 10.0.0.1 vr VR-Mgmt
`,
    },
    'EXOS-SYS-003': {
        vendor: 'exos',
        fail: `configure sntp-client primary 10.0.0.1 vr VR-Mgmt
configure ntp server add 10.0.0.2 vr VR-Mgmt
`,
        failCount: 2,
        pass: `configure sntp-client primary 10.0.0.1 vr VR-Mgmt
enable sntp-client
`,
    },
    'EXOS-SYS-004': {
        vendor: 'exos',
        fail: `configure syslog add 10.0.0.2:514 vr VR-Mgmt local0
`,
        pass: `configure syslog add 10.0.0.2:514 vr VR-Mgmt local0
enable syslog
`,
    },
    'EXOS-SEC-001': {
        vendor: 'exos',
        fail: `enable ssh2
disable ssh2
`,
        pass: `enable ssh2 vr VR-Mgmt
`,
    },
    'EXOS-SEC-002': {
        vendor: 'exos',
        fail: `enable telnet
`,
        pass: `disable telnet
`,
    },
    'EXOS-SEC-003': {
        vendor: 'exos',
        fail: `configure radius mgmt-access primary server 10.0.0.5 1812 client-ip 10.0.0.1 vr VR-Mgmt
`,
        pass: `configure tacacs primary server 10.0.0.6 client-ip 10.0.0.1 vr VR-Mgmt
enable tacacs
`,
    },
    'EXOS-EAPS-001': {
        vendor: 'exos',
        fail: `create eaps RING1
configure eaps RING1 mode master
create eaps RING2
`,
        failCount: 2,
        pass: `create eaps RING1
configure eaps RING1 mode master
configure eaps RING1 add control vlan ctrl1
`,
    },
    'EXOS-STACK-001': {
        vendor: 'exos',
        fail: `enable stacking
`,
        pass: `enable stacking
configure stacking slot 1 priority 100
`,
    },
    'EXOS-MLAG-001': {
        vendor: 'exos',
        fail: `create mlag peer P1
create mlag peer P2
`,
        failCount: 2,
        pass: `create mlag peer "P1"
configure mlag peer "P1" ipaddress 10.0.0.2 vr VR-Default
`,
    },
    // ---- Secret storage (gecko#60) ----------------------------------------
    'CISCO-SEC-001': {
        vendor: 'cisco',
        fail: `tacacs-server key 7 0822455D0A16
crypto isakmp key cisco123 address 10.1.1.1
router bgp 65000
 neighbor 192.0.2.1 password bgpplain
`,
        failCount: 3,
        pass: `key config-key password-encrypt
password encryption aes
tacacs-server key 6 FLgBaJHXdYY_AUHbDQfmgYAeBWAEE
crypto isakmp key 6 FLgBaJHXdYY_Vcd address 10.1.1.1
username admin privilege 15 algorithm-type scrypt secret 9 $9$abc$def
`,
    },
    'CISCO-SEC-002': {
        vendor: 'cisco',
        fail: `tacacs-server key 7 "0822455D0A16"
radius-server host 10.0.0.2 key 0 "plainkey" authentication accounting
`,
        failCount: 2,
        pass: `feature password encryption aes
tacacs-server key 6 "FLgBaJHXdYY"
radius-server host 10.0.0.2 key 6 "FLgBaJHXdYZ" authentication accounting
`,
    },
    'JUN-SEC-002': {
        vendor: 'junos',
        fail: `system {
    radius-server {
        10.0.0.1 {
            secret "$9$abcdefgh"; ## SECRET-DATA
        }
    }
    tacplus-server {
        10.0.0.2 {
            secret "tacplain";
        }
    }
}`,
        failCount: 2,
        pass: `system {
    master-password {
        pseudorandom-function hmac-sha2-256;
    }
    radius-server {
        10.0.0.1 {
            secret "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
        }
    }
}`,
    },
    'HUAWEI-SEC-001': {
        vendor: 'huawei',
        fail: `bgp 100
 peer 10.1.1.1 password simple bgpplain
snmp-agent community read public-ro
`,
        failCount: 2,
        pass: `bgp 100
 peer 10.1.1.1 password cipher %^%#abcdef%^%#
snmp-agent community read cipher %^%#ghijkl%^%#
`,
    },
    'NOKIA-SEC-003': {
        vendor: 'nokia',
        fail: `configure
    router
        bgp
            group "EBGP"
                authentication-key "bgpplain"
                neighbor 192.0.2.1
                    authentication-key "neighborplain"
                exit
            exit
        exit
    exit
exit`,
        failCount: 2,
        pass: `configure
    router
        bgp
            group "EBGP"
                authentication-key "Kd8sh2xYzz" hash2
            exit
        exit
    exit
exit`,
    },
    'AOSSW-SEC-004': {
        vendor: 'aosswitch',
        fail: `include-credentials
radius-server host 10.0.0.20 key "radhost"
tacacs-server key "tacglobal"
`,
        failCount: 2,
        pass: `include-credentials
encrypt-credentials
radius-server host 10.0.0.20 encrypted-key "U2FsdGVkX1RADhostkey000000="
tacacs-server encrypted-key "U2FsdGVkX1TACglobalkey0000="
`,
    },
    'CUM-SEC-001': {
        vendor: 'cumulus',
        fail: `nv set system hostname leaf1
nv set system security encryption db state disabled
`,
        failCount: 1,
        pass: `nv set system hostname leaf1
nv set system security encryption db state enabled
`,
    },
    'ARISTA-SEC-001': {
        vendor: 'arista',
        fail: `tacacs-server host 10.0.0.1 key 0 tacplain
router bgp 65000
   neighbor 192.0.2.1 password 0 bgpplain
`,
        failCount: 2,
        pass: `tacacs-server host 10.0.0.1 key 8a abcdefABCDEF==
router bgp 65000
   neighbor 192.0.2.1 password 8a ghijklGHIJKL==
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
