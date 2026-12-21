// Rule examples: one failing and one passing config per rule, plus the helpers
// that parse and run them. Imported by the fixture-coverage test and by the
// site data script. Must not depend on the test runner.

import {
    AristaEOSSchema,
    CiscoNXOSSchema,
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
import type { ConfigNode, IRule, RuleResult } from '@sentriflow/core';

export type ExampleVendor =
    | 'cisco'
    | 'nxos'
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

export interface RuleExample {
    vendor: ExampleVendor;
    /** Config that must make the rule report a failure. */
    fail: string;
    /**
     * Number of failed results `fail` must produce. Set it for rules that
     * report one finding per offending entry.
     */
    failCount?: number;
    /** Config the rule must evaluate and accept. */
    pass: string;
}

const SCHEMAS = {
    nxos: CiscoNXOSSchema,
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

export const parseExample = (vendor: ExampleVendor, text: string): ConfigNode[] =>
    vendor === 'cisco'
        ? new SchemaAwareParser().parse(text)
        : new SchemaAwareParser({ vendor: SCHEMAS[vendor] }).parse(text);

export const runExample = (rule: IRule, vendor: ExampleVendor, text: string): RuleResult[] =>
    new RuleEngine().run(parseExample(vendor, text), [rule]).filter((r) => r.ruleId === rule.id);

export const RULE_EXAMPLES: Readonly<Record<string, RuleExample>> = {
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
    'NET-ACCESS-005': {
        vendor: 'cisco',
        // "spanning-tree portfast disable" is not PortFast.
        fail: `interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast disable
`,
        // PortFast from the global default; global BPDU guard too, so
        // NET-ACCESS-004 passes this config as well.
        pass: `spanning-tree portfast default
spanning-tree portfast bpduguard default
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 10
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
            interface ge-0/0/0.0;
        }
    }
}`,
        // The policy "from { area ... }" must not be mistaken for an OSPF area.
        pass: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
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
            then accept;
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
        host 192.0.2.9 {
            any notice;
        }
        file messages {
            any notice;
        }
    }
}`,
    },
    // ---- TS: JunOS system -------------------------------------------------
    'JUN-SYS-001': {
        vendor: 'junos',
        fail: `system {
    host-name r1;
    services {
        ssh;
    }
}`,
        pass: `system {
    host-name r1;
    root-authentication {
        encrypted-password "$6$EXAMPLE$EXAMPLE"; ## SECRET-DATA
    }
    services {
        ssh;
    }
}`,
    },
    // NETCONF over SSH alone does not count: the rule looks for `ssh` under services.
    'JUN-SYS-002': {
        vendor: 'junos',
        fail: `system {
    services {
        netconf {
            ssh;
        }
    }
}`,
        pass: `system {
    services {
        ssh;
        netconf {
            ssh;
        }
    }
}`,
    },
    // Messages to logged-in users are not a destination: the rule looks for
    // `file` or `host` under syslog. JSON-JUNOS-005 still reports the pass
    // example (no remote host).
    'JUN-SYS-003': {
        vendor: 'junos',
        fail: `system {
    syslog {
        user * {
            any emergency;
        }
    }
}`,
        pass: `system {
    syslog {
        user * {
            any emergency;
        }
        file messages {
            any notice;
        }
    }
}`,
    },
    // A boot server is not a server: the rule looks for `server` under ntp.
    'JUN-SYS-004': {
        vendor: 'junos',
        fail: `system {
    ntp {
        boot-server 192.0.2.123;
    }
}`,
        pass: `system {
    ntp {
        server 192.0.2.123;
    }
}`,
    },
    // ---- TS: JunOS (ported rules) ----------------
    // ---- TS: Juniper, more ported rules -----
    // Partial port: an interface without authentication in an area where other
    // interfaces have it. An area with none stays with JSON-JUNOS-004.
    'JUN-CTRL-001': {
        vendor: 'junos',
        fail: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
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
                    md5 1 key "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
                }
            }
            interface ge-0/0/1.0 {
                authentication {
                    md5 1 key "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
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
        from-zone trust to-zone dmz {
            policy trust-to-dmz {
                match {
                    source-address any;
                    destination-address any;
                    application any;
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
        security-zone dmz;
    }
    policies {
        from-zone trust to-zone dmz {
            policy trust-to-dmz {
                match {
                    source-address any;
                    destination-address any;
                    application any;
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
                    destination-address any;
                    application any;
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
                match {
                    source-address any;
                    destination-address any;
                    application any;
                }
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
        source-address 192.0.2.1;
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
            level 1 {
                hello-authentication-key "$9$abc";
                hello-authentication-type md5;
            }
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
    // The top-level routing-options is always judged; a routing instance's only
    // when that instance runs BGP, OSPF or OSPFv3.
    'JUN-BGP-001': {
        vendor: 'junos',
        fail: `routing-options {
    autonomous-system 64512;
}`,
        pass: `routing-options {
    router-id 192.0.2.1;
    autonomous-system 64512;
}`,
    },
    // Judged where BGP runs: the instance's own protocols, or a routing instance
    // that has no routing-options and so uses this autonomous-system.
    'JUN-BGP-002': {
        vendor: 'junos',
        fail: `routing-options {
    router-id 192.0.2.1;
}
protocols {
    bgp {
        group PEERS {
            type external;
            peer-as 64513;
            neighbor 198.51.100.1;
        }
    }
}`,
        pass: `routing-options {
    router-id 192.0.2.1;
    autonomous-system 64512;
}
protocols {
    bgp {
        group PEERS {
            type external;
            peer-as 64513;
            neighbor 198.51.100.1;
        }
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
            peer-as 4000000000;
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
            peer-as 4000000000;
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
    screen {
        ids-option untrust-screen {
            icmp {
                ping-death;
            }
            ip {
                source-route-option;
                tear-drop;
            }
            tcp {
                syn-flood {
                    alarm-threshold 1024;
                    attack-threshold 200;
                    source-threshold 1024;
                    destination-threshold 2048;
                    timeout 20;
                }
                land;
            }
        }
    }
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
    'JUN-ZONE-004': {
        vendor: 'junos',
        fail: `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    all;
                }
            }
            interfaces {
                ge-0/0/1.0;
            }
        }
        security-zone untrust {
            interfaces {
                ge-0/0/0.0 {
                    host-inbound-traffic {
                        system-services {
                            all;
                        }
                    }
                }
            }
        }
    }
}`,
        failCount: 2,
        pass: `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    ssh;
                    ping;
                }
            }
            interfaces {
                ge-0/0/1.0;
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
        pass: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                sampling {
                    input;
                }
                address 192.0.2.1/24;
            }
        }
    }
}
forwarding-options {
    sampling {
        input {
            rate 1000;
        }
        family inet {
            output {
                file {
                    filename ingress-samples;
                    files 5;
                    size 1m;
                }
            }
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
    router-id 192.0.2.1;
    autonomous-system 65000;
}`,
    },
    // ---- TS: Cisco routing ------------------------------------------------
    // An IPv6 process is judged like an IPv4 one.
    'NET-ROUTE-001': {
        vendor: 'cisco',
        fail: `router ospf 1
 network 192.0.2.0 0.0.0.255 area 0
ipv6 router ospf 1
 log-adjacency-changes
`,
        failCount: 2,
        pass: `router ospf 1
 router-id 192.0.2.1
 network 192.0.2.0 0.0.0.255 area 0
ipv6 router ospf 1
 router-id 192.0.2.1
`,
    },
    'NET-ROUTE-005': {
        vendor: 'cisco',
        fail: `router bgp 64512
 neighbor 192.0.2.2 remote-as 64513
 neighbor 192.0.2.2 shutdown
`,
        // A description that contains the word, and a graceful shutdown that
        // is still draining, do not shut a neighbour down.
        pass: `router bgp 64512
 neighbor 192.0.2.2 remote-as 64513
 neighbor 192.0.2.2 description shutdown-test
 neighbor 198.51.100.2 remote-as 64514
 neighbor 198.51.100.2 shutdown graceful 600 community 64512:0
`,
    },
    'NET-ROUTE-006': {
        vendor: 'cisco',
        fail: `router bgp 65000
 neighbor 198.51.100.1 remote-as 65001
`,
        pass: `router bgp 65000
 bgp router-id 192.0.2.1
 neighbor 198.51.100.1 remote-as 65001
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
        // A reversible type 7 password, and a user that needs no password at all.
        fail: `username admin privilege 15 password 7 0822455D0A16
username guest privilege 1 nopassword
`,
        failCount: 2,
        pass: `username admin privilege 15 algorithm-type scrypt secret cisco123
`,
    },
    // ---- TS: Cisco rules in the website's home demonstration ----
    'NET-AAA-003': {
        vendor: 'cisco',
        // An MD5 (type 5) enable secret is a warning; an enable password an error.
        fail: `enable secret 5 $1$abcd$abcdefghijklmnopqrstu.
enable password EXAMPLE-ONLY
`,
        failCount: 2,
        pass: `enable algorithm-type scrypt secret EXAMPLE-ONLY
`,
    },
    'NET-SNMP-002': {
        vendor: 'cisco',
        // One finding per community line.
        fail: `snmp-server community public RO
snmp-server community private RW
`,
        failCount: 2,
        pass: `snmp-server community EXAMPLE-RO-STRING RO
`,
    },
    'NET-SNMP-004': {
        vendor: 'cisco',
        fail: `snmp-server community EXAMPLE-STRING RW
`,
        pass: `snmp-server community EXAMPLE-STRING RO
`,
    },
    'NET-MGMT-001': {
        vendor: 'cisco',
        fail: `line vty 0 4
 transport input telnet ssh
`,
        pass: `line vty 0 4
 transport input ssh
`,
    },
    'NET-MGMT-003': {
        vendor: 'cisco',
        // exec-timeout 0 0 never logs an idle session out.
        fail: `line vty 0 4
 exec-timeout 0 0
 transport input ssh
`,
        pass: `line vty 0 4
 exec-timeout 10 0
 transport input ssh
`,
    },
    'NET-MGMT-005': {
        vendor: 'cisco',
        // One finding per server line.
        fail: `ip http server
ip http secure-server
`,
        failCount: 2,
        // The rule reads "ip http" lines; "no ip http ..." is not one, so the
        // client line gives the rule a line to pass.
        pass: `no ip http server
no ip http secure-server
ip http client source-interface Loopback0
`,
    },
    'NET-SVC-002': {
        vendor: 'cisco',
        // IOS enables source routing by default and does not print the line.
        fail: `version 15.2
hostname R1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
`,
        pass: `version 15.2
hostname R1
no ip source-route
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
`,
    },
    'NET-SVC-005': {
        vendor: 'cisco',
        // An external interface (description word "WAN") and an endpoint access port.
        fail: `interface GigabitEthernet0/0
 description WAN to ISP
 ip address 203.0.113.2 255.255.255.252
!
interface GigabitEthernet1/0/5
 description user: desk 5
 switchport mode access
 switchport access vlan 10
`,
        failCount: 2,
        pass: `interface GigabitEthernet0/0
 description WAN to ISP
 ip address 203.0.113.2 255.255.255.252
 no cdp enable
!
interface GigabitEthernet1/0/5
 description user: desk 5
 switchport mode access
 switchport access vlan 10
 no cdp enable
`,
    },
    'NET-SVC-006': {
        vendor: 'cisco',
        // An external interface (description word "WAN") and an endpoint access port.
        fail: `interface GigabitEthernet0/0
 description WAN to ISP
 ip address 203.0.113.2 255.255.255.252
 no lldp transmit
!
interface GigabitEthernet1/0/5
 description user: desk 5
 switchport mode access
 switchport access vlan 10
`,
        failCount: 2,
        pass: `interface GigabitEthernet0/0
 description WAN to ISP
 ip address 203.0.113.2 255.255.255.252
 no lldp transmit
 no lldp receive
!
interface GigabitEthernet1/0/5
 description user: desk 5
 switchport mode access
 switchport access vlan 10
 no lldp transmit
 no lldp receive
`,
    },
    'NET-DOC-001': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
`,
        pass: `interface GigabitEthernet0/1
 description LAN: office floor 2
 ip address 192.0.2.1 255.255.255.0
`,
    },
    // ---- TS: Cisco IOS Layer 2 switching (physical ports, not shut down) ---
    'NET-TRUNK-001': {
        vendor: 'cisco',
        // The rule judges only trunks whose description names a non-Cisco
        // device ("Server:" is one of the words it looks for).
        fail: `interface GigabitEthernet1/0/1
 description Server: srv-01
 switchport mode trunk
`,
        pass: `interface GigabitEthernet1/0/1
 description Server: srv-01
 switchport mode trunk
 switchport nonegotiate
`,
    },
    'NET-TRUNK-002': {
        vendor: 'cisco',
        // "native vlan tag" tags native traffic; the native VLAN is still 1.
        fail: `interface GigabitEthernet1/0/2
 switchport mode trunk
 switchport trunk native vlan tag
 switchport trunk native vlan 1
`,
        pass: `interface GigabitEthernet1/0/2
 switchport mode trunk
 switchport trunk native vlan tag
 switchport trunk native vlan 999
`,
    },
    'NET-TRUNK-003': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/3
 switchport mode trunk
`,
        pass: `interface GigabitEthernet1/0/3
 switchport mode trunk
 switchport trunk allowed vlan 10,20
`,
    },
    'NET-ACCESS-001': {
        vendor: 'cisco',
        // The default dynamic auto mode can still become a trunk.
        fail: `interface GigabitEthernet1/0/5
 switchport access vlan 10
 switchport mode dynamic auto
`,
        pass: `interface GigabitEthernet1/0/5
 switchport mode access
 switchport access vlan 10
`,
    },
    'NET-ACCESS-002': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet1/0/6
 switchport mode access
`,
        pass: `interface GigabitEthernet1/0/6
 switchport mode access
 switchport access vlan 10
`,
    },
    'NET-ACCESS-004': {
        vendor: 'cisco',
        // "bpduguard disable" turns BPDU guard off, even with the global default.
        fail: `spanning-tree portfast bpduguard default
interface GigabitEthernet1/0/7
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard disable
`,
        // The global default gives BPDU guard to every PortFast port.
        pass: `spanning-tree portfast bpduguard default
interface GigabitEthernet1/0/7
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
`,
    },
    'NET-VLAN-004': {
        vendor: 'cisco',
        // Versions 1 and 2 fail unless VTP is in transparent or off mode.
        fail: `vtp domain EXAMPLE
vtp version 2
`,
        pass: `vtp domain EXAMPLE
vtp mode transparent
vtp version 2
`,
    },
    // ---- TS: Cisco IOS, ported rules ---
    'CISCO-MGMT-004': {
        vendor: 'cisco',
        // SSH is in use and no "ip ssh version 2": IOS runs SSH 1.99, which accepts SSHv1.
        fail: `version 15.2
hostname R1
line vty 0 4
 transport input ssh
`,
        pass: `version 15.2
hostname R1
ip ssh version 2
line vty 0 4
 transport input ssh
`,
    },
    'CISCO-MGMT-008': {
        vendor: 'cisco',
        // The platform name written straight after the ^C delimiter.
        fail: `banner login ^CIOS-XE 17.3 router - authorized access only^C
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
        // A group at the auth level, and a user with authentication but no privacy.
        fail: `snmp-server group OPS v3 auth
snmp-server user monitor OPS v3 auth sha example-auth
`,
        failCount: 2,
        pass: `snmp-server group OPS v3 priv
snmp-server user monitor OPS v3 auth sha example-auth priv aes 256 example-priv
`,
    },
    'CISCO-SVC-002': {
        vendor: 'cisco',
        fail: `service tcp-small-servers
`,
        pass: `service timestamps log datetime msec
`,
    },
    // MD5 authentication, so CISCO-CTRL-003 passes this config as well.
    // Each group needs its own authentication line: group 1's does not cover
    // groups 2 and 3.
    'NET-FHRP-002': {
        vendor: 'cisco',
        fail: `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby version 2
 standby 1 ip 192.0.2.1
 standby 1 authentication md5 key-string Example-Key-1
 standby 2 ip 192.0.2.254
 standby 3 ipv6 autoconfig
`,
        failCount: 2,
        pass: `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby version 2
 standby 1 ip 192.0.2.1
 standby 1 authentication md5 key-string Example-Key-1
 standby 2 ip 192.0.2.254
 standby 2 authentication md5 key-string Example-Key-2
`,
    },
    // A host address that is the subnet's network address.
    'NET-IP-001': {
        vendor: 'junos',
        fail: `interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.0/24;
            }
        }
    }
}
`,
        pass: `interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
`,
    },
    'CISCO-CTRL-003': {
        vendor: 'cisco',
        fail: `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby 1 ip 192.0.2.1
 standby 1 authentication text hsrpkey
`,
        pass: `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby 1 ip 192.0.2.1
 standby 1 authentication md5 key-string hsrpkey
`,
    },
    // Plain-text authentication, and an interface in OSPF only by a network
    // statement; the pass config authenticates one interface itself and the
    // other through its area.
    'CISCO-CTRL-002': {
        vendor: 'cisco',
        fail: `interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 ip ospf authentication
 ip ospf authentication-key example
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.252
router ospf 1
 network 192.0.2.0 0.0.0.3 area 0
 network 198.51.100.0 0.0.0.3 area 0
`,
        failCount: 2,
        pass: `interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 example-key
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.252
 ip ospf message-digest-key 1 md5 example-key
interface Loopback0
 ip address 203.0.113.1 255.255.255.255
router ospf 1
 network 192.0.2.0 0.0.0.3 area 0
 network 198.51.100.0 0.0.0.3 area 1
 network 203.0.113.1 0.0.0.0 area 0
 area 1 authentication message-digest
`,
    },
    'NET-OSPF-001': {
        vendor: 'cisco',
        // The last statement covers only a secondary address.
        fail: `interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip address 203.0.113.1 255.255.255.255 secondary
router ospf 1
 network 192.0.2.1 0.0.0.0 area 0
 network 192.0.2.2 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.7 area 1
 network 203.0.113.1 0.0.0.0 area 0
`,
        failCount: 3,
        pass: `interface Loopback0
 ip address 192.0.2.1 255.255.255.255
router ospf 1
 network 192.0.2.1 0.0.0.0 area 0
`,
    },
    'CISCO-BGP-002': {
        vendor: 'cisco',
        // Two eBGP peers without authentication (warnings) and an iBGP peer (info hint).
        fail: `router bgp 65000
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65001
 neighbor 192.0.2.1 peer-group EBGP
 neighbor 192.0.2.5 remote-as 65002
 neighbor 192.0.2.5 password BgpKey2
 neighbor 192.0.2.9 remote-as 65003
 neighbor 198.51.100.2 remote-as 65000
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
 neighbor 198.51.100.2 remote-as 65000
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
        pass: `logging buffered 16384 informational
router bgp 65000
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
 ip address 192.0.2.1 255.255.255.0
 ip directed-broadcast
`,
        pass: `interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
 no ip directed-broadcast
`,
    },
    // reference rules on the Cisco IOS symbol table.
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
 permit 198.51.100.0 0.0.0.255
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
ip prefix-list STALE seq 5 permit 198.51.100.0/24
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
    'ARI-API-002': {
        vendor: 'arista',
        fail: `management api http-commands
   shutdown
`,
        pass: `management api http-commands
   protocol https
   no shutdown
`,
    },
    'ARI-BGP-001': {
        vendor: 'arista',
        fail: `router bgp 64512
   neighbor 192.0.2.2 remote-as 64513
`,
        pass: `router bgp 64512
   router-id 192.0.2.1
   neighbor 192.0.2.2 remote-as 64513
`,
    },
    'ARI-BGP-002': {
        vendor: 'arista',
        fail: `interface Vxlan1
   vxlan source-interface Loopback0
!
router bgp 64512
   router-id 192.0.2.1
`,
        pass: `interface Vxlan1
   vxlan source-interface Loopback0
!
router bgp 64512
   router-id 192.0.2.1
   address-family evpn
      neighbor 192.0.2.2 activate
`,
    },
    'ARI-INT-002': {
        vendor: 'arista',
        fail: `interface Loopback0
   description Router ID
`,
        pass: `interface Loopback0
   description Router ID
   ip address 192.0.2.1/32
`,
    },
    'ARI-MLAG-001': {
        vendor: 'arista',
        fail: `mlag configuration
   domain-id pair1
   local-interface Vlan4094
   peer-link Port-Channel10
`,
        pass: `mlag configuration
   domain-id pair1
   local-interface Vlan4094
   peer-address 192.0.2.2
   peer-link Port-Channel10
`,
    },
    'ARI-SEC-002': {
        vendor: 'arista',
        fail: `management ssh
   shutdown
`,
        pass: `management ssh
   no shutdown
`,
    },
    'ARI-SYS-001': {
        vendor: 'arista',
        fail: `hostname
`,
        pass: `hostname leaf1
`,
    },
    'ARI-VRF-001': {
        vendor: 'arista',
        fail: `vrf instance BLUE
   rd 64512:1
`,
        pass: `vrf instance BLUE
   description Research lab
   rd 64512:1
`,
    },
    'ARI-VXLAN-001': {
        vendor: 'arista',
        fail: `interface Vxlan1
   vxlan vlan 10 vni 10010
`,
        pass: `interface Vxlan1
   vxlan source-interface Loopback0
   vxlan vlan 10 vni 10010
`,
    },
    'ARI-VXLAN-002': {
        vendor: 'arista',
        fail: `interface Vxlan1
   vxlan source-interface Loopback0
`,
        pass: `interface Vxlan1
   vxlan source-interface Loopback0
   vxlan vlan 10 vni 10010
`,
    },
    // interface-level spanning-tree lines must not count as a missing mode.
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
    // A whole configuration (it has a hostname line) without an NTP server.
    'ARI-SYS-002': {
        vendor: 'arista',
        fail: `hostname sw1
logging host 192.0.2.10
`,
        pass: `hostname sw1
ntp server vrf MGMT 192.0.2.1
`,
    },
    // A whole configuration without a remote log host.
    'ARI-SYS-003': {
        vendor: 'arista',
        fail: `hostname sw1
ntp server 192.0.2.1
`,
        pass: `hostname sw1
logging vrf MGMT host 192.0.2.10
`,
    },
    // A whole configuration without a login or MOTD banner.
    'ARI-SYS-004': {
        vendor: 'arista',
        fail: `hostname sw1
ntp server 192.0.2.1
`,
        pass: `hostname sw1
banner login
Authorized access only
EOF
`,
    },
    // ---- TS: Arista EOS, ported rules --
    // ---- TS: Arista, more ported rules -----
    'ARI-API-001': {
        vendor: 'arista',
        fail: `management api http-commands
   protocol http
   no shutdown
`,
        pass: `management api http-commands
   protocol https
   no shutdown
`,
    },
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
   vrf MGMT
      no shutdown
`,
        // One finding for the default instance and one for the VRF.
        failCount: 2,
        // Telnet is shut down by default, also inside a VRF.
        pass: `management telnet
   idle-timeout 5
   vrf MGMT
      shutdown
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
snmp-server host 192.0.2.5 version 2c MonitorKey1
`,
        // A community line and a v2c trap host.
        failCount: 2,
        pass: `snmp-server group OPS v3 priv
snmp-server host 192.0.2.5 version 3 priv NMSUSER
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
        // The vrf form covers only that VRF: the default VRF needs its own line.
        pass: `system control-plane
   ip access-group CPP-ACL in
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
        fail: `interface Ethernet1
   no switchport
   ip address 192.0.2.1/31
   ip ospf authentication message-digest
   ip ospf message-digest-key 1 md5 7 OspfKey1
interface Ethernet2
   no switchport
   ip address 192.0.2.3/31
router ospf 1
   router-id 10.255.0.1
   network 192.0.2.0/24 area 0.0.0.0
`,
        // Ethernet1 is authenticated, Ethernet2 is not: one finding for it.
        failCount: 1,
        // Every OSPF interface has its own message-digest authentication.
        pass: `interface Ethernet1
   no switchport
   ip address 192.0.2.1/31
   ip ospf authentication message-digest
   ip ospf message-digest-key 1 md5 7 OspfKey1
interface Ethernet2
   no switchport
   ip address 192.0.2.3/31
   ip ospf authentication message-digest
   ip ospf message-digest-key 1 md5 7 OspfKey2
router ospf 1
   router-id 10.255.0.1
   network 192.0.2.0/24 area 0.0.0.0
`,
    },
    'ARISTA-CTRL-004': {
        vendor: 'arista',
        fail: `interface Ethernet1
   no switchport
   isis enable CORE
   isis authentication mode sha key-id 1
   isis authentication key-id 1 algorithm sha-256 key 0 example-interface
interface Ethernet2
   no switchport
   isis enable CORE
router isis CORE
   net 49.0001.0000.0000.0001.00
`,
        // Ethernet1 is authenticated, Ethernet2 is not: one finding for it.
        failCount: 1,
        // The rule uses the instance's mode and key for both interfaces.
        pass: `interface Ethernet1
   no switchport
   isis enable CORE
interface Ethernet2
   no switchport
   isis enable CORE
router isis CORE
   net 49.0001.0000.0000.0001.00
   authentication mode sha key-id 1
   authentication key-id 1 algorithm sha-256 key 0 example-router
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
interface Ethernet11
   switchport access vlan 10
`,
        // Ethernet11 prints no "switchport mode": the default is access.
        failCount: 2,
        pass: `interface Ethernet10
   switchport mode access
   switchport access vlan 10
   switchport port-security
interface Ethernet11
   switchport access vlan 10
   switchport port-security
interface Ethernet12
   no switchport
   ip address 192.0.2.1/31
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
   neighbor LEAVES peer group
   bgp listen range 198.51.100.0/24 peer-group LEAVES remote-as 65004
`,
        // Two eBGP peers and a listen-range group without authentication, and an iBGP peer (info hint).
        failCount: 4,
        // The member inherits the password of its peer group; TCP-AO counts as authentication.
        pass: `router bgp 65000
   neighbor UNDERLAY peer group
   neighbor UNDERLAY remote-as 65001
   neighbor UNDERLAY password 7 BgpKey1
   neighbor 192.0.2.1 peer group UNDERLAY
   neighbor 192.0.2.9 remote-as 65003
   neighbor 192.0.2.9 password shared-secret profile BGP algorithm aes-128-cmac-96
   neighbor LEAVES peer group
   neighbor LEAVES password 7 BgpKey3
   bgp listen range 198.51.100.0/24 peer-group LEAVES remote-as 65004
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
        // Only routers with an eBGP peer in a public AS are checked; 4000000001 is
        // in the IANA-unallocated block, so it names no real network.
        fail: `router bgp 65000
   neighbor 203.0.113.1 remote-as 4000000001
`,
        pass: `router bgp 65000
   neighbor 203.0.113.1 remote-as 4000000001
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
    'FGT-PROF-001': {
        vendor: 'fortinet',
        fail: `config antivirus profile
end
`,
        pass: `config antivirus profile
    edit "branch-av"
    next
end
`,
    },
    'FGT-PROF-002': {
        vendor: 'fortinet',
        fail: `config ips sensor
end
`,
        pass: `config ips sensor
    edit "branch-ips"
    next
end
`,
    },
    'FGT-PROF-004': {
        vendor: 'fortinet',
        fail: `config application list
end
`,
        pass: `config application list
    edit "branch-apps"
    next
end
`,
    },
    'FGT-HA-001': {
        vendor: 'fortinet',
        fail: `config system ha
    set mode standalone
end
`,
        pass: `config system ha
    set mode a-p
end
`,
    },
    'FGT-LOG-001': {
        vendor: 'fortinet',
        fail: `config log syslogd setting
    set status enable
end
`,
        pass: `config log syslogd setting
    set status enable
    set server 192.0.2.10
end
`,
    },
    'FGT-LOG-002': {
        vendor: 'fortinet',
        // syslog enc-algorithm defaults to disable; FortiAnalyzer reliable defaults to disable, and low allows weak ciphers
        fail: `config log syslogd setting
    set status enable
    set server "192.0.2.10"
end
config log fortianalyzer setting
    set status enable
    set server "192.0.2.50"
    set enc-algorithm low
end
`,
        failCount: 2,
        pass: `config log syslogd setting
    set status enable
    set server "192.0.2.10"
    set mode reliable
    set port 6514
    set enc-algorithm high
end
config log fortianalyzer setting
    set status enable
    set server "192.0.2.50"
    set reliable enable
end
`,
    },
    'FGT-LOG-003': {
        vendor: 'fortinet',
        // user events off, and no log device on: memory and disk off, no remote destination
        fail: `config system global
    set hostname "branch-fw"
end
config log memory setting
    set status disable
end
config log disk setting
    set status disable
end
config log eventfilter
    set user disable
end
`,
        failCount: 2,
        pass: `config system global
    set hostname "branch-fw"
end
config log memory setting
    set status enable
end
config log memory filter
    set severity information
end
config log eventfilter
    set event enable
    set system enable
    set user enable
end
`,
    },
    'FGT-SYS-001': {
        vendor: 'fortinet',
        fail: `config system global
    set alias "Branch firewall"
end
`,
        pass: `config system global
    set hostname "branch-fw"
end
`,
    },
    'FGT-SYS-006': {
        vendor: 'fortinet',
        fail: `config system global
    set pre-login-banner disable
end
`,
        pass: `config system global
    set pre-login-banner enable
end
`,
    },
    'FGT-HA-002': {
        vendor: 'fortinet',
        fail: `config system ha
    set mode a-p
    set encryption disable
end
`,
        pass: `config system ha
    set mode a-p
    set encryption enable
end
`,
    },
    'FGT-SYS-003': {
        vendor: 'fortinet',
        fail: `config system dns
    set secondary 192.0.2.54
end
`,
        pass: `config system dns
    set primary 192.0.2.53
    set secondary 192.0.2.54
end
`,
    },
    'FGT-SYS-002': {
        vendor: 'fortinet',
        fail: `config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.0.2.123"
            unset server
        next
    end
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
    set admintimeout 30
end
config system accprofile
    edit "noc_ops"
        set admintimeout-override enable
        set admintimeout 60
    next
end
`,
        failCount: 2,
        // default admintimeout is 5 minutes; an overriding profile without
        // admintimeout takes the profile default of 10 minutes
        pass: `config system global
    set hostname "fw01"
end
config system accprofile
    edit "noc_ops"
        set admintimeout-override enable
    next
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
    'FGT-SYS-007': {
        vendor: 'fortinet',
        // ssl-static-key-ciphers defaults to enable
        fail: `config system global
    set strong-crypto enable
end
`,
        pass: `config system global
    set strong-crypto enable
    set ssl-static-key-ciphers disable
    set dh-params 8192
end
`,
    },
    'FGT-SYS-008': {
        vendor: 'fortinet',
        fail: `config system global
    set dh-params 1024
end
`,
        pass: `config system global
    set dh-params 8192
end
`,
    },
    'FGT-SYS-010': {
        vendor: 'fortinet',
        fail: `config system global
    set pre-login-banner enable
    set post-login-banner disable
end
`,
        pass: `config system global
    set pre-login-banner enable
    set post-login-banner enable
end
`,
    },
    'FGT-MGMT-010': {
        vendor: 'fortinet',
        // admin-ssh-port defaults to 22
        fail: `config system global
    set admin-sport 8443
end
`,
        pass: `config system global
    set admin-sport 8443
    set admin-ssh-port 2222
    set admin-port 8081
    set admin-telnet-port 2323
end
`,
    },
    'FGT-MGMT-012': {
        vendor: 'fortinet',
        // with strong-crypto enabled a listed tlsv1-1 is only an info note
        fail: `config system global
    set strong-crypto disable
    set admin-https-ssl-versions tlsv1-1 tlsv1-2 tlsv1-3
end
`,
        pass: `config system global
    set admin-https-ssl-versions tlsv1-2 tlsv1-3
end
`,
    },
    'FGT-ADMIN-003': {
        vendor: 'fortinet',
        fail: `config system admin
    edit "admin"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
    next
    edit "netops"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
    next
end
`,
        failCount: 1,
        pass: `config system admin
    edit "netops"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
    next
end
`,
    },
    // ---- FortiGate: ported rules --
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
    'FGT-MGMT-011': {
        vendor: 'fortinet',
        // v1/v2c query and trap switches default to enable
        fail: `config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "x7-mon-ro"
        config hosts
            edit 1
                set ip 10.0.20.5 255.255.255.255
            next
        end
    next
end
`,
        pass: `config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "x7-mon-ro"
        set query-v1-status disable
        set query-v2c-status disable
        set trap-v1-status disable
        set trap-v2c-status disable
    next
end
config system snmp user
    edit "nms"
        set notify-hosts 10.0.20.5
        set security-level auth-priv
        set auth-proto sha256
        set priv-proto aes256
    next
end
`,
    },
    'FGT-AUTH-001': {
        vendor: 'fortinet',
        // secure defaults to disable (plain LDAP); ca-cert defaults to empty
        fail: `config user ldap
    edit "corp-ad"
        set server "10.0.10.5"
        set cnid "sAMAccountName"
        set dn "dc=example,dc=com"
        set type regular
        set username "svc-fortigate"
    next
    edit "corp-ad-ldaps"
        set server "10.0.10.6"
        set cnid "sAMAccountName"
        set dn "dc=example,dc=com"
        set secure ldaps
        set ca-cert "CA_Cert_1"
        set port 636
    next
    edit "branch-ad"
        set server "10.0.10.7"
        set cnid "sAMAccountName"
        set dn "dc=example,dc=com"
        set secure starttls
        set server-identity-check disable
    next
    edit "dmz-ad"
        set server "10.0.10.8"
        set cnid "sAMAccountName"
        set dn "dc=example,dc=com"
        set secure ldaps
        set port 636
    next
end
`,
        failCount: 3,
        pass: `config user ldap
    edit "corp-ad"
        set server "10.0.10.5"
        set cnid "sAMAccountName"
        set dn "dc=example,dc=com"
        set type regular
        set username "svc-fortigate"
        set secure ldaps
        set ca-cert "CA_Cert_1"
        set port 636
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
    'FGT-NET-004': {
        vendor: 'fortinet',
        // intrazone defaults to deny
        fail: `config system zone
    edit "branch-lan"
        set interface "port2" "port3"
        set intrazone allow
    next
    edit "guest"
        set interface "port4" "port5"
    next
end
`,
        failCount: 1,
        pass: `config system zone
    edit "branch-lan"
        set interface "port2" "port3"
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
    'FGT-SYS-009': {
        vendor: 'fortinet',
        // per-server authentication defaults to disable
        fail: `config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.0.2.123"
        next
        edit 2
            set server "198.51.100.123"
            set authentication enable
            set key ENC example-key-placeholder
            set key-id 1
            set key-type SHA256
        next
    end
end
`,
        failCount: 1,
        pass: `config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.0.2.123"
            set authentication enable
            set key ENC example-key-placeholder
            set key-id 1
            set key-type SHA256
        next
        edit 2
            set server "198.51.100.123"
            set authentication enable
            set key ENC example-key-placeholder
            set key-id 1
            set key-type SHA256
        next
    end
end
`,
    },
    'FGT-ROUTE-001': {
        vendor: 'fortinet',
        // area and interface authentication default to none; port2 and the
        // DHCP interface port4 have no ospf-interface entry, so they take the
        // area's setting. Network 2 (prefix 0.0.0.0 0.0.0.0) enables OSPF on
        // every interface; the loopback lo0 is not judged. port3 uses
        // message-digest but has no key.
        fail: `config system interface
    edit "port1"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port2"
        set ip 10.11.102.1 255.255.255.0
    next
    edit "port3"
        set ip 10.11.103.1 255.255.255.0
    next
    edit "port4"
        set mode dhcp
    next
    edit "lo0"
        set ip 10.11.255.1 255.255.255.255
        set type loopback
    next
end
config router ospf
    set router-id 10.11.101.1
    config area
        edit 0.0.0.0
        next
    end
    config ospf-interface
        edit "port1-ospf"
            set interface "port1"
            set authentication text
            set authentication-key ENC example-key-placeholder
        next
        edit "port3-ospf"
            set interface "port3"
            set authentication message-digest
        next
    end
    config network
        edit 1
            set prefix 10.11.101.0 255.255.255.0
        next
        edit 2
            set prefix 0.0.0.0 0.0.0.0
        next
    end
end
`,
        failCount: 3,
        pass: `config system interface
    edit "port1"
        set ip 10.11.101.1 255.255.255.0
    next
    edit "port2"
        set ip 10.11.102.1 255.255.255.0
    next
end
config router ospf
    set router-id 10.11.101.1
    config area
        edit 0.0.0.0
            set authentication message-digest
        next
    end
    config ospf-interface
        edit "port1-ospf"
            set interface "port1"
            set authentication message-digest
            config md5-keys
                edit 1
                    set key-string ENC example-key-placeholder
                next
            end
        next
        edit "port2-ospf"
            set interface "port2"
            set authentication message-digest
            config md5-keys
                edit 1
                    set key-string ENC example-key-placeholder
                next
            end
        next
    end
    config network
        edit 1
            set prefix 10.11.101.0 255.255.255.0
        next
        edit 2
            set prefix 10.11.102.0 255.255.255.0
        next
    end
end
`,
    },
    // ---- TS: MikroTik RouterOS (ported rules) -------------------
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
        // The static record supplies the address of the DNS-over-HTTPS resolver.
        pass: `/ip dns
set use-doh-server=https://resolver.example.test/dns-query verify-doh-cert=yes
/ip dns static
add name=resolver.example.test address=192.0.2.53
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
set [ find name=admin ] name=admin
`,
        pass: `/user
set [ find name=admin ] name=site-operator
`,
    },
    'MIK-SEC-005': {
        vendor: 'mikrotik',
        fail: `/system identity set name=edge
/ip ssh
set host-key-type=ed25519
`,
        pass: `/system identity set name=edge
/ip ssh
set host-key-type=ed25519 strong-crypto=yes
`,
    },
    'MIK-SEC-006': {
        vendor: 'mikrotik',
        fail: `/snmp
set enabled=yes
/snmp community
set [ find name=public ] read-access=no write-access=no security=none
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
        fail: `/system identity set name=edge
/ip neighbor discovery-settings
set discover-interface-list=WAN
`,
        pass: `/system identity set name=edge
/ip neighbor discovery-settings
set discover-interface-list=LAN
`,
    },
    'MIK-SEC-010': {
        vendor: 'mikrotik',
        fail: `/system identity set name=edge
/ip cloud
set ddns-enabled=auto back-to-home-vpn=enabled
`,
        pass: `/system identity set name=edge
/ip cloud
set ddns-enabled=auto
`,
    },
    'MIK-SEC-011': {
        vendor: 'mikrotik',
        fail: `/system identity set name=edge
/ip proxy
set enabled=yes port=8080
`,
        pass: `/system identity set name=edge
/ip proxy
set port=8080
`,
    },
    'MIK-SEC-012': {
        vendor: 'mikrotik',
        fail: `/system identity set name=edge
/ip socks
set enabled=yes
`,
        pass: `/system identity set name=edge
/ip socks
set enabled=no
`,
    },
    'MIK-SEC-013': {
        vendor: 'mikrotik',
        fail: `/system identity set name=edge
/ip upnp
set enabled=yes
`,
        pass: `/system identity set name=edge
/ip upnp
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
        fail: `/system identity set name=edge
/system note
set note="MikroTik RouterOS 7.16 lab router"
`,
        // show-at-login defaults to yes
        pass: `/system identity set name=edge
/system note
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
add action=accept chain=input connection-state=related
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
        // the default logging rules are disabled, so no action keeps the entries
        fail: `/ip firewall filter
add action=drop chain=input in-interface-list=!LAN
add action=drop chain=forward log=yes
add action=drop chain=forward in-interface-list=WAN
/system logging
set 0 disabled=yes
set 1 disabled=yes
set 2 disabled=yes
`,
        failCount: 3,
        pass: `/ip firewall filter
add action=drop chain=input connection-state=invalid
add action=drop chain=input in-interface-list=!LAN log=true log-prefix=INPUT-DROP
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
        fail: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add instance=site-as comment="ISP B" local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002
add instance=site-as local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as comment="ISP-A transit" local.role=ebgp name=isp-a \\
    remote.address=192.0.2.1 .as=65001
`,
    },
    'MIK-RTR-003': {
        vendor: 'mikrotik',
        fail: `/routing ospf instance
add disabled=no name=default-v2
`,
        pass: `/routing ospf instance
add name=site-ospf version=2 router-id=192.0.2.1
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
        fail: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add instance=site-as local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002 tcp-md5-key=s3cret
add instance=site-as local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001 \\
    tcp-md5-key=s3cr3t-key
`,
    },
    'MIK-BGP-002': {
        vendor: 'mikrotik',
        fail: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add instance=site-as input.limit-process-routes-ipv4=1000000 local.role=ebgp name=isp-b remote.address=192.0.2.5 .as=65002
add instance=site-as local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        // The connection inherits its IPv4 route limit from a named template.
        pass: `/routing bgp instance
add name=lab as=65000 router-id=192.0.2.254
/routing bgp template
add name=lab-limit input.limit-process-routes-ipv4=1000
/routing bgp connection
add instance=lab templates=lab-limit local.role=ebgp name=peer remote.address=192.0.2.1 .as=65001
`,
    },
    'MIK-BGP-003': {
        vendor: 'mikrotik',
        fail: `/routing bgp instance
add name=site-as as=65000 router-id=192.0.2.254
/routing bgp connection
add instance=site-as input.filter=bgp-in local.role=ebgp name=isp-a remote.address=192.0.2.1 .as=65001
add instance=site-as input.filter=bgp-in local.role=ebgp name=isp-b output.filter-chain=bgp-out remote.address=192.0.2.5 .as=65002
add instance=site-as local.role=ebgp name=isp-c remote.address=192.0.2.9 .as=65003
`,
        failCount: 2,
        pass: `/routing bgp instance
add name=lab as=65000 router-id=192.0.2.254
/routing filter rule
add chain=lab-in rule="if (dst in 198.51.100.0/24) { accept; }"
add chain=lab-out rule="reject;"
/routing bgp connection
add instance=lab input.filter-nlri=lab-in local.role=ebgp name=peer output.filter-chain=lab-out remote.address=192.0.2.1 .as=65001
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
add interface=bridge name=vrrp3 version=2 vrid=30 authentication=ah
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
        // The factory remote action is number 3. It needs an enabled assignment.
        fail: `/system logging action
set 3 remote=192.0.2.50
`,
        pass: `/system logging action
set 3 remote=192.0.2.50
/system logging
add topics=info action=remote
`,
    },
    'FGT-ADMIN-002': {
        vendor: 'fortinet',
        fail: `config system admin
    edit "netops"
        set accprofile "super_admin"
    next
    edit "security"
        set accprofile "super_admin"
    next
    edit "recovery"
        set accprofile "super_admin"
    next
    edit "audit"
        set accprofile "super_admin"
    next
end
`,
        pass: `config system admin
    edit "netops"
        set accprofile "super_admin"
    next
    edit "security"
        set accprofile "super_admin"
    next
    edit "recovery"
        set accprofile "super_admin"
    next
    edit "audit"
        set accprofile "prof_admin"
    next
end
`,
    },
    // ---- FortiGate (one finding per offending entry) ------------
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
        set trusthost1 0.0.0.0/0
        set ip6-trusthost1 ::/0
    next
end
`,
        failCount: 2,
        pass: `config system admin
    edit "netops"
        set accprofile "super_admin"
        set trusthost1 10.0.0.0 255.255.255.0
        set ip6-trusthost1 2001:db8:10::/64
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
        set allowaccess ping https
        config ipv6
            set ip6-allowaccess ping telnet
        end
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
        set allowaccess ping https
        config secondaryip
            edit 1
                set ip 192.168.30.1 255.255.255.0
                set allowaccess ping http
            next
        end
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
        // policy 6 uses a group that holds a custom service covering every TCP port
        fail: `config firewall service custom
    edit "tcp-any"
        set tcp-portrange 1-65535
    next
end
config firewall service group
    edit "outbound"
        set member "HTTPS" "tcp-any"
    next
end
config firewall policy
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
        set name "branch-vpn"
        set srcaddr "LAN"
        set dstaddr "BRANCH"
        set action ipsec
        set vpntunnel "branch"
        set service "ALL"
    next
    edit 4
        set name "dmz-udp"
        set srcaddr "DMZ"
        set dstaddr "WAN"
        set action accept
        set service "ALL_UDP"
    next
    edit 5
        set name "guest-out"
        set srcaddr "GUEST"
        set dstaddr "WAN"
        set action accept
        set service "SMB"
        set service-negate enable
    next
    edit 6
        set name "branch-out"
        set srcaddr "BRANCH"
        set dstaddr "WAN"
        set action accept
        set service "outbound"
    next
end
`,
        failCount: 5,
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
end
config vpn ipsec phase1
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
    // ---- JunOS (one finding per offending entry) ----------------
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
            virtual-link neighbor-id 192.0.2.2 transit-area 0.0.0.1;
        }
        area 0.0.0.1 {
            interface ge-0/0/0.0;
        }
    }
}
`,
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
                from {
                    source-address {
                        192.0.2.0/24;
                    }
                    protocol tcp;
                    destination-port 22;
                }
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
    'VYOS-BGP-001': {
        vendor: 'vyos',
        fail: `set protocols bgp system-as '64512'`,
        pass: `set protocols bgp system-as '64512'
set protocols bgp parameters router-id '192.0.2.1'`,
    },
    'VYOS-FW-003': {
        vendor: 'vyos',
        fail: `set firewall name WAN-IN default-action 'drop'
set firewall name WAN-IN rule 10 action 'accept'
set firewall name WAN-IN rule 10 protocol 'tcp'`,
        pass: `set firewall name WAN-IN default-action 'drop'
set firewall name WAN-IN rule 10 action 'accept'
set firewall name WAN-IN rule 10 state established 'enable'
set firewall name WAN-IN rule 10 state related 'enable'`,
    },
    'VYOS-SEC-001': {
        vendor: 'vyos',
        fail: `set system login user operator authentication plaintext-password 'Example-Lab-729'`,
        pass: `set system login user operator authentication encrypted-password '$6$example$REDACTED'`,
    },
    'VYOS-SVC-001': {
        vendor: 'vyos',
        fail: `set service dns forwarding listen-address '192.0.2.1'`,
        pass: `set service ssh port '22'`,
    },
    'VYOS-SVC-003': {
        vendor: 'vyos',
        fail: `set service ssh port '22'`,
        pass: `set service ssh port '2222'`,
    },
    'VYOS-SYS-001': {
        vendor: 'vyos',
        fail: `set system domain-name 'example.net'`,
        pass: `set system host-name 'edge-01'`,
    },
    'VYOS-SYS-002': {
        vendor: 'vyos',
        fail: `set system host-name 'edge-01'`,
        pass: `set system host-name 'edge-01'
set service ntp server '192.0.2.123'`,
    },
    'VYOS-SYS-003': {
        vendor: 'vyos',
        fail: `set system host-name 'edge-01'`,
        pass: `set system syslog host 192.0.2.20 facility all level 'notice'`,
    },
    'VYOS-SYS-005': {
        vendor: 'vyos',
        fail: `set system host-name 'edge-01'`,
        pass: `set system name-server '192.0.2.53'`,
    },
    'VYOS-SEC-002': {
        vendor: 'vyos',
        fail: `set interfaces pppoe pppoe0 authentication password 'Example-Pppoe-729'`,
        pass: `set interfaces pppoe pppoe0 authentication password '******'`,
    },
    'VYOS-SEC-003': {
        vendor: 'vyos',
        fail: `set service dns dynamic name example password 'Example-Dns-729'`,
        pass: `set service dns dynamic name example password '******'`,
    },
    'VYOS-SVC-002': {
        vendor: 'vyos',
        fail: `service {
    ssh {
        port 22
    }
}`,
        pass: `service {
    ssh {
        disable-password-authentication
        port 22
    }
}`,
    },
    'VYOS-SNMP-001': {
        vendor: 'vyos',
        fail: `service {
    snmp {
        community public {
            authorization ro
        }
        community private {
            authorization rw
        }
    }
}`,
        failCount: 2,
        pass: `service {
    snmp {
        community Xk7ro-unique {
            authorization ro
            network 192.0.2.0/24
        }
    }
}`,
    },
    // ---- VyOS (one finding per offending entry) -----------------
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
        default-action accept
    }
    name LAN_IN {
        default-action drop
    }
}`,
        pass: `firewall {
    name WAN_IN {
        default-action drop
    }
    name LAN_IN {
        rule 10 {
            action accept
        }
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
            remote-as 64512
        }
        neighbor 192.0.2.2 {
            remote-as 64513
        }
        neighbor 192.0.2.3 {
            remote-as 64514
        }
    }
}`,
        failCount: 2,
        pass: `protocols {
    bgp {
        system-as 65000
        neighbor 192.0.2.1 {
            description "ISP A"
            remote-as 64512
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
    // ---- Huawei VRP (one finding per offending entry) -----------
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
 router-id 192.0.2.254
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 description ISP-A
 peer 192.0.2.5 as-number 65002
 peer 192.0.2.9 as-number 65003
`,
        failCount: 2,
        // keychain and valid-ttl-hops keep HUAWEI-BGP-003 and -BGP-004 quiet on the pass.
        pass: `bgp 65000
 router-id 192.0.2.254
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 description ISP-A
 peer 192.0.2.1 keychain EBGP-KEYS
 peer 192.0.2.1 valid-ttl-hops 1
`,
    },
    // ---- Huawei VRP: ported rules
    'HUAWEI-BGP-003': {
        vendor: 'huawei',
        fail: `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 password cipher %^%#key%^%#
 peer 192.0.2.5 as-number 65002
 peer 203.0.113.2 as-number 65000
`,
        failCount: 2,
        // 192.0.2.10 has no key of its own but inherits the group's.
        // router-id and the group's valid-ttl-hops keep HUAWEI-BGP-001 and -BGP-004 quiet on the pass.
        pass: `bgp 65000
 router-id 192.0.2.254
 group EBGP external
 peer EBGP as-number 65001
 peer EBGP password cipher %^%#key%^%#
 peer EBGP valid-ttl-hops 1
 peer 192.0.2.10 group EBGP
 peer 203.0.113.2 as-number 65000
 peer 203.0.113.2 keychain IBGP-KEYS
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
        // router-id and keychain keep HUAWEI-BGP-001 and -BGP-003 quiet on the pass.
        pass: `bgp 65000
 router-id 192.0.2.254
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 keychain EBGP-KEYS
 peer 192.0.2.1 valid-ttl-hops 1
 peer 203.0.113.2 as-number 65000
 peer 203.0.113.2 keychain IBGP-KEYS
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
        // router-id, keychain and valid-ttl-hops keep HUAWEI-BGP-001, -BGP-003 and -BGP-004 quiet on the pass.
        pass: `bgp 65000
 router-id 192.0.2.254
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 keychain EBGP-KEYS
 peer 192.0.2.1 valid-ttl-hops 1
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
        // router-id, keychain and valid-ttl-hops keep HUAWEI-BGP-001, -BGP-003 and -BGP-004 quiet on the pass.
        pass: `bgp 65000
 router-id 192.0.2.254
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 keychain EBGP-KEYS
 peer 192.0.2.1 valid-ttl-hops 1
 #
 ipv4-family unicast
  peer 192.0.2.1 enable
  peer 192.0.2.1 route-policy ISP-IN import
`,
    },
    'HUAWEI-BGP-007': {
        vendor: 'huawei',
        fail: `bgp 65000
 router-id 192.0.2.254
`,
        pass: `bgp 65000
 router-id 192.0.2.254
 graceful-restart
`,
    },
    'HUAWEI-OSPF-003': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
#
ospf 1 router-id 192.0.2.254
 area 0.0.0.0
  network 192.0.2.0 0.0.0.3
`,
        // An OSPFv3 area can reference an IPsec security association.
        pass: `ospfv3 1
 router-id 192.0.2.1
 area 10.0.0.0
  ipsec sa sa2
`,
    },
    'HUAWEI-ISIS-001': {
        vendor: 'huawei',
        fail: `isis 1
 network-entity 49.0001.0100.0000.0001.00
 area-authentication-mode md5 cipher %^%#key%^%# all-send-only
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
 domain-authentication-mode md5 cipher %^%#key%^%# all-send-only
`,
        // Area authentication keeps HUAWEI-ISIS-001 quiet on the pass.
        pass: `isis 1
 network-entity 49.0001.0100.0000.0001.00
 area-authentication-mode hmac-sha256 key-id 1 cipher %^%#key%^%#
 domain-authentication-mode hmac-sha256 key-id 1 cipher %^%#key%^%#
`,
    },
    'HUAWEI-SSH-002': {
        vendor: 'huawei',
        fail: `sysname R1
telnet server enable
`,
        pass: `sysname R1
telnet server enable
undo telnet server enable
`,
    },
    'HUAWEI-LOG-001': {
        vendor: 'huawei',
        fail: `sysname R1
undo info-center enable
`,
        pass: `sysname R1
undo info-center enable
info-center enable
`,
    },
    'HUAWEI-LOG-002': {
        vendor: 'huawei',
        fail: `sysname R1
info-center enable
`,
        pass: `sysname R1
info-center loghost 192.0.2.10
`,
    },
    'HUAWEI-SYS-002': {
        vendor: 'huawei',
        fail: `sysname R1
ntp-service enable
`,
        pass: `sysname R1
ntp-service unicast-server 192.0.2.1
`,
    },
    'HUAWEI-SYS-004': {
        vendor: 'huawei',
        fail: `snmp-agent
snmp-agent community read cipher %^%#key1%^%#
snmp-agent community write cipher %^%#key2%^%#
`,
        failCount: 2,
        pass: `snmp-agent
snmp-agent sys-info version v3
snmp-agent usm-user v3 admin
`,
    },
    'HUAWEI-VTY-003': {
        vendor: 'huawei',
        fail: `user-interface vty 0 4
 authentication-mode aaa
 idle-timeout 0 0
`,
        pass: `user-interface vty 0 4
 authentication-mode aaa
 idle-timeout 10 0
`,
    },
    'HUAWEI-VRRP-001': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 192.0.2.2 255.255.255.0
 vrrp vrid 1 virtual-ip 192.0.2.1
 vrrp vrid 1 authentication-mode md5 %^%#key%^%#
 vrrp vrid 2 virtual-ip 192.0.2.254
 vrrp vrid 3 virtual-ip 192.0.2.253
 vrrp vrid 3 authentication-mode simple %^%#key%^%#
`,
        failCount: 2,
        pass: `interface Vlanif10
 ip address 192.0.2.2 255.255.255.0
 vrrp vrid 1 virtual-ip 192.0.2.1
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
 urpf strict
`,
    },
    'HUAWEI-SYS-001': {
        vendor: 'huawei',
        fail: 'sysname HUAWEI',
        pass: 'sysname CORE-SW01',
    },
    'HUAWEI-IF-006': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 192.0.2.1 255.255.255.0
 ip forward-broadcast
`,
        pass: `interface Vlanif10
 ip address 192.0.2.1 255.255.255.0
 undo ip forward-broadcast
`,
    },
    'HUAWEI-IF-007': {
        vendor: 'huawei',
        fail: `interface Vlanif10
 ip address 192.0.2.1 255.255.255.0
 arp-proxy enable
`,
        // A Layer 2 port has no ARP proxy.
        pass: `interface GigabitEthernet0/0/2
 port link-type access
#
interface Vlanif10
 ip address 192.0.2.1 255.255.255.0
 undo arp-proxy enable
`,
    },
    'HUAWEI-IF-008': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
`,
        pass: `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
 undo icmp redirect send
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
ntp-service unicast-server 192.0.2.1 authentication-keyid 1
ntp-service unicast-server 192.0.2.2
ntp-service unicast-server 192.0.2.3
`,
        failCount: 2,
        pass: `ntp-service authentication enable
ntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher %^%#key%^%#
ntp-service reliable authentication-keyid 1
ntp-service unicast-server 192.0.2.1 authentication-keyid 1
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
 hwtacacs-server authentication 192.0.2.1
 hwtacacs-server authentication 192.0.2.2 secondary shared-key cipher %^%#key%^%#
 hwtacacs-server authorization 192.0.2.1
`,
        failCount: 2,
        pass: `hwtacacs-server template TAC
 hwtacacs-server authentication 192.0.2.1
 hwtacacs-server authentication 192.0.2.2 secondary
 hwtacacs-server shared-key cipher %^%#key%^%#
`,
    },
    'HUAWEI-AAA-004': {
        vendor: 'huawei',
        fail: `hwtacacs-server template TAC
 hwtacacs-server authentication 192.0.2.1
 hwtacacs-server shared-key cipher %^%#key%^%#
`,
        pass: `hwtacacs-server template TAC
 hwtacacs-server authentication 192.0.2.1
 hwtacacs-server authentication 192.0.2.2 secondary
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
    // ---- Huawei VRP: rule pages
    'HUAWEI-VTY-001': {
        vendor: 'huawei',
        fail: `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode password
`,
        // "protocol inbound ssh" keeps HUAWEI-VTY-002 quiet on the pass.
        pass: `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode aaa
 protocol inbound ssh
`,
    },
    'HUAWEI-VTY-002': {
        vendor: 'huawei',
        fail: `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode aaa
 protocol inbound all
`,
        pass: `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode aaa
 protocol inbound ssh
`,
    },
    'HUAWEI-VTY-004': {
        vendor: 'huawei',
        fail: `user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
`,
        pass: `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode aaa
 protocol inbound ssh
`,
    },
    'HUAWEI-AAA-001': {
        vendor: 'huawei',
        fail: `aaa
 local-user admin1 privilege level 15
 local-user admin1 service-type ssh
`,
        pass: `aaa
 local-user admin1 password irreversible-cipher ********
 local-user admin1 privilege level 15
 local-user admin1 service-type ssh
`,
    },
    'HUAWEI-IF-001': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 undo shutdown
 port link-type access
 port default vlan 10
`,
        pass: `interface GigabitEthernet0/0/1
 description to-floor-2
 undo shutdown
 port link-type access
 port default vlan 10
 stp edged-port enable
 port-security enable
`,
    },
    'HUAWEI-IF-002': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 undo shutdown
 port link-type access
 port default vlan 10
`,
        pass: `interface GigabitEthernet0/0/1
 description to-floor-2
 undo shutdown
 port link-type access
 port default vlan 10
 stp edged-port enable
 port-security enable
`,
    },
    'HUAWEI-IF-003': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/24
 undo shutdown
 port link-type trunk
 port trunk allow-pass vlan all
`,
        pass: `interface GigabitEthernet0/0/24
 description to-SW2
 undo shutdown
 port link-type trunk
 port trunk allow-pass vlan 10 20
`,
    },
    'HUAWEI-IF-004': {
        vendor: 'huawei',
        fail: `interface GigabitEthernet0/0/1
 undo shutdown
 port link-type access
 port default vlan 10
`,
        pass: `interface GigabitEthernet0/0/1
 description to-floor-2
 undo shutdown
 port link-type access
 port default vlan 10
 stp edged-port enable
 port-security enable
`,
    },
    'HUAWEI-BGP-001': {
        vendor: 'huawei',
        fail: `bgp 64512
 peer 198.51.100.2 as-number 64513
`,
        // keychain and valid-ttl-hops keep HUAWEI-BGP-003 and -BGP-004 quiet on the pass.
        pass: `bgp 64512
 router-id 192.0.2.1
 peer 198.51.100.2 as-number 64513
 peer 198.51.100.2 keychain EBGP-KEYS
 peer 198.51.100.2 valid-ttl-hops 1
`,
    },
    'HUAWEI-OSPF-001': {
        vendor: 'huawei',
        fail: `ospf 1
 area 0.0.0.0
  network 192.0.2.0 0.0.0.255
`,
        // Area authentication keeps HUAWEI-OSPF-003 quiet on the pass.
        pass: `ospf 1 router-id 192.0.2.1
 area 0.0.0.0
  authentication-mode hmac-sha256
  network 192.0.2.0 0.0.0.255
`,
    },
    // ---- Nokia SR OS node rules, MD-CLI configuration excerpts
    'NOKIA-BGP-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        bgp {
            admin-state enable
        }
    }
}`,
        pass: `configure {
    router "Base" {
        bgp {
            admin-state enable
            router-id 192.0.2.1
        }
    }
}`,
    },
    'NOKIA-BGP-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        bgp {
            admin-state disable
        }
    }
}`,
        pass: `configure {
    router "Base" {
        bgp {
            admin-state enable
        }
    }
}`,
    },
    'NOKIA-BGP-003': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        bgp {
            group "TRANSIT" {
                type external
            }
        }
    }
}`,
        pass: `configure {
    router "Base" {
        bgp {
            group "TRANSIT" {
                type external
                description "Upstream peer"
            }
        }
    }
}`,
    },
    'NOKIA-IF-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        interface "uplink" {
            admin-state enable
        }
    }
}`,
        pass: `configure {
    router "Base" {
        interface "uplink" {
            admin-state enable
            description "Core uplink"
        }
    }
}`,
    },
    'NOKIA-IF-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        interface "uplink" {
            admin-state enable
        }
    }
}`,
        pass: `configure {
    router "Base" {
        interface "loopback" {
            loopback true
            ipv4 {
                primary {
                    address 192.0.2.1
                    prefix-length 32
                }
            }
        }
        interface "uplink" {
            admin-state enable
            ipv4 {
                unnumbered {
                    interface-name "loopback"
                }
            }
        }
    }
}
`,
    },
    'NOKIA-LAG-001': {
        vendor: 'nokia',
        fail: `configure {
    lag "lag-1" {
        admin-state enable
    }
}`,
        pass: `configure {
    lag "lag-1" {
        admin-state enable
        description "Core links"
    }
}`,
    },
    'NOKIA-LAG-002': {
        vendor: 'nokia',
        fail: `configure {
    lag "lag-1" {
        admin-state disable
    }
}`,
        pass: `configure {
    lag "lag-1" {
        admin-state enable
    }
}`,
    },
    'NOKIA-LOG-001': {
        vendor: 'nokia',
        fail: `configure {
    log {
    }
}`,
        pass: `configure {
    log {
        syslog 1 {
            address 192.0.2.10
        }
    }
}`,
    },
    'NOKIA-OSPF-001': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        ospf 0 {
            admin-state disable
        }
    }
}`,
        pass: `configure {
    router "Base" {
        ospf 0 {
            admin-state enable
        }
    }
}`,
    },
    'NOKIA-OSPF-002': {
        vendor: 'nokia',
        fail: `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
            }
        }
    }
}`,
        pass: `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
                interface "uplink" {
                    interface-type point-to-point
                }
            }
        }
    }
}`,
    },
    'NOKIA-PORT-001': {
        vendor: 'nokia',
        fail: `configure {
    port 1/1/1 {
        admin-state enable
    }
}`,
        pass: `configure {
    port 1/1/1 {
        admin-state enable
        description "Core uplink"
    }
}`,
    },
    'NOKIA-PORT-002': {
        vendor: 'nokia',
        fail: `configure {
    port 1/1/1 {
        description "Spare port"
    }
}`,
        pass: `configure {
    port 1/1/1 {
        admin-state disable
        description "Spare port"
    }
}`,
    },
    'NOKIA-SEC-001': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            ssh {
                server-admin-state disable
            }
        }
    }
}`,
        pass: `configure {
    system {
        security {
            ssh {
                server-admin-state enable
            }
        }
    }
}`,
    },
    'NOKIA-SEC-002': {
        vendor: 'nokia',
        fail: `configure {
    system {
        security {
            telnet-server true
        }
    }
}`,
        pass: `configure {
    system {
        security {
            telnet-server false
        }
    }
}`,
    },
    'NOKIA-SVC-001': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vpls "Office-L2" {
            service-id 200
        }
    }
}`,
        pass: `configure {
    service {
        vpls "Office-L2" {
            service-id 200
            customer "Office"
        }
    }
}`,
    },
    'NOKIA-SVC-002': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vprn "Office-L3" {
            service-id 300
        }
    }
}`,
        pass: `configure {
    service {
        vprn "Office-L3" {
            service-id 300
            customer "Office"
        }
    }
}`,
    },
    'NOKIA-SVC-003': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vpls "Office-L2" {
            admin-state disable
            customer "Office"
        }
    }
}`,
        pass: `configure {
    service {
        vpls "Office-L2" {
            admin-state enable
            customer "Office"
        }
    }
}`,
    },
    'NOKIA-SVC-004': {
        vendor: 'nokia',
        fail: `configure {
    service {
        vpls "Office-L2" {
            admin-state enable
            customer "Office"
        }
    }
}`,
        pass: `configure {
    service {
        vpls "Office-L2" {
            admin-state enable
            customer "Office"
            sap 1/1/1:200 {
                admin-state enable
            }
        }
    }
}`,
    },
    'NOKIA-SYS-001': {
        vendor: 'nokia',
        fail: `configure {
    system {
    }
}`,
        pass: `configure {
    system {
        name "Edge-1"
    }
}`,
    },
    'NOKIA-SYS-002': {
        vendor: 'nokia',
        fail: `configure {
    system {
        management-interface {
            snmp {
                admin-state disable
            }
        }
    }
}`,
        pass: `configure {
    system {
        management-interface {
            snmp {
                admin-state enable
            }
        }
    }
}`,
    },
    // ---- Nokia SR OS: ported rules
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
                            secret "example hash2"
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
        // No ssh block: the default cipher list applies (a warning); a weak
        // cipher in a configured list is an error.
        fail: `configure {
    system {
        security {
            telnet-server false
        }
    }
}`,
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
    'NOKIA-SYS-003': {
        vendor: 'nokia',
        // NTP is configured, but without admin-state enable it is off.
        fail: `configure {
    system {
        time {
            ntp {
                server 192.0.2.1 router-instance "Base" {
                }
            }
        }
    }
}`,
        pass: `configure {
    system {
        time {
            ntp {
                admin-state enable
                server 192.0.2.1 router-instance "Base" {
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
                    key "example hash2"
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
                    key "example hash2"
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
                export-grt {
                    policy-name ["LEAK-OUT"]
                }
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
                authentication-key "example hash2"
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
            security event cli_user_login {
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
    // ---- PAN-OS (one finding per offending entry) ---------------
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
    // ---- PAN-OS: ported rules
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
    'PAN-MGMT-004': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        hostname fw1;
        service {
            disable-telnet no;
            disable-http no;
            disable-https no;
            disable-ssh no;
        }
    }
}`,
        failCount: 2,
        pass: `deviceconfig {
    system {
        hostname fw1;
        service {
            disable-telnet yes;
            disable-http yes;
            disable-https no;
            disable-ssh no;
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
    'PAN-SYS-001': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        ip-address 192.0.2.10;
    }
}`,
        pass: `deviceconfig {
    system {
        ip-address 192.0.2.10;
        hostname fw-edge-01;
    }
}`,
    },
    'PAN-SYS-002': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        hostname fw-edge-01;
    }
}`,
        pass: `deviceconfig {
    system {
        hostname fw-edge-01;
        ntp-servers {
            primary-ntp-server {
                ntp-server-address 192.0.2.123;
            }
        }
    }
}`,
    },
    'PAN-SYS-003': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        hostname fw-edge-01;
    }
}`,
        pass: `deviceconfig {
    system {
        hostname fw-edge-01;
        dns-setting {
            servers {
                primary 192.0.2.53;
            }
        }
    }
}`,
    },
    'PAN-SYS-004': {
        vendor: 'paloalto',
        // an all-addresses entry restricts nothing
        fail: `deviceconfig {
    system {
        hostname fw-edge-01;
        permitted-ip {
            0.0.0.0/0;
        }
    }
}`,
        pass: `deviceconfig {
    system {
        hostname fw-edge-01;
        permitted-ip {
            192.0.2.0/24;
            198.51.100.0/24;
        }
    }
}`,
    },
    'PAN-SYS-005': {
        vendor: 'paloalto',
        fail: `deviceconfig {
    system {
        hostname fw-edge-01;
    }
}`,
        pass: `deviceconfig {
    system {
        hostname fw-edge-01;
        login-banner "Authorized administrators only";
    }
}`,
    },
    'PAN-HA-001': {
        vendor: 'paloalto',
        // a stanza that switches HA off is no HA
        fail: `deviceconfig {
    system {
        hostname fw-edge-01;
    }
    high-availability {
        enabled no;
    }
}`,
        pass: `deviceconfig {
    system {
        hostname fw-edge-01;
    }
    high-availability {
        enabled yes;
        group {
            group-id 1;
            peer-ip 10.255.0.2;
            mode { active-passive; }
        }
        interface {
            ha1 { port ethernet1/7; ip-address 10.255.0.1; netmask 255.255.255.252; }
            ha2 { port ethernet1/8; }
        }
    }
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
        // threats and anti-virus are downloaded and never installed
        fail: `deviceconfig {
    system {
        update-schedule {
            threats { recurring { every-30-mins { at 5; action download-only; } } }
            anti-virus { recurring { hourly { at 10; action download-only; } } }
            wildfire { recurring { real-time; } }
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
    // ---- Cumulus Linux: command transcripts
    'CUM-CMD-001': {
        vendor: 'cumulus',
        fail: `net add interface swp1 mtu 1500
net pending`,
        pass: `net add interface swp1 mtu 1500
net pending
net commit`,
    },
    'CUM-CMD-002': {
        vendor: 'cumulus',
        fail: `nv set system hostname leaf01
nv config diff`,
        pass: `nv set system hostname leaf01
nv config diff
nv config apply`,
    },
    // ---- Cumulus Linux: interfaces and FRR
    'CUM-BGP-001': {
        vendor: 'cumulus',
        fail: `router bgp 64512
 neighbor 192.0.2.2 remote-as 64513
`,
        pass: `router bgp 64512
 bgp router-id 192.0.2.1
 neighbor 192.0.2.2 remote-as 64513
`,
    },
    'CUM-BGP-002': {
        vendor: 'cumulus',
        fail: `router bgp 64512
 bgp router-id 192.0.2.1
`,
        pass: `router bgp 64512
 bgp router-id 192.0.2.1
 neighbor 192.0.2.2 remote-as 64513
`,
    },
    'CUM-BGP-003': {
        vendor: 'cumulus',
        fail: `router bgp 64512
 bgp router-id 192.0.2.1
 neighbor 192.0.2.2 remote-as 64513
`,
        pass: `router bgp 64512
 bgp router-id 192.0.2.1
 neighbor swp51 interface remote-as external
`,
    },
    'CUM-BOND-002': {
        vendor: 'cumulus',
        fail: `auto bond1
iface bond1
    bond-slaves swp1 swp2
`,
        pass: `auto bond1
iface bond1
    bond-slaves swp1 swp2
    clag-id 1
`,
    },
    'CUM-BR-001': {
        vendor: 'cumulus',
        fail: `auto br_default
iface br_default
    bridge-ports swp1 swp2
    bridge-vlan-aware yes
`,
        pass: `auto br_default
iface br_default
    bridge-ports swp1 swp2
    bridge-vlan-aware yes
    bridge-vids 10 20
`,
    },
    'CUM-IF-001': {
        vendor: 'cumulus',
        fail: `auto swp1
iface swp1
    bridge-access 10
`,
        pass: `auto swp1
iface swp1
    bridge-access 10
    alias lab-server-1
`,
    },
    'CUM-IF-002': {
        vendor: 'cumulus',
        fail: `auto swp1
iface swp1
    bridge-access 10
`,
        pass: `auto swp1
iface swp1
    bridge-access 10
    mstpctl-bpduguard yes
`,
    },
    'CUM-IF-003': {
        vendor: 'cumulus',
        fail: `auto swp1
iface swp1
    bridge-access 10
    mstpctl-bpduguard yes
`,
        pass: `auto swp1
iface swp1
    bridge-access 10
    mstpctl-bpduguard yes
    mstpctl-portadminedge yes
`,
    },
    'CUM-LO-001': {
        vendor: 'cumulus',
        fail: `auto lo
iface lo inet loopback
`,
        pass: `auto lo
iface lo inet loopback
    address 192.0.2.1/32
`,
    },
    'CUM-MLAG-001': {
        vendor: 'cumulus',
        fail: `auto peerlink
iface peerlink
    bond-slaves swp51 swp52
    mtu 1500
`,
        pass: `auto peerlink
iface peerlink
    bond-slaves swp51 swp52
    mtu 9216
`,
    },
    'CUM-VLAN-001': {
        vendor: 'cumulus',
        fail: `auto vlan10
iface vlan10
    vlan-id 10
    vlan-raw-device br_default
`,
        pass: `auto vlan10
iface vlan10
    vlan-id 10
    vlan-raw-device br_default
    address 192.0.2.1/24
`,
    },
    'CUM-VLAN-002': {
        vendor: 'cumulus',
        fail: `auto vlan10
iface vlan10
    vlan-id 10
    address 192.0.2.1/24
`,
        pass: `auto vlan10
iface vlan10
    vlan-id 10
    vlan-raw-device br_default
    address 192.0.2.1/24
`,
    },
    // ---- Cumulus Linux: ported rules
    'CUM-BOND-001': {
        vendor: 'cumulus',
        fail: `auto bond1
iface bond1
    bond-mode 802.3ad
    clag-id 1
`,
        pass: `auto bond1
iface bond1
    bond-slaves swp1
    bond-mode 802.3ad
    clag-id 1
`,
    },
    'CUM-BR-002': {
        vendor: 'cumulus',
        fail: `auto br_default
iface br_default
    bridge-vlan-aware yes
    bridge-vids 10 20
`,
        pass: `auto br_default
iface br_default
    bridge-ports swp1 swp2
    bridge-vlan-aware yes
    bridge-vids 10 20
`,
    },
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
    // ---- Aruba AOS-CX
    'AOSCX-IF-001': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    vlan access 10
`,
        pass: `interface 1/1/1
    description uplink-to-r1
    no shutdown
    vlan access 10
`,
    },
    'AOSCX-L2-001': {
        vendor: 'aoscx',
        fail: `interface 1/1/49
    no shutdown
    no routing
    vlan trunk native 99
`,
        pass: `interface 1/1/49
    no shutdown
    no routing
    vlan trunk native 99
    vlan trunk allowed 10,20,99
`,
    },
    'AOSCX-L2-002': {
        vendor: 'aoscx',
        fail: `interface 1/1/2
    no shutdown
    no routing
    vlan access 1
`,
        pass: `interface 1/1/2
    no shutdown
    no routing
    vlan access 10
`,
    },
    'AOSCX-L2-003': {
        vendor: 'aoscx',
        fail: `interface 1/1/49
    no shutdown
    no routing
    vlan trunk allowed 1,10
`,
        pass: `interface 1/1/49
    no shutdown
    no routing
    vlan trunk native 99
    vlan trunk allowed 10,99
`,
    },
    'AOSCX-VLAN-001': {
        vendor: 'aoscx',
        fail: `vlan 10
`,
        pass: `vlan 10
    name USERS
`,
    },
    'AOSCX-LAG-001': {
        vendor: 'aoscx',
        fail: `interface lag 1
    no shutdown
`,
        pass: `interface lag 1
    no shutdown
    lacp mode active
`,
    },
    'AOSCX-STP-001': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    no routing
    vlan access 10
    spanning-tree port-type admin-edge
`,
        pass: `interface 1/1/1
    no shutdown
    no routing
    vlan access 10
    spanning-tree bpdu-guard
    spanning-tree port-type admin-edge
`,
    },
    'AOSCX-STP-002': {
        vendor: 'aoscx',
        fail: `interface 1/1/1
    no shutdown
    no routing
    vlan access 10
`,
        pass: `interface 1/1/1
    no shutdown
    no routing
    vlan access 10
    spanning-tree port-type admin-edge
`,
    },
    'AOSCX-ROUTE-001': {
        vendor: 'aoscx',
        fail: `router ospf 1
    area 0.0.0.0
`,
        pass: `router ospf 1
    router-id 192.0.2.1
    area 0.0.0.0
`,
    },
    'AOSCX-ROUTE-002': {
        vendor: 'aoscx',
        fail: `router bgp 64512
    neighbor 198.51.100.2 remote-as 64513
    neighbor 198.51.100.2 password ciphertext AQBapQ==
`,
        pass: `router bgp 64512
    bgp router-id 192.0.2.1
    neighbor 198.51.100.2 remote-as 64513
    neighbor 198.51.100.2 password ciphertext AQBapQ==
`,
    },
    // ---- Aruba AOS-CX: ported rules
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
        fail: `ntp server 192.0.2.1 iburst
ntp server 192.0.2.2
ntp enable
interface 1/1/1
    no shutdown
`,
        failCount: 2,
        pass: `ntp authentication
ntp authentication-key 1 sha1 ciphertext AQBapQ==
ntp trusted-key 1
ntp server 192.0.2.1 key 1 iburst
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
    ip address 192.0.2.1/24
    ip ospf 1 area 0.0.0.0
interface 1/1/49
    no shutdown
    ip address 198.51.100.1/31
    ip ospf 1 area 0
    ip ospf authentication simple-text
interface 1/1/50
    no shutdown
    ip address 198.51.100.3/31
    ip ospf 1 area 0
    ip ospf authentication message-digest
`,
        failCount: 3,
        pass: `interface vlan 20
    ip address 192.0.2.1/24
    ip ospf 1 area 0
    ip ospf authentication keychain
    ip ospf keychain OSPF-KEYS
interface 1/1/49
    no shutdown
    ip address 198.51.100.1/31
    ip ospf 1 area 0.0.0.1
    ip ospf authentication message-digest
    ip ospf message-digest-key 1 md5 ciphertext AQBapQ==
interface loopback 0
    ip address 198.51.100.254/32
    ip ospf 1 area 0.0.0.0
`,
    },
    'ARU-RTG-002': {
        vendor: 'aoscx',
        fail: `router bgp 65000
    bgp router-id 192.0.2.1
    neighbor PG peer-group
    neighbor PG password ciphertext AQBapQ==
    neighbor 198.51.100.1 remote-as 65001
    neighbor 198.51.100.1 peer-group PG
    neighbor 198.51.100.2 remote-as 65002
    vrf RED
        neighbor 198.51.100.3 remote-as 65003
`,
        failCount: 2,
        pass: `router bgp 65000
    bgp router-id 192.0.2.1
    neighbor 198.51.100.2 remote-as 65002
    neighbor 198.51.100.2 password ciphertext AQBapQ==
    address-family ipv4 unicast
        neighbor 198.51.100.2 activate
    exit-address-family
`,
    },
    'ARU-HA-001': {
        vendor: 'aoscx',
        fail: `vsx
    role primary
    inter-switch-link lag 256
`,
        pass: `vsx
    role primary
    inter-switch-link lag 256
    keepalive peer 192.0.2.2 source 192.0.2.1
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
        fail: `hostname lab
aaa authentication login default group tacacs local
aaa accounting all-mgmt default start-stop group local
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
    // ---- Aruba AOS-Switch: ported rules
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
    // ---- Aruba WLC (ArubaOS): ported rules
    'ARUWLC-WLAN-001': {
        vendor: 'arubawlc',
        fail: `wlan ssid-profile "guest"
   essid "Guest"
   opmode wpa2-psk-tkip
!
`,
        pass: `wlan ssid-profile "guest"
   essid "Guest"
   opmode wpa2-psk-aes
!
`,
    },
    'ARUWLC-WLAN-003': {
        vendor: 'arubawlc',
        fail: `wlan ssid-profile "corp"
   opmode wpa2-aes
!
`,
        pass: `wlan ssid-profile "corp"
   essid "Corp"
   opmode wpa2-aes
!
`,
    },
    'ARUWLC-VAP-001': {
        vendor: 'arubawlc',
        fail: `wlan virtual-ap "corp"
   ssid-profile "corp"
   vlan 10
   aaa-profile
!
`,
        pass: `wlan virtual-ap "lab"
   ssid-profile "lab"
   vlan 20
!
`,
    },
    'ARUWLC-VAP-002': {
        vendor: 'arubawlc',
        fail: `wlan virtual-ap "corp"
   aaa-profile "corp-aaa"
   vlan 10
   ssid-profile
!
`,
        pass: `wlan virtual-ap "lab"
   aaa-profile "lab-aaa"
   vlan 20
!
`,
    },
    'ARUWLC-VAP-003': {
        vendor: 'arubawlc',
        fail: `wlan virtual-ap "corp"
   aaa-profile "corp-aaa"
   ssid-profile "corp"
   vlan 20,guest
!
`,
        pass: `wlan virtual-ap "lab-mobility"
   aaa-profile "lab-aaa"
   ssid-profile "lab"
   vlan-mobility
!
`,
    },
    'ARUWLC-AAA-001': {
        vendor: 'arubawlc',
        fail: `aaa authentication-server radius "rad1"
   key ********
!
`,
        pass: `aaa authentication-server radius "rad1"
   host 192.0.2.20
   key ********
!
`,
    },
    'ARUWLC-AAA-002': {
        vendor: 'arubawlc',
        // rad2 uses RadSec but names no trusted CA or server certificate
        fail: `aaa authentication-server radius "rad1"
   host 192.0.2.20
!
aaa authentication-server radius "rad2"
   host 192.0.2.21
   enable-radsec
!
`,
        failCount: 2,
        pass: `aaa authentication-server radius "rad1"
   host 192.0.2.20
   key ********
!
`,
    },
    'ARUWLC-AAA-003': {
        vendor: 'arubawlc',
        fail: `aaa server-group "corp-sg"
   allow-fail-through
!
`,
        pass: `aaa server-group "corp-sg"
   auth-server rad1
   allow-fail-through
!
`,
    },
    'ARUWLC-AP-001': {
        vendor: 'arubawlc',
        fail: `ap-group "campus"
   regulatory-domain-profile "AU"
!
`,
        pass: `ap-group "campus"
   virtual-ap "corp"
   regulatory-domain-profile "AU"
!
`,
    },
    'ARUWLC-AP-002': {
        vendor: 'arubawlc',
        fail: `ap-group "campus"
   virtual-ap "corp"
!
`,
        pass: `ap-group "campus"
   virtual-ap "corp"
   regulatory-domain-profile "AU"
!
`,
    },
    'ARUWLC-RF-001': {
        vendor: 'arubawlc',
        fail: `rf arm-profile "office-arm"
   assignment single-band
!
rf arm-profile "office-arm"
   client-aware
!
rf dot11a-radio-profile "office-radio"
   arm-profile "office-arm"
!
rf dot11a-radio-profile "office-radio"
   arm-profile "default-a"
!
`,
        pass: `rf arm-profile "office-arm"
   assignment single-band
!
rf dot11a-radio-profile "office-radio"
   arm-profile "office-arm"
!
`,
    },
    'ARUWLC-RF-002': {
        vendor: 'arubawlc',
        fail: `rf dot11-6ghz-radio-profile "six"
!
`,
        pass: `rf dot11a-radio-profile "a-radio"
   beacon-period 100
!
`,
    },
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
   opmode enhanced-open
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
   opmode wpa2-aes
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
    // ---- Extreme EXOS: ported rules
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
        pass: `configure account help-off password-policy lockout-on-login-failures on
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
configure vlan Users add ports 1:1 untagged
configure ports 1:1 tagged vlan 20 limit-learning 4 action blackhole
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
configure ospf area 0.0.0.0 authentication encrypted md5 1 "example"
configure ospf add vlan core2 area 0.0.0.0
`,
        failCount: 1,
        pass: `configure ospf add vlan core1 area 0.0.0.0
configure ospf add vlan core2 area 0.0.0.0
configure ospf area 0.0.0.0 authentication encrypted md5 1 "example"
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
    // ---- Extreme VOSS: ported rules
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
        fail: `cli timeout 600
default cli timeout
`,
        pass: `default cli timeout
cli timeout 600
`,
    },
    'VOSS-MGMT-004': {
        vendor: 'voss',
        fail: `web-server enable
no web-server secure-only
`,
        pass: `web-server enable
no web-server secure-only
default web-server secure-only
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
        pass: `password default-lockout-retries 10
default password default-lockout-retries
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
    // ---- Extreme VOSS original open rules, unindented running-config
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
    // ---- Extreme EXOS rules checked at each VLAN or sharing command
    'EXOS-LAG-001': {
        vendor: 'exos',
        fail: `enable sharing 1 grouping 1-2
`,
        pass: `enable sharing 1 grouping 1-2 lacp
`,
    },
    'EXOS-VLAN-001': {
        vendor: 'exos',
        fail: `create vlan "VLAN20" tag 20
`,
        pass: `create vlan "test-lab" tag 20
`,
    },
    'EXOS-VLAN-002': {
        vendor: 'exos',
        fail: `create vlan "Staff"
`,
        pass: `create vlan 20,30
`,
    },
    // ---- Extreme EXOS original open rules, judged once per configuration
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
    // ---- Secret storage ----------------------------------------
    'CISCO-SEC-001': {
        vendor: 'cisco',
        fail: `tacacs-server key 7 0822455D0A16
crypto isakmp key cisco123 address 192.0.2.2
router bgp 65000
 neighbor 192.0.2.1 password bgpplain
`,
        failCount: 3,
        pass: `key config-key password-encrypt
password encryption aes
tacacs-server key 6 FLgBaJHXdYY_AUHbDQfmgYAeBWAEE
crypto isakmp key 6 FLgBaJHXdYY_Vcd address 192.0.2.2
username admin privilege 15 algorithm-type scrypt secret 9 $9$abc$def
`,
    },
    // ---- TS: Cisco NX-OS (CISCO-SEC-002, CISCO-MGMT-009, NXOS-*) ----
    'CISCO-SEC-002': {
        vendor: 'nxos',
        fail: `tacacs-server key 7 "0822455D0A16"
radius-server host 192.0.2.30 key 0 "Example-Key-1" authentication accounting
`,
        failCount: 2,
        pass: `radius-server secure dtls
radius-server host 192.0.2.30 key radius/dtls auth-port 2083 acct-port 2083 authentication accounting
`,
    },
    'CISCO-MGMT-009': {
        vendor: 'nxos',
        fail: `hostname core-sw-01
feature telnet
feature ssh
`,
        // Other features pass; the rule reads every "feature" line.
        pass: `hostname core-sw-01
feature ssh
`,
    },
    'NXOS-MGMT-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
ssh key rsa 1024
`,
        pass: `hostname leaf1
ssh key rsa 2048
`,
    },
    'NXOS-MGMT-002': {
        vendor: 'nxos',
        fail: `hostname leaf1
ssh ciphers all
ssh kexalgos all
`,
        failCount: 2,
        pass: `hostname leaf1
ssh ciphers aes256-ctr
`,
    },
    'NXOS-MGMT-003': {
        vendor: 'nxos',
        fail: `hostname leaf1
ssh login-attempts 5
`,
        pass: `hostname leaf1
ssh login-attempts 3
`,
    },
    'NXOS-MGMT-004': {
        vendor: 'nxos',
        fail: `hostname leaf1
ssh login-attempts 3
`,
        pass: `hostname leaf1
system login block-for 120 attempts 3 within 60
`,
    },
    'NXOS-MGMT-005': {
        vendor: 'nxos',
        fail: `line console
  exec-timeout 0
`,
        pass: `line console
  exec-timeout 10
`,
    },
    'NXOS-MGMT-006': {
        vendor: 'nxos',
        fail: `line vty
  exec-timeout 10
`,
        pass: `ip access-list VTY-ACL
  10 permit tcp 192.0.2.0/24 any eq 22
line vty
  exec-timeout 10
  ip access-class VTY-ACL in
`,
    },
    'NXOS-MGMT-007': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature ssh
`,
        pass: `hostname leaf1
banner motd #Authorised access only. Activity may be monitored.#
`,
    },
    'NXOS-MGMT-008': {
        vendor: 'nxos',
        fail: `hostname leaf1
banner motd #Nexus 9000 switch, NX-OS version 10.3(9)#
`,
        pass: `hostname leaf1
banner motd #Authorised access only. Activity may be monitored.#
`,
    },
    'NXOS-MGMT-009': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature nxapi
nxapi http port 80
`,
        pass: `hostname leaf1
feature nxapi
nxapi https port 443
`,
    },
    'NXOS-MGMT-010': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature nxapi
nxapi ssl ciphers weak
nxapi ssl protocols TLSv1.0 TLSv1.1 TLSv1.2
`,
        failCount: 2,
        pass: `hostname leaf1
feature nxapi
nxapi ssl protocols TLSv1.2 TLSv1.3
`,
    },
    'NXOS-AAA-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
no password strength-check
`,
        pass: `hostname leaf1
password strength-check
`,
    },
    'NXOS-AAA-002': {
        vendor: 'nxos',
        fail: `hostname leaf1
userpassphrase min-length 6 max-length 80
`,
        pass: `hostname leaf1
userpassphrase min-length 12 max-length 80
`,
    },
    'NXOS-AAA-003': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature ssh
`,
        pass: `hostname leaf1
feature tacacs+
tacacs-server host 192.0.2.10 key 7 "example-key"
aaa group server tacacs+ TACACS
  server 192.0.2.10
  use-vrf management
aaa authentication login default group TACACS
`,
    },
    'NXOS-AAA-004': {
        vendor: 'nxos',
        fail: `hostname leaf1
aaa authentication login default group TACACS none
`,
        pass: `hostname leaf1
aaa authentication login default group TACACS
`,
    },
    'NXOS-AAA-005': {
        vendor: 'nxos',
        fail: `hostname leaf1
aaa authentication login default group TACACS
`,
        pass: `hostname leaf1
aaa authentication login default group TACACS
aaa accounting default group TACACS
`,
    },
    'NXOS-AAA-006': {
        vendor: 'nxos',
        fail: `hostname leaf1
aaa group server tacacs+ TACACS
  server 192.0.2.10
aaa authentication login default group TACACS
`,
        pass: `hostname leaf1
aaa group server tacacs+ TACACS
  server 192.0.2.10
aaa authentication login default group TACACS
aaa authorization commands default group TACACS local
`,
    },
    'NXOS-AAA-007': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature tacacs+
tacacs-server host 192.0.2.10
`,
        pass: `hostname fixture-switch
feature tacacs+
tacacs-server secure tls
tacacs-server host 192.0.2.10 tls client-trustpoint fixture-trustpoint
`,
    },
    'NXOS-AAA-008': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature ssh
`,
        pass: `hostname leaf1
login on-failure log
logging level authpriv 6
`,
    },
    'NXOS-LOG-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
logging logfile messages 6
`,
        pass: `hostname leaf1
logging server 192.0.2.20 6 use-vrf management
`,
    },
    'NXOS-LOG-002': {
        vendor: 'nxos',
        fail: `hostname leaf1
logging timestamp seconds
`,
        pass: `hostname leaf1
logging timestamp milliseconds
`,
    },
    'NXOS-LOG-003': {
        vendor: 'nxos',
        fail: `hostname leaf1
logging server 192.0.2.20 6 use-vrf management
`,
        pass: `hostname leaf1
logging server 192.0.2.20 6 use-vrf management
logging source-interface loopback 0
`,
    },
    'NXOS-NTP-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
ntp server 192.0.2.30 use-vrf management
`,
        pass: `hostname leaf1
ntp server 192.0.2.30 use-vrf management
ntp server 192.0.2.31 use-vrf management
`,
    },
    'NXOS-NTP-002': {
        vendor: 'nxos',
        fail: `hostname leaf1
ntp server 192.0.2.30 use-vrf management
ntp server 192.0.2.31 use-vrf management
`,
        pass: `hostname leaf1
ntp authenticate
ntp authentication-key 42 md5 example-key
ntp trusted-key 42
ntp server 192.0.2.30 key 42 use-vrf management
`,
    },
    'NXOS-NTP-003': {
        vendor: 'nxos',
        fail: `hostname leaf1
ntp authenticate
ntp authentication-key 42 md5 example-key
ntp trusted-key 42
ntp server 192.0.2.30 key 42 use-vrf management
ntp server 192.0.2.31 use-vrf management
`,
        failCount: 1,
        pass: `hostname leaf1
ntp authenticate
ntp authentication-key 42 md5 example-key
ntp trusted-key 42
ntp server 192.0.2.30 key 42 use-vrf management
ntp server 192.0.2.31 key 42 use-vrf management
`,
    },
    'NXOS-SNMP-001': {
        vendor: 'nxos',
        fail: `snmp-server user monitor network-operator auth sha example-auth
`,
        failCount: 1,
        pass: `snmp-server user monitor network-operator auth sha example-auth priv aes-128 example-priv
`,
    },
    'NXOS-SNMP-002': {
        vendor: 'nxos',
        fail: `hostname leaf1
snmp-server user monitor network-operator auth sha example-auth priv aes-128 example-priv
`,
        failCount: 1,
        pass: `hostname leaf1
snmp-server user monitor network-operator auth sha example-auth priv aes-128 example-priv
snmp-server globalEnforcePriv
`,
    },
    'NXOS-SNMP-003': {
        vendor: 'nxos',
        fail: `hostname leaf1
snmp-server community example-ro group network-operator
`,
        failCount: 1,
        pass: `hostname leaf1
ip access-list SNMP-ACL
  10 permit udp 192.0.2.0/24 any eq snmp
snmp-server community example-ro group network-operator
snmp-server community example-ro use-ipv4acl SNMP-ACL
`,
    },
    'NXOS-CTRL-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature ssh
`,
        failCount: 1,
        pass: `hostname leaf1
copp profile strict
`,
    },
    'NXOS-L2-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
interface Ethernet1/5
  switchport
  switchport access vlan 10
  spanning-tree port type edge
  no shutdown
`,
        pass: `hostname leaf1
interface Ethernet1/5
  switchport
  switchport access vlan 10
  spanning-tree port type edge
  spanning-tree bpduguard enable
  no shutdown
`,
    },
    'NXOS-L2-002': {
        vendor: 'nxos',
        fail: `interface Ethernet1/5
  switchport
  switchport access vlan 10
  spanning-tree port type edge
  spanning-tree bpduguard enable
  no shutdown
`,
        pass: `interface Ethernet1/5
  switchport
  switchport access vlan 10
  spanning-tree port type edge
  spanning-tree bpduguard enable
  storm-control broadcast level 1.00
  no shutdown
`,
    },
    'NXOS-L2-003': {
        vendor: 'nxos',
        fail: `feature vpc
vpc domain 10
  peer-gateway
`,
        pass: `feature vpc
vpc domain 10
  peer-keepalive destination 192.0.2.2 source 192.0.2.1 vrf management
`,
    },
    'NXOS-DATA-001': {
        vendor: 'nxos',
        fail: `hostname leaf1
feature ssh
`,
        pass: `hostname leaf1
no ip source-route
`,
    },
    'NXOS-DATA-002': {
        vendor: 'nxos',
        fail: `interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  no shutdown
`,
        pass: `interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  no ip redirects
  no shutdown
`,
    },
    'NXOS-DATA-003': {
        vendor: 'nxos',
        fail: `interface Vlan10
  ip address 198.51.100.1/24
  ip proxy-arp
  no shutdown
`,
        pass: `interface Vlan10
  ip address 198.51.100.1/24
  no ip redirects
  no shutdown
`,
    },
    'NXOS-OSPF-001': {
        vendor: 'nxos',
        fail: `feature ospf
router ospf 1
  router-id 192.0.2.1
interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  ip router ospf 1 area 0.0.0.0
  no shutdown
`,
        pass: `feature ospf
router ospf 1
  router-id 192.0.2.1
  area 0.0.0.0 authentication message-digest
interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  ip ospf message-digest-key 1 md5 3 example-hash
  ip router ospf 1 area 0.0.0.0
  no shutdown
`,
    },
    'NXOS-OSPF-002': {
        vendor: 'nxos',
        fail: `router ospf 1
  router-id 192.0.2.1
  area 0.0.0.0 authentication
`,
        pass: `router ospf 1
  router-id 192.0.2.1
  area 0.0.0.0 authentication message-digest
`,
    },
    'NXOS-OSPF-003': {
        vendor: 'nxos',
        fail: `router ospf 1
  router-id 192.0.2.1
`,
        pass: `router ospf 1
  router-id 192.0.2.1
  log-adjacency-changes
`,
    },
    'NXOS-EIGRP-001': {
        vendor: 'nxos',
        fail: `feature eigrp
router eigrp 1
  router-id 192.0.2.1
interface Ethernet1/2
  no switchport
  ip address 203.0.113.5/30
  ip router eigrp 1
  no shutdown
`,
        pass: `feature eigrp
key chain EIGRP-KEYS
  key 1
    key-string 7 example-key
router eigrp 1
  router-id 192.0.2.1
  authentication mode md5
  authentication key-chain EIGRP-KEYS
interface Ethernet1/2
  no switchport
  ip address 203.0.113.5/30
  ip router eigrp 1
  no shutdown
`,
    },
    'NXOS-FHRP-001': {
        vendor: 'nxos',
        fail: `feature hsrp
interface Vlan10
  ip address 198.51.100.2/24
  hsrp 10
    ip 198.51.100.1
  no shutdown
`,
        pass: `feature hsrp
key chain HSRP-KEYS
  key 1
    key-string 7 example-key
interface Vlan10
  ip address 198.51.100.2/24
  hsrp version 2
  hsrp 10
    authentication md5 key-chain HSRP-KEYS
    ip 198.51.100.1
  no shutdown
`,
    },
    'JUN-SEC-002': {
        vendor: 'junos',
        fail: `system {
    radius-server {
        192.0.2.11 {
            secret "$9$abcdefgh"; ## SECRET-DATA
        }
    }
    tacplus-server {
        192.0.2.12 {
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
        192.0.2.11 {
            secret "$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"; ## SECRET-DATA
        }
    }
}`,
    },
    'HUAWEI-SEC-001': {
        vendor: 'huawei',
        fail: `bgp 64512
 peer 192.0.2.1 password simple bgpplain
snmp-agent community read public-ro
`,
        failCount: 2,
        pass: `bgp 64512
 peer 192.0.2.1 password cipher %^%#abcdef%^%#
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
radius-server host 192.0.2.20 key "radhost"
tacacs-server key "tacglobal"
`,
        failCount: 2,
        pass: `include-credentials
encrypt-credentials
radius-server host 192.0.2.20 encrypted-key "U2FsdGVkX1RADhostkey000000="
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
    'CUM-SNMP-001': {
        vendor: 'cumulus',
        fail: `nv set system hostname leaf1
nv set system snmp-server readonly-community public access any
`,
        failCount: 1,
        pass: `nv set system hostname leaf1
nv set system snmp-server readonly-community Xk7ro-unique access 192.0.2.0/24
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
    // ---- Aruba: whole-configuration SSH, time, syslog and AAA checks
    'ARU-SEC-001': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
ssh server vrf mgmt
interface 1/1/1
    no shutdown
`,
    },
    'ARU-NTP-001': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
ntp server 192.0.2.1
ntp enable
interface 1/1/1
    no shutdown
`,
    },
    'ARU-NTP-002': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
sntp server priority 1 192.0.2.1
`,
        pass: `hostname "SW1"
module 1 type j9728a
timesync sntp
sntp unicast
sntp server priority 1 192.0.2.1
`,
    },
    'ARU-LOG-001': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
logging facility local5
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
logging 192.0.2.10
interface 1/1/1
    no shutdown
`,
    },
    'ARU-AAA-001': {
        vendor: 'aoscx',
        fail: `hostname lab
aaa authentication login default group local
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
aaa authentication login default group tacacs local
interface 1/1/1
    no shutdown
`,
    },
    // ---- Aruba: shared SNMP community, Telnet and server key checks
    'ARU-SEC-002': {
        vendor: 'aoscx',
        fail: `hostname core-sw-01
snmp-server vrf mgmt
snmp-server community public
interface 1/1/1
    no shutdown
`,
        pass: `hostname core-sw-01
snmp-server vrf mgmt
snmp-server community ops-ro
interface 1/1/1
    no shutdown
`,
    },
    'ARU-SEC-003': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
`,
        pass: `hostname "SW1"
module 1 type j9728a
no telnet-server
`,
    },
    'ARU-RAD-001': {
        vendor: 'aoscx',
        fail: `radius-server host 192.0.2.30 vrf mgmt
`,
        pass: `radius-server host 192.0.2.30 tls
`,
    },
    'ARU-TAC-001': {
        vendor: 'aoscx',
        fail: `tacacs-server host 192.0.2.30 vrf mgmt
`,
        pass: `tacacs-server host 192.0.2.30 key ciphertext AQBapQ== vrf mgmt
`,
    },
    'AOSSW-SEC-003': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
no ip ssh
`,
        pass: `hostname "SW1"
module 1 type j9728a
`,
    },
    'AOSSW-SEC-001': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
include-credentials
password operator user-name "ops" sha1 "abc"
`,
        pass: `hostname "SW1"
module 1 type j9728a
include-credentials
password manager user-name "admin" sha1 "abc"
`,
    },
    'AOSSW-SEC-002': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
include-credentials
password manager user-name "admin" sha1 "abc"
`,
        pass: `hostname "SW1"
module 1 type j9728a
include-credentials
password operator user-name "ops" sha1 "abc"
`,
    },
    'AOSSW-STP-001': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
no spanning-tree
`,
        pass: `hostname "SW1"
spanning-tree
`,
    },
    'AOSSW-MGMT-001': {
        vendor: 'aosswitch',
        fail: `vlan 20
   name "Ops"
   no ip address
   exit
management-vlan 20
`,
        pass: `vlan 20
   name "Ops"
   exit
vlan 20
   ip address 192.0.2.20 255.255.255.0
   exit
management-vlan 20
`,
    },
    'AOSSW-MGMT-002': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
`,
        pass: `hostname "SW1"
module 1 type j9728a
console inactivity-timer 5
`,
    },
    'AOSSW-TIME-001': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
`,
        pass: `hostname "SW1"
module 1 type j9728a
timesync sntp
sntp unicast
sntp server priority 1 192.0.2.1
`,
    },
    'AOSSW-L2-001': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
vlan 10
   untagged 1-4
   exit
`,
        pass: `hostname "SW1"
module 1 type j9728a
vlan 10
   name "USERS"
   untagged 1-4
   exit
`,
    },
    'AOSSW-L2-002': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
vlan 20
   name "SPARE"
   exit
`,
        pass: `hostname "Lab"
vlan 20
   name "LAB"
   untagged B21-B24
   exit
`,
    },
    'AOSSW-TRUNK-001': {
        vendor: 'aosswitch',
        fail: `hostname "SW1"
module 1 type j9728a
trunk 23-24 trk1 trunk
`,
        pass: `hostname "SW1"
module 1 type j9728a
trunk 23-24 trk1 lacp
`,
    },
};
