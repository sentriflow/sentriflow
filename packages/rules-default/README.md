# @sentriflow/rules-default

Default validation rules for the SentriFlow network configuration linter.

## Overview

This package provides the <!-- rule-count:total -->613<!-- /rule-count --> built-in SentriFlow rules (security, hardening and best-practice checks for every supported vendor), all enabled by default. Every rule defined in `src/` is exported in `allRules`. All of them are open source under Apache-2.0.

The rules also serve as examples of rule structure and patterns when you write rules for your organization's own policies.

## Installation

This package is not published to npm (its old 0.1.x releases are deprecated). The rules ship inside [`@sentriflow/cli`](../cli) and the VS Code extension, so both run every rule with nothing else to install.

To use the rules from your own code, work in a checkout of this repository (a Bun workspace, where `@sentriflow/rules-default` resolves to this package), or copy the rules you need: they are Apache-2.0.

## Usage

```typescript
import { SchemaAwareParser, RuleEngine } from '@sentriflow/core';
import { allRules, getRulesByVendor } from '@sentriflow/rules-default';

const config = `
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
`;

const nodes = new SchemaAwareParser().parse(config);
const engine = new RuleEngine();

// Run every default rule
const all = engine.run(nodes, allRules);

// Or only the rules that apply to one vendor
const cisco = engine.run(nodes, getRulesByVendor('cisco-ios'));

console.log(all.length, cisco.length);
```

Besides `allRules` and `getRulesByVendor(vendorId)`, the package exports one getter per vendor (`getCiscoRules()`, `getJuniperRules()`, `getAristaRules()`, `getCommonRules()` and so on).

## How Rules Judge a Configuration

- **Absent settings use the vendor default.** Exported configurations often omit defaults (FortiOS plain `show`, MikroTik compact `/export`, `show running-config`), so a rule judges a missing setting by the vendor's documented default. Where releases disagree, the absent setting is reported at `info` level. The defaults and their sources are listed in [docs/vendor-defaults.md](https://github.com/sentriflow/sentriflow/blob/main/docs/vendor-defaults.md).
- **Missing blocks are reported once.** On FortiGate, a missing block (such as `config system password-policy`) is reported at `config system global`. A file without `config system global` is a fragment and gets no absent-block findings.
- **One finding per offender.** A rule that inspects many entries (profiles, zones, policies, services) returns one result per offending entry, each at its own line. `check` may return an array of results.
- **Cisco IOS reference rules are experimental.** `CISCO-REF-001` to `CISCO-REF-005` resolve ACL, prefix-list and route-map names across the whole file (undefined references, unused objects), so run them on complete configurations; they skip a configuration parsed as a snippet.
- **Ported rules keep their IDs.** A rule ported from another rule set keeps its original ID. Rules carry no framework tags: related NIST CSF 2.0 and PCI DSS v4.0.1 controls are listed in the mapping files under `content/frameworks/`, each checked against its source (NIST CSWP 29, PCI DSS v4.0.1), and shown on the website. The PCI DSS requirement titles are SentriFlow's own short labels. They are related controls only, not an assessment against a framework.

## Rules

The table below is generated from `sentriflow --list-rules`. Regenerate it with `bun scripts/rule-table.ts --write` in the repository root.

<!-- rule-table:start -->

| Rule | Vendor | Severity | Category | Description |
|---|---|---|---|---|
| `NET-IP-001` | cisco-ios, cisco-nxos, juniper-junos, arista-eos, vyos, aruba-aoscx, aruba-aosswitch, aruba-wlc, extreme-voss, huawei-vrp, nokia-sros, cumulus-linux | error | IP-Addressing | Ensure IP addresses are not Multicast, Broadcast, Class E, loopback or Network ID addresses. |
| `NET-DOC-001` | common | warning | Documentation | Ensure interfaces have descriptive labels for operational clarity. |
| `NET-TRUNK-001` | cisco-ios | warning | Network-Segmentation | - |
| `NET-TRUNK-002` | cisco-ios, cisco-nxos | error | Network-Segmentation | - |
| `NET-TRUNK-003` | cisco-ios, cisco-nxos | warning | Network-Segmentation | - |
| `NET-ACCESS-001` | cisco-ios | warning | Network-Segmentation | - |
| `NET-ACCESS-002` | cisco-ios, cisco-nxos | error | Network-Segmentation | - |
| `NET-ACCESS-004` | cisco-ios | warning | Network-Segmentation | - |
| `NET-ACCESS-005` | cisco-ios | info | Network-Segmentation | Access ports should have spanning-tree portfast enabled |
| `NET-VLAN-004` | cisco-ios, cisco-nxos | warning | Network-Segmentation | - |
| `NET-MGMT-001` | cisco-ios | error | Session-Management | - |
| `NET-MGMT-003` | cisco-ios, cisco-nxos | warning | Session-Management | - |
| `NET-MGMT-005` | cisco-ios | warning | Service-Hardening | - |
| `NET-ROUTE-001` | cisco-ios, cisco-nxos | warning | Routing | - |
| `NET-ROUTE-006` | cisco-ios, cisco-nxos | warning | Routing | - |
| `NET-ROUTE-005` | cisco-ios | warning | Routing | - |
| `NET-OSPF-001` | cisco-ios | warning | Routing | - |
| `NET-SNMP-002` | cisco-ios, cisco-nxos | error | Protocol-Security | - |
| `NET-SNMP-004` | cisco-ios, cisco-nxos | warning | Protocol-Security | - |
| `NET-SVC-005` | cisco-ios, cisco-nxos | warning | Protocol-Security | - |
| `NET-SVC-006` | cisco-ios, cisco-nxos | warning | Protocol-Security | - |
| `NET-FHRP-002` | cisco-ios | warning | High-Availability | - |
| `NET-SVC-002` | cisco-ios | error | Service-Hardening | - |
| `NET-AAA-003` | cisco-ios | error | Authentication | - |
| `NET-SEC-001` | cisco-ios, cisco-nxos | error | Authentication | - |
| `NET-SEC-004` | cisco-ios, cisco-nxos | error | Authentication | - |
| `CISCO-MGMT-004` | cisco-ios | error | Protocol-Security | - |
| `CISCO-MGMT-009` | cisco-nxos | error | Service-Hardening | - |
| `CISCO-MGMT-008` | cisco-ios | warning | Service-Hardening | - |
| `CISCO-SNMP-003` | cisco-ios | warning | Protocol-Security | - |
| `CISCO-SVC-002` | cisco-ios | error | Service-Hardening | - |
| `CISCO-CTRL-002` | cisco-ios | warning | Routing | - |
| `CISCO-BGP-002` | cisco-ios, cisco-nxos | warning | Routing | - |
| `CISCO-BGP-003` | cisco-ios, cisco-nxos | warning | Routing | - |
| `CISCO-BGP-004` | cisco-ios, cisco-nxos | warning | Routing | - |
| `CISCO-BGP-005` | cisco-ios, cisco-nxos | info | Routing | - |
| `CISCO-DATA-001` | cisco-ios, cisco-nxos | warning | Protocol-Security | - |
| `CISCO-DATA-002` | cisco-ios | warning | Service-Hardening | - |
| `CISCO-DATA-003` | cisco-ios | warning | Service-Hardening | - |
| `CISCO-DATA-004` | cisco-ios | warning | Service-Hardening | - |
| `CISCO-DATA-005` | cisco-ios, cisco-nxos | error | Service-Hardening | - |
| `CISCO-SNMP-001` | cisco-ios, cisco-nxos | error | Protocol-Security | - |
| `CISCO-CTRL-003` | cisco-ios | warning | High-Availability | - |
| `CISCO-REF-001` | cisco-ios | error | Network-Segmentation | An interface or line filter (ip access-group, ipv6 traffic-filter, access-class) must name an ACL that is defined; IOS passes all traffic through a missing ACL. |
| `CISCO-REF-002` | cisco-ios | warning | Network-Segmentation | Commands that name an ACL (SNMP, NTP, route-map and class-map matches, crypto maps, NAT, distribute-lists) must name an ACL that is defined. |
| `CISCO-REF-003` | cisco-ios | warning | Routing | Commands that name a route-map (BGP policies, redistribution, policy routing, NAT) must name a route-map that is defined. |
| `CISCO-REF-004` | cisco-ios | warning | Routing | Commands that name a prefix-list (BGP neighbors, route-map matches, distribute-lists) must name a prefix-list that is defined. |
| `CISCO-REF-005` | cisco-ios | info | Documentation | ACLs, prefix-lists and route-maps should be referenced somewhere; an unused one is dead configuration or a filter that was never applied. |
| `CISCO-SEC-001` | cisco-ios | error | Authentication | Secrets (AAA, routing, key chain, NTP and IKE keys) must not be stored in plain text or as type 7 |
| `CISCO-SEC-002` | cisco-nxos | error | Authentication | RADIUS and TACACS+ keys must not be stored in plain text or as type 7 (NX-OS) |
| `NXOS-MGMT-001` | cisco-nxos | warning | Protocol-Security | SSH server key must be RSA of at least 2048 bits or ECDSA (NX-OS) |
| `NXOS-MGMT-002` | cisco-nxos | warning | Protocol-Security | SSH must not enable all or weak algorithms (NX-OS) |
| `NXOS-MGMT-003` | cisco-nxos | warning | Authentication | SSH must allow at most 3 login attempts (NX-OS) |
| `NXOS-MGMT-004` | cisco-nxos | warning | Authentication | Repeated failed logins must start a quiet period (NX-OS) |
| `NXOS-MGMT-005` | cisco-nxos | warning | Session-Management | Console sessions must time out within 15 minutes (NX-OS) |
| `NXOS-MGMT-006` | cisco-nxos | warning | Session-Management | VTY lines must restrict sources with an inbound access class (NX-OS) |
| `NXOS-MGMT-007` | cisco-nxos | info | Documentation | A login banner (MOTD) must be configured (NX-OS) |
| `NXOS-MGMT-008` | cisco-nxos | warning | Service-Hardening | The MOTD banner must not name the platform or software version (NX-OS) |
| `NXOS-MGMT-009` | cisco-nxos | error | Protocol-Security | NX-API must not listen on HTTP (NX-OS) |
| `NXOS-MGMT-010` | cisco-nxos | warning | Protocol-Security | NX-API must not enable weak TLS ciphers or versions (NX-OS) |
| `NXOS-AAA-001` | cisco-nxos | warning | Authentication | Password strength checking must not be disabled (NX-OS) |
| `NXOS-AAA-002` | cisco-nxos | warning | Authentication | Minimum password length must be at least 8 characters (NX-OS) |
| `NXOS-AAA-003` | cisco-nxos | warning | Authentication | Login must use a TACACS+ or RADIUS server group (NX-OS) |
| `NXOS-AAA-004` | cisco-nxos | error | Authentication | Login authentication must not fall back to no authentication (NX-OS) |
| `NXOS-AAA-005` | cisco-nxos | warning | Logging | AAA accounting must be sent to a server group (NX-OS) |
| `NXOS-AAA-006` | cisco-nxos | info | Authentication | Commands must be authorised by TACACS+ when TACACS+ handles login (NX-OS) |
| `NXOS-AAA-007` | cisco-nxos | error | Authentication | NX-OS AAA servers must have a shared key or use certificate-based TACACS+ over TLS |
| `NXOS-AAA-008` | cisco-nxos | info | Logging | Failed login attempts must be logged (NX-OS) |
| `NXOS-LOG-001` | cisco-nxos | warning | Logging | System messages must be sent to a remote syslog server (NX-OS) |
| `NXOS-LOG-002` | cisco-nxos | info | Logging | Log timestamps must have millisecond precision (NX-OS) |
| `NXOS-LOG-003` | cisco-nxos | info | Logging | Remote logging must use a fixed source interface (NX-OS) |
| `NXOS-NTP-001` | cisco-nxos | warning | Time-Synchronization | At least two NTP servers must be configured (NX-OS) |
| `NXOS-NTP-002` | cisco-nxos | warning | Protocol-Security | NTP authentication must be enabled (NX-OS) |
| `NXOS-NTP-003` | cisco-nxos | warning | Protocol-Security | Each NTP server must use a trusted authentication key (NX-OS) |
| `NXOS-SNMP-001` | cisco-nxos | warning | Protocol-Security | SNMPv3 users must use authentication and privacy (NX-OS) |
| `NXOS-SNMP-002` | cisco-nxos | info | Protocol-Security | SNMP must require privacy for every SNMPv3 message (NX-OS) |
| `NXOS-SNMP-003` | cisco-nxos | warning | Protocol-Security | SNMP communities must be restricted by an ACL (NX-OS) |
| `NXOS-CTRL-001` | cisco-nxos | warning | Service-Hardening | Control-plane policing must be applied (NX-OS) |
| `NXOS-L2-001` | cisco-nxos | warning | Network-Segmentation | Spanning-tree edge ports must have BPDU Guard (NX-OS) |
| `NXOS-L2-002` | cisco-nxos | info | Network-Segmentation | Spanning-tree edge ports should limit broadcast storms (NX-OS) |
| `NXOS-L2-003` | cisco-nxos | warning | High-Availability | A vPC domain must have a peer-keepalive link (NX-OS) |
| `NXOS-DATA-001` | cisco-nxos | warning | Service-Hardening | IP source routing must be disabled (NX-OS) |
| `NXOS-DATA-002` | cisco-nxos | warning | Service-Hardening | Layer 3 interfaces must not send ICMP redirects (NX-OS) |
| `NXOS-DATA-003` | cisco-nxos | warning | Service-Hardening | Proxy ARP must not be enabled on interfaces (NX-OS) |
| `NXOS-OSPF-001` | cisco-nxos | warning | Routing | OSPF interfaces must authenticate their adjacencies (NX-OS) |
| `NXOS-OSPF-002` | cisco-nxos | warning | Routing | OSPF must not use clear-text authentication (NX-OS) |
| `NXOS-OSPF-003` | cisco-nxos | info | Logging | OSPF must log adjacency changes (NX-OS) |
| `NXOS-EIGRP-001` | cisco-nxos | warning | Routing | EIGRP interfaces must authenticate their neighbours (NX-OS) |
| `NXOS-FHRP-001` | cisco-nxos | warning | High-Availability | HSRP groups must use MD5 authentication (NX-OS) |
| `JUN-SYS-001` | juniper-junos | error | Authentication | - |
| `JUN-SYS-002` | juniper-junos | warning | Session-Management | - |
| `JUN-SYS-003` | juniper-junos | warning | Logging | - |
| `JUN-SYS-004` | juniper-junos | warning | Time-Synchronization | - |
| `JUN-IF-001` | juniper-junos | warning | Documentation | - |
| `JUN-BGP-001` | juniper-junos | warning | Routing | - |
| `JUN-BGP-002` | juniper-junos | error | Routing | - |
| `JUN-OSPF-001` | juniper-junos | warning | Routing | - |
| `JUN-POL-001` | juniper-junos | warning | Routing | - |
| `JUN-FW-001` | juniper-junos | warning | Network-Segmentation | - |
| `JUN-SNMP-001` | juniper-junos | error | Protocol-Security | - |
| `JUN-MGMT-002` | juniper-junos | error | Service-Hardening | - |
| `JUN-MGMT-003` | juniper-junos | error | Authentication | - |
| `JUN-MGMT-004` | juniper-junos | warning | Authentication | - |
| `JUN-MGMT-005` | juniper-junos | warning | Protocol-Security | - |
| `JUN-MGMT-006` | juniper-junos | warning | Time-Synchronization | - |
| `JUN-MGMT-008` | juniper-junos | info | Session-Management | - |
| `JUN-MGMT-009` | juniper-junos | warning | Authentication | - |
| `JUN-CTRL-002` | juniper-junos | warning | Routing | - |
| `JUN-CTRL-003` | juniper-junos | info | High-Availability | - |
| `JUN-DATA-002` | juniper-junos | info | Protocol-Security | - |
| `JUN-DATA-003` | juniper-junos | warning | Protocol-Security | - |
| `JUN-BGP-003` | juniper-junos | warning | Routing | - |
| `JUN-BGP-005` | juniper-junos | warning | Routing | - |
| `JUN-BGP-006` | juniper-junos | warning | Routing | - |
| `JUN-BGP-007` | juniper-junos | info | Routing | - |
| `JUN-BGP-008` | juniper-junos | info | Routing | - |
| `JUN-RE-001` | juniper-junos | warning | Service-Hardening | - |
| `JUN-ZONE-003` | juniper-junos | warning | Network-Segmentation | - |
| `JUN-ZONE-004` | juniper-junos | warning | Service-Hardening | - |
| `JUN-VPN-001` | juniper-junos | warning | VPN | - |
| `JUN-VPN-002` | juniper-junos | warning | VPN | - |
| `JUN-VPN-003` | juniper-junos | info | High-Availability | - |
| `JUN-LOG-003` | juniper-junos | info | Logging | - |
| `JUN-HA-001` | juniper-junos | info | High-Availability | - |
| `JUN-SEC-002` | juniper-junos | error | Authentication | Secrets must not be in plain text; $9$ secrets need a master password so they are stored as $8$ |
| `JUN-CTRL-001` | juniper-junos | warning | Routing | - |
| `JUN-CTRL-004` | juniper-junos | info | Protocol-Security | - |
| `JUN-BGP-004` | juniper-junos | warning | Routing | - |
| `JUN-ZONE-001` | juniper-junos | warning | Network-Segmentation | - |
| `JUN-ZONE-002` | juniper-junos | warning | Network-Segmentation | - |
| `JUN-LOG-001` | juniper-junos | warning | Logging | - |
| `JUN-LOG-002` | juniper-junos | warning | Logging | - |
| `ARU-SEC-001` | aruba-aoscx | warning | Session-Management | - |
| `ARU-SEC-002` | aruba-aoscx, aruba-aosswitch, aruba-wlc | error | Protocol-Security | - |
| `ARU-SEC-003` | aruba-aoscx, aruba-aosswitch, aruba-wlc | warning | Service-Hardening | - |
| `ARU-NTP-001` | aruba-aoscx, aruba-wlc | warning | Time-Synchronization | - |
| `ARU-NTP-002` | aruba-aosswitch | warning | Time-Synchronization | - |
| `ARU-LOG-001` | aruba-aoscx, aruba-aosswitch, aruba-wlc | warning | Logging | - |
| `ARU-AAA-001` | aruba-aoscx, aruba-aosswitch, aruba-wlc | warning | Authentication | - |
| `ARU-RAD-001` | aruba-aoscx, aruba-aosswitch, aruba-wlc | error | Authentication | - |
| `ARU-TAC-001` | aruba-aoscx, aruba-aosswitch, aruba-wlc | error | Authentication | - |
| `ARU-AAA-003` | aruba-aoscx, aruba-aosswitch | warning | Logging | - |
| `AOSCX-IF-001` | aruba-aoscx | warning | Documentation | - |
| `AOSCX-L2-001` | aruba-aoscx | warning | Network-Segmentation | - |
| `AOSCX-L2-002` | aruba-aoscx | warning | Network-Segmentation | - |
| `AOSCX-L2-003` | aruba-aoscx | warning | Network-Segmentation | - |
| `AOSCX-STP-001` | aruba-aoscx | warning | Network-Segmentation | - |
| `AOSCX-STP-002` | aruba-aoscx | info | Network-Segmentation | - |
| `AOSCX-VLAN-001` | aruba-aoscx | warning | Documentation | - |
| `AOSCX-ROUTE-001` | aruba-aoscx | warning | Routing | - |
| `AOSCX-ROUTE-002` | aruba-aoscx | warning | Routing | - |
| `AOSCX-LAG-001` | aruba-aoscx | warning | Link-Aggregation | - |
| `ARU-HARD-001` | aruba-aoscx | warning | Service-Hardening | - |
| `ARU-HARD-002` | aruba-aoscx | error | Authentication | - |
| `ARU-HARD-003` | aruba-aoscx | warning | Documentation | - |
| `ARU-HARD-004` | aruba-aoscx | warning | Time-Synchronization | - |
| `ARU-HARD-006` | aruba-aoscx | warning | Documentation | - |
| `ARU-MGMT-001` | aruba-aoscx | warning | Session-Management | - |
| `ARU-MGMT-004` | aruba-aoscx | warning | Authentication | - |
| `ARU-MGMT-005` | aruba-aoscx | warning | Session-Management | - |
| `ARU-L2-001` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-L2-002` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-L2-003` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-STP-001` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-STP-003` | aruba-aoscx | info | Network-Segmentation | - |
| `ARU-STP-004` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-STP-005` | aruba-aoscx | warning | Network-Segmentation | - |
| `ARU-DOT1X-001` | aruba-aoscx | info | Authentication | - |
| `ARU-RTG-001` | aruba-aoscx | warning | Routing | - |
| `ARU-RTG-002` | aruba-aoscx | warning | Routing | - |
| `ARU-HA-001` | aruba-aoscx | warning | High-Availability | - |
| `ARU-MACSEC-001` | aruba-aoscx | warning | Protocol-Security | - |
| `ARU-LOG-003` | aruba-aoscx | error | Protocol-Security | - |
| `ARU-LOG-002` | aruba-aoscx | warning | Protocol-Security | - |
| `AOSSW-L2-001` | aruba-aosswitch | warning | Documentation | - |
| `AOSSW-L2-002` | aruba-aosswitch | warning | Network-Segmentation | - |
| `AOSSW-SEC-001` | aruba-aosswitch | error | Authentication | - |
| `AOSSW-SEC-002` | aruba-aosswitch | warning | Authentication | - |
| `AOSSW-SEC-003` | aruba-aosswitch | error | Session-Management | - |
| `AOSSW-STP-001` | aruba-aosswitch | warning | Network-Segmentation | - |
| `AOSSW-TRUNK-001` | aruba-aosswitch | warning | Link-Aggregation | - |
| `AOSSW-MGMT-001` | aruba-aosswitch | info | IP-Addressing | - |
| `AOSSW-MGMT-002` | aruba-aosswitch | warning | Session-Management | - |
| `AOSSW-TIME-001` | aruba-aosswitch | warning | Time-Synchronization | - |
| `ARU-HTTP-001` | aruba-aosswitch | warning | Service-Hardening | - |
| `AOSSW-SEC-004` | aruba-aosswitch | error | Authentication | Credentials in the configuration must be encrypted ("encrypt-credentials"), not plain text |
| `ARUWLC-WLAN-001` | aruba-wlc | error | Wireless | - |
| `ARUWLC-WLAN-003` | aruba-wlc | error | Wireless | - |
| `ARUWLC-VAP-001` | aruba-wlc | error | Wireless | - |
| `ARUWLC-VAP-002` | aruba-wlc | error | Wireless | - |
| `ARUWLC-VAP-003` | aruba-wlc | warning | Network-Segmentation | - |
| `ARUWLC-AAA-001` | aruba-wlc | error | Wireless | - |
| `ARUWLC-AAA-002` | aruba-wlc | error | Authentication | - |
| `ARUWLC-AAA-003` | aruba-wlc | error | Wireless | - |
| `ARUWLC-AP-001` | aruba-wlc | warning | Wireless | - |
| `ARUWLC-AP-002` | aruba-wlc | warning | Wireless | - |
| `ARUWLC-RF-001` | aruba-wlc | info | Wireless | - |
| `ARUWLC-RF-002` | aruba-wlc | info | Wireless | - |
| `ARU-WLC-001` | aruba-wlc | warning | Wireless | - |
| `ARU-WLC-004` | aruba-wlc | warning | Wireless | - |
| `ARU-WLC-005` | aruba-wlc | warning | Wireless | - |
| `ARU-WIFI-001` | aruba-wlc | info | Wireless | - |
| `ARU-WIFI-002` | aruba-wlc | warning | Wireless | - |
| `ARUWLC-WLAN-004` | aruba-wlc | info | Wireless | - |
| `PAN-SYS-001` | paloalto-panos | warning | Documentation | - |
| `PAN-SYS-002` | paloalto-panos | warning | Time-Synchronization | - |
| `PAN-SYS-003` | paloalto-panos | warning | IP-Addressing | - |
| `PAN-SYS-004` | paloalto-panos | error | Session-Management | - |
| `PAN-SYS-005` | paloalto-panos | info | Documentation | - |
| `PAN-SEC-001` | paloalto-panos | warning | Logging | - |
| `PAN-SEC-002` | paloalto-panos | error | Security-Profiles | - |
| `PAN-SEC-003` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-SEC-004` | paloalto-panos | error | Security-Profiles | - |
| `PAN-SEC-005` | paloalto-panos | info | Documentation | - |
| `PAN-ZONE-001` | paloalto-panos | error | Network-Segmentation | - |
| `PAN-PROF-001` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-PROF-002` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-PROF-003` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-PROF-004` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-PROF-005` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-NAT-001` | paloalto-panos | info | Documentation | - |
| `PAN-HA-001` | paloalto-panos | info | High-Availability | - |
| `PAN-NET-001` | paloalto-panos | warning | Routing | - |
| `PAN-MGMT-001` | paloalto-panos | error | Authentication | - |
| `PAN-MGMT-002` | paloalto-panos | warning | Protocol-Security | - |
| `PAN-MGMT-003` | paloalto-panos | error | Service-Hardening | - |
| `PAN-MGMT-004` | paloalto-panos | error | Service-Hardening | - |
| `PAN-DEC-001` | paloalto-panos | error | Security-Profiles | - |
| `PAN-DEC-002` | paloalto-panos | info | Documentation | - |
| `PAN-VPN-001` | paloalto-panos | error | VPN | - |
| `PAN-VPN-002` | paloalto-panos | error | VPN | - |
| `PAN-DOS-001` | paloalto-panos | warning | Network-Segmentation | - |
| `PAN-DOS-002` | paloalto-panos | warning | Network-Segmentation | - |
| `PAN-UID-001` | paloalto-panos | error | Network-Segmentation | - |
| `PAN-HA-002` | paloalto-panos | warning | High-Availability | - |
| `PAN-HA-003` | paloalto-panos | warning | High-Availability | - |
| `PAN-LOG-001` | paloalto-panos | warning | Logging | - |
| `PAN-UPD-001` | paloalto-panos | warning | Security-Profiles | - |
| `PAN-PROF-006` | paloalto-panos | warning | Security-Profiles | - |
| `ARI-SYS-001` | arista-eos | warning | Documentation | - |
| `ARI-SYS-002` | arista-eos | warning | Time-Synchronization | - |
| `ARI-SYS-003` | arista-eos | warning | Logging | - |
| `ARI-SYS-004` | arista-eos | info | Documentation | - |
| `ARI-MLAG-001` | arista-eos | error | High-Availability | - |
| `ARI-VXLAN-001` | arista-eos | error | Network-Segmentation | - |
| `ARI-VXLAN-002` | arista-eos | warning | Network-Segmentation | - |
| `ARI-API-001` | arista-eos | error | Service-Hardening | - |
| `ARI-API-002` | arista-eos | info | Documentation | - |
| `ARI-INT-002` | arista-eos | warning | IP-Addressing | - |
| `ARI-BGP-001` | arista-eos | warning | Routing | - |
| `ARI-BGP-002` | arista-eos | info | Routing | - |
| `ARI-STP-001` | arista-eos | info | Network-Segmentation | - |
| `ARI-SEC-002` | arista-eos | info | Session-Management | - |
| `ARI-VRF-001` | arista-eos | info | Documentation | - |
| `ARISTA-MGMT-001` | arista-eos | error | Authentication | - |
| `ARISTA-MGMT-002` | arista-eos | error | Authentication | - |
| `ARISTA-MGMT-003` | arista-eos | error | Service-Hardening | - |
| `ARISTA-MGMT-005` | arista-eos | error | Protocol-Security | - |
| `ARISTA-MGMT-006` | arista-eos | error | Session-Management | - |
| `ARISTA-MGMT-007` | arista-eos | warning | Authentication | - |
| `ARISTA-MGMT-008` | arista-eos | warning | Logging | - |
| `ARISTA-MGMT-009` | arista-eos | error | Protocol-Security | - |
| `ARISTA-MGMT-010` | arista-eos | warning | Time-Synchronization | - |
| `ARISTA-MGMT-011` | arista-eos | warning | Network-Segmentation | - |
| `ARISTA-MGMT-012` | arista-eos | warning | Service-Hardening | - |
| `ARISTA-MGMT-013` | arista-eos | warning | Session-Management | - |
| `ARISTA-CTRL-001` | arista-eos | warning | Service-Hardening | - |
| `ARISTA-CTRL-002` | arista-eos | warning | Service-Hardening | - |
| `ARISTA-CTRL-003` | arista-eos | error | Routing | - |
| `ARISTA-CTRL-004` | arista-eos | error | Routing | - |
| `ARISTA-CTRL-005` | arista-eos | info | High-Availability | - |
| `ARISTA-DATA-001` | arista-eos | warning | Network-Segmentation | - |
| `ARISTA-DATA-004` | arista-eos | info | Network-Segmentation | - |
| `ARISTA-BGP-001` | arista-eos | warning | Routing | - |
| `ARISTA-BGP-002` | arista-eos | warning | Routing | - |
| `ARISTA-BGP-003` | arista-eos | error | Routing | - |
| `ARISTA-BGP-005` | arista-eos | info | Routing | - |
| `ARISTA-BGP-006` | arista-eos | info | Routing | - |
| `ARISTA-RPKI-001` | arista-eos | info | Routing | - |
| `ARISTA-SPOOF-001` | arista-eos | warning | Protocol-Security | - |
| `ARISTA-MLAG-002` | arista-eos | warning | High-Availability | - |
| `ARISTA-MLAG-003` | arista-eos | info | High-Availability | - |
| `ARISTA-VXLAN-002` | arista-eos | warning | Routing | - |
| `ARISTA-LOG-002` | arista-eos | info | Logging | - |
| `ARISTA-LOG-003` | arista-eos | info | Logging | - |
| `ARISTA-HA-001` | arista-eos | warning | High-Availability | - |
| `ARISTA-HA-002` | arista-eos | info | High-Availability | - |
| `ARISTA-SEC-001` | arista-eos | error | Authentication | AAA, NTP, BGP, OSPF and IS-IS secrets must not be stored in clear text (type 0) |
| `ARISTA-MGMT-014` | arista-eos | error | Authentication | - |
| `VYOS-SYS-001` | vyos | warning | Documentation | - |
| `VYOS-SYS-002` | vyos | warning | Time-Synchronization | - |
| `VYOS-SYS-003` | vyos | warning | Logging | - |
| `VYOS-SYS-004` | vyos | error | Authentication | - |
| `VYOS-SEC-001` | vyos | error | Authentication | - |
| `VYOS-SEC-002` | vyos | warning | Authentication | - |
| `VYOS-SEC-003` | vyos | warning | Authentication | - |
| `VYOS-SYS-005` | vyos | info | IP-Addressing | - |
| `VYOS-SVC-001` | vyos | warning | Session-Management | - |
| `VYOS-SVC-002` | vyos | info | Session-Management | - |
| `VYOS-SVC-003` | vyos | info | Documentation | - |
| `VYOS-IF-001` | vyos | warning | Documentation | - |
| `VYOS-IF-002` | vyos | info | IP-Addressing | - |
| `VYOS-FW-001` | vyos | warning | Network-Segmentation | - |
| `VYOS-FW-002` | vyos | error | Network-Segmentation | - |
| `VYOS-FW-003` | vyos | info | Network-Segmentation | - |
| `VYOS-NAT-001` | vyos | warning | Network-Segmentation | - |
| `VYOS-NAT-002` | vyos | error | Network-Segmentation | - |
| `VYOS-VPN-001` | vyos | warning | VPN | - |
| `VYOS-VPN-002` | vyos | error | Routing | - |
| `VYOS-BGP-001` | vyos | warning | Routing | - |
| `VYOS-BGP-002` | vyos | info | Documentation | - |
| `VYOS-OSPF-001` | vyos | warning | Routing | - |
| `VYOS-HA-001` | vyos | info | High-Availability | - |
| `VYOS-SNMP-001` | vyos | error | Protocol-Security | - |
| `FGT-SYS-001` | fortinet-fortigate | warning | Documentation | - |
| `FGT-SYS-002` | fortinet-fortigate | warning | Time-Synchronization | - |
| `FGT-SYS-003` | fortinet-fortigate | warning | IP-Addressing | - |
| `FGT-SYS-004` | fortinet-fortigate | warning | Session-Management | - |
| `FGT-SYS-005` | fortinet-fortigate | error | Authentication | - |
| `FGT-SYS-006` | fortinet-fortigate | info | Documentation | - |
| `FGT-SYS-007` | fortinet-fortigate | warning | Protocol-Security | SSL/TLS sessions that the FortiGate terminates should not use static key cipher suites. |
| `FGT-SYS-008` | fortinet-fortigate | warning | Protocol-Security | Diffie-Hellman exchanges for HTTPS and SSH should use at least 2048 bits. |
| `FGT-SYS-010` | fortinet-fortigate | info | Documentation | Administrators should accept a disclaimer after logging in. |
| `FGT-ADMIN-001` | fortinet-fortigate | error | Authentication | - |
| `FGT-ADMIN-002` | fortinet-fortigate | warning | Authentication | - |
| `FGT-ADMIN-003` | fortinet-fortigate | warning | Authentication | No administrator account should keep the factory default name admin. |
| `FGT-IF-001` | fortinet-fortigate | error | Service-Hardening | - |
| `FGT-IF-002` | fortinet-fortigate | warning | Service-Hardening | - |
| `FGT-IF-003` | fortinet-fortigate | info | Documentation | - |
| `FGT-POL-001` | fortinet-fortigate | warning | Logging | - |
| `FGT-POL-002` | fortinet-fortigate | error | Security-Profiles | - |
| `FGT-POL-003` | fortinet-fortigate | error | Network-Segmentation | - |
| `FGT-POL-004` | fortinet-fortigate | info | Documentation | - |
| `FGT-POL-005` | fortinet-fortigate | warning | Network-Segmentation | - |
| `FGT-HA-001` | fortinet-fortigate | info | High-Availability | - |
| `FGT-HA-002` | fortinet-fortigate | warning | High-Availability | - |
| `FGT-VPN-001` | fortinet-fortigate | error | VPN | - |
| `FGT-VPN-002` | fortinet-fortigate | warning | High-Availability | - |
| `FGT-LOG-001` | fortinet-fortigate | warning | Logging | - |
| `FGT-LOG-002` | fortinet-fortigate | warning | Logging | Logs sent to syslog servers, FortiAnalyzer, FortiCloud and WebTrends should travel over an encrypted connection. |
| `FGT-LOG-003` | fortinet-fortigate | warning | Logging | Event, system and user authentication event logging should stay enabled, and at least one log device should keep the records. |
| `FGT-PROF-001` | fortinet-fortigate | warning | Security-Profiles | - |
| `FGT-PROF-002` | fortinet-fortigate | warning | Security-Profiles | - |
| `FGT-PROF-004` | fortinet-fortigate | warning | Security-Profiles | - |
| `FGT-HARD-002` | fortinet-fortigate | error | Service-Hardening | - |
| `FGT-HARD-004` | fortinet-fortigate | warning | Authentication | - |
| `FGT-HARD-006` | fortinet-fortigate | warning | Service-Hardening | - |
| `FGT-MGMT-004` | fortinet-fortigate | error | Authentication | - |
| `FGT-MGMT-005` | fortinet-fortigate | error | Authentication | - |
| `FGT-MGMT-006` | fortinet-fortigate | warning | Authentication | - |
| `FGT-MGMT-009` | fortinet-fortigate | error | Authentication | - |
| `FGT-MGMT-009B` | fortinet-fortigate | warning | Authentication | - |
| `FGT-MGMT-010` | fortinet-fortigate | info | Service-Hardening | HTTPS, SSH, HTTP and Telnet administrative access should listen on non-default ports. |
| `FGT-MGMT-012` | fortinet-fortigate | warning | Protocol-Security | HTTPS administrative access should not allow TLS versions older than 1.2. |
| `FGT-MGMT-011` | fortinet-fortigate | warning | Protocol-Security | SNMP communities should not use SNMPv1 or SNMPv2c for queries or traps. |
| `FGT-AUTH-001` | fortinet-fortigate | warning | Authentication | LDAP servers should be reached over LDAPS or STARTTLS with a CA certificate and the server identity check. |
| `FGT-SSL-002` | fortinet-fortigate | error | Security-Profiles | - |
| `FGT-DOS-001` | fortinet-fortigate | warning | Service-Hardening | - |
| `FGT-SDW-002` | fortinet-fortigate | warning | High-Availability | - |
| `FGT-VPN-003` | fortinet-fortigate | warning | VPN | - |
| `FGT-VPN-004` | fortinet-fortigate | error | VPN | - |
| `FGT-VPN-005` | fortinet-fortigate | warning | VPN | - |
| `FGT-VPN-006` | fortinet-fortigate | error | VPN | - |
| `FGT-NET-003` | fortinet-fortigate | error | Service-Hardening | - |
| `FGT-NET-004` | fortinet-fortigate | warning | Network-Segmentation | Zones should block traffic between their member interfaces unless a policy allows it. |
| `FGT-POL-006` | fortinet-fortigate | warning | Security-Profiles | - |
| `FGT-SYS-009` | fortinet-fortigate | warning | Time-Synchronization | NTP servers should be authenticated with a shared key. |
| `FGT-ROUTE-001` | fortinet-fortigate | warning | Routing | OSPF interfaces should use message-digest authentication with a key on each interface. |
| `EXOS-SYS-001` | extreme-exos | warning | Documentation | - |
| `EXOS-SYS-002` | extreme-exos | warning | Time-Synchronization | - |
| `EXOS-SYS-003` | extreme-exos | warning | Time-Synchronization | - |
| `EXOS-SYS-004` | extreme-exos | warning | Logging | - |
| `EXOS-SEC-001` | extreme-exos | warning | Session-Management | - |
| `EXOS-SEC-002` | extreme-exos | warning | Service-Hardening | - |
| `EXOS-SEC-003` | extreme-exos | info | Authentication | - |
| `EXOS-VLAN-001` | extreme-exos | info | Documentation | - |
| `EXOS-VLAN-002` | extreme-exos | warning | Network-Segmentation | - |
| `EXOS-LAG-001` | extreme-exos | info | Link-Aggregation | - |
| `EXOS-EAPS-001` | extreme-exos | error | Network-Segmentation | - |
| `EXOS-STACK-001` | extreme-exos | info | High-Availability | - |
| `EXOS-MLAG-001` | extreme-exos | error | High-Availability | - |
| `EXOS-MGMT-004` | extreme-exos | warning | Session-Management | - |
| `EXOS-MGMT-007` | extreme-exos | error | Protocol-Security | - |
| `EXOS-MGMT-008` | extreme-exos | error | Service-Hardening | - |
| `EXOS-MGMT-009` | extreme-exos | warning | Authentication | - |
| `EXOS-MGMT-010` | extreme-exos | warning | Documentation | - |
| `EXOS-CTRL-001` | extreme-exos | warning | Service-Hardening | - |
| `EXOS-CTRL-003` | extreme-exos | info | Network-Segmentation | - |
| `EXOS-CTRL-004` | extreme-exos | info | Network-Segmentation | - |
| `EXOS-DATA-002` | extreme-exos | warning | Network-Segmentation | - |
| `EXOS-DATA-003` | extreme-exos | warning | Network-Segmentation | - |
| `EXOS-DATA-004` | extreme-exos | warning | Network-Segmentation | - |
| `EXOS-DATA-005` | extreme-exos | warning | Network-Segmentation | - |
| `EXOS-BGP-001` | extreme-exos | error | Protocol-Security | - |
| `EXOS-BGP-002` | extreme-exos | warning | Routing | - |
| `EXOS-BGP-003` | extreme-exos | warning | Routing | - |
| `EXOS-BGP-004` | extreme-exos | warning | Routing | - |
| `EXOS-BGP-005` | extreme-exos | info | Routing | - |
| `EXOS-OSPF-001` | extreme-exos | error | Protocol-Security | - |
| `EXOS-OSPF-002` | extreme-exos | warning | Routing | - |
| `EXOS-OSPF-003` | extreme-exos | info | Routing | - |
| `EXOS-SYS-005` | extreme-exos | info | Logging | - |
| `EXOS-NAC-001` | extreme-exos | info | Authentication | - |
| `EXOS-NAC-002` | extreme-exos | info | Authentication | - |
| `VOSS-SYS-001` | extreme-voss | warning | Documentation | - |
| `VOSS-SYS-002` | extreme-voss | warning | Time-Synchronization | - |
| `VOSS-SYS-003` | extreme-voss | warning | Logging | - |
| `VOSS-SEC-001` | extreme-voss | warning | Session-Management | - |
| `VOSS-VLAN-001` | extreme-voss | info | Network-Segmentation | - |
| `VOSS-VLAN-002` | extreme-voss | error | Network-Segmentation | - |
| `VOSS-INT-001` | extreme-voss | info | Network-Segmentation | - |
| `VOSS-INT-002` | extreme-voss | info | Documentation | - |
| `VOSS-MLT-001` | extreme-voss | info | Link-Aggregation | - |
| `VOSS-SPBM-001` | extreme-voss | error | Routing | - |
| `VOSS-SPBM-002` | extreme-voss | warning | Routing | - |
| `VOSS-ISIS-001` | extreme-voss | error | Routing | - |
| `VOSS-ISIS-002` | extreme-voss | warning | Routing | - |
| `VOSS-DVR-001` | extreme-voss | warning | Routing | - |
| `VOSS-MGMT-001` | extreme-voss | error | Service-Hardening | The Telnet server (boot config flags telnetd) sends credentials in cleartext. |
| `VOSS-MGMT-003` | extreme-voss | warning | Session-Management | Idle CLI sessions should be logged off within 600 seconds (cli timeout). |
| `VOSS-MGMT-004` | extreme-voss | error | Service-Hardening | An enabled web server (EDM) must not accept plain HTTP. |
| `VOSS-MGMT-005` | extreme-voss | warning | Authentication | CLI logins should be authenticated by a RADIUS or TACACS+ server. |
| `VOSS-MGMT-008` | extreme-voss | error | Protocol-Security | SNMPv3 users should use authentication and privacy (authPriv). |
| `VOSS-MGMT-009` | extreme-voss | error | Protocol-Security | SNMPv1/v2c communities send credentials in cleartext; use SNMPv3 only. |
| `VOSS-MGMT-010` | extreme-voss | warning | Authentication | The default login lockout threshold should be 5 failed attempts or fewer. |
| `VOSS-MGMT-011` | extreme-voss | warning | Service-Hardening | A logon banner should warn users that access is restricted and monitored. |
| `VOSS-DATA-002` | extreme-voss | warning | Protocol-Security | DHCP snooping blocks rogue DHCP servers on untrusted ports. |
| `VOSS-DATA-003` | extreme-voss | warning | Protocol-Security | IP Source Guard drops traffic from addresses that DHCP snooping has not bound to the port. |
| `VOSS-DATA-004` | extreme-voss | info | Service-Hardening | Limiting MAC learning per port protects the forwarding database from MAC flooding. |
| `VOSS-ISIS-003` | extreme-voss | error | Routing | IS-IS adjacencies should be authenticated with HMAC so rogue devices cannot join the fabric. |
| `VOSS-ISIS-005` | extreme-voss | warning | Routing | Auto-sense ports form IS-IS adjacencies automatically and must authenticate them. |
| `VOSS-HA-001` | extreme-voss | info | High-Availability | A VRRP master should give up mastership when its critical uplink fails. |
| `VOSS-HA-002` | extreme-voss | error | High-Availability | SMLT links need a virtual IST to the peer switch. |
| `VOSS-LOG-002` | extreme-voss | info | Logging | sFlow sampling supports traffic analysis and anomaly detection. |
| `VOSS-LOG-003` | extreme-voss | warning | Logging | CLI command logging keeps an audit trail of configuration changes. |
| `VOSS-LOG-004` | extreme-voss | info | Logging | SNMP trap logging copies traps to the system log and syslog servers. |
| `VOSS-NAC-001` | extreme-voss | info | Authentication | 802.1X (EAPoL) port authentication keeps unknown devices off access ports. |
| `HUAWEI-SYS-001` | huawei-vrp | warning | Documentation | - |
| `HUAWEI-SYS-002` | huawei-vrp | warning | Time-Synchronization | - |
| `HUAWEI-SYS-003` | huawei-vrp | error | Protocol-Security | - |
| `HUAWEI-SYS-004` | huawei-vrp | warning | Protocol-Security | - |
| `HUAWEI-IF-001` | huawei-vrp | warning | Documentation | - |
| `HUAWEI-IF-002` | huawei-vrp | warning | Network-Segmentation | - |
| `HUAWEI-IF-003` | huawei-vrp | warning | Network-Segmentation | - |
| `HUAWEI-IF-004` | huawei-vrp | info | Network-Segmentation | - |
| `HUAWEI-VTY-001` | huawei-vrp | error | Authentication | - |
| `HUAWEI-VTY-002` | huawei-vrp | error | Session-Management | - |
| `HUAWEI-VTY-003` | huawei-vrp | warning | Session-Management | - |
| `HUAWEI-VTY-004` | huawei-vrp | warning | Session-Management | - |
| `HUAWEI-AAA-001` | huawei-vrp | error | Authentication | - |
| `HUAWEI-BGP-001` | huawei-vrp | warning | Routing | - |
| `HUAWEI-BGP-002` | huawei-vrp | info | Routing | - |
| `HUAWEI-OSPF-001` | huawei-vrp | warning | Routing | - |
| `HUAWEI-LOG-001` | huawei-vrp | warning | Logging | - |
| `HUAWEI-LOG-002` | huawei-vrp | warning | Logging | - |
| `HUAWEI-SSH-002` | huawei-vrp | warning | Service-Hardening | - |
| `HUAWEI-BGP-003` | huawei-vrp | error | Routing | - |
| `HUAWEI-BGP-004` | huawei-vrp | warning | Routing | - |
| `HUAWEI-BGP-005` | huawei-vrp | warning | Routing | - |
| `HUAWEI-BGP-006` | huawei-vrp | warning | Routing | - |
| `HUAWEI-BGP-007` | huawei-vrp | info | Routing | - |
| `HUAWEI-OSPF-003` | huawei-vrp | warning | Routing | - |
| `HUAWEI-ISIS-001` | huawei-vrp | warning | Routing | - |
| `HUAWEI-ISIS-002` | huawei-vrp | warning | Routing | - |
| `HUAWEI-VRRP-001` | huawei-vrp | warning | High-Availability | - |
| `HUAWEI-IF-005` | huawei-vrp | warning | Service-Hardening | - |
| `HUAWEI-IF-006` | huawei-vrp | warning | Service-Hardening | - |
| `HUAWEI-IF-007` | huawei-vrp | info | Service-Hardening | - |
| `HUAWEI-IF-008` | huawei-vrp | info | Network-Segmentation | - |
| `HUAWEI-IF-009` | huawei-vrp | info | Service-Hardening | - |
| `HUAWEI-NTP-001` | huawei-vrp | warning | Time-Synchronization | - |
| `HUAWEI-CTRL-001` | huawei-vrp | warning | Service-Hardening | - |
| `HUAWEI-AAA-003` | huawei-vrp | error | Authentication | - |
| `HUAWEI-AAA-004` | huawei-vrp | warning | High-Availability | - |
| `HUAWEI-SYS-005` | huawei-vrp | info | Documentation | - |
| `HUAWEI-SYS-006` | huawei-vrp | warning | Protocol-Security | - |
| `HUAWEI-SEC-001` | huawei-vrp | error | Authentication | Secrets must not be stored with "simple"/"plain"; SNMP communities need "cipher", local users "irreversible-cipher" |
| `MIK-SYS-001` | mikrotik-routeros | warning | Documentation | - |
| `MIK-SYS-002` | mikrotik-routeros | warning | Time-Synchronization | The NTP client should be enabled so logs and certificates use the correct time. |
| `MIK-SYS-003` | mikrotik-routeros | info | IP-Addressing | The router should have a configured upstream DNS source. |
| `MIK-SEC-001` | mikrotik-routeros | warning | Service-Hardening | - |
| `MIK-SEC-002` | mikrotik-routeros | info | Documentation | SSH on a non-standard port reduces automated login attempts. |
| `MIK-SEC-003` | mikrotik-routeros | warning | Session-Management | The Winbox service should accept connections only from management networks. |
| `MIK-SEC-004` | mikrotik-routeros | warning | Authentication | Logins should not rely on the well-known default "admin" account alone. |
| `MIK-SEC-005` | mikrotik-routeros | warning | Protocol-Security | SSH should disable weak ciphers, MACs and key exchange (strong-crypto). |
| `MIK-SEC-006` | mikrotik-routeros | error | Protocol-Security | SNMP communities should require SNMPv3 authentication and encryption and avoid default names. |
| `MIK-SEC-007` | mikrotik-routeros | warning | Service-Hardening | MAC-Winbox (layer-2 Winbox access) should be disabled or limited to an interface list. |
| `MIK-SEC-008` | mikrotik-routeros | info | Service-Hardening | MAC-Ping lets layer-2 neighbours discover the router; disable it when not needed. |
| `MIK-SEC-009` | mikrotik-routeros | warning | Service-Hardening | Neighbor discovery (MNDP/CDP/LLDP) should not run on every interface or on the WAN list. |
| `MIK-SEC-010` | mikrotik-routeros | warning | Service-Hardening | IP Cloud DDNS publishes the router address under a MikroTik hostname; disable it unless needed. |
| `MIK-SEC-011` | mikrotik-routeros | warning | Service-Hardening | The web proxy should be disabled unless it is required and access-controlled. |
| `MIK-SEC-012` | mikrotik-routeros | warning | Service-Hardening | The SOCKS proxy should be disabled unless it is required and access-controlled. |
| `MIK-SEC-013` | mikrotik-routeros | error | Service-Hardening | UPnP lets internal hosts open inbound port forwards without review. |
| `MIK-SEC-014` | mikrotik-routeros | warning | Service-Hardening | A resolver that accepts remote requests without an input-chain default drop can be used for DNS amplification. |
| `MIK-SEC-015` | mikrotik-routeros | info | Documentation | A login banner should warn against unauthorized use without revealing the platform or version. |
| `MIK-FW-001` | mikrotik-routeros | error | Network-Segmentation | - |
| `MIK-FW-002` | mikrotik-routeros | warning | Network-Segmentation | A router with a firewall should also filter forwarded traffic. |
| `MIK-FW-003` | mikrotik-routeros | error | Network-Segmentation | Every filter rule should state its action; a rule without one silently accepts. |
| `MIK-FW-004` | mikrotik-routeros | warning | Network-Segmentation | Each filtering chain should accept established and related connections before its default drop rule. |
| `MIK-FW-005` | mikrotik-routeros | warning | Network-Segmentation | Packets in the invalid connection state should be dropped. |
| `MIK-FW-006` | mikrotik-routeros | warning | Network-Segmentation | A RAW table in use should drop bogon or spoofed source addresses in prerouting, before connection tracking. |
| `MIK-FW-007` | mikrotik-routeros | error | Network-Segmentation | A configured IPv4 forward chain should have a blocking entry beyond an invalid-state drop. |
| `MIK-FW-008` | mikrotik-routeros | info | Logging | Drop rules should log so blocked traffic can be investigated. |
| `MIK-NAT-001` | mikrotik-routeros | warning | Network-Segmentation | A masquerade rule should name its WAN interface or interface list. |
| `MIK-NAT-002` | mikrotik-routeros | warning | Network-Segmentation | A dst-nat rule should match a destination address, port or inbound interface, not all traffic. |
| `MIK-IF-001` | mikrotik-routeros | warning | Documentation | Configured Ethernet interfaces should carry a comment describing their purpose. |
| `MIK-IF-002` | mikrotik-routeros | warning | Network-Segmentation | Bridges should keep spanning tree (RSTP, the default, or MSTP) enabled to prevent loops. |
| `MIK-RTR-001` | mikrotik-routeros | info | Documentation | Static routes should carry a comment describing their purpose. |
| `MIK-RTR-002` | mikrotik-routeros | info | Documentation | BGP connections should carry a comment naming the peer. |
| `MIK-RTR-003` | mikrotik-routeros | warning | Routing | Each OSPF instance should set its router-id instead of letting RouterOS pick one. |
| `MIK-ADDR-001` | mikrotik-routeros | info | Documentation | IP addresses should carry a comment describing their purpose. |
| `MIK-TOOL-001` | mikrotik-routeros | warning | Service-Hardening | The bandwidth test server can be used to load links and probe the router; disable it when not testing. |
| `MIK-TOOL-002` | mikrotik-routeros | warning | Service-Hardening | The MAC-Telnet server should be disabled or limited to management interfaces. |
| `MIK-BGP-001` | mikrotik-routeros | error | Routing | BGP sessions should be authenticated with a TCP MD5 key. |
| `MIK-BGP-002` | mikrotik-routeros | warning | Routing | BGP sessions should cap the number of received prefixes. |
| `MIK-BGP-003` | mikrotik-routeros | warning | Routing | BGP sessions should apply routing filters in both directions. |
| `MIK-VPN-001` | mikrotik-routeros | error | VPN | IPsec phase 1 profiles should not offer DES, 3DES or MD5. |
| `MIK-VPN-002` | mikrotik-routeros | error | VPN | IPsec phase 2 proposals should not offer DES, 3DES, null encryption or MD5. |
| `MIK-VLAN-001` | mikrotik-routeros | warning | Network-Segmentation | A bridge that carries VLANs should enforce them with vlan-filtering=yes. |
| `MIK-HA-001` | mikrotik-routeros | warning | High-Availability | VRRPv2 instances should use authentication so a rogue router cannot take over the virtual address. |
| `MIK-HA-002` | mikrotik-routeros | warning | Routing | OSPF interface templates that form adjacencies should use authentication. |
| `MIK-LOG-001` | mikrotik-routeros | warning | Logging | Logs should be sent to a central syslog server. |
| `NOKIA-SYS-001` | nokia-sros | warning | Documentation | - |
| `NOKIA-SYS-002` | nokia-sros | warning | Logging | - |
| `NOKIA-SYS-003` | nokia-sros | warning | Time-Synchronization | - |
| `NOKIA-PORT-001` | nokia-sros | warning | Documentation | - |
| `NOKIA-PORT-002` | nokia-sros | info | Documentation | - |
| `NOKIA-IF-001` | nokia-sros | warning | Documentation | - |
| `NOKIA-IF-002` | nokia-sros | warning | IP-Addressing | - |
| `NOKIA-BGP-001` | nokia-sros | warning | Routing | - |
| `NOKIA-BGP-002` | nokia-sros | info | Routing | - |
| `NOKIA-BGP-003` | nokia-sros | info | Routing | - |
| `NOKIA-OSPF-001` | nokia-sros | info | Routing | - |
| `NOKIA-OSPF-002` | nokia-sros | warning | Routing | - |
| `NOKIA-SVC-001` | nokia-sros | warning | Network-Segmentation | - |
| `NOKIA-SVC-002` | nokia-sros | warning | Network-Segmentation | - |
| `NOKIA-SVC-003` | nokia-sros | info | Network-Segmentation | - |
| `NOKIA-SVC-004` | nokia-sros | warning | Network-Segmentation | - |
| `NOKIA-SEC-001` | nokia-sros | warning | Session-Management | - |
| `NOKIA-SEC-002` | nokia-sros | warning | Service-Hardening | - |
| `NOKIA-LAG-001` | nokia-sros | warning | Link-Aggregation | - |
| `NOKIA-LAG-002` | nokia-sros | info | Link-Aggregation | - |
| `NOKIA-LOG-001` | nokia-sros | warning | Logging | - |
| `NOKIA-MGMT-001` | nokia-sros | warning | Authentication | - |
| `NOKIA-MGMT-002` | nokia-sros | error | Protocol-Security | - |
| `NOKIA-MGMT-003` | nokia-sros | warning | Protocol-Security | - |
| `NOKIA-MGMT-004` | nokia-sros | warning | Authentication | - |
| `NOKIA-MGMT-005` | nokia-sros | warning | Session-Management | - |
| `NOKIA-CTRL-001` | nokia-sros | warning | Routing | - |
| `NOKIA-CTRL-002` | nokia-sros | warning | Routing | - |
| `NOKIA-CTRL-003` | nokia-sros | warning | Routing | - |
| `NOKIA-CTRL-004` | nokia-sros | warning | Routing | - |
| `NOKIA-BGP-005` | nokia-sros | info | Routing | - |
| `NOKIA-BGP-006` | nokia-sros | warning | Routing | - |
| `NOKIA-BGP-007` | nokia-sros | warning | Routing | - |
| `NOKIA-BGP-008` | nokia-sros | warning | Routing | - |
| `NOKIA-BGP-009` | nokia-sros | warning | Routing | - |
| `NOKIA-CPM-001` | nokia-sros | warning | Service-Hardening | - |
| `NOKIA-CPM-002` | nokia-sros | info | Service-Hardening | - |
| `NOKIA-CPM-003` | nokia-sros | warning | Service-Hardening | - |
| `NOKIA-DATA-001` | nokia-sros | info | Network-Segmentation | - |
| `NOKIA-URPF-001` | nokia-sros | info | Network-Segmentation | - |
| `NOKIA-VPRN-001` | nokia-sros | warning | Network-Segmentation | - |
| `NOKIA-VPRN-002` | nokia-sros | info | Network-Segmentation | - |
| `NOKIA-HA-001` | nokia-sros | warning | High-Availability | - |
| `NOKIA-HA-002` | nokia-sros | info | High-Availability | - |
| `NOKIA-LOG-002` | nokia-sros | info | Logging | - |
| `NOKIA-LOG-003` | nokia-sros | info | Logging | - |
| `NOKIA-LOG-004` | nokia-sros | info | Logging | - |
| `NOKIA-LAG-003` | nokia-sros | warning | Link-Aggregation | - |
| `NOKIA-SEC-003` | nokia-sros | error | Authentication | Secrets must be saved with a hash, hash2 or custom suffix, not in clear text |
| `CUM-IF-001` | cumulus-linux | warning | Documentation | - |
| `CUM-IF-002` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-IF-003` | cumulus-linux | info | Network-Segmentation | - |
| `CUM-BR-001` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-BR-002` | cumulus-linux | error | Network-Segmentation | - |
| `CUM-BOND-001` | cumulus-linux | error | Link-Aggregation | - |
| `CUM-BOND-002` | cumulus-linux | warning | High-Availability | - |
| `CUM-VLAN-001` | cumulus-linux | info | IP-Addressing | - |
| `CUM-VLAN-002` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-BGP-001` | cumulus-linux | warning | Routing | - |
| `CUM-BGP-002` | cumulus-linux | warning | Routing | - |
| `CUM-BGP-003` | cumulus-linux | info | Routing | - |
| `CUM-MLAG-001` | cumulus-linux | warning | High-Availability | - |
| `CUM-CMD-001` | cumulus-linux | info | Documentation | - |
| `CUM-CMD-002` | cumulus-linux | info | Documentation | - |
| `CUM-LO-001` | cumulus-linux | warning | IP-Addressing | - |
| `CUM-MGMT-001` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-IF-004` | cumulus-linux | warning | Routing | - |
| `CUM-IF-005` | cumulus-linux | info | Network-Segmentation | - |
| `CUM-VLAN-003` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-MLAG-002` | cumulus-linux | error | High-Availability | - |
| `CUM-MLAG-003` | cumulus-linux | warning | High-Availability | - |
| `CUM-MLAG-004` | cumulus-linux | error | High-Availability | - |
| `CUM-MLAG-005` | cumulus-linux | info | High-Availability | - |
| `CUM-BGP-004` | cumulus-linux | info | Routing | - |
| `CUM-BGP-005` | cumulus-linux | info | Routing | - |
| `CUM-EVPN-001` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-EVPN-002` | cumulus-linux | warning | Network-Segmentation | - |
| `CUM-EVPN-003` | cumulus-linux | info | Network-Segmentation | - |
| `CUM-EVPN-004` | cumulus-linux | error | Network-Segmentation | - |
| `CUM-EVPN-005` | cumulus-linux | info | Network-Segmentation | - |
| `CUM-DATA-001` | cumulus-linux | info | Network-Segmentation | - |
| `CUM-SEC-001` | cumulus-linux | warning | Authentication | NVUE secret encryption ("system security encryption db") must not be disabled |
| `CUM-SNMP-001` | cumulus-linux | error | Protocol-Security | - |
| `JSON-CISCO-001` | cisco-ios | warning | Network-Segmentation | Trunk ports should have explicit allowed VLAN list |
| `JSON-CISCO-004` | cisco-ios | error | Protocol-Security | Trunk ports should disable DTP (Dynamic Trunking Protocol) |
| `JSON-CISCO-005` | cisco-ios | error | Session-Management | VTY lines should have access-class configured for SSH access control |
| `JSON-JUNOS-001` | juniper-junos | error | Session-Management | SSH should not accept protocol version 1 |
| `JSON-JUNOS-002` | juniper-junos | error | Service-Hardening | Telnet service should be disabled |
| `JSON-JUNOS-003` | juniper-junos | warning | Documentation | Login banner should be configured |
| `JSON-JUNOS-004` | juniper-junos | warning | Routing | OSPF areas should have authentication configured |
| `JSON-JUNOS-005` | juniper-junos | warning | Logging | Remote syslog server should be configured |

<!-- rule-table:end -->

## Customizing Rules

### Disable Specific Rules

```typescript
import { allRules } from '@sentriflow/rules-default';

const rules = allRules.filter((rule) => rule.id !== 'NET-DOC-001');
```

### Override Rule Severity

Severity is `metadata.level`:

```typescript
import { allRules } from '@sentriflow/rules-default';

const rules = allRules.map((rule) =>
  rule.id === 'NET-DOC-001' ? { ...rule, metadata: { ...rule.metadata, level: 'info' as const } } : rule
);
```

## Creating Custom Rules

See the [rule authoring guide](https://github.com/sentriflow/sentriflow/blob/main/docs/RULE_AUTHORING_GUIDE.md) for JSON and TypeScript rules.

## Related Packages

- [`@sentriflow/core`](https://github.com/sentriflow/sentriflow/tree/main/packages/core) - Core parsing engine
- [`@sentriflow/cli`](https://github.com/sentriflow/sentriflow/tree/main/packages/cli) - Command-line interface

## License

Apache-2.0
