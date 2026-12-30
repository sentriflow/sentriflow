# Changelog

All notable changes to @sentriflow/rules-default will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.30.0] - 2026-12-30

### Changed

- Align the bundled rule pack with CLI and core 0.30.0. All 613 built-in rule definitions are unchanged.

## [0.29.0] - 2026-12-29

### Changed

- Align the bundled rule pack with CLI and core 0.29.0. All 613 built-in rule definitions are unchanged.

## [0.28.0] - 2026-12-29

### Changed

- Align the bundled rule pack with CLI and core 0.28.0. All 613 built-in rule definitions are unchanged.

## [0.27.0] - 2026-12-29

### Changed

- Align the bundled rule pack version with CLI and core 0.27.0. Rule definitions are unchanged.

## [0.26.1] - 2026-12-21

### Fixed

- Extreme VOSS now applies `default` commands in order. A reset restores a 900-second CLI timeout (VOSS-MGMT-003), HTTPS-only web management (VOSS-MGMT-004) and a three-attempt login lockout threshold (VOSS-MGMT-010).
- ExtremeXOS reports an active OSPF VLAN added after an area authentication command unless a later command covers it (EXOS-OSPF-001). The check reads the authentication mode separately from the key.
- Aruba SSID profiles using Enhanced Open pass the encryption check. WPA2 with TKIP produces an error even in a mixed list. A missing or unverified mode produces a warning (ARUWLC-WLAN-001). The WPA3 and SAE checks follow the same final mode after changes or resets (ARU-WIFI-001 and ARU-WIFI-002).
- MikroTik checks for both established and related traffic before a qualifying drop in each IPv4 input or forward chain (MIK-FW-004). A restricted accept or FastTrack alone cannot satisfy this check. Remote logging now requires an enabled rule using a configured remote destination (MIK-LOG-001). The logging checks resolve supported selectors and match action names exactly (MIK-LOG-001 and MIK-FW-008).
- Aruba switches distinguish local and remote AAA, recognise RadSec and chassis port ranges, and accept a VSX keepalive in the default VRF. AOS-CX trunks with an implicit native VLAN 1 get the same warning as an explicit VLAN 1. ArubaOS virtual AP and radio checks account for documented defaults.
- Cisco recognises the documented DTLS key token and certificate-based TACACS+ hosts. BGP logging checks distinguish VRFs and report an unverified NX-OS facility level as informational. Huawei OSPFv3 recognises IPsec SAs, Junos recognises backbone virtual links, and Nokia interfaces can borrow addresses.
- ExtremeXOS reads full VLAN names, ID lists, tagged learning limits and explicit lockout arguments.
- RouterOS checks inherited BGP settings and DNS-over-HTTPS. Hidden account and authentication data prompts local verification. Firewall messages identify selective drops. SNMP findings distinguish default names from access that lacks encryption.
- FortiGate checks the final custom NTP server state. Event filters, unsupported TLS or NTP values, empty HTTPS protocol lists and missing consolidated policy defaults can now prompt verification instead of a pass.

## [0.26.0] - 2026-12-16

### Added

- **Related controls for FortiGate rules:** 13 new mappings, made possible by the rule fixes listed under Fixed. Four CIS FortiGate Benchmark mappings: `FGT-MGMT-010` under the new control 2.4.7 of 7.4.x v1.0.1 and 7.0.x v1.4.0, and `FGT-LOG-002` under the new controls 7.3.1 (7.4.x) and 7.2.1 (7.0.x). Four PCI DSS v4.0.1 mappings: `FGT-POL-005` under the new requirement 1.2.5, `FGT-MGMT-012` under 2.2.7, `FGT-LOG-003` under the new requirement 10.2.1 and `FGT-SYS-009` under the new requirement 10.6.2. Five NIST CSF 2.0 mappings: `FGT-SYS-009` under PR.AA-03, `FGT-LOG-002` and `FGT-MGMT-012` under PR.DS-02, `FGT-LOG-003` under PR.PS-04 and `FGT-POL-005` under PR.IR-01. Each mapping was drafted from its source, checked against it by a separate automated pass and confirmed by an independent automated review.

### Changed

- **Related controls:** the notes of existing mappings are rewritten to match the fixed rules: `FGT-MGMT-012` (CIS 2.1.10), `FGT-POL-005` (CIS 3.2) and `FGT-LOG-003` (CIS 7.1.1) in both CIS FortiGate Benchmarks, `FGT-LOG-002` (CIS FortiGate 7.4.x 7.3.2), `FGT-IF-002` (PCI DSS v4.0.1 2.2.7 and NIST CSF 2.0 PR.DS-02), and `FGT-ROUTE-001` and `ARUWLC-AAA-002` (NIST CSF 2.0 PR.AA-03).

### Fixed

- FGT-SYS-004 reads `admintimeout` only as a single value written in digits, so values such as `10abc` or `10 20` are reported, and reports a global value of 0.
- FGT-MGMT-010 also reports HTTP (`admin-port`) and Telnet (`admin-telnet-port`) administration left on their default ports.
- FGT-SYS-009 no longer passes FortiGuard NTP: FortiOS has no authentication setting for the FortiGuard servers, so it gets an informational finding. It also reports a custom server with authentication on whose `key-id` is unset or 0, since NTP key IDs start at 1.
- FGT-ADMIN-001 checks the trusted hosts of REST API users (`config system api-user`) and gives an informational finding for an account limited only by IPv6 trusted hosts.
- FGT-MGMT-012 reads the FortiOS release from the `#config-version=` header: a missing `admin-https-ssl-versions` passes from 7.0, warns before 7.0, where the default includes TLS 1.1, and gets an informational finding when the release is unknown, saying whether the header is missing or its release unreadable; with a known release, `append` and `unselect` lines edit that release's default list.
- FGT-IF-002 reads `admin-https-redirect`: HTTP on an interface gets an informational finding when administration only redirects to HTTPS, set explicitly or by the default from FortiOS 6.4, and stays a warning otherwise.
- FGT-LOG-003 also reports a FortiGate whose memory and disk logging are off and that sends logs to no remote destination, so no records are kept, and does not count an enabled FortiAnalyzer, syslog or WebTrends destination that has no server or only `0.0.0.0` or `::`; when memory or disk logging is left at its model-dependent default, the finding is informational.
- FGT-LOG-002 passes a FortiAnalyzer destination only with `set reliable enable`, since without it logs travel over UDP unencrypted, and counts syslog encryption only with `set mode reliable`; `enc-algorithm disable`, which older releases accepted for FortiAnalyzer, is a warning on every destination; FortiAnalyzer Cloud gets an informational finding unless it allows low-strength ciphers, which stays a warning.
- FGT-POL-005 opens service groups, nested ones included, and treats custom services whose TCP or UDP port range covers every port like `ALL_TCP` or `ALL_UDP`, and a `protocol IP` custom service with protocol number 0, 6 or 17 like `ALL`, `ALL_TCP` or `ALL_UDP`; an NGFW security policy with no service and no application gets an informational finding, also when it names a URL category.
- FGT-ROUTE-001 no longer reports loopback interfaces, judges interfaces that take their address by DHCP or PPPoE under a network that covers every address, gives an informational finding when a keyed interface's area cannot be determined, and treats an OSPF interface entry with `status disable` as absent.
- ARUWLC-AAA-001 reads RADIUS profiles written without indentation, including a line with indented lines below it, so a profile with a host line no longer fails, and its message names the server.
- ARUWLC-AAA-002 reads RADIUS profiles written without indentation, including a line with indented lines below it, judges RadSec profiles on their trusted certificate settings instead of the shared key, and names the server when it passes.
- ARU-RTG-001 reports a digest, keychain or HMAC-SHA OSPF type with no key or chain, reads the type and key lines in order so that a `no` form removes them, and no longer counts an area-level authentication line, which the finding also names for an interface in a VRF.
- CISCO-BGP-005 on IOS gives an informational finding when no logging buffer or syslog host line keeps the level-5 neighbour-change messages, including after `no logging on`, and counts the older `logging <host>` form with an IPv4 or IPv6 address or a dotted host name. On NX-OS it gives one when `logging level bgp` or `logging level all` is below 5, or when neither the log file nor a `logging server` keeps level 5, as after `no logging logfile` with no server.
- MIK-FW-008 also gives an informational finding when `/system logging` sends firewall log entries to no action that keeps them.
- FGT-SYS-002 finds custom NTP servers in every `config ntpserver` subsection, not only the first.
- FGT-SYS-009 reads every `config ntpserver` subsection, reports a `key-id` that is not a usable number, and reports MD5 keys, which RFC 8573 deprecates: an explicit `key-type MD5`, `ntpv3 enable` (NTPv3 supports only MD5), or a missing key type on FortiOS 7.4.4 and later, where MD5 is the default, with an informational finding on earlier or unknown releases. Its advice now depends on the release.
- FGT-ADMIN-001 reports, as an error, a REST API user whose `config trusthost` table has an entry admitting every address beside restricting ones, since such an entry may defeat the others, and treats an empty trusted host value as unset for administrators too.
- FGT-MGMT-012 applies `append` and `unselect` lines to the release's default list, the 5.2.2 default on FortiOS 5.x included, says the list is only edited when that default is unknown, and no longer names a default list on releases before 5.2.2.
- FGT-LOG-003 applies the VDOM override switches (`faz-override`, `syslog-override`, FortiCloud `override`), so a VDOM counts either the global destination or its own, and no longer counts a log device whose filter drops information-level events. Memory logging with no filter `severity` line counts only before FortiOS 7.0, since a Fortinet tip says memory keeps only warnings and above from 7.0; otherwise it gets an informational finding.
- FGT-LOG-002 reports FortiAnalyzer certificate verification turned off and a minimum TLS version below 1.2, set on the destination or inherited from `config system global`, judges FortiCloud like FortiAnalyzer Cloud, gives an informational finding for a FortiAnalyzer Cloud or FortiCloud VDOM override block in use, which has no encryption setting, and reports an enabled WebTrends destination, which has none either.
- FGT-POL-005 judges the FortiOS 6.2 `config firewall consolidated policy` table, with an informational finding for an entry without an `action` line, whose default the references do not give, and counts custom services that cover every SCTP or UDP-Lite port, by port range or as `protocol IP` with protocol number 132 or 136.
- CISCO-BGP-005 on IOS gives an informational finding for `no logging trap` beside a syslog host, because Cisco's documents disagree on whether it turns syslog off, and no longer counts `0.0.0.0` or `::` as a host. On NX-OS it judges each `vrf` on its own `log-neighbor-changes`, so a VRF with neighbours and no line is reported and a VRF-only line is no longer a false alarm, and it reports neighbours that set or inherit `log-neighbor-changes disable`.
- MIK-FW-008 says there is no drop rule to judge when a filter table has none, instead of saying that drop rules log.

## [0.25.0] - 2026-12-15

### Added

- FortiGate checks from Fortinet's hardening guidance: static key ciphers left on (`FGT-SYS-007`), Diffie-Hellman exchanges below 2048 bits (`FGT-SYS-008`), no post-login banner (`FGT-SYS-010`), HTTPS and SSH administration on their default ports (`FGT-MGMT-010`), TLS older than 1.2 for HTTPS administration (`FGT-MGMT-012`) and an administrator account still named `admin` (`FGT-ADMIN-003`).
- FortiGate checks from the FortiOS 8.0 hardening guide: LDAP servers without LDAPS or STARTTLS, a CA certificate or the server identity check (`FGT-AUTH-001`), remote syslog or FortiAnalyzer logging without TLS or with low-strength ciphers (`FGT-LOG-002`), event, system or user authentication event logging turned off (`FGT-LOG-003`), SNMP communities that answer SNMPv1 or SNMPv2c (`FGT-MGMT-011`) and zones that allow traffic between their interfaces (`FGT-NET-004`).
- FortiGate checks for custom NTP servers without authentication (`FGT-SYS-009`) and OSPF interfaces without message-digest authentication or without a key for it (`FGT-ROUTE-001`), following the FortiOS 8.0.0 hardening guidance. Findings point to the server, OSPF interface or network entry and never repeat a key.
- **Related controls for FortiGate rules:** 20 CIS FortiGate Benchmark mappings (7.4.x v1.0.1 and 7.0.x v1.4.0), six PCI DSS v4.0.1 mappings, among them the new requirement 8.3.6 for `FGT-MGMT-004`, and ten NIST CSF 2.0 mappings, among them the new subcategory PR.AA-05 for `FGT-ADMIN-001`. Each mapping was drafted from its source, checked against it by a separate automated pass and confirmed by an independent automated review. Mappings that a rule cannot yet decide stay out, such as `FGT-POL-005` under PCI DSS 1.2.5, because a security policy with no service and no application passes it.

### Changed

- **Related controls:** `CISCO-BGP-005` is no longer listed under NIST CSF 2.0 PR.PS-04. Cisco documents logging to the buffer as off by default on most platforms, and IOS sends to no log host by default, so the rule passes devices that keep no log records; the mapping is left out.
- **Related controls:** the NIST CSF 2.0 PR.AA-03 note for `ARUWLC-AAA-002` now says that the rule judges a RadSec profile by its key line and does not read its RadSec certificate settings; under RadSec the server is authenticated through TLS, not by the shared secret.

### Fixed

- FGT-SYS-004 reports an administrator idle timeout above 15 minutes, down from 30, and follows the last `set admintimeout` or `unset admintimeout` line; an unset returns to the five-minute default. It also reports each access profile that overrides the global timeout (`set admintimeout-override enable`) with an `admintimeout` above 15 minutes or 0 (never times out).
- FGT-IF-002 reads the `allowaccess` list of each `config secondaryip` address and applies `set`, `select`, `append`, `unselect` and `unset` to the interface `allowaccess` list in order, as FGT-IF-001 does; the message names each setting that allows HTTP.
- FGT-POL-005 also reports policies that use the predefined `ALL_TCP` or `ALL_UDP` service and names each broad service it finds, reports a negated service list (`service-negate enable`) unless it holds ALL, since a negated ALL matches no service and is no longer reported, reports policy-based IPsec policies (`set action ipsec`) and NGFW `config firewall security-policy` entries that use the ALL service, follows the last `status`, `action` and `service` settings, and no longer reads `ALL` out of a quoted name such as `"ALL branch"`.
- FGT-ADMIN-001 reports an admin whose trusted hosts admit any address in any spelling, such as `0.0.0.0/0`, accepts `ip6-trusthost1` to `ip6-trusthost10` values as a restriction, and follows the last `set` or `unset` of each trusted host and `accprofile` setting.

## [0.24.1] - 2026-12-14

### Fixed

- NET-SVC-002 recognises the disabled source-routing default on IOS XE 26.1 and 26.2 and on Catalyst 9300 switches identified by a C9300- provision line running 17.12 or 17.18. Other 17.x and 26.x configurations with an omitted setting receive an informational check. Explicit enablement remains an error.
- NET-DOC-001 skips numbered AppGigabitEthernet ports used for Cisco application hosting. Ordinary switch ports still require descriptions.

## [0.24.0] - 2026-12-13

### Tests

- Add labeled fixtures for the Cisco IOS ACL reference pilot.

## [0.23.1] - 2026-12-12

### Fixed

- Built-in checks evaluate active protected Junos statements through the updated parser.

## [0.23.0] - 2026-12-12

### Added

- Evaluate supported Junos configuration groups where they apply. Rule documentation describes inheritance limits.
- VyOS and EdgeOS checks for visible PPPoE passwords (`VYOS-SEC-002`) and dynamic DNS credentials (`VYOS-SEC-003`). Findings point to the password setting and redact its value.

### Fixed

- FGT-SYS-002 and FGT-SYS-005 apply the last direct `set` or `unset` for NTP synchronisation and server type, administrator lockout threshold, and strong crypto.
- JSON-JUNOS-001 checks SSH protocol versions across continuation lines. JUN-DATA-003 warns when both source-quench settings are present, including settings supplied by different configuration sources.
- NXOS-NTP-002 reports a configured NTP source and disabled global authentication.
- VyOS checks now handle legacy and current BGP settings, OSPF interface area assignments, disabled VRRP preemption, named firewall chains, multiple SSH ports, service-only NTP fragments, and explicit weak IPsec encryption.
- Huawei VRP checks follow the effective system name and explicit VTY Telnet, directed broadcast, proxy ARP and CPU defence settings.
- CUM-BGP-005 compares plain and dotted AS numbers by value when checking eBGP multipath settings.
- CUM-DATA-001 now reports an uncovered access port when its only storm-control rate contains a malformed number such as `12junk`.
- PAN-NET-001 checks the IPv4 route destination. PAN-VPN-001 and PAN-VPN-002 preserve case and spaces when matching profile references.
- CUM-CMD-001 and CUM-CMD-002 now flag reviewed NCLU and NVUE batches that end without a commit, apply or discard command. Configuration exports and snippets alone produce no finding.
- Aruba AOS-Switch now flags explicit global `no spanning-tree` (AOSSW-STP-001) and checks the VLAN selected by `management-vlan` for an IPv4 address setting (AOSSW-MGMT-001). ArubaOS controllers now report custom ARM profiles with no explicit radio reference in the scanned configuration (ARUWLC-RF-001).
- Junos `JUN-MGMT-008` now reads one-line console and auxiliary settings, repeated ports blocks and compact system ports headers.
- Respect FortiGate setting overrides and resets in maintainer, password policy, administrator MFA, WAN access, SSL inspection, SSL VPN and DoS policy checks. Warn on unreadable password minimums.
- FGT-SYS-006, FGT-HA-001 and FGT-LOG-001 now honor the last `set` or `unset` for the FortiGate pre-login banner, HA mode, syslog status and syslog server within each block.
- On Arista EOS, ARI-API-002 and ARI-SEC-002 use the final shutdown setting in each management section. ARI-API-001 and ARISTA-MGMT-014 use the last direct listener settings and report the non-local HTTP line.
- Run `NET-IP-001` on AOS-CX, AOS-Switch and Aruba WLC in single-file scans and when a vendor is specified.

### Changed

- Explain Junos interface descriptions, OSPF area membership and traffic sampling. Flag the OSPF warning on a backbone reached only through a virtual link.
- Explain 29 Aruba checks with links to HPE command references and configuration guides, including nine checks with known issues.
- Explain the remaining four Cisco IOS and five NX-OS checks with references to Cisco documentation and RFCs.

## [0.22.1] - 2026-12-11

### Fixed

- FGT-SYS-001 now warns when a later command unsets the FortiGate hostname or sets it to a blank value.
- FGT-SYS-003 applies the last valid setting for each primary DNS address. FGT-SYS-003 and FGT-HA-002 ignore unrelated FortiGate blocks with similar names.

## [0.22.0] - 2026-12-11

### Fixed

- FGT-SYS-002 requires at least one custom FortiGate NTP entry with a single nonblank `server` value.
- FGT-SYS-003 accepts a configured IPv6 primary FortiGate DNS server.
- FGT-IF-002 checks IPv6 HTTP management access, including reopened IPv6 blocks in configuration order.
- FGT-HA-002 uses the last valid mode and encryption settings in a FortiGate HA block.
- FGT-VPN-001 checks Phase 1 encryption proposals in both route-based and policy-based FortiGate IPsec tunnels.

## [0.21.0] - 2026-12-10

No shipped rule changes in this release.

## [0.20.0] - 2026-12-09

### Security

- NOKIA-SEC-003 and JUN-SEC-002 mask a value after `ike-key` in a finding's path, and JUN-SEC-002 the name of a Junos community written outside an `snmp` section with a key below it; 0.19.1 left both as written.

## [0.19.1] - 2026-12-09

No rule changes in this release; it ships with the 0.19.1 engine and CLI.

## [0.19.0] - 2026-12-08

### Security

- NOKIA-SEC-003, JUN-SEC-002 and AOSSW-SEC-004 mask each statement of a finding's path by its own reading, and never less than the whole path read as one line, so a community in an SNMP section or a key on a line above the clear-text secret is no longer shown. Two readings stay as in 0.18.0: a value after `ike-key`, which core does not take for a secret keyword, and a Junos community outside an `snmp` section.

## [0.18.0] - 2026-12-07

### Changed

- Rules that judge the whole configuration are called once per configuration instead of once per statement, and rule families compute their indexes once per configuration through the document. No finding changes.

## [0.17.0] - 2026-12-07

The root CHANGELOG.md lists every rule change in this release: the Huawei VRP and Nokia SR OS rules now read a statement's words instead of the line as written, and the secret-storage rules read quotes both ways.

## [0.16.0] - 2026-12-06

The root CHANGELOG.md lists every rule change in this release: the Aruba rules now recognise the platform from the markers that occur most often (the one change to this package's code), and the parser, detection and engine fixes change what other rules read, with the findings that can be added.

### Changed

- Rule pages: explanations of 43 rules (AOSSW-TIME-001, ARISTA-BGP-002, ARISTA-CTRL-005, ARU-NTP-001, CISCO-BGP-003, CISCO-CTRL-003, CISCO-MGMT-009, CISCO-REF-002, CISCO-REF-005, CISCO-SEC-001, CISCO-SNMP-001, CUM-BOND-001, CUM-BR-002, CUM-SNMP-001, JSON-CISCO-004, JSON-CISCO-005, JSON-JUNOS-002, JUN-BGP-004, JUN-BGP-005, JUN-BGP-006, JUN-CTRL-003, JUN-DATA-002, JUN-MGMT-002, JUN-MGMT-004, JUN-MGMT-006, JUN-RE-001, JUN-SNMP-001, NET-ACCESS-004, NET-ACCESS-005, NET-DOC-001, NET-MGMT-003, NET-MGMT-005, NET-SNMP-004, NET-SVC-005, NET-TRUNK-001, PAN-MGMT-001, PAN-MGMT-002, PAN-SEC-002, PAN-SEC-003, PAN-SEC-004, PAN-ZONE-001, VYOS-NAT-002, VYOS-SNMP-001) reworded in SentriFlow's own words.
- Rule pages: the check description of ARU-SEC-001 now gives the AOS-CX SSH defaults as HPE's AOS-CX 10.13 Security Guide states them, and ARU-SEC-001 and ARU-LOG-001 cite the current HPE AOS-CX 10.13 guides.

## [0.15.0] - 2026-12-05

No rule changes in this release; it ships with the 0.15.0 engine and CLI.

## [0.14.0] - 2026-12-05

The root CHANGELOG.md lists every rule change in this release, with the ten rules that are removed (`ARUWLC-WLAN-002`, `HUAWEI-SSH-001`, `HUAWEI-AAA-002`, `HUAWEI-OSPF-002`, `ARI-SEC-001`, `ARISTA-MGMT-004`, `JUN-SEC-001`, `NOKIA-BGP-004`, `FGT-PROF-003`, `NET-VLAN-001`).

## [0.13.0] - 2026-12-04

From the next release the rules include 39 NX-OS rules. The root CHANGELOG.md lists every rule change: the 39 NX-OS rules by area, the seven Cisco IOS rules that now also run on NX-OS, the fixes to NET-SEC-001, CISCO-SEC-002 and NET-SNMP-004, the new findings that can fail CI, and the known issues.

### Added

- `content/frameworks/nist-csf.yaml`: the NIST CSF 2.0 subcategories related to settings the rules check, with the rules for each and a note, every mapping checked against NIST CSWP 29. The website lists them as related controls. Rules carry no framework tags.
- `content/frameworks/pci-dss.yaml`: the PCI DSS v4.0.1 requirements related to settings the rules check, with the rules for each and a note, every mapping checked against PCI DSS v4.0.1. The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS. The website lists them as related controls. Rules carry no framework tags.

### Changed

- CISCO-REF-002: the message for an SNMP, NTP or HTTP server ACL that does not exist now reads "Cisco's ACL guide says all packets pass when an access list referenced by name does not exist. It does not say so for this command or for numbered ACLs, so assume this filter admits every host." The level stays `warning`.
- Rule pages: rule explanations for 7 rules (CISCO-MGMT-009, PAN-MGMT-004, ARU-SEC-001, ARU-NTP-001, AOSSW-TIME-001, ARU-AAA-001, AOSSW-SEC-003) were rewritten from vendor documentation and RFCs; the explanations of NET-FHRP-002, CISCO-REF-002 and NET-ACCESS-001 and the check description of NET-ROUTE-001 were corrected; ARU-LOG-001 no longer has an explanation.

## [0.11.0] - 2026-12-04

From this release `@sentriflow/rules-default` is not published to npm (it is marked private); the rules are bundled in `@sentriflow/cli` and the VS Code extension. The root CHANGELOG.md lists every rule change in 0.11.0: the 11 ported rules and five new rules, rules that now report settings they never reported, findings that move to another line or get a new message (SARIF fingerprints), the Junos, PAN-OS and VyOS rules that no longer judge nested stanzas of the same name, and the known issues.

## [0.10.0] - 2026-12-02

### Breaking

- Declares `engines.node: ">=22"` (no Node version was declared before; decision 0017). Use Node.js 22 or later, or Bun.

### Added

- Cisco IOS reference rules (experimental): CISCO-REF-001 (`error`) interface or line filter naming an undefined ACL, which IOS treats as permit-all; CISCO-REF-002 (`warning`) other undefined ACL references; CISCO-REF-003 (`warning`) undefined route-map; CISCO-REF-004 (`warning`) undefined prefix-list; CISCO-REF-005 (`info`) unused ACL, prefix-list or route-map. Snippets are skipped.
- The Nokia rules judge MD-CLI full-context flat configurations (same findings as `info` output).
- Secret storage rules, one per vendor, one finding per line with the secret masked: CISCO-SEC-001 (IOS/IOS XE), CISCO-SEC-002 (NX-OS), JUN-SEC-002 (Junos), HUAWEI-SEC-001 (VRP), NOKIA-SEC-003 (SR OS), AOSSW-SEC-004 (AOS-Switch), CUM-SEC-001 (Cumulus, `warning`) and ARISTA-SEC-001 (EOS, type 7 at `info`). Plain text where an encrypted or hashed form exists is `error`; a reversible encoding where a stronger form exists is `warning`. HUAWEI-AAA-001 now recommends `password irreversible-cipher` only.

### Changed

- CISCO-BGP-002, ARISTA-BGP-001: eBGP neighbors without session authentication are `warning` (were `error`); iBGP neighbors are `info` hints. TCP-AO is accepted (IOS XE `ao <key-chain>` on a neighbor, peer-group or `template peer-session`; EOS `password shared-secret profile … algorithm …`). Session type comes from `remote-as` (own, peer-group or template) against `local-as` or the `router bgp` AS, asdot-aware; `bgp confederation peers` members and undeterminable types count as eBGP.
- Secret storage findings mask from the value to the end of the line using the core helpers (one implementation); messages of NET-SNMP-002, HUAWEI-SYS-003, ARU-SEC-002, JUN-SNMP-001 and MIK-SEC-006 show the community as `****`.

### Fixed

- ARU-RAD-001 / ARU-TAC-001 find a global server key nested under a host line by unindented text.
- NET-DOC-001 leaves Nokia SR OS interfaces to NOKIA-IF-001, so each is reported once and the `system` interface is not flagged.
- Nokia SR OS: NOKIA-MGMT-004, NOKIA-CPM-002, NOKIA-DATA-001 and NOKIA-URPF-001 are linear in whitespace runs (a line-key regex took about 4 s per rule for 40 lines of 16 KB), and the indentation tree the ported Nokia rules read is built in linear time (40,000 lines under one section took 1.8 s, now about 30 ms); AOSCX-L2-002 strips `multi-chassis` in linear time.
- Arista EOS: ARISTA-BGP-001 judges VRF neighbors against the VRF's `local-as` (`router bgp` → `vrf X` → `local-as M`); iBGP and eBGP were swapped in such VRFs. CISCO-BGP-003 and ARISTA-BGP-002 pick eBGP peers by the same session type as the authentication rules (neighbor `local-as`, VRF `local-as` on EOS, asdot), so a neighbor whose `local-as` differs from its `remote-as` is checked for TTL security.
- Secret storage rules no longer report objects named like a secret keyword (`user secret`, `group "secret"`, `term secret`), EOS TCP-AO `password shared-secret profile` (the profile's own `secret` lines are judged instead), the SR OS MACsec `pre-shared-key <index>`, or VRP free text (`description`, `remark`, `alias`, `header`, `sysname`).
- Rules that worked out a whole-configuration value again for each matching line now work it out once: NOKIA-MGMT-003 (10,000 SNMP `community` lines took about 45 s, now well under a second), NOKIA-SEC-001, HUAWEI-IF-009, HUAWEI-SYS-002, HUAWEI-NTP-001, HUAWEI-SYS-005, ARI-SYS-002, ARI-SYS-003, ARI-STP-001, ARISTA-MGMT-008, ARISTA-LOG-003, ARISTA-CTRL-003, ARISTA-CTRL-004, ARISTA-BGP-003 and ARISTA-VXLAN-002 (1 s to 55 s for 10,000 matching lines; each now under half a second). Findings are unchanged.
- ARISTA-SEC-001 judges a BGP neighbor password that is the word `shared-secret` (only `password shared-secret profile ...`, TCP-AO, is skipped); HUAWEI-SEC-001 judges a secret that is the word `description`, `remark` or `alias`.

## [0.9.0] - 2026-12-02

### Breaking

- EXOS-EAPS-001 and EXOS-MLAG-001 (`error`) now fail on configurations they used to pass: an EAPS domain with no control VLAN, or an MLAG peer with no `ipaddress`.
- VOSS-SPBM-001 (`error`) fails an SPBM instance without B-VIDs, and VOSS-ISIS-001 (`error`) fails IS-IS configuration without `router isis enable`. Both previously passed every configuration.
- HUAWEI-AAA-001 (`error`) reports an inline `local-user <name> password simple ...` as a plaintext password.

### Added

- Cumulus Linux: 16 rules ported (decision 0001 S3b): CUM-MGMT-001, CUM-IF-004, CUM-IF-005, CUM-VLAN-003, CUM-MLAG-002..005, CUM-BGP-004, CUM-BGP-005, CUM-EVPN-001..005, CUM-DATA-001.
- Aruba: 29 rules ported (decision 0001 S3b): AOS-CX ARU-HARD-001..004, ARU-HARD-006, ARU-MGMT-001, ARU-MGMT-004, ARU-MGMT-005, ARU-L2-001..003, ARU-STP-001, ARU-STP-003..005, ARU-DOT1X-001, ARU-RTG-001, ARU-RTG-002, ARU-HA-001, ARU-MACSEC-001, ARU-LOG-002, ARU-LOG-003; ARU-AAA-003; ARU-HTTP-001; ARU-WLC-001, ARU-WLC-004, ARU-WLC-005, ARU-WIFI-001, ARUWLC-WLAN-004.
- **Huawei VRP: 20 rules ported** (decision 0001 S3b): HUAWEI-BGP-003..007, HUAWEI-OSPF-003, HUAWEI-ISIS-001, HUAWEI-ISIS-002, HUAWEI-VRRP-001, HUAWEI-IF-005..009, HUAWEI-NTP-001, HUAWEI-CTRL-001, HUAWEI-AAA-003, HUAWEI-AAA-004, HUAWEI-SYS-005, HUAWEI-SYS-006. Huawei defaults could not be verified against Huawei documentation, so absent settings give `info` hints.
- **Nokia SR OS: 27 rules ported** (decision 0001 S3b): NOKIA-MGMT-001..005, NOKIA-CTRL-001..004, NOKIA-BGP-005, NOKIA-CPM-001..003, NOKIA-DATA-001, NOKIA-URPF-001, NOKIA-VPRN-001, NOKIA-VPRN-002, NOKIA-HA-001, NOKIA-HA-002, NOKIA-LOG-002..004, and, under new ids because their original ids are used by other rules, NOKIA-BGP-006 (BGP authentication, was NOKIA-BGP-001), NOKIA-BGP-007 (TTL security, was NOKIA-BGP-002), NOKIA-BGP-008 (import policy, was NOKIA-BGP-003), NOKIA-BGP-009 (prefix limit, was NOKIA-BGP-004) and NOKIA-LAG-003 (LACP, was NOKIA-LAG-001). They read MD-CLI and classic CLI output; defaults follow the SR OS 25.10 command references (`docs/vendor-defaults.md`).
- **Extreme EXOS: 23 rules ported** (decision 0001 S3b): EXOS-MGMT-004, EXOS-MGMT-007..010, EXOS-CTRL-001, EXOS-CTRL-003, EXOS-CTRL-004, EXOS-DATA-002..005, EXOS-BGP-001..005, EXOS-OSPF-001..003, EXOS-SYS-005, EXOS-NAC-001, EXOS-NAC-002 (idle timeouts, SNMPv3 and SNMPv1/v2c access, login lockout, banner, DoS protection, MAC learning limits and locking, DHCP snooping and trust, ARP validation, source IP lockdown, BGP authentication, prefix limits, inbound policy, router ID and graceful restart, OSPF authentication, router ID and passive VLANs, sFlow, 802.1X). Command paths were corrected against the Switch Engine 32.3 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Extreme VOSS: 19 rules ported** (decision 0001 S3b): VOSS-MGMT-001, VOSS-MGMT-003, VOSS-MGMT-004, VOSS-MGMT-005, VOSS-MGMT-008..011, VOSS-DATA-002..004, VOSS-ISIS-003, VOSS-ISIS-005, VOSS-HA-001, VOSS-HA-002, VOSS-LOG-002..004, VOSS-NAC-001 (Telnet boot flag, web-server secure-only, RADIUS/TACACS+, SNMPv3 auth/priv, login lockout, logon banner, DHCP snooping, IP Source Guard, MAC learning limit, IS-IS hello authentication, Auto-sense IS-IS authentication (CVE-2025-11192), VRRP critical IP, SMLT virtual IST, sFlow, CLI and SNMP logging, EAPoL). Command paths were corrected against the VOSS 9.1 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.

### Changed

- JSON-JUNOS-002 reports the `telnet` line, and JSON-JUNOS-004 the first OSPF area without authentication, instead of the `system` / `ospf` header.

### Fixed

- JSON-JUNOS-001 fires only when `protocol-version` lists v1, and reports that line; it reported every SSH service without an explicit `protocol-version v2` as an error.
- AOSCX-ROUTE-002 accepts `bgp router-id`; `getRulesByArubaVendor` serves a common rule only to the platforms it declares.
- CUM-MLAG-001 no longer fails a Cumulus peerlink that has no `mtu` line; ifupdown2's default MTU is 9216, so only an explicit MTU below 9000 is reported.
- ARU-SEC-003 reports Telnet left on by default in AOS-Switch configurations that have neither `telnet-server` nor `no telnet-server` (once per file, marked absent); AOS-CX and ArubaOS still fail only on an enabling line.
- AOSCX-L2-002 no longer warns on routed AOS-CX ports (`routing` or an IP address); a port with no `routing`, `no routing` or `vlan access` line gets an info hint, because the default port mode depends on the platform.
- EXOS-SYS-001..004, EXOS-SEC-001..003, EXOS-EAPS-001, EXOS-STACK-001 and EXOS-MLAG-001 judge the whole configuration once and report missing settings using the Switch Engine defaults; EXOS-SEC-002 fails an absent `disable telnet` and an `enable telnet` line; EXOS-STACK-001 judges only configurations with stacking commands, at `info`; EXOS-SYS-002 reads the 32.3 `configure sntp-client` syntax and NTP servers.
- NOKIA-IF-001 and NOKIA-IF-002 judge only router, VPRN and IES interfaces, not protocol interface references.
- AOSCX-L2-002 no longer warns "no VLAN assigned" on AOS-CX ports that are LAG members (`lag N`), whose VLAN is set on the LAG interface; `interface lag N` (including `multi-chassis`) is now judged like an access port instead of being skipped.
- NOKIA-IF-002 finds MD-CLI (`ipv4 > primary`) and IPv6 interface addresses. NOKIA-BGP-003, NOKIA-PORT-001/002, NOKIA-LAG-001/002, NOKIA-SVC-001/003/004, NOKIA-LOG-001, NOKIA-SYS-001/002 and NOKIA-BGP-001/002 judge only definitions, not references or other contexts with the same keyword. NOKIA-BGP-001 accepts the router's or VPRN's router-id; NOKIA-SVC-001/002 accept the classic service-header customer; NOKIA-SVC messages name MD-CLI services.
- VOSS-SYS-001..003 and VOSS-SEC-001 judge the whole configuration once and report an absent system name, NTP server or global `ntp`, enabled syslog host or SSH server (VOSS-SYS-003 reads `syslog host <n> address` / `enable`); VOSS-ISIS-001 reads `router isis enable`; VOSS-ISIS-002 accepts SPBM in any `router isis` block; VOSS-SPBM-002 accepts hexadecimal nicknames; VOSS-DVR-001 fails `dvr leaf`/`dvr controller` without a domain ID; VOSS-VLAN-001 fails (info) a C-VLAN without an I-SID when SPBM is configured; VOSS-INT-001/002 and VOSS-MLT-001 judge a port or MLT once across its blocks; VOSS-VLAN-002 accepts I-SIDs from 0 to 16777214.
- Nokia SR OS: NOKIA-SYS-002, NOKIA-OSPF-001, NOKIA-BGP-002 and NOKIA-PORT-001/002 read classic `[no] shutdown`, and absent settings take the documented default (SNMP and BGP on, OSPF off, ports off until enabled). NOKIA-SYS-001 and NOKIA-SEC-001 judge all classic `system` sections together and report once. NOKIA-SEC-001 fails only a disabled SSH server, and now fails `ssh { server-admin-state disable }`, which it used to pass. NOKIA-SEC-002 no longer fails `telnet-server false`. NOKIA-PORT-001/002 judge breakout, connector, XIOM and satellite ports; a breakout connector needs no description.
- NET-IP-001 no longer reports Arista EOS `ip address virtual source-nat vrf X address A` or Extreme VOSS `ip address 1 A/M.M.M.M` as invalid addresses: it validates the address in each form, and skips forms with no address such as `ip address unnumbered`.
- NET-DOC-001 judges interface definitions only: `interface X` references inside VyOS, JunOS and Nokia protocol and service blocks, and in IOS XR router blocks, are no longer reported as undocumented interfaces.
- JUN-RE-001 judges a JunOS configuration once, even when interfaces are written as separate top-level `interfaces <name> { }` stanzas, and finds the lo0 input filter when written inline or under `family { inet { } }`.
- ARU-RAD-001 and ARU-TAC-001 accept a key given on the server line (AOS-CX `key ciphertext|plaintext …`, AOS-Switch `key "…"`) or globally (`tacacs-server key …`), and no longer judge settings lines such as `tacacs-server timeout`.
- Nokia SR OS: NOKIA-SVC-001/002 accept the customer anywhere in a classic service header, including `vprn 100 name "cust-a" customer 1 create`. NOKIA-BGP-001 accepts the base router's router-id for a VPRN, which inherits it (classic reference, `configure service vprn router-id`). NOKIA-BGP-006/007/008/009 skip BGP neighbors that are shut down or in a shut-down group. A classic configuration with one line ending in `{` is no longer parsed as MD-CLI braces.
- Huawei VRP: HUAWEI-SYS-002 judges one-line `ntp-service` commands once and passes with any `ntp-service unicast-server` line; HUAWEI-AAA-001 reads one-line `local-user <name> password ...` commands and reports a user without a password once; HUAWEI-OSPF-001 no longer judges interface `ospf` commands.
- Extreme EXOS: EXOS-VLAN-002 accepts a tag set by `configure vlan <name> tag <id>`. Aruba AOS-CX: AOSCX-L2-001 passes `vlan trunk allowed all`.
- ARU-RAD-001 and ARU-TAC-001 accept the AOS-Switch `encrypted-key` form (written when `encrypt-credentials` is on), on the host line or globally.

## [0.8.0] - 2026-12-02

### Breaking
- Fortinet: FGT-SYS-002, FGT-LOG-001 (`warning`) and FGT-HA-001 (`info`) also run when plain `show` leaves their block out, reporting once at `config system global` (also under `config global` in a VDOM layout). A file without `config system global` is a fragment and gets no absent-block findings. FGT-PROF-001..004 still judge only a profile block that is present, since FortiOS ships predefined profiles. Exact block match: `system ha-monitor` no longer counts as the HA block. Configurations that passed these rules can now get findings

### Added
- Palo Alto PAN-OS: 15 rules ported (decision 0001 S3b), keeping their ids: `PAN-MGMT-001`..`PAN-MGMT-003`, `PAN-DEC-001`, `PAN-DEC-002`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-DOS-001`, `PAN-DOS-002`, `PAN-UID-001`, `PAN-HA-002`, `PAN-HA-003`, `PAN-LOG-001`, `PAN-UPD-001`, `PAN-PROF-006`. Ported rules carry their severity, remediation, CWE and non-framework tags (`PAN-UPD-001` and `PAN-PROF-006` had no CWE and get CWE-693, like the other security-profile rules); framework control mappings are not included. Each has fail and pass fixtures, checked in brace and `set` format, and was reviewed against PAN-OS defaults and paths: password complexity is read from `mgt-config`, HA monitoring and election options from the HA group, reconnaissance protection from the numbered `scan` entries, User-ID from the zone; crypto profiles are judged only when used (an unnamed profile means the predefined `default`); `flood tcp-syn enable no` is a warning and an unset value an `info` hint; HA `enabled` defaults to yes and link/path monitoring to off; an unset decryption `min-version` is `tls1-0`, and RC4/3DES count only below TLS 1.2; log forwarding anywhere (shared or vsys, syslog, HTTP or Panorama) counts; a referenced predefined File Blocking profile counts; release-dependent defaults give an `info` finding
- Fortinet FortiGate: 17 rules ported (decision 0001 S3b), keeping their ids: `FGT-HARD-002`, `FGT-HARD-004`, `FGT-HARD-006`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-006`, `FGT-MGMT-009`, `FGT-MGMT-009B`, `FGT-SSL-002`, `FGT-DOS-001`, `FGT-SDW-002`, `FGT-VPN-003`..`FGT-VPN-006`, `FGT-NET-003`, `FGT-POL-006`. Absent settings are judged by their FortiOS default (plain `show` omits defaults); release-dependent defaults give an `info` finding with a hint. Each has fail and pass fixtures. `FGT-MGMT-004` (password policy, `error`) and `FGT-DOS-001` (`warning`) also run when plain `show` leaves their block out, reporting once at `config system global`, like `FGT-SYS-002` (see Breaking); `password-policy-guest-admin` does not count as the password policy block, `DoS-policy6` counts as a DoS policy
- 23 Juniper JunOS rules ported (decision 0001 S3b), keeping their ids: `JUN-MGMT-002`..`JUN-MGMT-006`, `JUN-MGMT-008`, `JUN-MGMT-009`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-DATA-002`, `JUN-DATA-003`, `JUN-BGP-003`, `JUN-BGP-005`..`JUN-BGP-008`, `JUN-RE-001`, `JUN-ZONE-003`, `JUN-VPN-001`..`JUN-VPN-003`, `JUN-LOG-003`, `JUN-HA-001`. Ported rules carry their severity, remediation, CWE/CVSS and non-framework tags; framework control mappings are not included. Each has fail and pass fixtures, checked in brace and `set` format, and was reviewed against JunOS defaults: only top-level stanzas are judged for missing statements (not `groups` or routing instances), BGP settings are inherited from `protocols bgp` and the group, a neighbor `family` replaces the group's, `accepted-prefix-limit` and `input-list` count, IS-IS level authentication covers hellos, graceful restart is not asked for alongside nonstop routing, and NSR only where graceful switchover is configured. Checks already made by an open rule are left to it (telnet: `JSON-JUNOS-002`, SSHv1: `JSON-JUNOS-001`, default communities: `JUN-SNMP-001`, missing NTP: `JUN-SYS-004`)

### Changed
- Rules that inspect many entries at once now report one finding per offending entry, at that entry's line, instead of one finding at the first offender listing the rest in its message. Each finding can be suppressed on its own; finding counts go up for configurations with several offenders. Migrated rules:
  - PAN-OS: `PAN-SEC-001`..`PAN-SEC-005`, `PAN-ZONE-001`, `PAN-NAT-001`, `PAN-NET-001`
  - FortiGate: `FGT-ADMIN-001`, `FGT-IF-001`..`FGT-IF-003`, `FGT-POL-001`..`FGT-POL-005`, `FGT-VPN-001` (one finding per tunnel, listing its weak proposals), `FGT-VPN-002`. These used to point at the whole `config` block
  - JunOS: `JUN-IF-001`, `JUN-OSPF-001`, `JUN-POL-001` (at the policy, or at each term without an action), `JUN-FW-001`, `JUN-SNMP-001`. These used to point at the whole stanza
  - VyOS: `VYOS-SYS-004`, `VYOS-IF-001`, `VYOS-IF-002`, `VYOS-FW-001`, `VYOS-FW-002`, `VYOS-NAT-001`, `VYOS-NAT-002`, `VYOS-VPN-001` (at each weak `encryption` line), `VYOS-VPN-002`, `VYOS-BGP-002`, `VYOS-OSPF-001`, `VYOS-HA-001`. These used to point at the whole stanza
  - MikroTik: `MIK-SEC-001` (at the service's `set` line), `MIK-SEC-006`, `MIK-FW-003`, `MIK-FW-004` (at the default drop rule of each chain), `MIK-FW-008` (no longer truncated to three rules), `MIK-NAT-001`, `MIK-NAT-002`, `MIK-IF-001`, `MIK-IF-002`, `MIK-RTR-001`, `MIK-RTR-002`, `MIK-ADDR-001`, `MIK-BGP-001`..`MIK-BGP-003`, `MIK-VPN-001`, `MIK-VPN-002`, `MIK-VLAN-001`, `MIK-HA-001`, `MIK-HA-002`. Each finding points at the offending command line; several problems with one command (an SNMP community, a BGP connection, an IPsec profile or proposal) stay in one finding
  - Cisco IOS: `NET-OSPF-001` (at each network statement; the 0-based "Line N:" prefix is gone from its messages), `CISCO-BGP-002`..`CISCO-BGP-004` (at each neighbor's own line, with per-neighbor messages)
  - Arista EOS: `ARISTA-BGP-001`..`ARISTA-BGP-003`, `ARISTA-VXLAN-002` (at each neighbor or peer group's own line; messages no longer truncate the list after three)
  - Huawei VRP: `HUAWEI-SYS-003`, `HUAWEI-BGP-002`. These reported only the first offending community or peer; they now report every one
  - FortiGate (newly ported): `FGT-MGMT-009`, `FGT-DOS-001` (problems of one policy stay in one finding), `FGT-VPN-004` (an unset `dhgrp` is an info finding per tunnel), `FGT-NET-003`, `FGT-POL-006`, `FGT-MGMT-006`, `FGT-MGMT-009B`, `FGT-VPN-003`, `FGT-VPN-005`
  - JunOS (newly ported): `JUN-CTRL-002`, `JUN-BGP-003`, `JUN-BGP-005` and `JUN-BGP-006` (at the group when none of its peers comply, otherwise at each neighbor), `JUN-ZONE-003`, `JUN-VPN-001`..`JUN-VPN-003`
- MIK-FW-001 reports a configuration with no `/ip firewall filter` at `warning`, not `error` (a bridge-only switch is legitimate). A configured filter without an input drop is still an `error`
- CISCO-SVC-002 runs only on `service`, `ip finger`, `ip bootp server` and `boot network` lines (engine time on a 50k-line IOS config ~240 ms -> ~145 ms)
- JUN-FW-001 is a `warning` only when the last term accepts everything; otherwise `info`

### Fixed
- PAN-OS defaults checked against Palo Alto sources (`docs/vendor-defaults.md`): PAN-DEC-001 reads an unset `min-version` as `tls1-0` and reports RC4/3DES only below TLS 1.2; PAN-DOS-001 hints on an unset SYN flood `enable`; PAN-MGMT-001 hints on an unset `minimum-length`; PAN-HA-002/003 run unless `enabled no`, and PAN-HA-003 needs link or path monitoring `enabled yes`
- PAN-PROF-001..005 judge only security profile blocks (not `network`, `log-settings` or rule `profiles` blocks) and count a predefined profile (`default`, `strict`) referenced from a rule or profile group; each now has fail and pass fixtures
- PAN-ZONE-001 reads `zone-protection-profile` from the zone's `network` block, where PAN-OS stores it; it reported every zone of a real configuration as unprotected
- Cisco defaults checked against cisco.com (`docs/vendor-defaults.md`): NET-MGMT-003 reports an NX-OS `line vty` without `exec-timeout` (NX-OS default 30 minutes, over the 15-minute limit; it passed as the IOS default of 10 minutes). NET-MGMT-001 (absent `transport input` allows Telnet on IOS XE routers), CISCO-BGP-005 (`bgp log-neighbor-changes` off by default) and the type 7 notes were confirmed; CISCO-CTRL-002 was checked for description matching and does not read descriptions (regression test added)
- Arista EOS defaults checked against the EOS manual (`docs/vendor-defaults.md`): ARISTA-MLAG-003 reports absent reload delays at `info` (was `warning`) since EOS applies the platform's recommended `reload-delay mlag` and uses it for non-MLAG links; ARISTA-CTRL-001 says that EOS applies `default-control-plane-acl` (permits SSH, Telnet, HTTP(S), SNMP and BGP from any source) instead of "Control-plane ACL is not configured". ARISTA-BGP-003 (default limit 12,000) and ARISTA-BGP-005 (logging on by default) were confirmed
- FortiGate defaults checked against the FortiOS CLI Reference 6.4.16/7.0/7.2/7.4/7.6 (`docs/vendor-defaults.md`): FGT-SYS-002 reports an absent `ntpsync` (default `disable`; it passed); FGT-HARD-002 no longer reports absent `auto-install-config`/`auto-install-image` (default `disable`); FGT-SYS-005 accepts an absent `strong-crypto` (default `enable`; it gave an `info` hint); FGT-VPN-004 accepts an absent phase1 `dhgrp` (default `14`; it gave an `info` hint claiming "14 5"); FGT-HARD-004 reports an absent `admin-maintainer` at `info` (default `enable` up to 7.2.3, the maintainer account was removed in 7.2.4), an explicit `enable` stays a `warning`
- MikroTik defaults checked against the RouterOS manual (`docs/vendor-defaults.md`): MIK-SEC-009 treats `discover-interface-list` values `static` (the RouterOS default), `!dynamic` and `all` as unrestricted (an explicit `static` passed); MIK-SEC-003 reads the winbox restriction from `available-from` as well as `address` (RouterOS 7.24 renamed the property, so a restricted winbox was reported); MIK-SEC-010's remediation covers RouterOS 7.17+, where `ddns-enabled` takes `yes|auto` and defaults to `auto`
- FGT-SYS-002, FGT-SYS-004 and FGT-SYS-005 judge absent settings by their FortiOS default: FortiGuard NTP (the default) needs no listed servers and custom servers are read from `config ntpserver`; an absent `admintimeout` is 5 minutes and an absent `admin-lockout-threshold` is 3, so neither fails; an absent `strong-crypto` (release-dependent default) is an `info` hint, only `strong-crypto disable` is an error. They reported every plain `show` export.
- CISCO-BGP-002, CISCO-BGP-003 and CISCO-BGP-004 count settings made in Cisco peer templates (`inherit peer-session` / `inherit peer-policy`, nested); they reported a templated password, `ttl-security` or `maximum-prefix` as missing. IPv6 neighbors are matched regardless of case or address form.
- CISCO-DATA-001..004, NET-SVC-005 and NET-SVC-006 (Cisco IOS) recognise WAN/external interfaces by whole description words; "display" and "knowledge" matched `isp` and `edge`.
- ARISTA-BGP-005 fails only on an explicit `no bgp log-neighbor-changes`: EOS logs neighbor changes by default and omits the line from running-config, so every EOS BGP configuration was reported.
- CISCO-SNMP-003 judges only SNMPv3 (`v3`) user lines; a `v1` or `v2c` user line was reported as an SNMPv3 user without auth-priv.
- CISCO-MGMT-008 flags a dotted software version number ("Version 15.2(4)M3"), not the word "version" alone ("see policy version 3").
- CISCO-SVC-002 checks `ip finger`, `ip bootp server` and `boot network` (with arguments too); its `service` selector kept it to `service ...` lines. `ip http server` is left to NET-MGMT-005.
- NET-IP-001 validates the address of Arista EOS `ip address virtual <ip>/<n> [secondary]`; it reported the keyword `virtual` as an invalid IP address (error).
- JUN-SYS-001 accepts a root `ssh-ed25519` key
- HUAWEI-SYS-003 treated the keyword `community` as a default community name, so every community line failed; it now compares the community name (`read`/`write`, optional `cipher`) with `public` and `private` whole, and also reads flat `snmp-agent community ...` lines
- MikroTik: rules that judge a setting by its RouterOS default now also run when the whole path is missing from the export (compact `/export` prints no `/ip service`, `/ip ssh`, `/tool mac-server` or `/tool bandwidth-server` while they keep their defaults). They report once, at the first path line, noting that the path is not configured: `MIK-SYS-001`..`MIK-SYS-003`, `MIK-SEC-001`..`MIK-SEC-003`, `MIK-SEC-005`..`MIK-SEC-009`, `MIK-SEC-015`, `MIK-FW-001`, `MIK-FW-002`, `MIK-FW-005`, `MIK-TOOL-001`, `MIK-TOOL-002`, `MIK-LOG-001`. These rules have no selector any more. Before, a router that never touched these paths (a factory configuration) got none of these findings
- MIK-SEC-001 reports telnet, ftp, www and api when they have no `set` line: they are enabled by default on RouterOS 6 and 7. It accepts `set telnet,ftp disabled=yes`, and its remediation now uses that form
- MIK-SEC-006 reports the factory community `public` (SNMPv1/v2c, any address) while SNMP is enabled, unless a command disables or changes it; it was only reported when the export named it
- MikroTik rules no longer read properties written inside a quoted value: `comment="note disabled=yes"` made an active drop look disabled (`MIK-FW-001` error), `comment="was protocol=tcp"` hid a default drop, and `comment="not passive"` made an OSPF template passive (`MIK-HA-002`)
- FGT-VPN-002 fails only on `set dpd disable` (default `on-demand`, CLI Reference 6.4.16-7.6.0)
- PAN-SEC-001 fails `log-end no` and passes an absent `log-end` (default enabled, PAN-OS 10.1-12.1 help)
- JUN-MGMT-003: an explicit `root-login allow` is an `error`; an unset `root-login` is `info` (default deny-password, or deny on MX from 17.4R1; allow on some MX before 17.4R1)
- JUN-FW-001: a final term without `from` and without a terminating action (only `count`/`log`, or an empty `term X;`) accepts by default and is now a `warning`, not the "implicit discard" hint
- JUN-BGP-006 no longer reports a false positive when several `import`/`export` set lines are merged, and accepts a missing import (export) policy when `defaults ebgp no-policy receive` (`advertise`) is `reject` or `reject-always`
- Interface descriptions with numbered keywords ("WAN1", "ISP2 backup", "DMZ2") count as external again on Cisco IOS and Arista EOS, restoring CISCO-DATA-001..004 and NET-SVC-005/006 findings lost earlier in this release

## [0.7.0] - 2026-12-01

### Added
- 14 Cisco IOS rules ported (decision 0001 S3a), keeping their ids: `CISCO-MGMT-004`, `CISCO-MGMT-008`, `CISCO-SNMP-003`, `CISCO-SVC-002`, `CISCO-CTRL-002`, `CISCO-BGP-002`..`CISCO-BGP-005`, `CISCO-DATA-001`..`CISCO-DATA-005`
- 34 Arista EOS rules ported (decision 0001 S3a), keeping their ids: `ARISTA-MGMT-001`..`ARISTA-MGMT-013`, `ARISTA-CTRL-001`..`ARISTA-CTRL-005`, `ARISTA-DATA-001`, `ARISTA-DATA-004`, `ARISTA-BGP-001`..`ARISTA-BGP-003`, `ARISTA-BGP-005`, `ARISTA-BGP-006`, `ARISTA-RPKI-001`, `ARISTA-SPOOF-001`, `ARISTA-MLAG-002`, `ARISTA-MLAG-003`, `ARISTA-VXLAN-002`, `ARISTA-LOG-002`, `ARISTA-LOG-003`, `ARISTA-HA-001`, `ARISTA-HA-002`
- Ported rules carry their severity, remediation, CWE/CVSS and non-framework tags; framework control mappings are not included. Each has fail and pass fixtures and was reviewed on the real-world corpus; corrections made while porting are listed in the commit messages
- MikroTik: 42 rules ported (decision 0001), keeping their IDs: MIK-SYS-002, MIK-SYS-003, MIK-SEC-002 to MIK-SEC-015, MIK-FW-002 to MIK-FW-008, MIK-NAT-001, MIK-NAT-002, MIK-IF-001, MIK-IF-002, MIK-RTR-001 to MIK-RTR-003, MIK-ADDR-001, MIK-TOOL-001, MIK-TOOL-002, MIK-BGP-001 to MIK-BGP-003, MIK-VPN-001, MIK-VPN-002, MIK-VLAN-001, MIK-HA-001, MIK-HA-002, MIK-LOG-001. Each was checked against RouterOS defaults before porting: a property missing from a compact `/export` is judged by its default value (bridges run RSTP, `show-at-login` is on, SNMP is off, VRRPv3 has no authentication), a selector no longer matches longer paths (`/interface bridge port`, `/tool mac-server ping`, `/user group`), `out-interface-list`, RouterOS 7 BGP filter names and the factory `remote` logging action are accepted, and `/export terse` and wrapped lines are read

### Changed
- Every defined rule is in its vendor array and in `allRules` (decision 0002): 261 rules, up from 57. A guard test fails if a rule is defined but not exported.
- The `cisco-nxos` rule set keeps only Cisco rules whose `vendor` includes `cisco-nxos`; IOS-only rules (NET-TRUNK-001, NET-ACCESS-001, NET-ACCESS-004, NET-MGMT-001, NET-MGMT-005, NET-ROUTE-005, NET-OSPF-001, NET-SNMP-004, NET-FHRP-002, NET-SVC-002, NET-AAA-003) no longer run on NX-OS

### Fixed
- MIK-SEC-001 matched service names as substrings, so an enabled `api-ssl` or `www-ssl` was reported as `api` or `www`; names now match exactly
- MIK-SYS-001 and MIK-FW-001 read `/export terse` output and wrapped lines; on the corpus's terse export they reported a missing identity and a missing input drop that were both present. A disabled drop rule no longer satisfies MIK-FW-001
- ARI-STP-001 fired on every `spanning-tree` line, interface lines included, even with the mode set; it now reports a missing mode once per config
- NET-MGMT-003: a VTY without `exec-timeout` uses the IOS default (10 minutes) and passes
- NET-MGMT-001: a missing `transport input` is a warning; an explicit Telnet or `all` transport stays an error
- NET-OSPF-001: no longer flags every wildcard wider than 0.0.0.0; still flags network statements that match no interface
- NET-ROUTE-006 accepts the NX-OS `router-id` form
- ARI-SYS-002 / ARI-SYS-003: judged on global lines only and reported once; `logging vrf <name> host` counts
- ARI-BGP-002: EVPN is only required when a VXLAN interface exists
- ARI-VXLAN-002 accepts `vxlan vlan <id> vni` and `vxlan vrf <name> vni`
- ARI-INT-002 accepts `ip address virtual`, `ip address unnumbered` and IPv6 addresses
- ARI-API-001: no `protocol` line means the HTTPS default
- JUN-IF-001 ignores `interfaces` references inside security zones
- JUN-POL-001 accepts `then accept` on a policy without terms
- VYOS-SYS-002 accepts VyOS 1.4+ `service ntp`
- VYOS-IF-002 skips VLAN parents and bond or bridge members

### Removed
- ARI-MLAG-002: duplicate of NET-DOC-001 on MLAG Port-Channels

## [0.6.0] - 2026-12-01

### Fixed
- NET-IP-001 accepts CIDR notation and RFC 3021 /31 addresses, and rejects non-contiguous masks
- VYOS-SEC-001 no longer flags an empty `plaintext-password ""`

### Removed
- JSON-CISCO-003 and JSON-COMMON-001: duplicates of NET-DOC-001 (one finding per undocumented interface)
- ARI-INT-001: duplicate of NET-DOC-001 on Arista EOS interfaces

## [0.2.0] - 2025-12-26

### Added
- **Category Metadata** - All rules now have category metadata for grouping (e.g., `authentication`, `encryption`, `network-security`)
- **Typed Tags** - Rules use typed Tag objects with `type`, `label`, `text`, and `score` fields

### Changed
- Rules organized by categories for easier filtering and management
- Tag format changed from string arrays to structured Tag objects

## [0.1.7] - 2025-12-25

### Added
- Category metadata added to all rules
- Support for typed tags in rule definitions

## [0.1.6] - 2025-12-24

### Changed
- Version bump for all workspace packages

## [0.1.5] - 2025-12-22

### Fixed
- Removed JSON-COMMON-002 and JSON-COMMON-003 rules (duplicates)

## [0.1.4] - 2025-12-21

### Fixed
- JSON rules included in vendor-specific lookups
- NET-SEC-001 made Cisco-specific, added VYOS-SEC-001

## [0.1.3] - 2025-12-21

### Added
- GitHub Actions for CI and releases

## [0.1.1] - 2025-12-19

### Fixed
- Normalized package.json fields per npm standards

## [0.1.0] - 2025-12-19

### Added
- Initial release
- 100+ built-in compliance rules
- Support for 12+ network vendors
- Security, operational, and best-practice rules
- CVSS scoring on security rules
