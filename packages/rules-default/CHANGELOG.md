# Changelog

All notable changes to @sentriflow/rules-default will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0-rc.3] - 2026-12-03

### Fixed

- **`VYOS-IF-002` no longer reports ports that belong to another interface:** an EdgeOS `switch-port` member (`interfaces switch switch0 switch-port interface eth1`), a VyOS 1.4 bond or bridge `member interface`, and a port with `bridge-group` (as well as `bond-group`) carry no address of their own, so they get no "no address" finding. `VYOS-IF-001` still judges their descriptions. A standalone ethernet port with no address is still reported.
- **Junos rules no longer judge a stanza that is not the device's own:** a rule's selector matches at any depth, so a stanza of the same name inside `groups <name>`, `logical-systems <name>`, `routing-instances <name>` or a security zone was judged like the top-level one, and a rule that reports a missing setting reported it there. This fixes the Junos half of the nested-node Known issue of 0.11.0-rc.2. Only findings on nested nodes go away; findings on top-level stanzas keep their line and message. **SARIF fingerprints can change:** a fingerprint numbers findings with the same rule, message and line text in line order, so a top-level finding that came after a removed nested finding with the same rule and message drops to a lower occurrence number. In brace form a nested `system {` header and the top-level one read alike, and Junos displays `groups` first: with `groups { re0 { system { … } } }` above a top-level `system`, the `JUN-SYS-001` to `JUN-SYS-004`, `JSON-JUNOS-003` and `JSON-JUNOS-005` findings go from occurrence 2 to occurrence 1. The same holds for the other rules below wherever a nested stanza's header line reads like the top-level one. Set-form findings are not affected by this (each line carries its full path). **Pass results change too:** for a nested node they no longer judge, the TypeScript rules now return a passing result where they returned a failure, and `JSON-JUNOS-003`, `JSON-JUNOS-004` and `JSON-JUNOS-005` return no result, so pass counts and SARIF written with `--include-passed` differ.
  - `JUN-SYS-001`, `JUN-SYS-002`, `JUN-SYS-003`, `JUN-SYS-004`, `JSON-JUNOS-003` and `JSON-JUNOS-005` judge only the top-level `system` stanza. `set groups g1 system name-server 10.0.0.9` beside a complete `system` stanza gives no finding (it gave six), and neither does `logical-systems <name> system` or the `routing-instances <name> system services dhcp-local-server` stanza of a DHCP server in a routing instance. Root authentication, the SSH service, NTP and the login banner are settings of the device. A logical system may have its own `system syslog`, but the device's stanza is the one judged. A missing setting is reported once, on the top-level stanza.
  - `JUN-OSPF-001`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-BGP-003`, `JUN-BGP-005` and `JUN-BGP-006` judge a `protocols` stanza that holds an instance's routing protocols: the top-level one, a logical system's, an SRX tenant system's (`tenants <name>`) and a routing instance's (also a routing instance inside a logical system or a tenant system). Each still gets its own findings, as before. A `protocols` stanza inside `groups` is not judged. Nor is the `protocols` list of a security zone's `host-inbound-traffic`, which names the protocols the zone accepts: an SRX zone that accepts `ospf` and `bgp` was reported by `JUN-OSPF-001` ("OSPF configured but no areas defined") and `JUN-CTRL-003`.
  - `JSON-JUNOS-004` does not judge an `ospf` stanza inside `groups`; it still judges each logical system and routing instance.
  - `JUN-BGP-001`, `JUN-BGP-002`, `JUN-POL-001`, `JUN-FW-001`, `JUN-ZONE-003` and `JUN-VPN-003` do not judge a stanza inside `groups`. Each reports something that is missing (a router id, an AS number, a term's action, a final deny term, a zone's screen, dead peer detection), and a group holds only part of a stanza. They still judge a logical system's own stanza.
  - Rules that report a statement that is written still report it in a group: `JUN-SNMP-001` (a `public` or `private` community), `JUN-MGMT-002`, `JSON-JUNOS-001`, `JSON-JUNOS-002`, `JUN-ZONE-004`, `JUN-VPN-001`, `JUN-VPN-002` and `JUN-SEC-002`. See Known issues for what `apply-groups` means for the other rules.
- **PAN-OS rules on device settings no longer judge a Panorama template:** `PAN-SYS-001` to `PAN-SYS-005` and `PAN-HA-001` do not judge a `deviceconfig` stanza inside a `template` or `template-stack`, and `PAN-LOG-001` does not judge a template's `shared` stanza. A template holds only the settings it pushes, so `set template T1 config deviceconfig system timezone UTC` was reported as a device without NTP, DNS, `permitted-ip`, a login banner and high availability. This fixes the PAN-OS half of the nested-node Known issue of 0.11.0-rc.2. A firewall's own configuration gets every finding as before, in set, brace and XML form (in a `running-config.xml` the `deviceconfig` stanza lies under `config devices`, so these rules test for a template, not for the top level); so does Panorama's own `deviceconfig`. `PAN-MGMT-004` still reports `disable-telnet no` or `disable-http no` that a template writes. The remaining findings keep their line and message, but their SARIF fingerprints can change in the same way as for Junos: in brace and XML form a template's `deviceconfig` (or `shared`) header reads like the device's own, so a device finding that came after a removed template finding with the same rule and message drops to a lower occurrence number. Pass results change too: these rules now return a passing result for a template's stanza where they returned a failure, which shows in pass counts and in SARIF written with `--include-passed`.

### Known issues

- Junos `apply-groups` is not worked out: the rules read the configuration as written, without the statements a group adds. A setting that only a group supplies (`groups <name> system ntp …` with `apply-groups <name>`) is not seen, so a rule that reports a missing setting reports it on the top-level stanza although the device has it. When a stanza exists only in a group (no top-level `system` at all), the rules that judge that stanza report nothing. To have the groups applied, scan the output of `show configuration | display inheritance no-comments`, which writes the inherited statements where they apply. This is not new: until now a group's stanza was judged on its own, as if it were the device's, which was wrong in both directions.
- `JUN-CTRL-001` and `JUN-BGP-004` judge only the top-level `protocols` stanza; OSPF and eBGP in a logical system or a routing instance are not checked by them, though `JUN-BGP-003`, `JUN-BGP-005`, `JUN-BGP-006` and `JSON-JUNOS-004` check them.
- `JUN-BGP-001` and `JUN-BGP-002` give many findings on the `routing-options` stanza of a routing instance (`routing-instances <name> routing-options` without its own `router-id` or `autonomous-system`): about 255 and 248 findings in the device files of the test corpus. `JUN-BGP-002` also looks for BGP anywhere in the file, not in the instance it reports. Neither is new.
- `PAN-LOG-001` counts log forwarding configured in a Panorama template as the device's own, and other PAN-OS rules (`PAN-ZONE-001`, `PAN-NET-001`, `PAN-HA-002`, `PAN-HA-003`) still judge template content.

## [0.11.0-rc.2] - 2026-12-03

The root CHANGELOG.md also lists the fixes made after rc.1.

### Breaking

- **New error-level findings fail CI with the default `--fail-on error`:** the new rules `PAN-MGMT-004`, `VYOS-SNMP-001`, `CISCO-MGMT-009` and `CUM-SNMP-001` (see Added); `AOSSW-SEC-003` on an AOS-Switch `no ip ssh` (the rule never reported before; see Fixed); `PAN-SEC-004` on an allow rule whose source and destination are both `any`, now also when `any` is inside a member list, such as `source [ any 10.0.0.0/8 ]` (a rule already reported for any source and any destination whose service list holds `any`, such as `service [ any service-http ]`, now gets the "overly permissive" message instead, so its SARIF fingerprint changes); `VYOS-SYS-004` on a user whose only password is an empty `encrypted-password ""`.
- **New warning-level findings can fail runs that use `--fail-on warning`:** `JUN-ZONE-004` (see Added; on zones not named for untrusted networks it reports `info`, which can fail `--fail-on info`); `ARU-SEC-001` on an AOS-CX configuration without `ssh server vrf <vrf>`, and `ARU-NTP-001`, `ARU-NTP-002`, `ARU-LOG-001`, `ARU-AAA-001` and `AOSSW-TIME-001` on a configuration without their setting (none of these rules reported before; see Fixed); `CISCO-BGP-002` on NX-OS (eBGP neighbours `warning`, iBGP neighbours `info`); `PAN-SEC-003` on an allow rule with `any` inside an `application` member list, such as `application [ any web-browsing ]`; `NET-MGMT-003` on an `exec-timeout` whose minutes and seconds total more than 15 minutes, such as `exec-timeout 15 30` (only the minutes were read).
- **Aruba rule scope:** `ARU-SEC-001` applies to AOS-CX only: on AOS-Switch, `no ip ssh` is `AOSSW-SEC-003`'s finding, and ArubaOS (WLC) runs SSH by default. Whether a factory-default AOS-CX configuration writes `ssh server vrf mgmt` is unconfirmed, so on a release where SSH on the mgmt VRF is on by default and not written, `ARU-SEC-001` can report a switch whose SSH works (see `docs/vendor-defaults.md`). `ARU-NTP-001` applies to AOS-CX and ArubaOS (WLC); AOS-Switch time servers are `AOSSW-TIME-001`'s. `ARU-NTP-002` applies to AOS-Switch only, is retitled "SNTP servers should be in use", and reports the first SNTP server line (`sntp server priority <n> <address>`, or `sntp server <address>` as older ProCurve software writes it), unless the configuration has both `timesync sntp` and `sntp unicast`; a configuration with no SNTP server gets no result.
- **SARIF fingerprints change:** `NET-MGMT-003` reports a disabled or over-limit timeout on its `exec-timeout` line instead of the `line vty` line (on NX-OS, `exec-timeout 0` is now reported on that line); an inline `sentriflow-disable-next-line NET-MGMT-003` placed above `line vty …` and suppression-file entries keyed to that line stop matching. An NX-OS `line vty` with no `exec-timeout` is still reported on the `line vty` line. VyOS findings that reported the selector's top-level block (in set form often the first, unrelated `set <top>` line) now point at the offending statement: `VYOS-SYS-002` with NTP but no servers (the `ntp` stanza), `VYOS-SEC-001` (the `plaintext-password` line), `VYOS-SVC-002` (the `ssh` stanza), `VYOS-SVC-003` (the `ssh` stanza, or its `port 22` line), `VYOS-BGP-001` (the `bgp` stanza, or its `parameters`) and `VYOS-OSPF-001` (the `ospf` stanza); inline suppressions and suppression-file entries keyed to the old line stop matching. `VYOS-SYS-001`, `VYOS-SYS-002` with no NTP, `VYOS-SYS-003`, `VYOS-SYS-005`, `VYOS-SVC-001` and `VYOS-FW-003` keep their line and are marked absent, and their `loc.endLine` is now the anchor's header line; their fingerprints change once. `VYOS-SYS-004` has a new message for a user with only a `plaintext-password` (see Fixed). The other VyOS messages are unchanged.

### Added

- **Five new rules:**
  - `PAN-MGMT-004` (Palo Alto PAN-OS, `error`): `deviceconfig system service disable-telnet no` or `disable-http no`, one finding per statement at its line, in brace, set and XML form and inside a Panorama template. An absent statement passes: HTTP and Telnet are off by default (see `docs/vendor-defaults.md`). Interface management profiles stay with `PAN-MGMT-003`.
  - `VYOS-SNMP-001` (VyOS, `error`): a `service snmp community` named `public` or `private`, in any letter case, quoted or not, in brace and set form; one finding per community, with the name masked in the message. The message reads "Use a unique community, or SNMPv3, and restrict which hosts may use it", with no `network` or `client` in it, so the masking cannot hide those words.
  - `CISCO-MGMT-009` (Cisco NX-OS, `error`): `feature telnet`, at its line; other `feature` lines pass. A configuration without the line passes; the NX-OS default is unconfirmed (see `docs/vendor-defaults.md`).
  - `JUN-ZONE-004` (Juniper SRX): `host-inbound-traffic system-services all` or `protocols all` on a security zone, on `functional-zone management` or on an interface listed under a zone, reported at the `all` line. It is a `warning` when the zone's name contains `untrust`, `external` or `internet` (the zones `JUN-ZONE-003` treats as untrusted) and `info` on other zones, such as `trust`; an interface takes its zone's level. An `all` with services marked `except` beside it is still reported, and the message says so. Brace and set form give the same finding (see `docs/vendor-defaults.md`).
  - `CUM-SNMP-001` (Cumulus Linux, `error`): an NVUE `nv set system snmp-server` (Cumulus Linux 5.11 and later) or `nv set service snmp-server` (5.10 and earlier) `readonly-community` or `readonly-community-v6` named `public` or `private`, in any letter case, quoted or not; one finding per command, with the name masked. NCLU commands, `snmpd.conf` and NVUE `startup.yaml` are not read.

### Changed

- `CISCO-BGP-002` now applies to Cisco NX-OS. It reads `neighbor <ip>` sections, with their `address-family` sub-sections and `vrf` neighbours, and settings from a `template peer` taken with `inherit peer` and from `template peer-session` templates, read at any depth. A neighbour section without a key is told to configure `password <key>` under the neighbour or one of those templates. IOS findings and messages are unchanged.

### Fixed

- `VYOS-SYS-004` reported a user with only a `plaintext-password` as having no password. VyOS replaces `plaintext-password` with `encrypted-password` on commit, so the message now says the configuration holds only the plaintext value and asks for the hashed `encrypted-password` (or SSH `public-keys`). An empty `encrypted-password ""` no longer counts as a password (see Breaking).
- `VYOS-NAT-002` no longer reports a source or destination NAT rule with `exclude`, or with a `load-balance` stanza that has a `backend`: VyOS's commit check needs no `translation` for either. Rules with neither are still reported.
- The VyOS rules on a top-level stanza (`VYOS-SYS-001` to `VYOS-SYS-005`, `VYOS-SVC-001` to `VYOS-SVC-003`, `VYOS-SNMP-001`, `VYOS-IF-001`, `VYOS-IF-002`, `VYOS-VPN-001`, `VYOS-VPN-002`, `VYOS-FW-001` to `VYOS-FW-003`, `VYOS-NAT-001`, `VYOS-NAT-002`, `VYOS-BGP-001`, `VYOS-BGP-002`, `VYOS-OSPF-001` and `VYOS-HA-001`) no longer fire on nested nodes of the same name, which they judged as the whole stanza. `VYOS-SVC-001` reported "SSH service is not configured" on an EdgeOS dynamic DNS line such as `set service dns dynamic interface pppoe0 service custom-noip host-name …`, even with `service ssh` set, and on a `load-balancing` or `cluster` `service` entry; `VYOS-FW-001` and `VYOS-FW-003` reported a zone's `from <zone> firewall name <ruleset>` (EdgeOS and VyOS 1.3 `zone-policy`, VyOS 1.4 `firewall zone`) as a ruleset with no default action and a firewall with no stateful rules; and a VyOS 1.4 `service config-sync section system|service|protocols …` entry was reported by `VYOS-SYS-001`, `VYOS-SYS-002`, `VYOS-SYS-003`, `VYOS-SYS-005`, `VYOS-SVC-001`, `VYOS-BGP-001` and `VYOS-OSPF-001`. These findings disappear, and a nested node gets no result at all. `VYOS-BGP-001`, `VYOS-BGP-002` and `VYOS-OSPF-001` still judge a VRF's `vrf name <name> protocols` as well as the top-level `protocols`, and `VYOS-SEC-001` still reads every `authentication` stanza. SARIF fingerprints of the findings that remain do not change, except that an absent finding (`VYOS-SVC-001`, `VYOS-FW-003`) that came after a removed one with the same rule and message in the same file drops from occurrence `:2` to `:1`.
- `CUM-BOND-001` and `CUM-BR-002` no longer report VLAN sub-interfaces such as `bond1.100` and `bridge.10`, or SVIs (a stanza with `vlan-raw-device` or `vlan-id`, such as an SVI named `bridge2_vlan10`), as bonds without `bond-slaves` or bridges without `bridge-ports`. `CUM-BOND-002` and `CUM-BR-001` skip them too.
- `NET-SEC-001` no longer reports NX-OS BGP neighbour keys stored as type 3 or type 7, which NX-OS has no stronger form for: `password 3 …` anywhere under `router bgp`, and `password 7 …` under a `neighbor <ip>` section or a `template peer`. A cleartext key there is still an `error`, and so is a type 7 key in an IOS `template peer-session` (IOS can store BGP keys as type 6). A type 7 key in an NX-OS `template peer-session` is still reported (see Known issues in the root CHANGELOG).
- `NET-MGMT-003` reads the seconds of `exec-timeout <minutes> <seconds>`: `exec-timeout 0 30` is a 30-second timeout and passes (it was reported as disabled), and `exec-timeout 15 30` is over the 15-minute limit and the message says "15 minutes 30 seconds" (a count of one reads "1 second" or "1 minute"; see Breaking).
- The Aruba rules report missing settings. `ARU-SEC-001`, `ARU-NTP-001`, `ARU-NTP-002`, `ARU-LOG-001`, `ARU-AAA-001`, `AOSSW-SEC-003` and `AOSSW-TIME-001` never reported a finding: each was reached only when its setting was present, and then passed. They now judge the whole configuration once, only on a configuration recognisably from their platform (a fragment gets no result), and report a missing setting at the first line, marked absent; `AOSSW-SEC-003` reports `no ip ssh` at its line, and `ARU-NTP-002` its first SNTP server line. `ARU-LOG-001` looks for a `logging <address>` server; `ARU-AAA-001` for RADIUS or TACACS+ login authentication (on ArubaOS (WLC), `aaa authentication mgmt` with a `server-group`). `AOSSW-TIME-001` accepts `ntp server`, `sntp server priority <n> <address>`, `sntp server <address>` (older ProCurve software, no `priority`), SNTP by DHCP or broadcast (`timesync sntp` with `sntp dhcp` or `sntp broadcast`, read at the top level only) and TimeP (`ip timep dhcp` or `ip timep manual <address>`); the server and TimeP lines also count when the parser nests them under `timesync ntp`. Defaults are in `docs/vendor-defaults.md`.

## [0.11.0-rc.1] - 2026-12-02

## [0.10.0] - 2026-12-02

### Breaking

- Declares `engines.node: ">=22"` (no Node version was declared before; decision 0017). Use Node.js 22 or later, or Bun.

### Added

- Cisco IOS reference rules (experimental, gecko#59): CISCO-REF-001 (`error`) interface or line filter naming an undefined ACL, which IOS treats as permit-all; CISCO-REF-002 (`warning`) other undefined ACL references; CISCO-REF-003 (`warning`) undefined route-map; CISCO-REF-004 (`warning`) undefined prefix-list; CISCO-REF-005 (`info`) unused ACL, prefix-list or route-map. Snippets are skipped.
- The Nokia rules judge MD-CLI full-context flat configurations (same findings as `info` output).
- Secret storage rules (gecko#60), one per vendor, one finding per line with the secret masked: CISCO-SEC-001 (IOS/IOS XE), CISCO-SEC-002 (NX-OS), JUN-SEC-002 (Junos), HUAWEI-SEC-001 (VRP), NOKIA-SEC-003 (SR OS), AOSSW-SEC-004 (AOS-Switch), CUM-SEC-001 (Cumulus, `warning`) and ARISTA-SEC-001 (EOS, type 7 at `info`). Plain text where an encrypted or hashed form exists is `error`; a reversible encoding where a stronger form exists is `warning`. HUAWEI-AAA-001 now recommends `password irreversible-cipher` only.

### Changed

- CISCO-BGP-002, ARISTA-BGP-001: eBGP neighbors without session authentication are `warning` (were `error`); iBGP neighbors are `info` hints. TCP-AO is accepted (IOS XE `ao <key-chain>` on a neighbor, peer-group or `template peer-session`; EOS `password shared-secret profile … algorithm …`). Session type comes from `remote-as` (own, peer-group or template) against `local-as` or the `router bgp` AS, asdot-aware; `bgp confederation peers` members and undeterminable types count as eBGP (gecko#43).
- Secret storage findings mask from the value to the end of the line using the core helpers (one implementation); messages of NET-SNMP-002, HUAWEI-SYS-003, ARU-SEC-002, JUN-SNMP-001 and MIK-SEC-006 show the community as `****` (gecko#85).

### Fixed

- ARU-RAD-001 / ARU-TAC-001 find a global server key nested under a host line by unindented text.
- NET-DOC-001 leaves Nokia SR OS interfaces to NOKIA-IF-001, so each is reported once and the `system` interface is not flagged.
- Nokia SR OS: NOKIA-MGMT-004, NOKIA-CPM-002, NOKIA-DATA-001 and NOKIA-URPF-001 are linear in whitespace runs (a line-key regex took about 4 s per rule for 40 lines of 16 KB), and the indentation tree the ported Nokia rules read is built in linear time (40,000 lines under one section took 1.8 s, now about 30 ms); AOSCX-L2-002 strips `multi-chassis` in linear time (gecko#60).
- Arista EOS: ARISTA-BGP-001 judges VRF neighbors against the VRF's `local-as` (`router bgp` → `vrf X` → `local-as M`); iBGP and eBGP were swapped in such VRFs. CISCO-BGP-003 and ARISTA-BGP-002 pick eBGP peers by the same session type as the authentication rules (neighbor `local-as`, VRF `local-as` on EOS, asdot), so a neighbor whose `local-as` differs from its `remote-as` is checked for TTL security (gecko#60).
- Secret storage rules no longer report objects named like a secret keyword (`user secret`, `group "secret"`, `term secret`), EOS TCP-AO `password shared-secret profile` (the profile's own `secret` lines are judged instead), the SR OS MACsec `pre-shared-key <index>`, or VRP free text (`description`, `remark`, `alias`, `header`, `sysname`).
- Rules that worked out a whole-configuration value again for each matching line now work it out once: NOKIA-MGMT-003 (10,000 SNMP `community` lines took about 45 s, now well under a second), NOKIA-SEC-001, HUAWEI-IF-009, HUAWEI-SYS-002, HUAWEI-NTP-001, HUAWEI-SYS-005, ARI-SYS-002, ARI-SYS-003, ARI-STP-001, ARISTA-MGMT-008, ARISTA-LOG-003, ARISTA-CTRL-003, ARISTA-CTRL-004, ARISTA-BGP-003 and ARISTA-VXLAN-002 (1 s to 55 s for 10,000 matching lines; each now under half a second). Findings are unchanged.
- ARISTA-SEC-001 judges a BGP neighbor password that is the word `shared-secret` (only `password shared-secret profile ...`, TCP-AO, is skipped); HUAWEI-SEC-001 judges a secret that is the word `description`, `remark` or `alias`.

## [0.9.0] - 2026-12-02

### Breaking

- EXOS-EAPS-001 and EXOS-MLAG-001 (`error`) now fail on configurations they used to pass: an EAPS domain with no control VLAN, or an MLAG peer with no `ipaddress`.
- VOSS-SPBM-001 (`error`) fails an SPBM instance without B-VIDs, and VOSS-ISIS-001 (`error`) fails IS-IS configuration without `router isis enable`. Both previously passed every configuration.
- HUAWEI-AAA-001 (`error`) reports an inline `local-user <name> password simple ...` as a plaintext password.

### Added

- Cumulus Linux: 16 rules ported from the former commercial set (decision 0001 S3b): CUM-MGMT-001, CUM-IF-004, CUM-IF-005, CUM-VLAN-003, CUM-MLAG-002..005, CUM-BGP-004, CUM-BGP-005, CUM-EVPN-001..005, CUM-DATA-001.
- Aruba: 29 rules ported from the former commercial set (decision 0001 S3b): AOS-CX ARU-HARD-001..004, ARU-HARD-006, ARU-MGMT-001, ARU-MGMT-004, ARU-MGMT-005, ARU-L2-001..003, ARU-STP-001, ARU-STP-003..005, ARU-DOT1X-001, ARU-RTG-001, ARU-RTG-002, ARU-HA-001, ARU-MACSEC-001, ARU-LOG-002, ARU-LOG-003; ARU-AAA-003; ARU-HTTP-001; ARU-WLC-001, ARU-WLC-004, ARU-WLC-005, ARU-WIFI-001, ARUWLC-WLAN-004.
- **Huawei VRP: 20 rules ported from the former commercial set** (decision 0001 S3b): HUAWEI-BGP-003..007, HUAWEI-OSPF-003, HUAWEI-ISIS-001, HUAWEI-ISIS-002, HUAWEI-VRRP-001, HUAWEI-IF-005..009, HUAWEI-NTP-001, HUAWEI-CTRL-001, HUAWEI-AAA-003, HUAWEI-AAA-004, HUAWEI-SYS-005, HUAWEI-SYS-006. Huawei defaults could not be verified against Huawei documentation, so absent settings give `info` hints.
- **Nokia SR OS: 27 rules ported from the former commercial set** (decision 0001 S3b): NOKIA-MGMT-001..005, NOKIA-CTRL-001..004, NOKIA-BGP-005, NOKIA-CPM-001..003, NOKIA-DATA-001, NOKIA-URPF-001, NOKIA-VPRN-001, NOKIA-VPRN-002, NOKIA-HA-001, NOKIA-HA-002, NOKIA-LOG-002..004, and, under new ids because the commercial ids are used by other open rules, NOKIA-BGP-006 (BGP authentication, was NOKIA-BGP-001), NOKIA-BGP-007 (TTL security, was NOKIA-BGP-002), NOKIA-BGP-008 (import policy, was NOKIA-BGP-003), NOKIA-BGP-009 (prefix limit, was NOKIA-BGP-004) and NOKIA-LAG-003 (LACP, was NOKIA-LAG-001). They read MD-CLI and classic CLI output; defaults follow the SR OS 25.10 command references (`docs/vendor-defaults.md`).
- **Extreme EXOS: 23 rules ported from the former commercial set** (decision 0001 S3b): EXOS-MGMT-004, EXOS-MGMT-007..010, EXOS-CTRL-001, EXOS-CTRL-003, EXOS-CTRL-004, EXOS-DATA-002..005, EXOS-BGP-001..005, EXOS-OSPF-001..003, EXOS-SYS-005, EXOS-NAC-001, EXOS-NAC-002 (idle timeouts, SNMPv3 and SNMPv1/v2c access, login lockout, banner, DoS protection, MAC learning limits and locking, DHCP snooping and trust, ARP validation, source IP lockdown, BGP authentication, prefix limits, inbound policy, router ID and graceful restart, OSPF authentication, router ID and passive VLANs, sFlow, 802.1X). Command paths were corrected against the Switch Engine 32.3 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Extreme VOSS: 19 rules ported from the former commercial set** (decision 0001 S3b): VOSS-MGMT-001, VOSS-MGMT-003, VOSS-MGMT-004, VOSS-MGMT-005, VOSS-MGMT-008..011, VOSS-DATA-002..004, VOSS-ISIS-003, VOSS-ISIS-005, VOSS-HA-001, VOSS-HA-002, VOSS-LOG-002..004, VOSS-NAC-001 (Telnet boot flag, web-server secure-only, RADIUS/TACACS+, SNMPv3 auth/priv, login lockout, logon banner, DHCP snooping, IP Source Guard, MAC learning limit, IS-IS hello authentication, Auto-sense IS-IS authentication (CVE-2025-11192), VRRP critical IP, SMLT virtual IST, sFlow, CLI and SNMP logging, EAPoL). Command paths were corrected against the VOSS 9.1 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.

### Changed

- JSON-JUNOS-002 reports the `telnet` line, and JSON-JUNOS-004 the first OSPF area without authentication, instead of the `system` / `ospf` header (gecko#63).

### Fixed

- JSON-JUNOS-001 fires only when `protocol-version` lists v1, and reports that line; it reported every SSH service without an explicit `protocol-version v2` as an error (gecko#63).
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
- NET-IP-001 no longer reports Arista EOS `ip address virtual source-nat vrf X address A` or Extreme VOSS `ip address 1 A/M.M.M.M` as invalid addresses: it validates the address in each form, and skips forms with no address such as `ip address unnumbered` (gecko#43).
- NET-DOC-001 judges interface definitions only: `interface X` references inside VyOS, JunOS and Nokia protocol and service blocks, and in IOS XR router blocks, are no longer reported as undocumented interfaces (gecko#43).
- JUN-RE-001 judges a JunOS configuration once, even when interfaces are written as separate top-level `interfaces <name> { }` stanzas, and finds the lo0 input filter when written inline or under `family { inet { } }` (gecko#43).
- ARU-RAD-001 and ARU-TAC-001 accept a key given on the server line (AOS-CX `key ciphertext|plaintext …`, AOS-Switch `key "…"`) or globally (`tacacs-server key …`), and no longer judge settings lines such as `tacacs-server timeout` (gecko#43).
- Nokia SR OS: NOKIA-SVC-001/002 accept the customer anywhere in a classic service header, including `vprn 100 name "cust-a" customer 1 create`. NOKIA-BGP-001 accepts the base router's router-id for a VPRN, which inherits it (classic reference, `configure service vprn router-id`). NOKIA-BGP-006/007/008/009 skip BGP neighbors that are shut down or in a shut-down group. A classic configuration with one line ending in `{` is no longer parsed as MD-CLI braces.
- Huawei VRP: HUAWEI-SYS-002 judges one-line `ntp-service` commands once and passes with any `ntp-service unicast-server` line; HUAWEI-AAA-001 reads one-line `local-user <name> password ...` commands and reports a user without a password once; HUAWEI-OSPF-001 no longer judges interface `ospf` commands.
- Extreme EXOS: EXOS-VLAN-002 accepts a tag set by `configure vlan <name> tag <id>`. Aruba AOS-CX: AOSCX-L2-001 passes `vlan trunk allowed all`.
- ARU-RAD-001 and ARU-TAC-001 accept the AOS-Switch `encrypted-key` form (written when `encrypt-credentials` is on), on the host line or globally.

## [0.8.0] - 2026-12-02

### Breaking
- Fortinet: FGT-SYS-002, FGT-LOG-001 (`warning`) and FGT-HA-001 (`info`) also run when plain `show` leaves their block out, reporting once at `config system global` (also under `config global` in a VDOM layout). A file without `config system global` is a fragment and gets no absent-block findings. FGT-PROF-001..004 still judge only a profile block that is present, since FortiOS ships predefined profiles. Exact block match: `system ha-monitor` no longer counts as the HA block. Configurations that passed these rules can now get findings

### Added
- Palo Alto PAN-OS: 15 rules ported from the former commercial set (decision 0001 S3b), keeping their ids: `PAN-MGMT-001`..`PAN-MGMT-003`, `PAN-DEC-001`, `PAN-DEC-002`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-DOS-001`, `PAN-DOS-002`, `PAN-UID-001`, `PAN-HA-002`, `PAN-HA-003`, `PAN-LOG-001`, `PAN-UPD-001`, `PAN-PROF-006`. Ported rules carry their severity, remediation, CWE and non-framework tags (`PAN-UPD-001` and `PAN-PROF-006` had no CWE and get CWE-693, like the other security-profile rules); framework control mappings are not included. Each has fail and pass fixtures, checked in brace and `set` format, and was reviewed against PAN-OS defaults and paths: password complexity is read from `mgt-config`, HA monitoring and election options from the HA group, reconnaissance protection from the numbered `scan` entries, User-ID from the zone; crypto profiles are judged only when used (an unnamed profile means the predefined `default`); `flood tcp-syn enable no` is a warning and an unset value an `info` hint; HA `enabled` defaults to yes and link/path monitoring to off; an unset decryption `min-version` is `tls1-0`, and RC4/3DES count only below TLS 1.2; log forwarding anywhere (shared or vsys, syslog, HTTP or Panorama) counts; a referenced predefined File Blocking profile counts; release-dependent defaults give an `info` finding
- Fortinet FortiGate: 17 rules ported from the former commercial set (decision 0001 S3b), keeping their ids: `FGT-HARD-002`, `FGT-HARD-004`, `FGT-HARD-006`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-006`, `FGT-MGMT-009`, `FGT-MGMT-009B`, `FGT-SSL-002`, `FGT-DOS-001`, `FGT-SDW-002`, `FGT-VPN-003`..`FGT-VPN-006`, `FGT-NET-003`, `FGT-POL-006`. Absent settings are judged by their FortiOS default (plain `show` omits defaults); release-dependent defaults give an `info` finding with a hint. Each has fail and pass fixtures. `FGT-MGMT-004` (password policy, `error`) and `FGT-DOS-001` (`warning`) also run when plain `show` leaves their block out, reporting once at `config system global`, like `FGT-SYS-002` (see Breaking); `password-policy-guest-admin` does not count as the password policy block, `DoS-policy6` counts as a DoS policy
- 23 Juniper JunOS rules ported from the former commercial set (decision 0001 S3b), keeping their ids: `JUN-MGMT-002`..`JUN-MGMT-006`, `JUN-MGMT-008`, `JUN-MGMT-009`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-DATA-002`, `JUN-DATA-003`, `JUN-BGP-003`, `JUN-BGP-005`..`JUN-BGP-008`, `JUN-RE-001`, `JUN-ZONE-003`, `JUN-VPN-001`..`JUN-VPN-003`, `JUN-LOG-003`, `JUN-HA-001`. Ported rules carry their severity, remediation, CWE/CVSS and non-framework tags; framework control mappings are not included. Each has fail and pass fixtures, checked in brace and `set` format, and was reviewed against JunOS defaults: only top-level stanzas are judged for missing statements (not `groups` or routing instances), BGP settings are inherited from `protocols bgp` and the group, a neighbor `family` replaces the group's, `accepted-prefix-limit` and `input-list` count, IS-IS level authentication covers hellos, graceful restart is not asked for alongside nonstop routing, and NSR only where graceful switchover is configured. Checks already made by an open rule are left to it (telnet: `JSON-JUNOS-002`, SSHv1: `JSON-JUNOS-001`, default communities: `JUN-SNMP-001`, missing NTP: `JUN-SYS-004`)

### Changed
- Rules that inspect many entries at once now report one finding per offending entry, at that entry's line, instead of one finding at the first offender listing the rest in its message (gecko#62). Each finding can be suppressed on its own; finding counts go up for configurations with several offenders. Migrated rules:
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
- HUAWEI-SYS-003 treated the keyword `community` as a default community name, so every community line failed; it now compares the community name (`read`/`write`, optional `cipher`) with `public` and `private` whole, and also reads flat `snmp-agent community ...` lines (gecko#62)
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
- 14 Cisco IOS rules ported from the former commercial set (decision 0001 S3a), keeping their ids: `CISCO-MGMT-004`, `CISCO-MGMT-008`, `CISCO-SNMP-003`, `CISCO-SVC-002`, `CISCO-CTRL-002`, `CISCO-BGP-002`..`CISCO-BGP-005`, `CISCO-DATA-001`..`CISCO-DATA-005`
- 34 Arista EOS rules ported from the former commercial set (decision 0001 S3a), keeping their ids: `ARISTA-MGMT-001`..`ARISTA-MGMT-013`, `ARISTA-CTRL-001`..`ARISTA-CTRL-005`, `ARISTA-DATA-001`, `ARISTA-DATA-004`, `ARISTA-BGP-001`..`ARISTA-BGP-003`, `ARISTA-BGP-005`, `ARISTA-BGP-006`, `ARISTA-RPKI-001`, `ARISTA-SPOOF-001`, `ARISTA-MLAG-002`, `ARISTA-MLAG-003`, `ARISTA-VXLAN-002`, `ARISTA-LOG-002`, `ARISTA-LOG-003`, `ARISTA-HA-001`, `ARISTA-HA-002`
- Ported rules carry their severity, remediation, CWE/CVSS and non-framework tags; framework control mappings are not included. Each has fail and pass fixtures and was reviewed on the real-world corpus; corrections made while porting are listed in the commit messages
- MikroTik: 42 rules ported from the former commercial set (decision 0001), keeping their IDs: MIK-SYS-002, MIK-SYS-003, MIK-SEC-002 to MIK-SEC-015, MIK-FW-002 to MIK-FW-008, MIK-NAT-001, MIK-NAT-002, MIK-IF-001, MIK-IF-002, MIK-RTR-001 to MIK-RTR-003, MIK-ADDR-001, MIK-TOOL-001, MIK-TOOL-002, MIK-BGP-001 to MIK-BGP-003, MIK-VPN-001, MIK-VPN-002, MIK-VLAN-001, MIK-HA-001, MIK-HA-002, MIK-LOG-001. Each was checked against RouterOS defaults before porting: a property missing from a compact `/export` is judged by its default value (bridges run RSTP, `show-at-login` is on, SNMP is off, VRRPv3 has no authentication), a selector no longer matches longer paths (`/interface bridge port`, `/tool mac-server ping`, `/user group`), `out-interface-list`, RouterOS 7 BGP filter names and the factory `remote` logging action are accepted, and `/export terse` and wrapped lines are read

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
