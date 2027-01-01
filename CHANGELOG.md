# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.34.1] - 2027-01-01

### Fixed

- Keep severity badges, column headings and common rule IDs on one line beside long paths in HTML assessments. On narrow screens, scroll within the table to see all columns.
- Show the rule ID first in the Action filter. Hover over Action, File or Device to read the full selection. Regenerate existing HTML reports to pick up the fix.

## [0.34.0] - 2026-12-31

### Added

- Review banner and MOTD wording in VS Code before approving it. Compare observed variants against each other or the expected text and preview which hostname and field values can vary.
- Reuse named notice templates across policy scopes. Choose fingerprint-only storage or explicitly save approved wording. The CLI validates the wording against the fingerprint and keeps template metadata out of evaluation results.

### Fixed

- Mask inline banner and RouterOS note text in finding identifiers while retaining the source location.

## [0.33.0] - 2026-12-31

### Added

- Choose whether Site or Role takes priority in a hierarchy. Enforce individual settings without deleting saved exceptions. Inspect the effective policy for a device from the editor or Fleet coverage.
- Support optional version 3 policy precedence and enforcement in the CLI and assessment reports. Show the winning scope and distinguish overridden rules from rules blocked by enforcement.

### Fixed

- Preserve shared requirements at Site or Role when converting peer groups to a hierarchy. Show the number of settings at each scope before creating the draft. Warn when narrower rules override a setting everywhere and offer to restore inheritance for that setting.
- Show the setting, observed values and reason behind whole-policy results. Separate missing VTY bindings from unrelated checks and summarize warning categories.
- Honor confirmed replacement of local policy, inventory and report files. Check the destination before committing the new file.
- Recognize additional Cisco IOS standard ACL and dual-stack SNMP declarations. Recover supported global endpoints after separated empty line and control-plane sections while retaining uncertain observations for ambiguous syntax.

## [0.32.0] - 2026-12-31

### Added

- Map repository folders to peer groups across six platforms and exclude historical captures from directory scans. VS Code and the CLI share `.sentriflow-layout.json`. Ambiguous paths still receive security scans and cannot vote in groups that require an unresolved field.
- In VS Code 0.25.0, open the policy editor from the report, clear a device selection while keeping staged edits, preview hierarchy and coverage changes, and undo the last application.
- Review which devices have no requirements and which could not be assessed in the report, CLI output, HTML and Excel exports.

## [0.31.0] - 2026-12-30

### Added

- Edit consistency policies beside saved configurations in VS Code 0.24.0. Inspect the source of each requirement, preview affected devices and review the changes before applying or exporting them.
- Set requirements at Global, Vendor, Site, Role and Device levels across the six supported platforms. Version 3 policies preserve membership and overrides. Existing version 1 and 2 policies continue to work.
- Run `sentriflow --validate-policy policy.json` before a scan. Check the saved captures with `--consistency-policy` to see differences, coverage gaps and the level that supplied each requirement. [Policy reference](https://docs.sentriflow.com.au/cli/commands/#version-3-policy-hierarchy)

### Security

- Update the build tools’ minimatch override to 11.0.25 to address [GHSA-p9q2-3w37-w9wr](https://github.com/advisories/GHSA-p9q2-3w37-w9wr).

## [0.30.0] - 2026-12-30

### Added

- Compare candidate peer groups and see agreement strength across all six consistency platforms. Preview how a proposed VS Code policy would affect the fleet and inspect device evidence before exporting it for CI.
- Try the [fleet policy tutorial](https://docs.sentriflow.com.au/guides/fleet-policy/) with six sample captures. Compare the CLI results with the policy preview and see how differences and missing groups affect the exit code.

## [0.29.0] - 2026-12-29

### Added

- Group saved captures within each platform by directory, hostname, site, role or inventory. Preview group membership in VS Code and use version 2 policies to enforce platform defaults and peer-group overrides in one CLI run.
- Compare declared management settings alongside endpoints on all six consistency platforms. Coverage varies by platform and includes notices, SSH security, AAA methods, management session timeouts and SNMP versions and security.
- Review notice variants side by side in a trusted local VS Code workspace. Approve an exact or template-based fingerprint, then enforce it with the existing version 1 CLI policy option. Saved reports and policies keep fingerprints and source references.

## [0.28.0] - 2026-12-29

### Added

- Compare explicit NTP, DNS, syslog and AAA endpoints on Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS alongside Cisco IOS and IOS XE. Mixed scans compare devices within each platform and version 1 policies enforce one platform’s settings.
- Group Explorer and editor context commands under a SentriFlow submenu.
- Review each platform separately in VS Code 0.21.0 and export all groups together in HTML or Excel. Inbound VTY ACL comparison remains specific to Cisco IOS and IOS XE.

## [0.27.0] - 2026-12-29

### Added

- Compare NTP, DNS, syslog, AAA servers and inbound VTY ACLs across saved Cisco IOS and IOS XE configurations. Inspect majorities, exceptions and gaps, then save explicit expectations as a JSON policy for CLI and CI checks. Peer differences alone never fail a build.
- Export security findings and consistency results together or separately in HTML and Excel. In VS Code 0.20.0, start from the Consistency view, a saved policy or a completed Explorer scan.

### Fixed

- Reject invalid compressed IPv6 addresses with a stray leading or trailing colon in the shared address validator.

### Security

- Update the dependencies used to build the CLI, extension, docs and website. Lock the extension packaging and publishing tools and the Cloudflare deployment CLI. CI checks the workspace lockfile for high and critical advisories.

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
- **Docker image on release:** the Release CLI workflow now publishes `ghcr.io/sentriflow/cli` tagged with the released version, and moves `latest` for a final version only. The Docker workflow's tag trigger never ran for a release, because GitHub starts no workflow from a tag that another workflow creates, so 0.24.1 and 0.25.0 got no image. A manual run of the Docker workflow with a prerelease version no longer moves `latest`.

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

- Create offline HTML assessments and Excel action registers from CLI scans, the active VS Code editor or completed Explorer scans.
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

### Added

- Compare an approved configuration with a candidate and report introduced, resolved, unchanged and unmatched findings.
- Gate CI on selected rules, record scan provenance and reconcile directory scans against an expected device inventory.

### Fixed

- Return exit code 2 for incomplete CLI scans. Report unsupported and empty exports as skipped, and preserve findings from partial parser recovery.

## [0.23.1] - 2026-12-12

### Fixed

- Junos scans evaluate active statements marked as protected and preserve credential masking at the original source positions.

## [0.23.0] - 2026-12-12

### Added

- Junos scans now evaluate supported configuration groups where they apply. The playground, CLI and editor flag partial scans when group applications cannot be fully resolved.
- VyOS and EdgeOS checks for visible PPPoE passwords (`VYOS-SEC-002`) and dynamic DNS credentials (`VYOS-SEC-003`). Findings point to the password setting and redact its value.

### Fixed

- The standalone configuration sanitiser now masks Slack and Discord webhook credentials and more dense tokens while preserving element and attribute names in recognised PAN-OS XML.
- CLI file and directory scans accept relative paths with Windows separators on POSIX and give Docker path guidance for Windows drive paths. Directory scans include XML by default, and an explicit `--glob` overrides the extension filter.
- IP summaries normalise IPv4 and IPv6 subnets to their network addresses and avoid listing subnet inputs again as standalone addresses.
- FortiGate checks use the final NTP and administrator lockout and strong-crypto settings, including resets.
- Junos checks read SSH protocol versions across continuation lines and warn when both source-quench settings are present.
- Cisco NX-OS NTP findings report a configured NTP source and disabled global authentication.
- CUM-BGP-005 compares plain and dotted AS numbers by value when checking eBGP multipath settings.
- CUM-DATA-001 now reports an uncovered access port when its only storm-control rate contains a malformed number such as `12junk`.
- VyOS BGP checks now read legacy AS-numbered processes and current per-VRF settings. OSPF recognises interface area assignments, and VRRP groups with preemption disabled no longer need a delay.
- VyOS firewall checks recognise named IPv4, IPv6 and bridge chains and distinguish enabled connection states from descriptions. The SSH check now reads every configured port, the NTP check runs on service-only NTP fragments, and IPsec warnings require an explicit DES or 3DES encryption setting.
- Huawei VRP now checks the effective system name and explicit VTY Telnet, directed broadcast, proxy ARP and CPU defence settings. Missing optional settings no longer produce findings for those four checks.
- PAN-NET-001 checks the IPv4 route destination. PAN-VPN-001 and PAN-VPN-002 preserve case and spaces when matching profile references.
- CUM-CMD-001 and CUM-CMD-002 now flag reviewed NCLU and NVUE batches that end without a commit, apply or discard command. Configuration exports and snippets alone produce no finding.
- Aruba AOS-Switch now flags explicit global `no spanning-tree` (AOSSW-STP-001) and checks the VLAN selected by `management-vlan` for an IPv4 address setting (AOSSW-MGMT-001). ArubaOS controllers now report custom ARM profiles with no explicit radio reference in the scanned configuration (ARUWLC-RF-001).
- Junos `JUN-MGMT-008` now reads one-line console and auxiliary settings, repeated ports blocks and compact system ports headers.
- Arista EOS checks follow the last explicit eAPI or SSH shutdown command and the last HTTP and HTTPS listener settings in each section. Findings point to the relevant command.
- Run `NET-IP-001` on AOS-CX, AOS-Switch and Aruba WLC in single-file scans and when a vendor is specified.

### Changed

- The website includes release notes and an RSS feed, a dated scan corpus report, and expanded hardening guides and rule examples.
- Explain Junos interface descriptions, OSPF area membership and traffic sampling. Flag the OSPF warning on a backbone reached only through a virtual link.
- Explain 29 Aruba checks with links to HPE command references and configuration guides, including nine checks with known issues.
- Explain the remaining four Cisco IOS and five NX-OS checks with references to Cisco documentation and RFCs.

## [0.22.1] - 2026-12-11

### Fixed

- Respect FortiGate hostname and DNS resets and ignore unrelated DNS and HA blocks.
- Support direct Node.js imports of the core package and its helpers.

### Changed

- Open the interactive playground on the homepage and widen the desktop layout. Add FortiGate administrator guidance and DNS, HA and administrator examples.

## [0.22.0] - 2026-12-11

### Added

- Rules can use `ConfigDocument.hasGlobalBoundary(node)` to verify global scope in flattened configurations.

### Fixed

- Improve FortiGate DNS, NTP, HA and VPN checks and mask quoted ArubaOS-Switch credentials.
- Custom password encryption keys in Arista EOS configuration are masked in findings and sanitised output.
- Arista EOS rules report disabled remote logging, empty banners, missing storm control on default access ports, passwords without a declared SHA-512 type, and missing keys for OSPF and IS-IS authentication.

### Changed

- The website playground loads only inline suppression matching, reducing the size of its engine bundle.

## [0.21.0] - 2026-12-10

### Added

- Vendor detection explanations identify the winning syntax markers and their source lines on request. Use `--explain-vendor` in the CLI or **SentriFlow: Explain Vendor Detection** in VS Code to see the evidence and any comparable alternative.

### Changed

- `@sentriflow/core`: Masking rule messages skips section-wide hash setup for short command lists and skips reading descendant words when the message has no usable quote pair.
- `@sentriflow/core`: Sanitising reuses equivalent line contexts and stops the second quote reader earlier when both readers reach the same masking state.

### Fixed

- `@sentriflow/core` masks credential values at their documented positions in supported Net-SNMP directives, OSPFv3 ESP commands and SNMP user settings. Rule messages and remediation also retain masks across supported combinations of adjacent listed statements.
- The engine uses the original parser scope for proved detached Junos values and standalone communities with detached access statements. Sanitising preserves the real `inactive:` marker so the statement stays detached.
- The sanitiser masks recognised values inside supported banners, quoted descriptions, RouterOS notes and comments, including bounded Junos block-comment openers. It also covers supported compact Junos and VyOS banners and a documented authentication child in its classic SR OS SNMP user section.
- The sanitiser recognises a supported PAN-OS set-style password after a closed leading comment and retains XML delimiters on replay for a single complete multiline `password` CDATA body directly under PAN-OS `config`, within the sanitiser's line limit.
- The sanitiser preserves quote delimiters and replays identical output for supported RouterOS `/user add` continuations.

## [0.20.0] - 2026-12-09

### Breaking

- `@sentriflow/core`, `@sentriflow/cli`: Findings, masked text and the sanitiser mask more words that are secrets in context; SARIF `primaryLocationLineHash` values change on those lines (0 of 51,124 failed results on the test corpus).
- `@sentriflow/core`: `SecretIndex.lineContext(line)` and `SecretIndex.contextOf(node)` give `whole: true` for a line inside a secret value that runs over lines and for each statement that starts on one; `lineContext` does so also when no statement starts on the line (it gave `{}`).
- `@sentriflow/cli`: `sanitize --keep-text` now replaces recognised secrets in comments and supported banners. Commented-out Net-SNMP directives, `ike-key` and `community-name` can still expose values.

### Added

- `@sentriflow/core`: `SchemaAwareParser.getInactive()` returns the statements a Junos configuration in the brace layout marks `inactive:`, parsed but kept out of the tree. Pass them as `ConfigDocument.from({ inactive })`, as `scan()` and `sanitizeConfig()` do, and `ConfigDocument.inactive` keeps them so their secrets are masked.

### Security

- `@sentriflow/core`: A key written after a type, key-id or marker word (`text`, `clear`, `encrypted`, `key-id <n>`, `plain`/`cipher` after `usual`, `nonstandard`, `rfc2453` or `rfc2082`, `config-key password-encrypt`) and a number written after a type number are masked in every output.
- `@sentriflow/core`: An SNMP community written after an index (EXOS `snmpv3 add community <index> name`, Junos `snmp-community <index> community-name`), the word after `ike-key` where it starts a line, an SNMPv3 key spelled like a keyword in the `auth … priv` form, and a community after `encrypted` that is spelled like a keyword are masked in every output. `ike-key` and `community-name` are read so after a Junos `inactive:`, `replace:` or `protect:` annotation too. In the EXOS and SR OS `authentication … privacy` form, an authentication key spelled like a keyword can leave both keys visible.
- `@sentriflow/core`: OSPFv3 IPsec authentication and encryption keys are masked after any algorithm. On Net-SNMP lines that start with the directive, the `trapsess` values after `-A`, `-X` and `-c`, `def*Passphrase` values, `rocommunity`/`rwcommunity`/`trapcommunity` and `com2sec` communities, and `createUser` privacy keys after `AES-192-C` or `AES-256-C` are masked in every output.
- `@sentriflow/core`: A secret value that runs over several lines (in double quotes over lines, continued after a `\`, or XML element text on its own line) is masked on the lines it covers, in findings, masked text, SARIF fingerprints and the sanitiser. Read as before: a quote left open on platforms whose quotes stay on one line (Cisco IOS and NX-OS, Arista EOS, Aruba, Cumulus) or in `set` input, and every line after the first of a value over three or more lines whose later lines the parser places at the top level, outside the section that opened it: those lines show in findings and in the engine's masked text, words, spans and lines as in 0.19.1 (the sanitiser replaces them).
- `@sentriflow/core`: Secrets inside deactivated Junos blocks and below a bare secret keyword marked `replace:` or `protect:` are masked, and so is the name of a Junos community written outside an `snmp` section when a secret or an access statement stands below it.
- `@sentriflow/core`: With `keepText` (the CLI's `sanitize --keep-text` and the playground's keep-text mode) the sanitiser replaces recognised secrets in comments and banner blocks. It can miss commented-out Net-SNMP directives, `ike-key` and `community-name`. Supported one-line banners include `banner`, Junos `message` and `announcement`, VyOS `pre-login` and `post-login`, PAN-OS `login-banner`, FortiOS `set buffer`, Huawei `header ... information`, and the SR OS classic CLI's `motd text` and `pre-login-message`. In brace layouts, write the banner statement on its own line. In the default mode, a one-line FortiOS message buffer (`set buffer "..."`), a one-line VyOS banner in brace form (`pre-login "..."`, `post-login "..."`) and an SR OS classic `motd text "..."` are replaced as text. A statement after the `*/` that closes a comment written over several lines is read, and its secrets are replaced. A VyOS banner in brace form written on one line with a quote inside its text is replaced as one text.
- `@sentriflow/core`: The configuration sanitiser replaces the secrets that findings mask on a line that starts with markup in a file not read as XML, wherever they stand outside a tag. The sanitiser distinguishes policy words (an authentication order, a permission list, a password limit and its number) from recognised secrets in the same statement. A Junos `system login password` section is kept as before. In routing policy only a BGP community is kept, and any other secret is replaced. The Huawei password-policy words (`password expire`, `history`, `alert`) are policy only in a Huawei configuration, or one whose platform the sanitiser cannot tell for certain. Elsewhere such a word is a password and is replaced.
- `@sentriflow/core`: A finding that lists the statements below a section keeps masked a value that reads across two of them: two statements with nothing between them, or a type 7 or `ENC` storage word at the end of one and the value at the start of the next.
- `@sentriflow/rules-default`: NOKIA-SEC-003 and JUN-SEC-002 mask a value after `ike-key` in a finding's path, and JUN-SEC-002 the name of a Junos community written outside an `snmp` section with a key below it; 0.19.1 left both as written.

### Changed

- `@sentriflow/core`: In `password strength-check <word>` (at the top level) and `ip bgp-community new-format <word>`, where one plain word follows the policy word and ends the line, that word is read as the value. The policy word is no longer masked in masked words, spans and messages. Other forms are read as before. A word that resembles another secret keyword can remain visible.
- `@sentriflow/core`: Inside a section, `password strength-check` is read as a password: the sanitiser replaces the word and any value after it.
- `@sentriflow/core`: Building a document's secret index does less work: a section header that holds nothing that may be a secret is no longer split into words, every other header is split once, and statements below nested `community` sections are read once.
- `@sentriflow/core`: Sanitising reads a line a second way only where a quote inside a word can change its reading, which makes it faster.
- `@sentriflow/core`: Sanitising splits the name of a section into words once, not again for every line of the section.

### Fixed

- `@sentriflow/core`: Sanitised SNMPv3 user statements with `auth` keep the word `priv` or `privacy` after a key that looks like a keyword, so scanning the sanitised text gives the same findings. Findings and masked lines show that word too.
- `@sentriflow/core`: A collected value (a user name, secret or community) ending in `=` or `==` (base64 padding) is replaced wherever its text before the padding stands as another setting's value or word.

## [0.19.1] - 2026-12-09

### Security

- `@sentriflow/core`: A secret value spelled like a keyword, such as an SNMPv3 key `example-auth-key` after `auth md5` or a password `Example-Secret` followed by more words, was read as a keyword and the next word taken for the value, so the value showed in masked text, node ids, result messages, the configuration sanitiser and SARIF fingerprints, and at the end of a line in masked words. Such a word is now the value wherever a value starts, and the words that were read as the value before stay masked. An SNMPv3 key is also found after an algorithm spelled as the tables did not list it (NX-OS `sha-224` and `sha-384`, VRP `sha2-224` and `3des168`, VOSS `sha256`), and a key after a `clear` or `hex` marker after any keyword (`ntp authentication-key 1 md5 clear <v>`). An EXOS key after its key number (`authentication encrypted md5 <id> <v>`) showed when written in one case, and the keys of a Net-SNMP `createUser` line (`createUser <user> SHA-512 <v> AES <v>`) were not found at all; both are masked now. SARIF `primaryLocationLineHash` values change for the lines this affects.

## [0.19.0] - 2026-12-08

### Breaking

- `@sentriflow/core`: `parseInlineDirectives` takes the parsed document as `options.document` in place of the node list `options.ast`, and throws a `SentriflowError` with the code `SCAN_NO_TEXT` for a document without its text.
- `@sentriflow/core`: `secretValueOffset` now gives where a line's first secret starts, also a URL password, an XML secret element or a blob outside a keyword's value, starting at the word that holds it, so a value of 0 or more no longer means that the line holds a keyword's value; on such a line `maskSecretText` still masks that secret where it stands.
- `@sentriflow/core`: Findings may show `****` where 0.18.0 showed a word that is a secret in context.
- `@sentriflow/cli`: SARIF `primaryLocationLineHash` values change for lines whose secret depends on their section (an SNMP community block, a value below a bare secret keyword, also when other statements share its line), for quoted lines whose finding's node id is masked, for `set` lines the parser cuts into several statements (a VyOS `set … password <v>` line now hashes `password ****`), and for every finding after a lone carriage return, whose line SARIF now numbers as the parser does. The scan masks each line, in context and as it reads alone (21 of 51,124 fingerprints on the test corpus against 0.18.0). `buildSarif` and `generateSarif` take `maskedLines` in place of `sourceText`, and `FileResults.maskedLines` replaces `FileResults.content`. GitHub Code Scanning shows such an alert as closed and opened once.

### Added

- `@sentriflow/core`: Statements that open a banner, certificate or other free-text block carry a `block` record (how it ends, its delimiter, whether it was terminated or guessed), and `freeTextOf(node)` returns the text between its delimiters.
- `@sentriflow/core`: `ConfigDocument.lineTable()` says of every line whether it is blank, a comment, a statement, free text or other syntax.
- `@sentriflow/core`: Statements that the parser placed by its knowledge of the vendor's blocks rather than by indentation carry `placedBy: 'schema'`. `ConfigDocument.uncertainTopLevel(node)` says when a statement's level is a guess: it may belong to a section before it (including the statements after a header without children, up to the next section), or it may be top level although a block holds it; a terminated banner takes no statement after it. `ConfigDocument.hierarchy()` says whether a document was placed by explicit syntax, by indentation, by the vendor's blocks or by both.
- `@sentriflow/core`: A statement the parser joins from several lines of `set` or XML input carries `lastLine`, its last line; the line table counts the lines up to it as that statement's.
- `@sentriflow/core`: `secretsOf(context)` gives a rule the document's secret index (`SecretIndex.of(doc)`): each line's secret spans and context, and a statement masked as the engine masks it.
- `@sentriflow/core`: `SecretLineContext.whole`: the line is all part of another secret's value (below a bare secret keyword); where no keyword of its own is read, each word is masked.
- `@sentriflow/core`: `SecretLineContext.guessed` marks a line read as nested only because its level is a guess.
- `@sentriflow/core`: `ConfigDocument.startLine`, and `startLine` in `ConfigDocumentInit`: the number of the text's first line (a snippet's line in the file it was cut from), from which the line table and the secret index number lines as `loc` does.
- `@sentriflow/core`: The `SecretSpan` and `SecretSpanKind` types are exported: the spans `SecretIndex.lineSpans` gives, frozen.

### Changed

- `@sentriflow/core`: A `sentriflow-` directive inside the text of a one-line banner (ASA, AOS-CX `banner motd <text>`) is now reported as ignored inside a banner, not as part of the command; it was not honoured before either.
- `@sentriflow/core`: `SecretLineContext` gains `continues` and `markup`. Only the configuration sanitiser reads them, and the engine never sets them.
- `@sentriflow/cli`: the release builds the standalone CLI for Linux and Windows only. On macOS, install `@sentriflow/cli` from npm or use the Docker image.

### Fixed

- `@sentriflow/core`: A control character between the two halves of a surrogate pair no longer makes a statement's id and its words read a following quote differently.
- `@sentriflow/core`: The config sanitiser masks secrets in a statement written after a banner's closing delimiter on the same line, for `^C` and one-character delimiters, with or without kept text.
- `@sentriflow/core`: A `sentriflow-disable` line written inside a value that `set` commands or an XML export spread over several lines (PAN-OS, Junos) is part of that value and no longer suppresses anything; the CLI warns that it is ignored.
- `@sentriflow/core`: On NX-OS, `password strength-check` and `no password strength-check` keep their words in findings where the statement's level is a guess (for example after `feature bgp` when the engine runs without the vendor); a password on such a line is still masked.

### Security

- `@sentriflow/core`: A Junos value below a bare `secret` keyword is masked on a line that also opens a section, closes one, or is joined to the next by a lone carriage return, and the secret index's masked line also hides a value that a statement on the line reads as a line password (a VyOS `set … password <v>` line). An SNMPv3 key is a value after a `hex` or `clear` marker, a privacy key also after its algorithm and key size, and with no algorithm when an authentication key comes before it (NX-OS `auth md5 <a> priv <p>`, IOS `priv aes 128 hex <p>`, IOS XR `… clear <p>`, EXOS `authentication md5 [hex] <a> privacy [<alg> [<size>]] [hex] <p>`). Before this, these values could show in masked output, the configuration sanitiser and SARIF fingerprints.
- `@sentriflow/core`: Masked text, masked words, secret spans and the value offset now come from one reading of each line, so a short XML secret after a `/key` piece is masked in every output, `secretValueOffset` also covers URL passwords, XML secret elements and blobs, and a value on its own line below a bare secret keyword is masked when its context says so. A user name that holds quotes and `=` no longer hides the password after it from masked text, masked words, secret spans, result messages, node ids or SARIF fingerprints; a blob that runs into a URL password or an XML secret element is masked whole; of two blobs glued so that one runs over the storage word of the next, both are masked; the CDATA section around a secret XML element's text is masked with it in masked text and masked words; a value below a bare secret keyword is masked in result messages also where its only piece long enough to be a secret is the word with its quotes removed; and the sanitiser replaces a keyword's small-number value also behind a quoted string that is glued to more text.
- `@sentriflow/core`: A finding about a section, or a group of top-level commands, masks each line below it that its message quotes. A short value or small number standing alone after a storage word such as `7` or `ENC` is masked when a rule repeats it. In flat text, a statement that may belong to the section before it is masked as if nested.
- `@sentriflow/core`: The configuration sanitiser takes each line's secret context from the same index as findings, and replaces that index's secrets on statement lines outside XML markup and policy statements: a password after a user name that holds quotes and `=`, and a secret XML element after an element named in an SNMP section, are now replaced.
- `@sentriflow/core`: An EXOS community after its access word (`configure snmp add community readonly|readwrite <name>`, and `delete`) is masked in masked text, masked words, secret spans, findings, the configuration sanitiser and SARIF fingerprints; 0.18.0 showed it everywhere but masked text and node ids. The access word, which 0.18.0 took for the community, stays masked.
- `@sentriflow/core`: Not changed in this release: a line inside banner text that the configuration sanitiser keeps (`keepText`, and the playground's shared text with text kept) is kept as written, also when it looks like a secret statement (`enable password <value>` typed into a banner), as in 0.18.0. Findings and masked output mask it.
- `@sentriflow/rules-default`: NOKIA-SEC-003, JUN-SEC-002 and AOSSW-SEC-004 mask each statement of a finding's path by its own reading, and never less than the whole path read as one line, so a community in an SNMP section or a key on a line above the clear-text secret is no longer shown. Two readings stay as in 0.18.0: a value after `ike-key`, which core does not take for a secret keyword, and a Junos community outside an `snmp` section.
- `@sentriflow/cli`: A SARIF fingerprint no longer hashes a secret written below a bare secret keyword (Junos `secret { <value>; }`) as written, also when other statements share its line, and no longer holds a secret that only the line's section or node id marked when a quote on the line made another word read as a value. A file with a lone carriage return no longer has a neighbouring line, secret included, hashed in place of the reported one.

## [0.18.0] - 2026-12-07

### Breaking

- VS Code: the extension takes no rule packs from other extensions and exports no API; see the extension's changelog.
- `@sentriflow/core`: the unused declarative rule format is removed (`SandboxedExecutor`, `createSandboxedExecutor`, `DeclarativeRule`, `isDeclarativeRule`, `isDeclarativeCheck` and its check types), together with `MAX_RULES_WITHOUT_INDEX` and `MAX_EXTERNAL_RULES`. `getIndexStats()` no longer reports `exactBuckets`.

### Added

- `@sentriflow/core`: `ConfigDocument`, one object per parsed configuration that computes top-level statements, parents and first-word groups once (`defineFact` adds a rule family's own), reached by rules as `context.doc`.
- `@sentriflow/core`: rules can set `scope: 'config'` to be called once per configuration, and `at: 'top'` to be called only for top-level statements.
- `@sentriflow/core`: `scan(text, options)` runs vendor detection, parsing, rules and suppressions in one call; the command line, the playground and the editor use it.

### Changed

- Rules that judge the whole configuration are called once per configuration instead of once per statement, and rule families compute their indexes once per configuration through the document. No finding changes.
- A multi-file command line scan builds its rule index once per vendor instead of once per file.
- `RuleEngine` keeps one selector index per rule array it is given, and the document's facts are kept for a root array across runs; a tree changed in place needs to be parsed again.
- VS Code: scans in the editor, on a selection and from the Explorer use the same pipeline as the command line tool.

## [0.17.0] - 2026-12-07

### Breaking

- `isCpuDefendPolicyApplied`, `isFtpDisabled`, `isHttpDisabled`, `isTftpDisabled` and `isIpSourceRouteDisabled` in `@sentriflow/core/helpers/huawei` now take the statement's `ConfigNode` instead of a string. JSON rules and `expr` checks that pass `node.rawText` or `node.id` to these helpers now get an `error` result; pass `node` instead (`{"$ref":"node"}`).
- `collapseStatementSpacing` is removed from `@sentriflow/core`; use `lexLine(line).id`.
- `ConfigNode` has a new required field, `words`: a rule pack that builds `ConfigNode` objects by hand must set it (for example `lexLine(id).words`).

### Security

- A secret written after a word holding an apostrophe or an inch mark, such as a user name `l'admin`, was shown in masked text, rule results and sanitised output, and its line was not judged: the apostrophe started a quoted string that ran to the end of the line. A quote right after a letter or a digit is now part of its word, and masking (the sanitiser and result messages too) also reads such a line the old way, so nothing is masked less than before.

### Changed

- `sentriflow --ast` output gives each node its `words` (text, quoted flag, offsets), so it is about twice the size.
- **Corpus checks:** the corpus workflow now also checks that every statement line lies inside a node, that parsed text stays within three times the input, that the three masking outputs agree, and that results on respaced text equal results as written.
- **Tests count work instead of time**: scaling tests count what a rule or parser does (tree reads, and the characters and elements the language built-ins visit), so machine load cannot fail them. Time checks live in `*.timing.test.ts` files, which `bun run test` leaves out and a separate CI job runs one test at a time (`bun run test:timing`).
- A relative benchmark, scripts/corpus/bench.ts, times two engine checkouts in one process, running both on each file in turn and swapping which goes first, and compares each step (vendor detection, parse, rule index, rules) as the sum of each file's best time over several rounds; a separate Bench workflow runs it on pull requests, comparing the merge base with the head, and fails when a step of the head is more than 1.25 times slower.
- Rule page fingerprints record the rule's results on its own examples and on its vendors' test configurations next to its source hash: a page whose source moved but whose results did not is recorded by `--write` without a re-read, and a page whose results changed is recorded with `--write --reread <ID>` after it is re-read.
- **Junos routing-options rules scale linearly**: JUN-BGP-001 and JUN-BGP-002 do work in proportion to the configuration on devices with thousands of routing instances, whether the device's routing-options is one stanza, many stanzas or one-line statements; each run reads the outer routing-options once instead of once per instance or stanza. Findings are unchanged.
- In `params` and the public `parseParameters`, a `"` or `'` right after a letter, digit or backslash no longer opens a quoted string, and once a word holds such a quote its later quotes are characters too: `a"b c"d` is now the words `a"b` and `c"d` (it was `ab cd`), and `l'admin` keeps its apostrophe. A quote at the start of a word or after punctuation (`name="a b"`, `["a b"]`) opens one as before.
- Nokia SR OS: a block written on one line is read as the block it opens (`ospf 0 { }` is an OSPF instance), and the statements written inside it are read as that block's (`ssh { server-admin-state disable }` is a disabled SSH server); a trailing `;`, a comment after a block's `{` and a no-break space between words are no longer part of the statement the rules compare, so `admin-state enable;` and `admin-state<no-break space>enable` set the state and `ospf 0 { # main` opens an OSPF instance.

### Fixed

- A statement's `id` now collapses repeated spaces and tabs after an apostrophe inside a word, so a respaced `local-user l'admin password  cipher ...` is read like the line written with single spaces.
- Huawei VRP rules and helpers now read a statement written with repeated spaces or tabs between its words, or holding control characters, as they read it written with single spaces. Before, rules such as HUAWEI-VTY-002, HUAWEI-IF-002 and HUAWEI-BGP-002 could miss a finding or report a wrong one on such lines, and HUAWEI-SYS-001 quoted the respaced line when `sysname` was indented.
- The Huawei helper `getCommandValue` now returns the value of an indented statement; it used to cut the line at the wrong place. It reads the value from the statement, so runs of spaces and tabs outside quotes in the value come back as one space (`description To  core  A` gives `To core A`).
- Nokia SR OS rules and helpers read a statement's words instead of the line as written, so a statement written with two spaces or a tab between its words is judged like the single-spaced one; NOKIA-HA-001, NOKIA-SYS-003, NOKIA-CPM-001, NOKIA-CTRL-001, NOKIA-CTRL-002, NOKIA-CTRL-004, NOKIA-LAG-003 and NOKIA-MGMT-004 no longer miss a finding or report a wrong one on such lines.

## [0.16.0] - 2026-12-06

### Breaking

- AOS-Switch: a global statement such as `ip ssh`, `password` or `snmp-server` no longer takes the unindented lines after it, and option lines such as `ip ssh filetransfer` are no longer children of the bare statement. A global-only statement such as `no ip ssh` or `hostname` also ends an open `vlan`, `interface`, `router`, ACL or `area` block that has no indented body. Rules now read these lines in flat, mixed and device text, so findings can be added or removed.
- Auto-detection now recognises Dell EMC Networking OS9 files that hold a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line, and reports them as unsupported: the file is skipped and the run exits with code 2, where it used to be checked with Cisco IOS rules. Pass `-v cisco-ios` to scan such a file as before.
- Aruba rules now recognise the platform (AOS-CX, AOS-Switch or ArubaOS) from the markers that occur most often, not from the first one, so a single line that looks like another platform's no longer switches off the real platform's whole-configuration checks or brings in findings judged by the wrong platform's defaults; when two platforms have the same count, the one whose first marker comes earlier decides.
- Statement ids now collapse each run of spaces and tabs outside quoted strings to one space, so rules match and judge a line written with repeated spaces or tabs as they do the line written with one space, and such lines can gain findings. `nodeId` in output shows the collapsed statement; the line text, line numbers and SARIF fingerprints are unchanged. Many Huawei VRP and Nokia SR OS checks still read the raw line, so on text with repeated whitespace they can miss a finding or report a wrong one; among the built-in rules this includes:
  - HUAWEI-VTY-002, HUAWEI-CTRL-001, HUAWEI-IF-002, -003, -004, -005, -007 and HUAWEI-BGP-002;
  - NOKIA-HA-001, NOKIA-SYS-003, NOKIA-CPM-001, NOKIA-CTRL-001, -002, -004, NOKIA-LAG-003 and NOKIA-MGMT-004.

  Lines written with single spaces are not affected.
- Banner rules now read the text of an unterminated banner whose first line holds only its delimiter (`banner login ^C` with no closing `^C`), so they can report on text they skipped before. The text is guessed to run up to the next blank line, comment line, block or line that starts with a lowercase letter. Wrapped banner text that goes on in lowercase is therefore read only up to that line, and a capitalised statement right after the text is read as banner text too. Every line is still checked and sanitised as configuration, and the `UNTERMINATED_BLOCK` warning names the lines read as banner text.
- A suppression `reason` must contain at least one letter or digit, in any script. A suppression file whose reason is only punctuation or invisible characters (for example `"reason": "-"`) now stops the run with exit code 2.

### Added

- JSON rules can read the top-level statements of the configuration with four new checks: `top_level_exists`, `top_level_not_exists`, `top_level_matches` and `top_level_contains`. A rule on a block can then allow for a global setting, such as `spanning-tree portfast default` for an access port.
- The CLI and the playground warn about inline `sentriflow-disable*` directives that name a rule ID none of their rules has (for example a typo); such an ID suppresses nothing, and the warning does not change the exit code.

### Changed

- **Rule pages:** explanations of 43 rules reworded in SentriFlow's own words.
- **Rule pages:** the check description of ARU-SEC-001 now gives the AOS-CX SSH defaults as HPE's AOS-CX 10.13 Security Guide states them, and ARU-SEC-001 and ARU-LOG-001 cite the current HPE AOS-CX 10.13 guides.
- **Rule pages:** 72 Aruba rules (AOS-CX, AOS-Switch, AOS 8) described from the AOS-CX 10.13, AOS-S 16.11 and AOS 8 guides, 40 with a checked explanation; 15 rules marked with a known issue.
- **Rule pages:** 40 Huawei VRP rules described from Huawei's S Series Switches Security Hardening Guide and the S5700 and S6700 V200R024C10 configuration guides, 24 with a checked explanation; 6 rules marked with a known issue.
- **Rule pages (Cisco NX-OS):** 40 NX-OS rules described from Cisco's Nexus 9000 NX-OS 10.6(x) guides and the NX-OS Hardening Guide, 35 with a checked explanation; 2 marked with a known issue; the NX-OS sentences of seven IOS rules that also run on NX-OS checked against the same guides.
- **Rule pages:** 20 rule pages now describe the 0.16.0 behaviour: findings show the default SNMP community names `public` and `private` and the words that are not secret values (the AOS-Switch `password all` level, SNMPv3 algorithm names), AOS-Switch statements written without indentation are read at the top level, and an Aruba configuration is recognised from the platform with the most marker lines.
- Findings now show the default SNMP community names `public` and `private` where they are the community value, and only there: not in a statement cut from the tail of another value, and not where the word could also be read as something else. Everything else on the line stays masked as before, any other community name is still masked, and a password or key spelled `public` or `private` stays masked.
- The SARIF fingerprints of findings on lines with these words change with their messages (ARU-HARD-002, AOSSW-SEC-004, CISCO-SEC-001, HUAWEI-SYS-006, HUAWEI-SYS-003, NET-SEC-001 on line passwords, the default-community rules, and any rule that quotes such a line).

### Fixed

- Brace-form VyOS configurations with no `;`-terminated statements are detected as VyOS instead of JunOS. This fixes the known issue of 0.11.0 that some brace-form VyOS files were detected as Junos.
- ArubaOS configurations whose only marker is a `version 6.x` or `version 8.x` line are detected as ArubaOS instead of Cisco IOS.
- AOS-Switch exports whose editor header names a part number with two leading letters (`; JL322A Configuration Editor`) are detected as AOS-Switch instead of Cisco IOS.
- Secret masking no longer hides words that are not secrets in top-level statements: the AOS-CX `password complexity` context, IOS `password encryption aes`, and the AOS-Switch user level `all` in `password all`. It also no longer hides an SNMPv3 algorithm with no key after it (VRP `authentication-mode sha`, `authentication-mode md5 privacy-mode des56`). A `password` line inside a section (`line vty`, `management console`), and any top-level `password` line that follows such a section in the same file, has every word from its value on masked as the password. A secret after any of these words stays masked.
- The community name on a VRP `undo community read|write <name>` or `undo snmp-agent community read|write <name>` line is now masked; before, the access word was masked and the name printed.
- A password or community spelled like the user level or access word in front of it is now masked (`password manager manager`, `snmp-agent community read read acl 2001`, a quoted `"read"`). Where a word could be either the access word or the name, both are masked. A keyword after a user level or access word still has its value masked (`password all authentication-mode <v>`, `undo snmp-agent community read auth sha <v>`), and so has the argument of `user-name` or `type` there. After `undo` or `no`, a word other than `read` or `write` is masked as the community name, as before. No secret value is masked less than before.

## [0.15.0] - 2026-12-05

### Added

- **`sentriflow version`:** prints the CLI, core engine and Node.js versions and the number of built-in rules, so an issue report can say exactly what ran. `-v` or `--vendor` without a value keeps its error and exit code and now adds a hint (the same hint follows an unknown vendor given with `-v` when scanning one file or stdin, with `sanitize`, or with no file; directory and multi-file scans report the unknown vendor per file, without it) that `-v` is short for `--vendor` and the version is printed by `-V`, `--version` or `sentriflow version`. `sentriflow --help` starts with the version. `-V` and `--version` are unchanged and still print the bare version number. A file named `version` in the current directory is scanned as `./version`, like `sanitize`.
- **`"ruleId": "*"` in `.sentriflow-suppressions.json`** suppresses every rule for the entry's files, for example `{ "ruleId": "*", "file": "archive/**", "reason": "retired sites" }`. `file`, `line`, `match` and `message` narrow it as for any entry, and a `reason` is still required. It also hides the findings of rules added later, so use it sparingly; to skip files entirely, leave them out of the scan. Both copies of the JSON schema say so. The VS Code extension writes such entries from **SentriFlow: Suppress...** in the Explorer. Needs CLI 0.15.0: CLI 0.14.0 and earlier, and VS Code extension 0.7.6 and earlier, ignore such an entry and still report those findings.
- **Escaped names in `.sentriflow-suppressions.json`:** a backslash makes the next `*`, `?`, `[`, `]`, `{`, `}` or `\` literal in `file`, so `"file": "lab\\?/**"` applies to the folder `lab?` and not to `lab1`. Other backslashes are still path separators. On Linux and macOS a backslash in a file name is part of the name. The VS Code extension writes names this way. Needs CLI 0.15.0: CLI 0.14.0 and earlier, and VS Code extension 0.7.6 and earlier, read the escaping backslash as a folder separator, so such an entry for one rule no longer applies to the path it names and applies to other paths instead (`lab\?/**` reads as `lab/?/**`). For example, with `{ "ruleId": "NET-DOC-001", "file": "lab\\?/**" }` and the files `lab?/r1.cfg` and `lab/x/r1.cfg`, CLI 0.14.0 suppresses the finding in `lab/x/r1.cfg` and reports it in `lab?/r1.cfg`; 0.15.0 does the reverse.
- **The website playground shows a line's findings from the gutter:** after a check, hovering over or focusing the severity icon beside a line number opens a popup beside that line with its findings, worst first (severity, rule id and the exact message): up to three, as many as fit without covering the line, then how many more there are. Clicking the icon, or pressing Enter or Space, narrows the findings list to that line ("Line 8 · 6 findings", with "Show all" to go back) and moves focus to its first finding; the severity filters still apply, and the list says how many of the line's findings they hide. On a touch screen a tap opens the popup and a second tap narrows the list. The icons are one tab stop: the arrow keys, Home and End move between the lines with findings. Each icon is a button named by its counts, such as "Line 8: 5 warnings, 1 info. Show findings"; the line numbers stay hidden from screen readers.

### Changed

- **A backslash in a suppression-file `file` value right before `*`, `?`, `[`, `]`, `{`, `}` or another backslash is now an escape, not a folder separator:** `configs\*.cfg` and `sub\**` no longer match `configs/r1.cfg` or `sub/deep/r1.cfg`; write `configs/*.cfg` and `sub/**`.
- **`sentriflow -v <file>` or `-v <unknown>` with nothing else** now reports the unknown vendor with the hint and exits 2; it printed the help and exited 0.

## [0.14.0] - 2026-12-05

### Breaking

New findings that can fail a CI run with `--fail-on`. A setting that is missing is reported once per configuration, marked absent, usually at its first statement; a fragment (no `hostname` or the platform's equivalent) is not reported for it.

- `ARI-SYS-002` (`warning`): a configuration with no `ntp server` line is reported, at the first statement rather than the first `ntp` line.
- `ARI-SYS-003` (`warning`): a configuration with no `logging host` line is reported, at the first statement rather than the first `logging` line.
- `ARI-SYS-004` (`info`): a configuration with neither `banner login` nor `banner motd` is reported; `banner exec` alone does not count.
- `ARISTA-MGMT-013` (`warning`): a configuration with no `management console` section is reported, because the console idle timeout then defaults to 0 (never).
- `ARISTA-MGMT-007` (`warning`): a missing `aaa authentication login default` line is reported as local-only login. A default list that starts with `none` is an `error`, and `none` after a server group is a `warning`.
- `ARISTA-CTRL-001` (`warning`): passes only with an `ip access-group <acl> in` for the default VRF that names an ACL other than `default-control-plane-acl`. A configuration without one is reported.
- `ARISTA-CTRL-003` (`error`): every OSPF interface in the process's VRF needs `ip ospf authentication message-digest`, one finding per interface. Loopback and passive interfaces are not judged.
- `ARISTA-CTRL-004` (`error`): every `isis enable` interface needs authentication for each level it runs, one finding per interface. `mode text` is reported.
- `ARISTA-BGP-001` (`warning` for eBGP, `info` for iBGP): peer groups created by `bgp listen range` or `neighbor interface` need a `password`.
- `ARISTA-MGMT-006` (`error`): `no shutdown` in a `vrf` of `management telnet` is reported, once per VRF.
- `ARISTA-DATA-004` (`info`): an Ethernet port left in the default switchport mode is an access port and needs `switchport port-security`. This adds many findings; `ARISTA-DATA-001` is unchanged.
- `ARISTA-MGMT-009` (`error`): `snmp-server host` lines with SNMPv1, v2c, no version, or v3 without `priv` are reported.
- `HUAWEI-SSH-002` (`warning`, was `info`): `telnet server enable` and `telnet ipv6 server enable` are reported at their line; the last enable or `undo` line of each decides.
- `HUAWEI-LOG-001` (`warning`): `undo info-center enable` is reported unless a later `info-center enable` turns logging back on.
- `HUAWEI-LOG-002` (`warning`): a configuration with no `info-center loghost` line is reported.
- `HUAWEI-SYS-002` (`warning`): a configuration with no NTP unicast server is reported, and `ntp-service disable` is reported at its line.
- `HUAWEI-VTY-003` (`warning`): `idle-timeout 0 0`, which turns the timeout off, is reported at its line, as is a timeout over 30 minutes. Title: "User-interface idle timeout should not be disabled or too long".
- `HUAWEI-ISIS-001` and `HUAWEI-ISIS-002` (`warning`): an authentication mode with `all-send-only` is reported, because received packets are then not checked.
- `HUAWEI-SYS-004`: every `snmp-agent community` line is reported at its line, as a `warning` while SNMPv1 or v2c can run, and as `info` when only SNMPv3 runs or the agent is off.
- `PAN-HA-001` (`info`): HA counts only with `enabled yes` and a configured peer. `enabled no`, no `enabled` statement and a missing peer are reported.
- `PAN-SYS-004` (`error`): a `permitted-ip` entry of `any` or a `/0` prefix is reported. One-line and bracket-list forms are read entry by entry.
- `PAN-UPD-001` (`warning`): an update schedule with `action download-only`, or with no `action`, is reported.
- `FGT-IF-001` (`error`): Telnet in `ip6-allowaccess` or in a secondary IP entry is reported, and `append`, `unset` and `unselect` lines are followed.
- `NOKIA-MGMT-002` (`warning`): a `system security` block without an `ssh` block is reported, because the default cipher list includes CBC and 3DES ciphers.
- `NOKIA-SYS-003` (`warning`): NTP passes only when it is enabled and has a server, and a configuration with no `system time ntp` is reported. Title: "NTP should be enabled with a time server".
- `MIK-SEC-010` (`warning`): `ddns-enabled=auto`, or no `ddns-enabled` line, with Back To Home enabled is reported, because DDNS is then on.
- `MIK-SEC-009` (`warning`): a neighbour discovery interface list of `WAN` is reported.
- `VYOS-FW-001` (`warning`): `default-action accept` in a custom ruleset is reported at its line. Title: "Firewall rulesets should not use default-action accept".
- `AOSSW-SEC-001` (`error`) and `AOSSW-SEC-002` (`warning`): in a configuration saved with `include-credentials`, a missing manager or operator password is reported.
- `AOSSW-MGMT-002` (`warning`): a console timer set to 0 is reported at its line, and a configuration with no console timer is reported.
- `NET-IP-001` (`error`): VRP, Junos, VyOS, SR OS and Cumulus Linux interface addresses are read, and Class E and 127.0.0.0/8 addresses are reported.
- `JUN-LOG-002` (`warning`): `log disable`, and `mode event` with no syslog host, are reported; `mode event` with filtered hosts is `info`. Title: "An SRX should send its security logs to a log host".
- `JUN-BGP-007` (`info`): a `validation` statement passes only with an RPKI cache session or static records.
- `JUN-MGMT-005` (`warning`): each SNMP `community` is reported at its own line, also when SNMPv3 is configured.
- `JUN-VPN-002` and `JUN-MGMT-003`: statements on one line, in `set` form or with a `protect:` prefix are read as well as blocks, which can add findings.
- `EXOS-MGMT-008` (`info`): a configuration with no line that enables or disables SNMPv1/v2c access gets a hint, because the default differs between releases.
- `NET-AAA-003`: `enable secret` type 4 is an `error` and type 5 a `warning`; types 8 and 9 pass.
- `NET-SEC-004`: `username ... nopassword` is an `error`, and a user with no password, secret or key is a `warning`.
- `CISCO-MGMT-004` (`error`): with SSH in use and no `ip ssh version 2`, a configuration with an IOS marker (`version`, `boot-start-marker` or `service timestamps`) is reported. IOS XE 17.10 and later pass.
- `NET-SVC-002`: a final `ip source-route` line is an `error` at that line. A configuration with an IOS marker and no `no ip source-route` is a `warning`, because IOS enables source routing by default.
- `CISCO-SNMP-003` (`warning`): `snmp-server group <name> v3 noauth` and `auth` lines are reported.
- `CISCO-MGMT-008` (`warning`): a word written straight after the `^C` banner delimiter is matched.
- `NET-ACCESS-001` (`warning`): a port with an access VLAN in `dynamic auto` or `dynamic desirable` mode is reported.
- `NET-ACCESS-004` (`warning`): `spanning-tree bpduguard disable` no longer counts as BPDU guard, and ports that get PortFast from the global default are judged.
- `NET-ACCESS-005` (`info`): `spanning-tree portfast disable` and `portfast network` no longer count as PortFast.
- `NET-TRUNK-002` (`error`): the last native VLAN line decides, and `switchport trunk native vlan tag` is not read as a VLAN.
- `NET-VLAN-004` (`warning`): VTP version 2 is reported as well as version 1 unless the mode is transparent or off. On NX-OS with no `vtp mode` line it is `info`.
- `CISCO-CTRL-002` (`warning`): an interface enabled by a `network` statement of an OSPF process in its own VRF is judged. Loopback, shut-down and passive interfaces pass.
- `NET-FHRP-002` (`warning`): each HSRP group needs its own authentication line, one finding per group.
- `NET-ROUTE-001` (`warning`): `ipv6 router ospf` processes and each NX-OS OSPF `vrf` section need a router ID.
- `NET-OSPF-001` (`warning`): a `network` statement that covers only a secondary address is reported.

### Changed

- `JSON-CISCO-002` is now `NET-ACCESS-005`, a TypeScript rule, so the `JSON-` prefix no longer fits.
- Messages change for most rules named in this release, so the SARIF fingerprints of their results change.
- `ARISTA-CTRL-003` no longer judges `router ospfv3`.
- `ARISTA-MGMT-007` is titled "Login authentication should not be local-only or fall back to none".
- `PAN-HA-002` and `PAN-HA-003` judge HA only when `enabled yes` is set, as `PAN-HA-001` does, which gives fewer findings.
- `FGT-SYS-005` is titled "Admin lockout threshold should be 5 or less and strong crypto enabled", the two settings it reads. The password policy is `FGT-MGMT-004`.
- `NOKIA-MGMT-003` checks for the default names `public` and `private` only on a community saved without a hash.
- `NET-IP-001` runs on the twelve platforms whose addresses it reads, and no longer on FortiOS, PAN-OS, RouterOS and EXOS.
- `JUN-VPN-002` is titled "IPsec proposals must not use DES or 3DES", `JUN-MGMT-003` "SSH must not accept root password logins", `JUN-BGP-001` "Routing-options should set router-id, in a routing instance once it runs BGP or OSPF" and `JUN-BGP-002` "BGP should have an autonomous-system number in routing-options".
- `CISCO-DATA-001`, `CISCO-DATA-002`, `CISCO-DATA-003`, `CISCO-DATA-004`, `NET-SVC-006`, `ARISTA-CTRL-002`, `ARISTA-SPOOF-001` and `HUAWEI-IF-009` say in their titles and pass messages that they judge only interfaces described as WAN or external. Their findings do not change.
- `CISCO-MGMT-004` is titled "SSH must be set to version 2" and `NET-SVC-002` "IP source routing must be disabled".
- `NET-SEC-004` is titled "Local users need a credential (password, secret or key), never cleartext or type 7", and `CISCO-SVC-002` "No line may turn on small servers, finger, BOOTP, PAD or the other listed services".
- `NET-ACCESS-002` is titled "Ports set to access mode must use a VLAN other than VLAN 1", `NET-ACCESS-001` "A port with an access VLAN should not be left in a dynamic switchport mode" and `NET-VLAN-004` "VTP versions 1 and 2 should run only in transparent or off mode".
- `CISCO-CTRL-002` is titled "Interfaces that run OSPF should use message-digest or key-chain authentication" and `NET-OSPF-001` "OSPF network statements should match an interface's primary address".
- `CISCO-DATA-005` has a message of its own for the access-list form (see Fixed).

### Fixed

- `HUAWEI-VTY-003` no longer reports a `user-interface` without `idle-timeout`, since VRP applies a default timeout.
- `ARISTA-CTRL-003` and `ARISTA-CTRL-004` no longer report a process that no interface uses, nor an IS-IS interface that shares no level with its instance.
- `ARI-SYS-004` no longer reports `banner exec` when a login or MOTD banner is configured.
- `ARISTA-CTRL-001` reads the EOS 4.20 `control-plane` section as well as `system control-plane`.
- `VYOS-FW-001` no longer reports a ruleset without `default-action`, which VyOS treats as drop.
- `JUN-VPN-002` no longer reports `aes-128-cbc`.
- `JUN-BGP-001` judges a routing instance's `routing-options` only when the instance runs BGP or OSPF.
- `JUN-BGP-002` judges `routing-options` only where BGP runs, and is `info` rather than `error` when every BGP session takes its AS from `local-as`.
- `JUN-BGP-004`, `JUN-BGP-005` and `JUN-BGP-006` no longer take a group with "type external" in its description as external.
- `CISCO-SVC-002` no longer reports `service call-home` or `boot network`.
- `NET-ACCESS-004` no longer reports a port protected by the global BPDU guard default, a port with `portfast disable` or `portfast network`, or plain PortFast on a trunk.
- `NET-ACCESS-005` no longer reports an access port that gets PortFast from the global default.
- `NET-VLAN-004` no longer reports `vtp version 1` in transparent or off mode.
- `NET-ROUTE-005` no longer counts a neighbour as shut down for a description containing `shutdown` or for `shutdown graceful`.
- `CISCO-DATA-005` reports `ip directed-broadcast <acl>` as `info` rather than `error`; the bare form stays an `error`.
- `CISCO-CTRL-002` no longer judges an interface whose only OSPF lines are `ip ospf network` or timers.
- `NXOS-NTP-003` judges a sanitised configuration as it judges the original: `sentriflow sanitize` keeps NTP key numbers of up to ten digits.

### Removed

These rules could not fail on a real configuration. Their ids stay in the removed-rules list, and their pages link to the replacement where there is one.

- `ARUWLC-WLAN-002`: never reported an open SSID. No replacement.
- `HUAWEI-SSH-001`: always passed. Replaced by `HUAWEI-SSH-002`.
- `HUAWEI-AAA-002`: always passed. No replacement.
- `HUAWEI-OSPF-002`: always passed. Replaced by `HUAWEI-OSPF-003`.
- `ARI-SEC-001`: passed any `aaa` line. Replaced by `ARISTA-MGMT-007`.
- `ARISTA-MGMT-004`: read a command EOS does not have. `ARISTA-MGMT-005` reports weak SSH ciphers.
- `JUN-SEC-001`: always passed. No replacement.
- `NOKIA-BGP-004`: always passed. Replaced by `NOKIA-BGP-006`.
- `FGT-PROF-003`: always passed. Replaced by `FGT-POL-002`.
- `NET-VLAN-001`: matched only a line IOS rejects. No replacement.

## [0.13.0] - 2026-12-04

### Breaking

- **New error-level findings fail CI with the default `--fail-on error`:** the new rules `NXOS-MGMT-009`, `NXOS-AAA-004` and `NXOS-AAA-007` (see Added), and `CISCO-SNMP-001` and `CISCO-DATA-005`, which now also run on NX-OS (see Changed). None of them reports any of the 53 NX-OS device configurations of the real-world corpus.
- **New warning-level findings can fail runs that use `--fail-on warning`:** the new rules `NXOS-MGMT-001` to `NXOS-MGMT-006`, `NXOS-MGMT-008`, `NXOS-MGMT-010`, `NXOS-AAA-001`, `NXOS-AAA-002`, `NXOS-AAA-003`, `NXOS-AAA-005`, `NXOS-LOG-001`, `NXOS-NTP-001`, `NXOS-NTP-002`, `NXOS-NTP-003`, `NXOS-SNMP-001`, `NXOS-SNMP-003`, `NXOS-CTRL-001`, `NXOS-L2-001`, `NXOS-L2-003`, `NXOS-DATA-001`, `NXOS-DATA-002`, `NXOS-DATA-003`, `NXOS-OSPF-001`, `NXOS-OSPF-002`, `NXOS-EIGRP-001` and `NXOS-FHRP-001`, and `NET-SNMP-004`, `CISCO-DATA-001`, `CISCO-BGP-003` and `CISCO-BGP-004` on NX-OS. Every NX-OS device configuration of the corpus gets at least one: `NXOS-AAA-003`, `NXOS-MGMT-004` and `NXOS-DATA-001` report all 53, which are lab captures and fixtures without that hardening.
- **New info-level findings can fail runs that use `--fail-on info`:** the new rules `NXOS-MGMT-007`, `NXOS-AAA-006`, `NXOS-AAA-008`, `NXOS-LOG-002`, `NXOS-LOG-003`, `NXOS-SNMP-002`, `NXOS-L2-002` and `NXOS-OSPF-003`; `NXOS-MGMT-001` when a whole configuration has no `ssh key` line (the default RSA 1024-bit key) and `NXOS-NTP-001` when there is one NTP server; and `CISCO-BGP-005` on NX-OS.
- **NX-OS detection:** a configuration with a top-level `switchname`, `copp profile`, `nxapi http|https|ssl`, `userpassphrase` or `[no] password strength-check` line is detected as NX-OS with high confidence. Without a `feature`, `vrf context`, `vdc` or `version n.n(n)` line it was detected as Cisco IOS with low confidence, so it now gets the NX-OS rules instead of the IOS rules.
- **AST change for custom rules on NX-OS:** under `router bgp`, a neighbour's `route-map <name> in|out` line is a `command` (it was a `section` without children), `template peer-session` and `template peer-policy` are sections, and the `address-family` of a neighbour under a `vrf` is a section of that neighbour. `line console` and `line vty`, also without a line range, are sections, also when they have no children. In text without indentation, `feature`, `install feature-set`, `snmp-server user`, `ip prefix-list`, `ipv6 prefix-list` and `vrf member` lines have no children, `vlan`, `role name`, `aaa group server`, `line console` and `line vty` blocks end at the first command that is not theirs, and global-only statements such as `logging server`, `ntp server`, `snmp-server`, `username` or `ip source-route` end the block before them (see Fixed). Indented text is read as before, apart from the BGP changes and the childless `line console` and `line vty` sections.

### Added

- **39 NX-OS rules** (`cisco-nxos` only). A rule that reports a missing global setting judges whole configurations only (a top-level `hostname`, `switchname` or `version` line), so a pasted fragment is not reported as "not configured". Of a global setting written more than once, the last line wins, and a later `no` form returns it to its default. Each default a rule relies on is sourced in `docs/vendor-defaults.md`.
  - Management: `NXOS-MGMT-001` (`warning`; `info` for the default key) SSH server key must be RSA of at least 2048 bits or ECDSA; `NXOS-MGMT-002` (`warning`) SSH must not enable all or weak algorithms; `NXOS-MGMT-003` (`warning`) SSH must allow at most 3 login attempts; `NXOS-MGMT-004` (`warning`) repeated failed logins must start a quiet period; `NXOS-MGMT-005` (`warning`) console sessions must time out within 15 minutes; `NXOS-MGMT-006` (`warning`) VTY lines must restrict sources with an inbound access class; `NXOS-MGMT-007` (`info`) a login banner (MOTD) must be configured; `NXOS-MGMT-008` (`warning`) the MOTD banner must not name the platform or software version; `NXOS-MGMT-009` (`error`) NX-API must not listen on HTTP; `NXOS-MGMT-010` (`warning`) NX-API must not enable weak TLS ciphers or versions.
  - AAA and passwords: `NXOS-AAA-001` (`warning`) password strength checking must not be disabled; `NXOS-AAA-002` (`warning`) minimum password length must be at least 8 characters; `NXOS-AAA-003` (`warning`) login must use a TACACS+ or RADIUS server group; `NXOS-AAA-004` (`error`) login authentication must not fall back to no authentication; `NXOS-AAA-005` (`warning`) AAA accounting must be sent to a server group; `NXOS-AAA-006` (`info`) commands must be authorised by TACACS+ when TACACS+ handles login; `NXOS-AAA-007` (`error`) TACACS+ and RADIUS servers must have a shared key; `NXOS-AAA-008` (`info`) failed login attempts must be logged.
  - Logging and time: `NXOS-LOG-001` (`warning`) system messages must be sent to a remote syslog server; `NXOS-LOG-002` (`info`) log timestamps must have millisecond precision; `NXOS-LOG-003` (`info`) remote logging must use a fixed source interface; `NXOS-NTP-001` (`warning`; `info` for a single server) at least two NTP servers must be configured; `NXOS-NTP-002` (`warning`) NTP authentication must be enabled; `NXOS-NTP-003` (`warning`) each NTP server must use a trusted authentication key.
  - SNMP and control plane: `NXOS-SNMP-001` (`warning`) SNMPv3 users must use authentication and privacy; `NXOS-SNMP-002` (`info`) SNMP must require privacy for every SNMPv3 message; `NXOS-SNMP-003` (`warning`) SNMP communities must be restricted by an ACL; `NXOS-CTRL-001` (`warning`) control-plane policing must be applied.
  - Layer 2 and data plane: `NXOS-L2-001` (`warning`) spanning-tree edge ports must have BPDU Guard; `NXOS-L2-002` (`info`) spanning-tree edge ports should limit broadcast storms; `NXOS-L2-003` (`warning`) a vPC domain must have a peer-keepalive link; `NXOS-DATA-001` (`warning`) IP source routing must be disabled; `NXOS-DATA-002` (`warning`) Layer 3 interfaces must not send ICMP redirects; `NXOS-DATA-003` (`warning`) proxy ARP must not be enabled on interfaces.
  - Routing protocols: `NXOS-OSPF-001` (`warning`) OSPF interfaces must authenticate their adjacencies; `NXOS-OSPF-002` (`warning`) OSPF must not use clear-text authentication; `NXOS-OSPF-003` (`info`) OSPF must log adjacency changes; `NXOS-EIGRP-001` (`warning`) EIGRP interfaces must authenticate their neighbours; `NXOS-FHRP-001` (`warning`) HSRP groups must use MD5 authentication.
- **Interface rules on NX-OS judge only ports in service:** on Nexus 9000 switches Ethernet interfaces are shut until `no shutdown` (the Nexus 9000 interfaces configuration guide gives a default of "Shutdown" for the administrative status), and `show running-config` lists every port, so the new interface rules, `CISCO-DATA-001` and `CISCO-DATA-005` skip an Ethernet or Vlan interface without `no shutdown` (the `isNxosInterfaceEnabled` helper, see the `@sentriflow/core` changelog). On platforms whose Ethernet ports are enabled by default they skip ports in service (see Known issues).
- **The website lists related NIST CSF 2.0 controls** at `/frameworks/nist-csf/`: for each CSF 2.0 subcategory that a device setting relates to, the built-in rules that check that setting, each with a note. Each rule page shows its own under "Related controls". Each mapping was drafted from NIST CSWP 29 and checked against it by a separate automated pass; an independent automated review then checked a sample. The data is in `packages/rules-default/content/frameworks/nist-csf.yaml`. These are related controls only: SentriFlow does not assess or certify a network against a framework, and the rules carry no framework tags.

- **The website lists related PCI DSS v4.0.1 controls** at `/frameworks/pci-dss/`: for each PCI DSS v4.0.1 requirement that a device setting relates to, the built-in rules that check that setting, each with a note. Each rule page shows its own under "Related controls". The requirement titles are SentriFlow's own short labels, not quotes from PCI DSS. Each mapping was drafted from PCI DSS v4.0.1 and checked against it by a separate automated pass; an independent automated review then checked a sample. The data is in `packages/rules-default/content/frameworks/pci-dss.yaml`. These are related controls only: SentriFlow does not assess or certify a network against a framework, and the rules carry no framework tags.

### Changed

- **Seven Cisco IOS rules now also run on NX-OS** (the NX-OS rule set grows from 18 to 64 rules). IOS findings and messages are unchanged.
  - `NET-SNMP-004` (`warning`): an NX-OS `snmp-server community <name> rw` line; `ro` and `group <role>` lines pass, and `group network-admin` is not judged.
  - `CISCO-SNMP-001` (`error`): an NX-OS community named `community`, `snmp`, `admin`, `cisco`, `secret`, `test` or `default`, in any letter case; the name is masked in the finding.
  - `CISCO-DATA-001` (`warning`): an NX-OS WAN interface in service without uRPF; Layer 2 ports (a `switchport` line, or no `no switchport` under a global `system default switchport`) are not judged.
  - `CISCO-DATA-005` (`error`): `ip directed-broadcast` on an NX-OS interface in service.
  - `CISCO-BGP-003` (`warning`): an NX-OS eBGP neighbour section, also under a `vrf`, without `ttl-security hops` in the section or a `template peer` it inherits; a prefix peer with `remote-as route-map` is judged even with `ebgp-multihop`. The finding says to configure `ttl-security hops 1` under the neighbour or its template.
  - `CISCO-BGP-004` (`warning`): an NX-OS neighbour section without `maximum-prefix` under its address family or a `template peer` / `template peer-policy` it inherits. The finding says where to configure it.
  - `CISCO-BGP-005` (`info`): an NX-OS `router bgp` without `log-neighbor-changes` (the last of `log-neighbor-changes` and `no log-neighbor-changes` decides; the per-neighbour `log-neighbor-changes disable` and a line under a `vrf` are not the router setting).
- **Related controls:** `JSON-JUNOS-001` is no longer listed under NIST CSF 2.0 PR.DS-02. In brace form the rule does not read a statement prefixed with `protect:`, so a protected `ssh { protocol-version v1; }` passes; the mapping is left out until the parser reads that prefix.
- `CISCO-REF-002` has a new message for an SNMP, NTP or HTTP server ACL that does not exist: "Cisco's ACL guide says all packets pass when an access list referenced by name does not exist. It does not say so for this command or for numbered ACLs, so assume this filter admits every host." (see `docs/vendor-defaults.md`). It said before that IOS does not document what a missing ACL does there. The level stays `warning`. SARIF fingerprints for these findings change.
- **Rule pages:** rule explanations for 7 rules were rewritten from vendor documentation and RFCs. The explanations of three Cisco rules (NET-FHRP-002, CISCO-REF-002 and NET-ACCESS-001) and the check description of NET-ROUTE-001 were corrected, and ARU-LOG-001 no longer has an explanation.
- **Rule pages:** 33 Juniper Junos rules gained a description of what they check, and 29 of them an explanation checked against Juniper documentation and RFCs and written in SentriFlow's own words. The JUN-MGMT-008 page warns of a known issue: a device prints a console that has only `log-out-on-disconnect` set on one line, `ports { console log-out-on-disconnect; }`, and the rule reports that form as missing.

### Fixed

- **`NET-SEC-001` no longer reports the NX-OS password policy commands** `password strength-check`, `password secure-mode` and `password prompt username` as plaintext passwords. Only these exact global commands are exempt: a line password that starts with `prompt`, `secure-mode` or `strength-check` is still an `error`, on IOS as before. The secret masking of finding messages no longer hides these commands or the key type of `ssh key dsa` and `ssh key ecdsa`.
- **`CISCO-SEC-002` accepts the RadSec shared secret:** `radius-server host <ip> key radsec ...` is not reported when `radius-server secure tls` is configured, in either order, because the RadSec key is the protocol's fixed shared secret and TLS protects the exchange. DTLS keys and a `key radsec` without TLS are still judged.
- **`NET-SNMP-004` reads the access keyword, not the line's text:** a community, view or ACL whose name starts with `rw`, such as `snmp-server community rwexample RO`, is no longer reported as read-write, on IOS too. The access keyword is the first `ro` or `rw` word after the community name, skipping the values of `view`, `group`, `ipv6`, `use-acl`, `use-ipv4acl` and `use-ipv6acl`.
- **NX-OS detection:** short NX-OS configurations without `feature`, `vrf context` or a `version n.n(n)` line were detected as low-confidence Cisco IOS and checked with the IOS rules (see Breaking). `NET-SVC-005` and `NET-SVC-006` tell NX-OS from IOS with the same statements.
- **NX-OS text without indentation:** a global statement after an interface, ACL, `vrf context`, routing or QoS block, or after a `feature`, `snmp-server user`, prefix-list, `vlan`, `role name` or `aaa group server` line, was read as part of that block, so rules on global settings missed it (for example `NET-SVC-005` missed a global `no cdp enable` after a `feature` line). In unindented text, the lines after an interface's `vrf member` stay in the interface, the `exec-timeout`, `access-class` and other settings after a bare `line console` or `line vty` stay in that block (they were read as top-level lines, or as lines of the interface before), a BGP `template peer-session` or `template peer-policy` holds its own lines, and a neighbour's `route-map <name> in|out` no longer opens a top-level route-map block that takes the lines after it. On the corpus, 283 more of the 7,898 top-level statements of the 203 NX-OS files stay top-level when their indentation is removed, and none fewer.

### Known issues

- The interface rules shared with Cisco IOS (`NET-DOC-001`, `NET-TRUNK-002` and others) still read an NX-OS Ethernet port without `shutdown` as in service, although on Nexus 9000 it is shut until `no shutdown`: all 20 `NET-TRUNK-002` findings on NX-OS device configurations of the corpus are on such ports.
- On NX-OS platforms whose Ethernet ports are enabled by default, such as the Nexus 5000 family (Cisco Nexus 5000 Series NX-OS Layer 2 Switching Configuration Guide, Release 5.1(3)N1(1): "The Ethernet interfaces are enabled by default."), a port in service need not have a `no shutdown` line. The interface rules that judge only ports in service (`NXOS-L2-001`, `NXOS-L2-002`, `NXOS-DATA-002`, `NXOS-DATA-003`, `NXOS-OSPF-001`, `NXOS-EIGRP-001`, `NXOS-FHRP-001`, `CISCO-DATA-001` and `CISCO-DATA-005`) skip such a port, so it is not judged.
- In NX-OS text without indentation, a command that also exists inside a block (`ip route` after a `vrf context`, `logging event port` after an interface) still joins the block before it, and a router-level line written after a BGP peer template is read as part of the template.
- `CISCO-BGP-002`, `CISCO-BGP-003`, `CISCO-BGP-004` and `CISCO-BGP-005` do not apply a later `no neighbor <ip>` line: the removed neighbour is still judged. `CISCO-BGP-003` and `CISCO-BGP-004` treat neighbours with the same address in different VRFs as one neighbour, as `CISCO-BGP-002` does, and `CISCO-BGP-003` ignores a `local-as` set at the VRF level when it tells eBGP from iBGP.
- A pasted NX-OS fragment without a `feature`, `vrf context` or `vdc` line or one of the NX-OS statements above is read as IOS by `CISCO-DATA-001` and `CISCO-DATA-005`, so an Ethernet port without `shutdown` counts as in service there.
- Whether NX-OS logs BGP neighbour changes when `log-neighbor-changes` is absent is not documented, so `CISCO-BGP-005` reports that case at `info` and asks for the line to be set explicitly.
- The configuration sanitiser does not redact a line password that is exactly `secure-mode`, `strength-check` or `prompt username` (any letter case), because its mask treats those three phrases as NX-OS password policy commands. `NET-SEC-001` masks them in its own node id.

## [0.12.0] - 2026-12-04

### Breaking

- **The CLI no longer loads a built-in default plugin;** plugins load only from `SENTRIFLOW_PLUGINS`.
- **Core API:** exports removed from `@sentriflow/core` (see Removed and the `@sentriflow/core` changelog).

### Changed

- **A `--pack` file that is not a JS/TS module** (`.js`, `.ts`, `.mjs`, `.cjs`) and that no plugin loader claims is reported as `unsupported pack format: <file>` (it was a `Failed to load pack …` error naming the invalid file extension); the exit code is 2, as before. A programmatic `resolveRules` caller that passes `strictPacks: false` now gets this error instead of a warning and a skipped pack.

### Removed

- `@sentriflow/core`: `ALLOWED_ENCRYPTED_PACK_EXTENSIONS`, `ALLOWED_GRX2_PACK_EXTENSIONS` and `MAX_ENCRYPTED_PACK_SIZE` (constants); the types `PackUpdateInfo` and `PackProviderLicenseStatus`; the optional `IPackProvider` methods `checkForUpdates`, `applyUpdates` and `getLicenseStatus`; and the optional `PackLoadResult.validUntil` field. `IPackProvider` keeps `loadPacks` and `destroy`, and `setPackProvider`, `getPackProvider`, `hasPackProvider` and `clearPackProvider` are unchanged.

## [0.11.0] - 2026-12-04

### Breaking

- **New error-level findings fail CI with the default `--fail-on error`:** the new rules `CISCO-SNMP-001`, `ARISTA-MGMT-014`, `PAN-MGMT-004`, `VYOS-SNMP-001`, `CISCO-MGMT-009` and `CUM-SNMP-001` (see Added); `AOSSW-SEC-003` on an AOS-Switch `no ip ssh` (the rule never reported before; see Fixed); `PAN-SEC-004` on an allow rule whose source and destination are both `any`, now also when `any` is inside a member list, such as `source [ any 10.0.0.0/8 ]` (a rule already reported for any source and any destination whose service list holds `any`, such as `service [ any service-http ]`, now gets the "overly permissive" message instead, so its SARIF fingerprint changes); `VYOS-SYS-004` on a user whose only password is an empty `encrypted-password ""`.
- **New warning-level findings can fail runs that use `--fail-on warning`:** the new rules `ARU-WIFI-002`, `CISCO-CTRL-003`, `JUN-BGP-004`, `JUN-CTRL-001`, `JUN-LOG-001`, `JUN-LOG-002`, `JUN-ZONE-001`, `JUN-ZONE-002` and `JUN-ZONE-004` (see Added; on zones not named for untrusted networks `JUN-ZONE-004` reports `info`, which can fail `--fail-on info`); `ARU-SEC-001` on an AOS-CX configuration without `ssh server vrf <vrf>`, and `ARU-NTP-001`, `ARU-NTP-002`, `ARU-LOG-001`, `ARU-AAA-001` and `AOSSW-TIME-001` on a configuration without their setting (none of these rules reported before; see Fixed); `CISCO-BGP-002` on NX-OS (eBGP neighbours `warning`, iBGP neighbours `info`); `PAN-SEC-003` on an allow rule with `any` inside an `application` member list, such as `application [ any web-browsing ]`; `NET-MGMT-003` on an `exec-timeout` whose minutes and seconds total more than 15 minutes, such as `exec-timeout 15 30` (only the minutes were read).
- **New info-level findings:** `JUN-CTRL-004` reports about 90% of the Junos files in the real-world corpus (285 of 314), and `JUN-BGP-004` reports multihop eBGP peers at `info`; both can fail runs that use `--fail-on info`.
- **Aruba rule scope:** `ARU-SEC-001` applies to AOS-CX only: on AOS-Switch, `no ip ssh` is `AOSSW-SEC-003`'s finding, and ArubaOS (WLC) runs SSH by default. Whether a factory-default AOS-CX configuration writes `ssh server vrf mgmt` is unconfirmed, so on a release where SSH on the mgmt VRF is on by default and not written, `ARU-SEC-001` can report a switch whose SSH works (see `docs/vendor-defaults.md`). `ARU-NTP-001` applies to AOS-CX and ArubaOS (WLC); AOS-Switch time servers are `AOSSW-TIME-001`'s. `ARU-NTP-002` applies to AOS-Switch only, is retitled "SNTP servers should be in use", and reports the first SNTP server line (`sntp server priority <n> <address>`, or `sntp server <address>` as older ProCurve software writes it), unless the configuration has both `timesync sntp` and `sntp unicast`; a configuration with no SNTP server gets no result.
- **`NET-MGMT-001` now reports on the `transport input` line** instead of the `line vty` line: an inline `sentriflow-disable-next-line NET-MGMT-001` placed above `line vty …` and suppression-file entries keyed to that line stop matching, and SARIF fingerprints for it change.
- **`JSON-CISCO-005` has a new message,** so its SARIF fingerprints change (the fingerprint hashes the normalised message).
- **`ARI-API-001` findings change:** it reports eAPI `protocol http` and `protocol http port <n>` without HTTPS, and no longer reports `protocol http localhost [port <n>]` (loopback only) or HTTP switched off by `no protocol http`. A `no protocol https` line no longer counts as HTTPS.
- **SARIF fingerprints change:** `NET-MGMT-003` reports a disabled or over-limit timeout on its `exec-timeout` line instead of the `line vty` line (on NX-OS, `exec-timeout 0` is now reported on that line); an inline `sentriflow-disable-next-line NET-MGMT-003` placed above `line vty …` and suppression-file entries keyed to that line stop matching. An NX-OS `line vty` with no `exec-timeout` is still reported on the `line vty` line. VyOS findings that reported the selector's top-level block (in set form often the first, unrelated `set <top>` line) now point at the offending statement: `VYOS-SYS-002` with NTP but no servers (the `ntp` stanza), `VYOS-SEC-001` (the `plaintext-password` line), `VYOS-SVC-002` (the `ssh` stanza), `VYOS-SVC-003` (the `ssh` stanza, or its `port 22` line), `VYOS-BGP-001` (the `bgp` stanza, or its `parameters`) and `VYOS-OSPF-001` (the `ospf` stanza); inline suppressions and suppression-file entries keyed to the old line stop matching. `VYOS-SYS-001`, `VYOS-SYS-002` with no NTP, `VYOS-SYS-003`, `VYOS-SYS-005`, `VYOS-SVC-001` and `VYOS-FW-003` keep their line and are marked absent, and their `loc.endLine` is now the anchor's header line; their fingerprints change once. `VYOS-SYS-004` has a new message for a user with only a `plaintext-password` (see Fixed). The other VyOS messages are unchanged. Fingerprints also change for `NET-SVC-006` and `CISCO-BGP-005` (see Changed), for `NET-SEC-001` on `line con` and `line tty` (see Fixed), and for Junos and PAN-OS findings that came after a removed nested finding (see Fixed).
- **AST change for custom rules:** an IOS `line con <n>` or `line tty <n>` is now a `section` with its children, not a `command` (see Changed).
- **Rule links:** SARIF rule descriptors gain `helpUri` and `help`, and VS Code diagnostics gain a link, for built-in rules (see Added); tools that compare SARIF output byte for byte see the new fields.
- **Core API:** `ParseWarning.code` gains `UNSUPPORTED_FORMAT`, so exhaustive `switch` statements over it need a new case, and the PAN-OS helper `getApplications` returns the members of an inline list: `application [ any web-browsing ]` gives `['any', 'web-browsing']` (it gave `['[ any web-browsing ]']`). See the `@sentriflow/core` changelog.

### Added

- **`sentriflow sanitize <file>`** prints a copy of a config with passwords, keys, SNMP communities, PPPoE and dynamic-DNS credentials, public IP addresses, MAC addresses, serial numbers and host names replaced by stable placeholders (the same value gets the same placeholder throughout the file). Structure and statement order are kept, and so are private, loopback, link-local and documentation addresses, public NTP pools and DNS resolvers, AS numbers, factory-default account names, the SNMP communities `public`, `private`, `community`, `snmp` and `default`, and the names of interfaces, VLANs, VRFs, zones, policies and objects. The report of what was replaced goes to stderr: it counts replacements by category and never shows a value; `-q, --quiet` suppresses it (notices and errors still print). `--keep-text` keeps descriptions, remarks, comments and banners (a config you contribute is sanitised without it); `-v <vendor>` sets the platform. A line longer than 16 KiB is replaced whole. A value that stands where a secret stands is replaced even when it looks like a placeholder already (`$WINTER_2024`, `xxxx`, `removed`, `<anything>`, `****`), since it can be the real password: it becomes `$SF_SECRET_N` or `<sf-secret-N>`, which rules skip as they skipped the value. Also replaced where a statement names them: PPPoE, dial-out and dynamic-DNS user names, static host entries (`ip host`), a person's `full-name`, the values of certificate subjects and LDAP distinguished names (organisation, unit, common name, domain components; the country code is kept), chassis and appliance serial numbers, and call-home contact data (street address, telephone number, customer, site and contract ids). The sanitiser is also exported from `@sentriflow/core` as `sanitizeConfig` (see the `@sentriflow/core` changelog). A sanitiser can miss a secret it does not know: read the output before sharing it.
- **The playground's "Sanitise to share"** shows a preview of the sanitised config with each replaced value highlighted and a summary by category, and copies the sanitised text. The sanitiser is a separate module that the page loads only when asked, and the page sends nothing (the content security policy keeps `connect-src 'none'`, decision 0024). A "Contribute this config" link, the form button on the Share a config page and a paragraph on the community page appear in a later release, once a release carries the sanitiser. The link is not shown while "Keep descriptions and comments" is ticked: a contributed config has them replaced (on the command line, sanitise it without `--keep-text`).
- **A "Share a device config" issue form and its intake** are in the repository and held until a later release: the form file is kept outside the issue chooser (`scripts/intake/share-config.form.yml`), and the site, `CONTRIBUTING.md` and the docs do not link to it yet. `docs/config-intake.md` opens with the checklist that turns the intake on. Through the form anyone can offer a sanitised config for the test corpus, with its platform and version, under CC0 1.0. A GitHub workflow re-scans each shared config with the sanitiser and gitleaks, reads the issue title, the version and the notes with the sanitiser too, and comments with field names, counts and line numbers only, never values. Only a config pasted into the form is read: an attached file is not, and a config longer than GitHub allows in an issue (65,536 characters) cannot be shared this way yet. A maintainer reads every submission; an accepted config joins the corpus under `tests/fixtures/community/`.
- **Rule pages:** SARIF results and VS Code diagnostics link each built-in rule to `https://www.sentriflow.com.au/rules/<RULE-ID>/`, the rule's own page, served by the website (SARIF `helpUri`, and `help` with the remediation followed by the link). Custom rules and rule packs get no link, even when their id is shaped like a built-in one. The browser bundle's findings carry the same address as `docsUrl`. A rule id printed by a prerelease (such as a release candidate) that the website's current release does not have yet opens a short placeholder page for that rule, instead of a 404. The page links the rule's source at the prerelease tag and is not indexed by search engines. New `@sentriflow/core` exports: `ruleDocsUrl(id)`, which formats the address for an id shaped like a built-in rule id, and `RULE_DOCS_BASE`.
- **The website playground at `/play/` applies inline suppressions:** it honours `sentriflow-disable`, `sentriflow-disable-next-line` and `sentriflow-enable` comments, as the CLI does, and notes how many findings they hid. It also shows the warnings for malformed or misplaced inline `sentriflow-disable` comments, such as a mistyped directive name, with their line numbers, as the CLI prints them. The engine's browser entry returns them as `directiveWarnings`.
- Of the 75 remaining candidate rule ids, 11 are ported, 32 are already covered by existing rules, 32 were not ported (they reported vendor defaults or could not match real syntax).
- **Cisco IOS: 2 rules ported** (`CISCO-SNMP-001`, `CISCO-CTRL-003`). They keep their original ids; framework control mappings are not included. `CISCO-SNMP-001` reports only the extra default community names (`community`, `snmp`, `admin`, `cisco`, `secret`, `test`, `default`); `public` and `private` stay with `NET-SNMP-002`. `CISCO-CTRL-003` reports HSRP authentication that is not `md5` on an interface with a `standby [group] ip [address]` group: every `standby <group> authentication` line (a line without a group number is group 0) whose authentication is not `md5`, at that line, even when another group on the interface uses `md5`. A group with no authentication line is left to `NET-FHRP-002`, and so is an interface with no HSRP authentication.
- **Juniper: 7 rules ported** (`JUN-CTRL-001`, `JUN-CTRL-004`, `JUN-BGP-004`, `JUN-ZONE-001`, `JUN-ZONE-002`, `JUN-LOG-001`, `JUN-LOG-002`). They keep their original ids; framework control mappings are not included. `JUN-CTRL-001` reports each OSPF interface without authentication in an area where other interfaces have it; loopback, passive and disabled interfaces are skipped, and an area with none stays with `JSON-JUNOS-004`. `JUN-CTRL-004`: ICMPv4 rate limiting is not configured unless `icmpv4-rate-limit` is set (CIS Juniper 6.5.1); reported at `info`. A missing `system internet-options` is reported with its own remediation next to `JUN-DATA-003`. `JUN-BGP-004` accepts `ttl 255` or `apply-macro ttl-security` on an eBGP group; a multihop group or neighbor is reported at `info` instead (TTL security does not apply to multihop sessions). `JUN-LOG-001` reports a syslog that sends to a remote host but keeps no local file; a missing `archive` is not reported, because Junos archives syslog files by default (`docs/vendor-defaults.md`), and a missing syslog or remote host stays with `JUN-SYS-003` and `JSON-JUNOS-005`. `JUN-ZONE-001`, `JUN-ZONE-002` and `JUN-LOG-002` are SRX only: they run on a `security` stanza that holds SRX statements (zones, policies, screen, NAT, flow and the like; not `forwarding-options`, which routers in packet mode use) and never on routers or switches. Each logical system that holds SRX security statements (`logical-systems <name> { security { ... } }`) is judged on its own and reported on its own `security` stanza; a router with logical systems and no SRX security statements is not reported. `JUN-LOG-002` says what a missing `security log` stanza means: no security log stream to a log host is configured (the SRX keeps its default logging mode; event-mode logs stay on the device unless forwarded). Checked against the Junos documentation (see `docs/vendor-defaults.md`); the rule is a `warning`.
- **Arista: 1 rule ported** (`ARISTA-MGMT-014`). It keeps its original id; framework control mappings are not included. `ARISTA-MGMT-014` reports eAPI `protocol http` or `protocol http port <n>` enabled alongside HTTPS (`protocol http localhost [port <n>]` and `no protocol http` pass); HTTP without HTTPS stays with `ARI-API-001`.
- **Aruba: 1 rule ported** (`ARU-WIFI-002`). It keeps its original id; framework control mappings are not included. `ARU-WIFI-002` reports an ArubaOS WLC SSID profile that offers a WPA3-SAE opmode but has no `wpa-passphrase`; it does not judge passphrase length.
- **Five new rules:**
  - `PAN-MGMT-004` (Palo Alto PAN-OS, `error`): `deviceconfig system service disable-telnet no` or `disable-http no`, one finding per statement at its line, in brace, set and XML form and inside a Panorama template. An absent statement passes: HTTP and Telnet are off by default (see `docs/vendor-defaults.md`). Interface management profiles stay with `PAN-MGMT-003`.
  - `VYOS-SNMP-001` (VyOS, `error`): a `service snmp community` named `public` or `private`, in any letter case, quoted or not, in brace and set form; one finding per community, with the name masked in the message. The message reads "Use a unique community, or SNMPv3, and restrict which hosts may use it", with no `network` or `client` in it, so the masking cannot hide those words.
  - `CISCO-MGMT-009` (Cisco NX-OS, `error`): `feature telnet`, at its line; other `feature` lines pass. A configuration without the line passes; the NX-OS default is unconfirmed (see `docs/vendor-defaults.md`).
  - `JUN-ZONE-004` (Juniper SRX): `host-inbound-traffic system-services all` or `protocols all` on a security zone, on `functional-zone management` or on an interface listed under a zone, reported at the `all` line. It is a `warning` when the zone's name contains `untrust`, `external` or `internet` (the zones `JUN-ZONE-003` treats as untrusted) and `info` on other zones, such as `trust`; an interface takes its zone's level. An `all` with services marked `except` beside it is still reported, and the message says so. Brace and set form give the same finding (see `docs/vendor-defaults.md`).
  - `CUM-SNMP-001` (Cumulus Linux, `error`): an NVUE `nv set system snmp-server` (Cumulus Linux 5.11 and later) or `nv set service snmp-server` (5.10 and earlier) `readonly-community` or `readonly-community-v6` named `public` or `private`, in any letter case, quoted or not; one finding per command, with the name masked. NCLU commands, `snmpd.conf` and NVUE `startup.yaml` are not read.
- **Cumulus Linux NVUE `startup.yaml` is detected as unsupported:** with `-v auto` the file is skipped with "Looks like Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands"), which is not yet supported" and the run exits 2, as for Cisco ASA and IOS-XR; it was skipped with "No vendor-specific syntax recognised". With `-v cumulus-linux` the parser adds an `UNSUPPORTED_FORMAT` parse warning at the first matching line, where the file passed silently; the exit status is unchanged. Scan the output of `nv config show -o commands` instead. New `@sentriflow/core` API: `VendorSchema.unsupportedFormats`, and `ParseWarning.code` gains `UNSUPPORTED_FORMAT`.
- `@sentriflow/core` exports `ancestorsOf(ast, node)` for TypeScript rules: it returns the blocks enclosing a node of a parsed configuration, outermost first (`[]` for a top-level node, `undefined` when the node is not in the tree). A rule uses it with `context.getAst()` to tell a top-level stanza from one inside Junos `groups` or a Panorama `template`.
- JSON rules can say where they run with two optional fields: `topLevelOnly: true` judges only a top-level node, and `notUnder: ["groups"]` skips a node inside a block with one of the listed names, at any depth; a name matches a block whose id is the name or begins with the name and a space, without regard to case (`"groups"` matches `groups` and `groups g1`, not `group-a`; `"router bgp"` matches `router bgp 65000`). A selector matches at any depth, so without them a rule on `system` also runs on `groups <name> system`. For a node outside the limit the rule gives no result. A rule file that uses them needs this release (see the `@sentriflow/core` changelog). `JSON-JUNOS-003`, `JSON-JUNOS-004` and `JSON-JUNOS-005` use them (see Fixed).

### Changed

- **Vendor detection ends its 2,000-character sample on a line break** when that keeps most of the sample, so a line cut mid-way no longer matches another vendor's pattern: an IOS file with `interface Ethernet1/0` cut to `interface Ethernet1` was detected as Arista EOS. A sample that is one long line, or whose last line is long, is cut as before. Detection of the 2,512 files of the corpus is unchanged.
- **Set-form text that holds only statements both VyOS and Junos write is now reported at low confidence:** a file such as `set system host-name r1` with no marker for either vendor (no JunOS-only or VyOS-only statement in the first 1 MiB) is still detected as `juniper-junos`, but `detectVendorWithConfidence` now returns `low` instead of `high`, so the CLI prints its low-confidence warning (`Use -v <vendor> to set it explicitly`) and the playground shows its uncertain banner. The vendor choice does not change. Set text with a Junos marker is still Junos at `high`, set text with a VyOS marker is still VyOS at `high`, and brace-form Junos is unchanged. Of 3,289 fixture and corpus files, 43 changed from `high` to `low`, all shared-only set files (see Known issues).
- Documentation is served at https://docs.sentriflow.com.au again (the `sentriflow.github.io/sentriflow` address redirects there); `sentriflow.com.au` stays as the open project's website. JSON schema `$id`s, the Code of Conduct contact and the VS Code extension are unchanged from 0.10.0.
- `@sentriflow/rules-default` is no longer published to npm (it is marked private; its 0.1.x releases were already deprecated). The rules are bundled in `@sentriflow/cli` and the VS Code extension as before; the docs now say so, and the release workflow no longer tries to publish the package.
- `NET-SVC-006` is reported at `info` instead of `warning` on Cisco IOS and IOS XE when the configuration has neither `lldp run` nor `no lldp run`, because Cisco documents a different LLDP default by platform (off on the Catalyst 9500, on on the Cisco IE3500). The message now says so, so SARIF fingerprints for these findings change (see `docs/vendor-defaults.md`).
- `CISCO-BGP-005` has a new message when the configuration has neither `bgp log-neighbor-changes` nor `no bgp log-neighbor-changes`: it says Cisco documentation is not consistent on whether neighbor changes are logged by default, and asks to set the command explicitly. The level stays `info`; an explicit `no bgp log-neighbor-changes` keeps the old message. SARIF fingerprints for these findings change (see `docs/vendor-defaults.md`).
- The IOS parser now treats `line con <n>` and `line tty <n>` as sections, as it already did `line console`, `line aux` and `line vty`. Custom rules and AST consumers see `line con 0` as a `section` with its children, not a `command`.
- `CISCO-BGP-002` now applies to Cisco NX-OS. It reads `neighbor <ip>` sections, with their `address-family` sub-sections and `vrf` neighbours, and settings from a `template peer` taken with `inherit peer` and from `template peer-session` templates, read at any depth. A neighbour section without a key is told to configure `password <key>` under the neighbour or one of those templates. IOS findings and messages are unchanged.

### Fixed

- `JSON-CISCO-005` no longer prints a doubled word ("VTY line line vty 0 4"); the message is now `"line vty 0 4" is missing access-class for SSH access control`.
- `NET-MGMT-001` now points at the `transport input` line when VTY allows Telnet or lacks SSH, instead of the `line vty` line. The line number of that finding changes, so SARIF fingerprints for it change too; a missing `transport input` still reports on the `line vty` line.
- `ARI-API-001` no longer fires on `no protocol http` (HTTP disabled) or on `protocol http localhost [port <n>]` (loopback only); it still reports `protocol http` and `protocol http port <n>` without HTTPS, and `no protocol https` no longer counts as HTTPS.
- `NET-SVC-005` no longer reports interfaces on a configuration that disables CDP globally (`no cdp run` on IOS and IOS XE, `no cdp enable` at the top level on NX-OS): those findings disappear. CDP is on by default, so a configuration without the line is still checked.
- `NET-SVC-006` no longer reports interfaces on a configuration that disables LLDP globally (`no lldp run` on IOS and IOS XE, or no `feature lldp` on NX-OS, where LLDP is off until the feature is enabled): those findings disappear. Configurations with `lldp run` or `feature lldp` are checked as before.
- `NET-SVC-005` and `NET-SVC-006` no longer read an IOS or IOS XE configuration as NX-OS because it has a top-level `feature <x>` line: a top-level `lldp run`, `no lldp run`, `cdp run` or `no cdp run` makes it IOS, whatever the other markers say.
- `NET-SEC-001` now gives the line-password message (use `login local` or AAA) for a password under `line con` and `line tty`, and under an absolute `line <n>`; it gave the general "use secret" message (`line vty`, `line console` and `line aux` already had the line-password message). SARIF fingerprints for those findings change.
- `VYOS-SYS-004` reported a user with only a `plaintext-password` as having no password. VyOS replaces `plaintext-password` with `encrypted-password` on commit, so the message now says the configuration holds only the plaintext value and asks for the hashed `encrypted-password` (or SSH `public-keys`). An empty `encrypted-password ""` no longer counts as a password (see Breaking).
- `VYOS-NAT-002` no longer reports a source or destination NAT rule with `exclude`, or with a `load-balance` stanza that has a `backend`: VyOS's commit check needs no `translation` for either. Rules with neither are still reported.
- The VyOS rules on a top-level stanza (`VYOS-SYS-001` to `VYOS-SYS-005`, `VYOS-SVC-001` to `VYOS-SVC-003`, `VYOS-IF-001`, `VYOS-IF-002`, `VYOS-VPN-001`, `VYOS-VPN-002`, `VYOS-FW-001` to `VYOS-FW-003`, `VYOS-NAT-001`, `VYOS-NAT-002`, `VYOS-BGP-001`, `VYOS-BGP-002`, `VYOS-OSPF-001` and `VYOS-HA-001`) no longer fire on nested nodes of the same name, which they judged as the whole stanza. `VYOS-SVC-001` reported "SSH service is not configured" on an EdgeOS dynamic DNS line such as `set service dns dynamic interface pppoe0 service custom-noip host-name …`, even with `service ssh` set, and on a `load-balancing` or `cluster` `service` entry; `VYOS-FW-001` and `VYOS-FW-003` reported a zone's `from <zone> firewall name <ruleset>` (EdgeOS and VyOS 1.3 `zone-policy`, VyOS 1.4 `firewall zone`) as a ruleset with no default action and a firewall with no stateful rules; and a VyOS 1.4 `service config-sync section system|service|protocols …` entry was reported by `VYOS-SYS-001`, `VYOS-SYS-002`, `VYOS-SYS-003`, `VYOS-SYS-005`, `VYOS-SVC-001`, `VYOS-BGP-001` and `VYOS-OSPF-001`. These findings disappear, and a nested node gets no result at all. `VYOS-BGP-001`, `VYOS-BGP-002` and `VYOS-OSPF-001` still judge a VRF's `vrf name <name> protocols` as well as the top-level `protocols`, and `VYOS-SEC-001` still reads every `authentication` stanza. SARIF fingerprints of the findings that remain do not change, except that an absent finding (`VYOS-SVC-001`, `VYOS-FW-003`) that came after a removed one with the same rule and message in the same file drops from occurrence `:2` to `:1`. Those nested nodes now get no result at all, so configurations that have them report fewer passed checks (`--include-passed` SARIF and pass counts).
- `CUM-BOND-001` and `CUM-BR-002` no longer report VLAN sub-interfaces such as `bond1.100` and `bridge.10`, or SVIs (a stanza with `vlan-raw-device` or `vlan-id`, such as an SVI named `bridge2_vlan10`), as bonds without `bond-slaves` or bridges without `bridge-ports`. `CUM-BOND-002` and `CUM-BR-001` skip them too.
- `NET-SEC-001` no longer reports NX-OS BGP neighbour keys stored as type 3 or type 7, which NX-OS has no stronger form for: `password 3 …` anywhere under `router bgp`, and `password 7 …` under a `neighbor <ip>` section or a `template peer`. A cleartext key there is still an `error`, and so is a type 7 key in an IOS `template peer-session` (IOS can store BGP keys as type 6). See Known issues.
- `NET-MGMT-003` reads the seconds of `exec-timeout <minutes> <seconds>`: `exec-timeout 0 30` is a 30-second timeout and passes (it was reported as disabled), and `exec-timeout 15 30` is over the 15-minute limit and the message says "15 minutes 30 seconds" (a count of one reads "1 second" or "1 minute"; see Breaking).
- The Aruba rules report missing settings. `ARU-SEC-001`, `ARU-NTP-001`, `ARU-NTP-002`, `ARU-LOG-001`, `ARU-AAA-001`, `AOSSW-SEC-003` and `AOSSW-TIME-001` never reported a finding: each was reached only when its setting was present, and then passed. They now judge the whole configuration once, only on a configuration recognisably from their platform (a fragment gets no result), and report a missing setting at the first line, marked absent; `AOSSW-SEC-003` reports `no ip ssh` at its line, and `ARU-NTP-002` its first SNTP server line. `ARU-LOG-001` looks for a `logging <address>` server; `ARU-AAA-001` for RADIUS or TACACS+ login authentication (on ArubaOS (WLC), `aaa authentication mgmt` with a `server-group`). `AOSSW-TIME-001` accepts `ntp server`, `sntp server priority <n> <address>`, `sntp server <address>` (older ProCurve software, no `priority`), SNTP by DHCP or broadcast (`timesync sntp` with `sntp dhcp` or `sntp broadcast`, read at the top level only) and TimeP (`ip timep dhcp` or `ip timep manual <address>`); the server and TimeP lines also count when the parser nests them under `timesync ntp`. Defaults are in `docs/vendor-defaults.md`.
- Auto-detection read an EdgeRouter (EdgeOS) `show configuration commands` export that begins with a long `set firewall` block (`all-ping`, `group address-group`, `ipv6-name`, …) as Junos, so the website playground, `scanConfig` and the CLI ran the Junos rules on it. Detection now knows the EdgeOS and VyOS set statements that come first in such an export: the firewall globals and groups (`set firewall all-ping`, `broadcast-ping`, `group`, `ipv6-name`, `ipv6-receive-redirects`, `log-martians`, `options mss-clamp`, …), `set service gui`, `ubnt-discover`, `unms`, `nat rule`, `snmp` and `dhcp-server`, `set interfaces switch switch0`, `set system offload` and `set port-forward`. Set-form Junos is recognised by a statement VyOS does not have (`set version`, an interface name such as `ge-0/0/0` or `lo0`, `set firewall family`, `filter` or `policer`, `routing-options`, `policy-options`, `security`, …). When the first 2,000 characters hold only statements both write (`set system`, `set interfaces`, `set protocols`, `set firewall`), detection reads on, up to 1 MiB, to the first statement of either; with none, the text is still read as Junos, at low confidence (see Changed). VyOS set-form files whose first lines are `set service snmp` or a `plaintext-password` are also detected as VyOS now (they read as Junos).
- **`VYOS-IF-002` no longer reports ports that belong to another interface:** an EdgeOS `switch-port` member (`interfaces switch switch0 switch-port interface eth1`), a member listed deeper than directly under a bond's or bridge's `member` stanza, and a port with `bridge-group` carry no address of their own (a port listed directly under `member`, and a port with `bond-group`, were already skipped), so they get no "no address" finding. `VYOS-IF-001` still judges their descriptions. A standalone ethernet port with no address is still reported.
- **Junos rules no longer judge a stanza that is not the device's own:** a rule's selector matches at any depth, so a stanza of the same name inside `groups <name>`, `logical-systems <name>`, `routing-instances <name>` or a security zone was judged like the top-level one, and a rule that reports a missing setting reported it there. Only findings on nested nodes go away; findings on top-level stanzas keep their line and message. **SARIF fingerprints can change:** a fingerprint numbers findings with the same rule, message and line text in line order, so a top-level finding that came after a removed nested finding with the same rule and message drops to a lower occurrence number. In brace form a nested `system {` header and the top-level one read alike, and Junos displays `groups` first: with `groups { re0 { system { … } } }` above a top-level `system`, the `JUN-SYS-001` to `JUN-SYS-004`, `JSON-JUNOS-003` and `JSON-JUNOS-005` findings go from occurrence 2 to occurrence 1. The same holds for the other rules below wherever a nested stanza's header line reads like the top-level one. Set-form findings are not affected by this (each line carries its full path). **Pass results change too:** for a nested node they no longer judge, the TypeScript rules now return a passing result where they returned a failure, and `JSON-JUNOS-003`, `JSON-JUNOS-004` and `JSON-JUNOS-005` return no result, so pass counts and SARIF written with `--include-passed` differ.
  - `JUN-SYS-001`, `JUN-SYS-002`, `JUN-SYS-003`, `JUN-SYS-004`, `JSON-JUNOS-003` and `JSON-JUNOS-005` judge only the top-level `system` stanza. `set groups g1 system name-server 10.0.0.9` beside a complete `system` stanza gives no finding (it gave six), and neither does `logical-systems <name> system` or the `routing-instances <name> system services dhcp-local-server` stanza of a DHCP server in a routing instance. Root authentication, the SSH service, NTP and the login banner are settings of the device. A logical system may have its own `system syslog`, but the device's stanza is the one judged. A missing setting is reported once, on the top-level stanza.
  - `JUN-OSPF-001`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-BGP-003`, `JUN-BGP-005` and `JUN-BGP-006` judge a `protocols` stanza that holds an instance's routing protocols: the top-level one, a logical system's, an SRX tenant system's (`tenants <name>`) and a routing instance's (also a routing instance inside a logical system or a tenant system). Each still gets its own findings, as before. A `protocols` stanza inside `groups` is not judged. Nor is the `protocols` list of a security zone's `host-inbound-traffic`, which names the protocols the zone accepts: an SRX zone that accepts `ospf` and `bgp` was reported by `JUN-OSPF-001` ("OSPF configured but no areas defined") and `JUN-CTRL-003`.
  - `JSON-JUNOS-004` does not judge an `ospf` stanza inside `groups`; it still judges each logical system and routing instance.
  - `JUN-BGP-001`, `JUN-BGP-002`, `JUN-POL-001`, `JUN-FW-001`, `JUN-ZONE-003` and `JUN-VPN-003` do not judge a stanza inside `groups`. Each reports something that is missing (a router id, an AS number, a term's action, a final deny term, a zone's screen, dead peer detection), and a group holds only part of a stanza. They still judge a logical system's own stanza.
  - Rules that report a statement that is written still report it in a group: `JUN-SNMP-001` (a `public` or `private` community), `JUN-MGMT-002`, `JSON-JUNOS-001`, `JSON-JUNOS-002`, `JUN-ZONE-004`, `JUN-VPN-001`, `JUN-VPN-002` and `JUN-SEC-002`. See Known issues for what `apply-groups` means for the other rules.
- **PAN-OS rules on device settings no longer judge a Panorama template:** `PAN-SYS-001` to `PAN-SYS-005` and `PAN-HA-001` do not judge a `deviceconfig` stanza inside a `template` or `template-stack`, and `PAN-LOG-001` does not judge a template's `shared` stanza. A template holds only the settings it pushes, so `set template T1 config deviceconfig system timezone UTC` was reported as a device without NTP, DNS, `permitted-ip`, a login banner and high availability. A firewall's own configuration gets every finding as before, in set, brace and XML form (in a `running-config.xml` the `deviceconfig` stanza lies under `config devices`, so these rules test for a template, not for the top level); so does Panorama's own `deviceconfig`. `PAN-MGMT-004` still reports `disable-telnet no` or `disable-http no` that a template writes. The remaining findings keep their line and message, but their SARIF fingerprints can change in the same way as for Junos: in brace and XML form a template's `deviceconfig` (or `shared`) header reads like the device's own, so a device finding that came after a removed template finding with the same rule and message drops to a lower occurrence number. Pass results change too: these rules now return a passing result for a template's stanza where they returned a failure, which shows in pass counts and in SARIF written with `--include-passed`.

### Known issues

- An unknown secret format can be missed by the sanitiser. The preview in the playground and your own reading of the output are the checks before you share a config.
- The sanitiser can miss a long unknown key when no keyword such as `password` or `key` stands before it: a passphrase or key that is a word followed only by digits (`MySuperSecretPassphrase2024`), a base64url string with many `-` or `_` (about 17% of random 24-character ones), and a token inside a URL path. A value after a secret keyword is replaced whatever its shape.
- Junos configuration wrapped in an outer block (`configuration { system { … } protocols { … } }`, as some exports write it) is no longer judged by the rules that judge only top-level stanzas: every stanza is nested, so they pass with "Not the top-level … stanza" and report nothing. In a probe with a wrapped `system`, `protocols` and `routing-options`, the rules that went silent were `JUN-SYS-001` to `JUN-SYS-004`, `JUN-MGMT-004`, `JUN-MGMT-008`, `JUN-MGMT-009`, `JUN-CTRL-004`, `JUN-DATA-003`, `JUN-BGP-004`, `JUN-BGP-008`, `JSON-JUNOS-003` and `JSON-JUNOS-005` (top-level stanza), and `JUN-BGP-003`, `JUN-BGP-005`, `JUN-BGP-006` and `JUN-CTRL-003` (`protocols` stanza of the device); `JUN-BGP-001` and `JUN-BGP-002` still reported. Scan the configuration without the wrapper (`show configuration` output).
- Junos `apply-groups` is not worked out: the rules read the configuration as written, without the statements a group adds. A setting that only a group supplies (`groups <name> system ntp …` with `apply-groups <name>`) is not seen, so a rule that reports a missing setting reports it on the top-level stanza although the device has it. When a stanza exists only in a group (no top-level `system` at all), the rules that judge that stanza report nothing. To have the groups applied, scan the output of `show configuration | display inheritance no-comments`, which writes the inherited statements where they apply. This is not new: until now a group's stanza was judged on its own, as if it were the device's, which was wrong in both directions.
- `JUN-CTRL-001` and `JUN-BGP-004` judge only the top-level `protocols` stanza; OSPF and eBGP in a logical system or a routing instance are not checked by them, though `JUN-BGP-003`, `JUN-BGP-005`, `JUN-BGP-006` and `JSON-JUNOS-004` check them.
- `JUN-BGP-001` and `JUN-BGP-002` give many findings on the `routing-options` stanza of a routing instance (`routing-instances <name> routing-options` without its own `router-id` or `autonomous-system`): about 255 and 248 findings in the device files of the test corpus. `JUN-BGP-002` also looks for BGP anywhere in the file, not in the instance it reports. Neither is new.
- `PAN-LOG-001` counts log forwarding configured in a Panorama template as the device's own, and other PAN-OS rules (`PAN-ZONE-001`, `PAN-NET-001`, `PAN-HA-002`, `PAN-HA-003`) still judge template content.
- `NET-FHRP-002` is interface-level, so an HSRP group with no authentication line, on an interface where another group has authentication, is reported by neither `NET-FHRP-002` nor `CISCO-CTRL-003`.
- `NET-SEC-001` still reports a type 7 key in an NX-OS `template peer-session`: it is written the same way as an IOS `template peer-session`, where a type 7 key is a finding, and the rule cannot tell the two apart.
- `CISCO-BGP-002` tells an NX-OS neighbour written on one line (`neighbor X remote-as Y` with nothing below it) to configure the IOS forms `neighbor X password <key>` or `neighbor X ao <key-chain>`. The finding and its level are right.
- `CISCO-BGP-002` treats neighbours with the same address in different VRFs as one neighbour, so a key on one counts for the other and they get one finding. This is not new, but NX-OS `vrf` neighbour sections make it more likely.
- The AOS-Switch parser nests the unindented lines that follow a top-level block such as `timesync ntp` under that block, so `AOSSW-SEC-003` misses a `no ip ssh` placed there.
- `VYOS-SVC-002` reports a set-form configuration whose only `service ssh` statement is `set service ssh disable-password-authentication`: the parser reads it as one command, not as an `ssh` stanza, so the rule does not see the setting.
- `CUM-CMD-001` and `CUM-CMD-002` never report a finding: they always pass.
- `CISCO-BGP-003` and `CISCO-BGP-004` apply to Cisco IOS only; NX-OS neighbours are not checked for TTL security or a maximum-prefix limit.
- In VyOS 1.2 and 1.3 (`protocols bgp <asn>`, set and brace form), `VYOS-BGP-002` does not see the neighbours. In brace form `VYOS-BGP-001` does not see BGP at all; in set form it reports a missing router-id even when `parameters router-id` is set. VyOS 1.4 and later (`system-as`) are not affected.
- A Cumulus Linux bond whose name does not contain `bond` followed by a digit, such as `mybond`, is not checked by `CUM-BOND-001`.
- `CUM-IF-001` asks for a description (`alias`) on `swpN.M` sub-interfaces as well as on switch ports.
- A VyOS set-form file that has no VyOS-only statement in its first 1 MiB, only statements both vendors write (`set system`, `set interfaces`, `set protocols`, `set firewall`), is still detected as Junos, at low confidence (see Changed); use `-v vyos`. Some brace-form VyOS files are also detected as Junos.
- An SRX with no `security` stanza is not reported by `JUN-ZONE-*`: without one the configuration cannot be identified as an SRX.

## [0.10.0] - 2026-12-02

### Breaking

- **CISCO-REF-001 (`error`) is new**: an `ip access-group` or `access-class` naming an ACL that is not defined in the file now fails CI with the default `--fail-on error`. Scanning a partial IOS configuration (a fragment without its ACL definitions) reports those references as undefined; pass complete configurations or suppress the rule for fragments.
- **New warning- and info-level findings:** CISCO-REF-002, -003, -004 (`warning`) and CISCO-REF-005 (`info`) can fail runs that use `--fail-on warning` or `--fail-on info`.
- **Files that produced no findings now do:** Nokia SR OS MD-CLI full-context (`/configure ...`) files and MD-CLI `info` output taken below the root are now detected and rebuilt, so the Nokia rules judge them; PAN-OS XML files passed to the CLI are now scanned instead of exiting 2.
- **Core API: wider unions.** `ParseInputFormat` / `getInputFormat()` gains `'xml'` and `'flat'`, and `ParseWarning.code` gains `XML_MALFORMED` and `XML_DTD_IGNORED`; exhaustive `switch` statements over them need new cases.
- **New error-level secret storage rules**: `CISCO-SEC-001`, `CISCO-SEC-002`, `JUN-SEC-002`, `HUAWEI-SEC-001`, `NOKIA-SEC-003`, `AOSSW-SEC-004` and `ARISTA-SEC-001` fail CI with the default `--fail-on error` on configurations that store secrets in plain text (for example IOS `crypto isakmp key` or keyring pre-shared keys without type 6, IOS `neighbor … password` without a type, Junos templates with clear-text secrets, AOS-Switch `include-credentials` without `encrypt-credentials`). Type 7 / `$9$` / `cipher` findings are `warning` (Arista EOS type 7 is `info`), which can fail runs that use `--fail-on warning`.
- **Node.js 22 or later is required** for `@sentriflow/cli`, `@sentriflow/core` and `@sentriflow/rules-default` (`engines.node: ">=22"`, decision 0017); Node 18 and Node 20 are both past end of life. On older Node, npm warns (or fails with `engine-strict`); upgrade Node, or use Bun, the Docker image (`ghcr.io/sentriflow/cli`) or a standalone binary, which do not use the host Node. The GitHub Action now sets up Node 22.
- **Some files are judged as a different vendor:** NX-OS configurations with a `version N.N(N)` line that were auto-detected as Cisco IOS, and configurations behind a long comment preamble (Oxidized backups) that were detected as no vendor, now get the right vendor's rules, so their findings change. Pass `--vendor` to keep the old behaviour for a file.
- **CISCO-BGP-003 and ARISTA-BGP-002 judge more peers:** they now pick eBGP peers by session type (neighbor or VRF `local-as`, asdot), so a neighbor whose `local-as` differs from its `remote-as`, or a peer in an EOS VRF with its own `local-as`, can get a TTL-security finding it did not get before.
- **Masked output and SARIF fingerprints:** JSON `nodeId` values change for lines that hold a secret: from the secret's value to the end of the line becomes `****`, trailing options included (`port 1812`, `hash2`, `access <acl>`). Messages and remediations change only where a finding names a secret of a line it reports on (for example `Default SNMP community "****"`); a finding about another line keeps its text even when the same word is a password elsewhere in the file. Suppressions that match a message still match. SARIF `primaryLocationLineHash` now hashes the reported line with only its secret words masked (`snmp-server community **** RO`), so findings on lines that hold a secret get new fingerprints once (GitHub Code Scanning closes and reopens those alerts); later runs stay stable, also when a secret is rotated, and findings that differ only by an option after the secret (`RO`/`RW`) keep different fingerprints.

### Added

- **PAN-OS: XML configurations**. `running-config.xml`, saved or exported configurations, `show config running` in XML and XML API responses are auto-detected and give the same findings as the brace (`show config running`) and `set` exports. The XML is read without DTD processing (no external entities, no entity expansion). JunOS XML is reported as unsupported instead of being guessed.
- **Experimental reference resolution for Cisco IOS / IOS XE**: rules can read a symbol table of the ACLs, prefix-lists, route-maps and other named objects a configuration defines and the commands that use them, and five new rules report undefined and unused references: CISCO-REF-001 (`error`) interface or line filter naming an undefined ACL, which IOS treats as permit-all; CISCO-REF-002 (`warning`) other undefined ACL references; CISCO-REF-003 (`warning`) undefined route-map; CISCO-REF-004 (`warning`) undefined prefix-list; CISCO-REF-005 (`info`) unused ACL, prefix-list or route-map.
- **Nokia SR OS: MD-CLI full-context flat configurations** (`info full-context`, every line `/configure ...`) are rebuilt into the MD-CLI hierarchy and judged by the Nokia rules like `info` output. Flat lines mixed with other text, or whose blocks are not kept together, are still reported as `FLAT_FORMAT_UNSTRUCTURED_LINES`.
- **`--jobs <n|auto>`** scans the files of a directory or multi-file run in worker threads (`auto`: one per CPU core, at most 8). Results, their order, stderr messages and the exit code are the same for any value. The default stays `--jobs 1` until the feature has been through one release (decision 0016). The GitHub Action has a matching `jobs` input.
- **`--changed-only [git-ref]`** limits a directory scan to files changed since the merge base with the ref, plus uncommitted and untracked files, for pull request pipelines (check out with `fetch-depth: 0`). Git runs with the repository's filter, diff and hook commands disabled, so scanning an untrusted checkout cannot execute commands from its git configuration. The GitHub Action has a matching `changed-only` input.
- **Cisco NX-OS and Cumulus Linux are Tier 1**: 859 public device configurations from 7 more licence-compatible sources were added to the real-world corpus; NX-OS (53 device files, 4 sources) and Cumulus (30 files, 2 sources) now meet the decision 0013 bar.
- **Juniper Junos and PAN-OS are Tier 1**: with the parser and detection fixes below, Junos (314 device files, 7 sources) and PAN-OS (27 files, 3 sources) detect and parse every device configuration in the real-world corpus and meet the decision 0013 bar.
- **Secret storage rules**: one rule per vendor reports secrets kept in plain text where the platform can encrypt or hash them (`error`), and reversible encodings where a stronger form exists (`warning`), one finding per line with the secret masked: `CISCO-SEC-001` (IOS/IOS XE RADIUS/TACACS+, BGP, OSPF, IS-IS, key chain, NTP and IKE keys: type 0 or untyped `error`, type 7 `warning`), `CISCO-SEC-002` (NX-OS RADIUS/TACACS+ keys), `JUN-SEC-002` (Junos plain-text secrets; `$9$` secrets without `system master-password`, one `warning` per file), `HUAWEI-SEC-001` (`simple`/`plain` keys; SNMP communities without `cipher` and `local-user … password cipher` as `warning`), `NOKIA-SEC-003` (secrets without `hash`/`hash2`/`custom`, `write-algorithm cleartext`), `AOSSW-SEC-004` (credentials shown without `encrypt-credentials`), `CUM-SEC-001` (`warning`: NVUE secret encryption disabled) and `ARISTA-SEC-001` (type 0 or untyped keys; type 7 at `info`). Platforms that always encrypt (PAN-OS, FortiOS, EXOS, VOSS, AOS-CX, ArubaOS) or have no encrypted form (MikroTik, VyOS) get no rule. Sources and unconfirmed details are in `docs/vendor-defaults.md`.

### Changed

- CLI: `xml` stays out of the default `-D` extensions (unrelated XML files such as `pom.xml` would make a scan exit 2); pass `--extensions xml,...` to scan PAN-OS XML exports in a directory.
- CISCO-BGP-002 and ARISTA-BGP-001 judge BGP session authentication by session type: an eBGP neighbor without TCP-AO or TCP MD5 is now a `warning` (BCP 194 / RFC 7454 §5.1 recommends session protection and prefers TCP-AO, but does not require it), so these findings no longer fail CI with the default `--fail-on error`, an iBGP neighbor (same AS, or the neighbor's `local-as`) is now an `info` hint, and TCP-AO counts as authentication (IOS XE `neighbor X ao <key-chain>` on the neighbor, peer-group or peer-session template; EOS `neighbor X password shared-secret profile`). Confederation peers and neighbors whose session type cannot be determined are treated as eBGP. On the real-world corpus, CISCO-BGP-002 had 93 errors on 32 of 43 IOS files; it now gives 39 warnings on 25 files and 54 info hints. ARISTA-BGP-001 goes from 125 errors to 111 warnings and 14 info hints.
- Configuration lines up to 16,384 characters (was 2,048) are parsed whole; longer lines are still shortened and reported as `LINE_TOO_LONG`.

### Fixed

- Nokia SR OS MD-CLI `info` output taken below the root (for example `system { name "pe1" ... }`) is detected as SR OS instead of JunOS.
- ARU-RAD-001 / ARU-TAC-001 no longer report a missing key when a global `radius-server key` / `tacacs-server key` follows the host lines in a configuration with no indented lines.
- An escaped quote (`\"`) no longer ends an AOS-Switch `banner motd "..."` early, and ArubaOS (WLC) `banner motd #` … `#` text is one free-text node instead of configuration lines.
- An undocumented Nokia SR OS router or service interface is reported once, by NOKIA-IF-001; NET-DOC-001 no longer judges Nokia interfaces (including the optional `system` interface description).
- **CLI: reports piped to another program are no longer cut short.** Under Node, a JSON or SARIF report (and long stderr) written to a pipe was truncated (often at 64 KiB) whenever the exit code was 1 or 2; the CLI now exits only after stdout and stderr are flushed. Exit codes are unchanged.
- **CLI: very large JSON and SARIF reports no longer fail with "An unexpected error occurred" (exit 2) under Node.** Reports are written in pieces instead of as one string; the output is byte-identical.
- **CLI: directory scans list files in path order** (sorted by character code), so Node, Bun, the binaries and every filesystem give the same output order.
- Junos `show configuration | display set` captured from a switch or cluster no longer reports its trailing CLI context line (`{master:0}`, `{primary:node0}`, `{master:0}[edit]`) as unstructured: context lines, `[edit ...]` lines and prompts (`user@host>`) are skipped like comments in set and brace format, and PAN-OS `[edit]` lines and prompts are too.
- A PAN-OS set-format configuration with a value quoted over several lines (a verbatim `login-banner "`) is read as set format instead of brace format with every `set` line reported.
- Vendor auto-detection finds the configuration after a long comment preamble, such as the `show version` and inventory output an Oxidized backup puts first (AOS-CX, AOS-Switch, ArubaOS, Junos and RouterOS backups were detected as no vendor). ArubaOS controller configurations that open with `netservice` lines are detected, and an NX-OS `version 10.4(5)` line is no longer read as Cisco IOS.
- Nokia SR OS: NOKIA-MGMT-004, NOKIA-CPM-002, NOKIA-DATA-001 and NOKIA-URPF-001 are linear in whitespace runs (a line-key regex took about 4 s per rule for 40 lines of 16 KB), and the indentation tree the ported Nokia rules read is built in linear time (40,000 lines under one section took 1.8 s, now about 30 ms); AOSCX-L2-002 strips `multi-chassis` in linear time.
- Arista EOS: ARISTA-BGP-001 judges VRF neighbors against the VRF's `local-as` (`router bgp` → `vrf X` → `local-as M`); iBGP and eBGP were swapped in such VRFs. CISCO-BGP-003 and ARISTA-BGP-002 pick eBGP peers by the same session type as the authentication rules (neighbor `local-as`, VRF `local-as` on EOS, asdot), so a neighbor whose `local-as` differs from its `remote-as` is checked for TTL security.
- Secret storage rules no longer report objects named like a secret keyword (`user secret`, `group "secret"`, `term secret`), EOS TCP-AO `password shared-secret profile` (the profile's own `secret` lines are judged instead), the SR OS MACsec `pre-shared-key <index>`, or VRP free text (`description`, `remark`, `alias`, `header`, `sysname`).
- Rules that worked out a whole-configuration value again for each matching line now work it out once: NOKIA-MGMT-003 (10,000 SNMP `community` lines took about 45 s, now well under a second), NOKIA-SEC-001, HUAWEI-IF-009, HUAWEI-SYS-002, HUAWEI-NTP-001, HUAWEI-SYS-005, ARI-SYS-002, ARI-SYS-003, ARI-STP-001, ARISTA-MGMT-008, ARISTA-LOG-003, ARISTA-CTRL-003, ARISTA-CTRL-004, ARISTA-BGP-003 and ARISTA-VXLAN-002 (1 s to 55 s for 10,000 matching lines; each now under half a second). Findings are unchanged.
- ARISTA-SEC-001 judges a BGP neighbor password that is the word `shared-secret` (only `password shared-secret profile ...`, TCP-AO, is skipped); HUAWEI-SEC-001 judges a secret that is the word `description`, `remark` or `alias`.
- **Secrets are masked in every rule result, not only by the secret storage rules**. Before JSON, SARIF or human output, the engine masks each result's `nodeId` from the value of the first secret keyword to the end of the line (fail closed; storage words such as `0`, `7`, `cipher`, `sha512` stay visible while a value follows), and its message and remediation wherever a secret value of a line the result reports on appears as a whole word. Hashes and encrypted values (`$1$`…`$9$`, `$2y$`, `%^%#`, `ENC`, PAN-OS `-AQ==`, type 7 hex), URL passwords and PAN-OS XML secret elements are masked anywhere. The secret keywords cover passwords, secrets, keys, pre-shared keys, SNMP communities and SNMPv3 authentication and privacy passwords of every supported vendor; the full list is under "Secret masking" in the rule engine API docs. CISCO-REF-002 no longer prints SNMP communities and SNMPv3 passwords for an undefined ACL, and the engine's timeout and error logs (the VS Code output channel) are masked the same way.

## [0.9.0] - 2026-12-02

### Breaking

- **Extreme EXOS: EXOS-EAPS-001 and EXOS-MLAG-001 (`error`) can now fail.** An EAPS domain with no control VLAN, or an MLAG peer with no peer IP address, used to pass and now fails CI with the default `--fail-on error`. EXOS-SYS-001..004, EXOS-SEC-001 and EXOS-SEC-002 (`warning`) also report missing settings, for example a configuration without `disable telnet`.
- **Extreme VOSS: VOSS-SPBM-001 and VOSS-ISIS-001 (`error`) can now fail.** VOSS-SPBM-001 fails an SPBM instance without `spbm <n> b-vid`, and VOSS-ISIS-001 fails IS-IS configuration without `router isis enable`. Both used to pass every configuration.
- **New `error`-level rules can fail CI with the default `--fail-on error`.** Aruba ARU-HARD-002 (fails every AOS-CX configuration without a `password complexity` block) and ARU-LOG-003 (SNMP enabled with no community); Cumulus CUM-MLAG-002, CUM-MLAG-004, CUM-EVPN-004; Extreme EXOS EXOS-MGMT-007, EXOS-MGMT-008, EXOS-BGP-001, EXOS-OSPF-001; Huawei HUAWEI-BGP-003, HUAWEI-AAA-003; Nokia NOKIA-MGMT-002 and NOKIA-MGMT-003 (`error` for a `public`/`private` community); Extreme VOSS VOSS-MGMT-001, VOSS-MGMT-004, VOSS-MGMT-008, VOSS-MGMT-009, VOSS-ISIS-003, VOSS-HA-002. Run the new version once and review its findings before upgrading CI.
- **Some findings are reported on a different line**, so line-anchored suppressions and SARIF baselines for them need updating: JSON-JUNOS-001/002/004 report the offending child line (`protocol-version`, `telnet`, the OSPF `area`) instead of the block header, and the reworked open EXOS, VOSS and Nokia rules report once per configuration at the first or deciding line.
- **Custom rules: parse trees change for Huawei VRP, Nokia SR OS and Extreme VOSS.** VOSS one-line commands (`snmp-server ...`, `vlan create ...`, `mlt 1 ...`, `ip vrrp ...`) are `command` nodes, not sections; Nokia classic `exit` lines are no longer nodes and MD-CLI input reports format `brace`; Huawei global lines after `#` are top-level; Aruba AOS-CX banners (and AOS-Switch banners that span lines) are one node whose text is no longer parsed as commands. Rules that relied on the old nesting need updating.
- **Huawei VRP: HUAWEI-AAA-001 (`error`) now reports an inline `local-user <name> password simple ...`** as a plaintext password; it used to miss one-line `local-user` commands.

### Added

- **Cumulus Linux: 16 rules ported** (decision 0001 S3b): CUM-MGMT-001, CUM-IF-004, CUM-IF-005, CUM-VLAN-003, CUM-MLAG-002, CUM-MLAG-003, CUM-MLAG-004, CUM-MLAG-005, CUM-BGP-004, CUM-BGP-005, CUM-EVPN-001, CUM-EVPN-002, CUM-EVPN-003, CUM-EVPN-004, CUM-EVPN-005, CUM-DATA-001. They read ifupdown2 `iface` stanzas and FRR `router bgp` blocks; CUM-DATA-001 reads NVUE `nv set interface ... storm-control` and `/etc/cumulus/switchd.conf`. Absent settings are judged by the Cumulus Linux defaults in `docs/vendor-defaults.md` (MTU 9216, BGP multipath 64 paths, ARP suppression on); undocumented defaults give `info` hints. CUM-HA-001 and CUM-HA-002 were not ported (covered by CUM-IF-001 and CUM-MLAG-002).
- JSON rules can point a finding at a child line with the new optional `locate` field (a selector, or `{ selector, where }`). JSON-JUNOS-002 and JSON-JUNOS-004 report the offending `telnet` and OSPF `area` lines.
- **Aruba: 29 rules ported** (decision 0001 S3b): AOS-CX ARU-HARD-001..004, ARU-HARD-006, ARU-MGMT-001, ARU-MGMT-004, ARU-MGMT-005, ARU-L2-001..003, ARU-STP-001, ARU-STP-003..005, ARU-DOT1X-001, ARU-RTG-001, ARU-RTG-002, ARU-HA-001, ARU-MACSEC-001, ARU-LOG-002, ARU-LOG-003 (originally the AOS-CX "ARU-LOG-001" SNMPv3 rule; that id is the common syslog rule); AOS-CX and AOS-Switch ARU-AAA-003; AOS-Switch ARU-HTTP-001; ArubaOS WLC ARU-WLC-001, ARU-WLC-004, ARU-WLC-005, ARU-WIFI-001, ARUWLC-WLAN-004. Absent AOS-CX, AOS-Switch and ArubaOS settings are judged by their documented defaults (`docs/vendor-defaults.md`).
- **Huawei VRP: 20 rules ported** (decision 0001 S3b): HUAWEI-BGP-003..007, HUAWEI-OSPF-003, HUAWEI-ISIS-001, HUAWEI-ISIS-002, HUAWEI-VRRP-001, HUAWEI-IF-005..009, HUAWEI-NTP-001, HUAWEI-CTRL-001, HUAWEI-AAA-003, HUAWEI-AAA-004, HUAWEI-SYS-005, HUAWEI-SYS-006. Huawei defaults could not be verified against Huawei documentation, so absent settings give `info` hints.
- **Nokia SR OS: 27 rules ported** (decision 0001 S3b): NOKIA-MGMT-001..005, NOKIA-CTRL-001..004, NOKIA-BGP-005, NOKIA-CPM-001..003, NOKIA-DATA-001, NOKIA-URPF-001, NOKIA-VPRN-001, NOKIA-VPRN-002, NOKIA-HA-001, NOKIA-HA-002, NOKIA-LOG-002..004, and, under new ids because their original ids are used by other rules, NOKIA-BGP-006 (BGP authentication, was NOKIA-BGP-001), NOKIA-BGP-007 (TTL security, was NOKIA-BGP-002), NOKIA-BGP-008 (import policy, was NOKIA-BGP-003), NOKIA-BGP-009 (prefix limit, was NOKIA-BGP-004) and NOKIA-LAG-003 (LACP, was NOKIA-LAG-001). They read MD-CLI and classic CLI output; defaults follow the SR OS 25.10 command references (`docs/vendor-defaults.md`).
- **Extreme EXOS: 23 rules ported** (decision 0001 S3b): EXOS-MGMT-004, EXOS-MGMT-007..010, EXOS-CTRL-001, EXOS-CTRL-003, EXOS-CTRL-004, EXOS-DATA-002..005, EXOS-BGP-001..005, EXOS-OSPF-001..003, EXOS-SYS-005, EXOS-NAC-001, EXOS-NAC-002 (idle timeouts, SNMPv3 and SNMPv1/v2c access, login lockout, banner, DoS protection, MAC learning limits and locking, DHCP snooping and trust, ARP validation, source IP lockdown, BGP authentication, prefix limits, inbound policy, router ID and graceful restart, OSPF authentication, router ID and passive VLANs, sFlow, 802.1X). Command paths were corrected against the Switch Engine 32.3 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Extreme VOSS: 19 rules ported** (decision 0001 S3b): VOSS-MGMT-001, VOSS-MGMT-003, VOSS-MGMT-004, VOSS-MGMT-005, VOSS-MGMT-008..011, VOSS-DATA-002..004, VOSS-ISIS-003, VOSS-ISIS-005, VOSS-HA-001, VOSS-HA-002, VOSS-LOG-002..004, VOSS-NAC-001 (Telnet boot flag, web-server secure-only, RADIUS/TACACS+, SNMPv3 auth/priv, login lockout, logon banner, DHCP snooping, IP Source Guard, MAC learning limit, IS-IS hello authentication, Auto-sense IS-IS authentication (CVE-2025-11192), VRRP critical IP, SMLT virtual IST, sFlow, CLI and SNMP logging, EAPoL). Command paths were corrected against the VOSS 9.1 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Vendor support tiers published**: the README and docs home mark Cisco IOS/IOS-XE, Arista EOS and VyOS as Tier 1 (at least 20 device configurations from 2 public sources, 99% parse without warnings, 95% detected correctly on the real-world corpus); every other platform is Experimental. Per-vendor results are in `docs/corpus-results.md`.
- Core: `VendorSchema` options `delimiterEndsBlocks`, `braceFormatLine` and `nestByIndentation`, and the `nokia.getAdminState()` helper.

### Changed

- Documentation moved to https://sentriflow.github.io/sentriflow/; the former `.com.au` website domain is no longer used (docs links, JSON schema `$id`s, Code of Conduct contact, VS Code terms/privacy links).
- CLI: an unknown `--list-format` value exits 2 and lists the allowed formats (table, json, csv) instead of silently printing the table. Format names are case-insensitive, so `--list-format JSON` now prints JSON.
- Core helpers changed meaning: `juniper.isSshV2Only` is true when `protocol-version` is absent (v2 only is the default); `nokia.isAdminStateEnabled`/`isAdminStateDisabled` read classic `[no] shutdown` and take a default; `nokia.isSshEnabled` is true unless the SSH server is disabled; `nokia.isTelnetEnabled` reads only `telnet-server`. See `packages/core/CHANGELOG.md`.
- JSON rules: a `locate` selector with leading or trailing whitespace is rejected by the validator, the compiler and the rule schema (it was accepted and never matched). Use `where` for a word boundary.

### Fixed

- Documentation site builds again: `zod` is pinned to 4.3.6 (root `overrides`) because `nextra-theme-docs` 4.6.1 fails to prerender any page with zod 4.4 or later. CI now builds the docs, and `bun.lock` is committed so CI installs pinned versions.
- JSON-JUNOS-001 no longer flags SSH without an explicit `protocol-version v2` (v2 only is the Junos OS default since 11.4); it fires only when `protocol-version` lists v1, and reports that line.
- AOSCX-ROUTE-002 accepts the AOS-CX `bgp router-id` statement; every AOS-CX BGP process was reported as missing a router id.
- `aruba.hasAosCxStormControl` reads the AOS-CX `rate-limit broadcast|multicast|unknown-unicast` commands, and `getRulesByArubaVendor` serves a common Aruba rule only to the platforms it declares.
- CUM-MLAG-001 no longer fails a Cumulus peerlink that has no `mtu` line; ifupdown2's default MTU is 9216, so only an explicit MTU below 9000 is reported.
- ARU-SEC-003 reports Telnet left on by default in AOS-Switch configurations that have neither `telnet-server` nor `no telnet-server` (once per file, marked absent); AOS-CX and ArubaOS still fail only on an enabling line.
- AOSCX-L2-002 no longer warns on routed AOS-CX ports (`routing` or an IP address); a port with no `routing`, `no routing` or `vlan access` line gets an info hint, because the default port mode depends on the platform.
- Extreme EXOS: the original open rules EXOS-SYS-001..004, EXOS-SEC-001..003, EXOS-EAPS-001, EXOS-STACK-001 and EXOS-MLAG-001 judge the whole configuration once, using the Switch Engine 32.3 defaults in `docs/vendor-defaults.md`. They selected the command they require, so a missing sysname, SNTP/NTP server, time client, remote syslog, `enable ssh2` or management RADIUS/TACACS+ was never reported; EXOS-SEC-002 never evaluated `enable telnet`; EXOS-EAPS-001 and EXOS-MLAG-001 never failed. EXOS-STACK-001 judges only configurations with stacking commands, at `info` (stacking settings live in each node's NVRAM). EXOS-SYS-002 accepts the 32.3 `configure sntp-client primary <host>` syntax and NTP servers.
- Huawei VRP: an unindented `#` in `display current-configuration` ends every open view, so a global line after a block without indented lines (interface, hwtacacs-server template, snmp-agent) is no longer nested under it; `group X external|internal` in the bgp view is a command and no longer swallows the following `peer` lines.
- Nokia SR OS: MD-CLI configurations (`info`, `admin show configuration`) are parsed by their braces and classic CLI configurations by their indentation, so `interface`, `area`, `group`, `neighbor` and `level` blocks stay in place and `exit` no longer closes the wrong level; NOKIA-IF-001 and NOKIA-IF-002 judge only router, VPRN and IES interfaces, not OSPF/MPLS/RSVP/LDP/IS-IS interface references.
- AOSCX-L2-002 no longer warns "no VLAN assigned" on AOS-CX ports that are LAG members (`lag N`), whose VLAN is set on the LAG interface; `interface lag N` (including `multi-chassis`) is now judged like an access port instead of being skipped.
- Nokia SR OS: NOKIA-IF-002 finds MD-CLI interface addresses (`ipv4 > primary > address` with `prefix-length`) and IPv6 addresses, so addressed MD-CLI interfaces no longer fail. The open Nokia rules judge only definitions, not references: NOKIA-BGP-003 skips `group "X"` under a BGP neighbor; NOKIA-PORT-001/002 skip ports under router interfaces and LAGs; NOKIA-LAG-001/002 skip MC-LAG `lag` references; NOKIA-SVC-001/003/004 skip routed-VPLS bindings under VPRN/IES interfaces; NOKIA-LOG-001 skips filter-entry `log <id>`; NOKIA-SYS-001 skips `service > system`; NOKIA-SYS-002 skips SNMP security, user and VPRN settings; NOKIA-BGP-001/002 skip the `bgp` context of VPLS/Epipe services. NOKIA-BGP-001 accepts the router-id configured on the router or VPRN, NOKIA-SVC-001/002 accept the customer in a classic service header (`vpls 1000 customer 100 create`), and MD-CLI services are named in NOKIA-SVC messages instead of "undefined".
- Extreme VOSS: configurations are parsed the way `show running-config` writes them, unindented, with configuration modes (`interface`, `router`, `mgmt`, `i-sid … elan`, `route-map`, …) ending at `exit`. One-line commands such as `ssh`, `boot config flags …`, `snmp-server …` and `ip vrrp …` no longer start blocks that swallowed the following lines.
- Extreme VOSS: the original open rules VOSS-SYS-001..003, VOSS-SEC-001, VOSS-SPBM-001, VOSS-ISIS-001/002 and VOSS-DVR-001 report missing settings, judged once per configuration against the VOSS 9.1 defaults; VOSS-SYS-003 reads `syslog host`; VOSS-SPBM-002 accepts hexadecimal nicknames; VOSS-INT-001/002 and VOSS-MLT-001 judge a port or MLT once across its blocks; VOSS-VLAN-002 accepts I-SIDs from 0 to 16777214 (it failed every I-SID below 256 at `error`).
- Nokia SR OS: classic CLI `shutdown` / `no shutdown` is read like MD-CLI `admin-state`, so `admin display-config` output no longer fails NOKIA-SYS-002, NOKIA-OSPF-001, NOKIA-BGP-002 and NOKIA-PORT-002, and NOKIA-PORT-001 skips `shutdown` ports. Settings left at their default are judged by the documented 25.10 default (SNMP agent on, BGP on, SSH server on, Telnet off, ports off until enabled; see `docs/vendor-defaults.md`). NOKIA-SYS-001 and NOKIA-SEC-001 judge all classic `system` sections together and report once. NOKIA-SEC-001 fails only a disabled SSH server; NOKIA-SEC-002 no longer reports `telnet-server false` as Telnet enabled. NOKIA-PORT-001/002 judge breakout (`1/1/c1/1`), connector, XIOM and Ethernet satellite ports. A classic `name "X"` no longer takes the system lines after it as children. MD-CLI flat `/configure …` lines remain unsupported; the parser reports them.
- Vendor detection no longer reports VyOS configs that start with a long `firewall { … }` block as Juniper JunOS: the VyOS/Vyatta version footer at the end of the file and VyOS firewall groups and numbered rules are recognised.
- Nokia SR OS MD-CLI configs without the `# TiMOS` header (`info` output, or a config with its comments removed) are detected as Nokia SR OS instead of Juniper JunOS, so Nokia rules run instead of JunOS rules.
- Aruba AOS-CX `banner motd`/`banner exec` text, and AOS-Switch quoted banners that span lines, are no longer parsed as configuration; an AOS-CX banner with no closing delimiter line is reported.
- An IOS-XR config with `import route-target` / `export route-target` blocks is no longer detected as Cisco IOS. IOS-XR is unsupported, so with `-v auto` such a file now exits 2 instead of being scanned with IOS rules.
- NET-IP-001 no longer reports Arista EOS `ip address virtual source-nat vrf X address A` or Extreme VOSS `ip address 1 A/M.M.M.M` as invalid addresses: it validates the address in each form, and skips forms with no address such as `ip address unnumbered`.
- NET-DOC-001 judges interface definitions only: `interface X` references inside VyOS, JunOS and Nokia protocol and service blocks, and in IOS XR router blocks, are no longer reported as undocumented interfaces.
- JUN-RE-001 judges a JunOS configuration once, even when interfaces are written as separate top-level `interfaces <name> { }` stanzas, and finds the lo0 input filter when written inline or under `family { inet { } }`.
- ARU-RAD-001 and ARU-TAC-001 accept a key given on the server line (AOS-CX `key ciphertext|plaintext …`, AOS-Switch `key "…"`) or globally (`tacacs-server key …`), and no longer judge settings lines such as `tacacs-server timeout`.
- Nokia SR OS: NOKIA-SVC-001/002 accept the customer anywhere in a classic service header, including `vprn 100 name "cust-a" customer 1 create`. NOKIA-BGP-001 accepts the base router's router-id for a VPRN, which inherits it (classic reference, `configure service vprn router-id`). NOKIA-BGP-006/007/008/009 skip BGP neighbors that are shut down or in a shut-down group. A classic configuration with one line ending in `{` is no longer parsed as MD-CLI braces.
- Huawei VRP: HUAWEI-SYS-002 judges one-line `ntp-service` commands once and passes with any `ntp-service unicast-server` line; HUAWEI-AAA-001 reads one-line `local-user <name> password ...` commands and reports a user without a password once; HUAWEI-OSPF-001 no longer judges interface `ospf` commands.
- Extreme EXOS: EXOS-VLAN-002 accepts a tag set by `configure vlan <name> tag <id>`. Aruba AOS-CX: AOSCX-L2-001 passes `vlan trunk allowed all`.
- The incremental parser (used by the VS Code extension) no longer keeps a stale tree after a line is inserted, deleted or changed inside a block (for example a line added under `line vty`, a Junos brace block or a Nokia classic block); edits re-parse the section's full span. Edits stay incremental where the file has several top-level sections; a Nokia classic file under a single `configure` block is re-parsed in full.
- ARU-RAD-001 and ARU-TAC-001 accept the AOS-Switch `encrypted-key` form (written when `encrypt-credentials` is on), on the host line or globally.

## [0.8.0] - 2026-12-02

### Breaking

- **CLI: a plugin that fails to load exits 2.** A module named in `SENTRIFLOW_PLUGINS` that throws on load used to print a warning and continue without it.
- **CLI: `--rules` with an invalid entry exits 2** (it skipped the entry with a warning), like `--pack` and `--json-rules`. Config `rules` entries were already rejected.
- Fortinet: FGT-SYS-002, FGT-LOG-001 (`warning`) and FGT-HA-001 (`info`) also run when plain `show` leaves their block out, reporting once at `config system global` (also under `config global` in a VDOM layout); the new FGT-MGMT-004 (password policy, `error`) and FGT-DOS-001 (`warning`) work the same way. A file without `config system global` is a fragment and gets no absent-block findings. FGT-PROF-001..004 still judge only a profile block that is present, since FortiOS ships predefined profiles. With `--fail-on error`, a config with no `config system password-policy` now fails. Exact block match: `system ha-monitor` and `password-policy-guest-admin` no longer count; `DoS-policy6` counts.
- **Core API: `RuleExecutor.execute()` returns `RuleResult[]`** (empty when the rule is disabled) instead of `RuleResult | null`, and `IRule.check` may return an array (`RuleCheckResult`). Use `toRuleResults()` to normalise.
- **CLI API: `loadPlugins()` no longer takes a `warn` option**; plugin load failures throw `PluginLoadError` (exit 2).
- **More findings can fail CI with the default `--fail-on error`:** newly ported rules (FortiGate, Juniper, PAN-OS), aggregate rules now reporting one finding per offender, CISCO-SVC-002 reaching `ip finger`/`ip bootp server`/`boot network`, and the FortiGate change above. Run the new version once and review its findings before upgrading CI.
- **SARIF fingerprints change once** (they now include the finding message), so GitHub code scanning re-opens existing alerts as new ones after upgrading.

### Added

- **Juniper JunOS: 23 rules ported** (decision 0001 S3b): `JUN-MGMT-002`..`JUN-MGMT-006`, `JUN-MGMT-008`, `JUN-MGMT-009`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-DATA-002`, `JUN-DATA-003`, `JUN-BGP-003`, `JUN-BGP-005`..`JUN-BGP-008`, `JUN-RE-001`, `JUN-ZONE-003`, `JUN-VPN-001`..`JUN-VPN-003`, `JUN-LOG-003`, `JUN-HA-001`. They keep their original ids; framework control mappings are not included. Each was checked against JunOS defaults (a statement whose default is safe is not required) and gives the same findings on brace and `set` format. With `--fail-on error`, the new `error`-level rules `JUN-MGMT-002` (finger, ftp, xnm-clear-text, web-management http) and `JUN-MGMT-003` (SSH root login allowed) can fail a CI job that passed before.
- **Palo Alto PAN-OS: 15 rules ported** (decision 0001 S3b): `PAN-MGMT-001`..`PAN-MGMT-003`, `PAN-DEC-001`, `PAN-DEC-002`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-DOS-001`, `PAN-DOS-002`, `PAN-UID-001`, `PAN-HA-002`, `PAN-HA-003`, `PAN-LOG-001`, `PAN-UPD-001`, `PAN-PROF-006`. They keep their original ids; framework control mappings are not included. Each has fail and pass fixtures that give the same findings in brace and `set` format, and absent settings are judged by their PAN-OS default: password complexity is read from `mgt-config` (off unless enabled), `flood tcp-syn enable no` is a warning and an unset value an `info` hint (no documented default), IKE/IPsec crypto profiles are judged only when a gateway or tunnel uses them (one that names no profile uses the predefined weak `default`), HA checks run when an HA group is configured and not disabled (`enabled` defaults to yes), link and path monitoring count only with `enabled yes`, an unset decryption `min-version` is the default `tls1-0` (RC4/3DES are judged only below TLS 1.2, where the firewall does not block them itself), an unset password `minimum-length` and a WildFire schedule that is not real time are `info` hints, and settings a Panorama template leaves out are not required. Aggregate rules report each offending profile, zone or rule. With `--fail-on error`, the new `error`-level rules (`PAN-MGMT-001`, `PAN-MGMT-003`, `PAN-DEC-001`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-UID-001`) can fail a CI job that passed before.
- **Fortinet FortiGate: 17 rules ported** (decision 0001 S3b): `FGT-HARD-002`, `FGT-HARD-004`, `FGT-HARD-006`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-006`, `FGT-MGMT-009`, `FGT-MGMT-009B`, `FGT-SSL-002`, `FGT-DOS-001`, `FGT-SDW-002`, `FGT-VPN-003`..`FGT-VPN-006`, `FGT-NET-003`, `FGT-POL-006`. They keep their original ids; framework control mappings are not included. Settings that plain `show` omits are judged by their FortiOS default; where the default differs between FortiOS releases (SSL inspection minimum TLS version, IPsec DH groups) an unset value is reported at `info` level. With `--fail-on error`, the new `error`-level rules (`FGT-HARD-002`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-009`, `FGT-SSL-002`, `FGT-VPN-004`, `FGT-VPN-006`, `FGT-NET-003`) can fail a CI job that passed before.
- **Core: more FortiOS defaults** in `FORTINET_VENDOR_DEFAULTS` (system global, auto-install, password policy, admin, SNMP, interface, SD-WAN, DoS policy, IPsec, SSL VPN), read with `getEffectiveSetting(node, key, undefined, path)`.
- Suppressions: inline `RULE:word` and a suppression-file `message` field target one of several results on a line (a bare rule id still suppresses all of that rule's results on the line).
- Core: rules can declare several selectors with optional `IRule.selectors`.

### Changed

- **Core: a rule's `check` may return several results**. `IRule.check` now returns `RuleResult | RuleResult[]` (`RuleCheckResult`); the engine flattens arrays, and an empty array adds no result. Rules that inspect many entries at once report one finding per offending entry, each with its own line, so editors, SARIF and per-line suppressions can address each one. Existing rules returning a single result are unaffected. TypeScript code that calls `rule.check()` directly can normalise the output with the new `toRuleResults()`; `RuleExecutor.execute()` now returns `RuleResult[]` (empty for a disabled rule) instead of `RuleResult | null`.
- MikroTik: MIK-FW-001 reports a configuration with no `/ip firewall filter` at `warning`, not `error` (a bridge-only switch is legitimate). A configured filter without an input drop is still an `error`.
- Fortinet: FGT-MGMT-006, FGT-MGMT-009B, FGT-VPN-003, FGT-VPN-005 report each offending entry at its own line.
- SARIF `primaryLocationLineHash` now includes the finding's message (digits ignored), so results on one line are told apart and stay stable; absent-config findings (new `RuleResult.absent`) hash without the anchor line. Existing code-scanning alerts get new fingerprints once.
- CISCO-SVC-002 runs only on `service`, `ip finger`, `ip bootp server` and `boot network` lines (engine time on a 50k-line IOS config ~240 ms → ~145 ms).
- JUN-FW-001 is a warning only when the last term accepts everything; otherwise info.
- JUN-VPN-002/003 give one finding per offender.
- CLI: an unknown `-f`/`--format` value is an error (exit 2) instead of falling back to JSON.

### Fixed

- **Palo Alto PAN-OS: defaults checked against Palo Alto sources** (`docs/vendor-defaults.md`). `PAN-DEC-001` treats an unset `min-version` as the default `tls1-0` (an error, not a hint) and no longer reports RC4/3DES on a TLS 1.2 minimum, where the firewall blocks them itself. `PAN-DOS-001` gives an `info` hint for an unset `flood tcp-syn enable` (no documented default). `PAN-MGMT-001` gives an `info` hint for an unset `minimum-length` instead of assuming 8. `PAN-HA-002`/`PAN-HA-003` run when an HA group is configured unless `enabled no` (`enabled` defaults to yes), and `PAN-HA-003` counts link or path monitoring only with `enabled yes` (both default to off).
- **Palo Alto PAN-OS: `PAN-PROF-001`..`PAN-PROF-005` judge only security profile blocks** (in `shared`, a vsys or a device group), not the `profiles` blocks under `network` (interface management, zone protection), `log-settings` or a rule's `profile-setting`, which reported a missing WildFire, URL Filtering, Anti-Virus, Anti-Spyware and Vulnerability profile on every full configuration. A predefined profile (`default`, `strict`) referenced from a security rule or profile group now counts, since predefined profiles are not written to the configuration. `PAN-PROF-006` uses the same check.
- **Palo Alto PAN-OS: `PAN-ZONE-001` reads the zone protection profile from the zone's `network` block**, where PAN-OS stores it (`set zone <name> network zone-protection-profile <profile>`). It reported every zone of a real configuration as unprotected. `paloalto.hasZoneProtectionProfile` in core reads both places.
- **Cisco NX-OS: NET-MGMT-003 reports a `line vty` without `exec-timeout`.** The NX-OS default is 30 minutes, over the rule's 15-minute limit; the rule passed it as if it were the IOS default of 10 minutes.
- **Arista EOS: ARISTA-MLAG-003 reports absent reload delays at `info`.** EOS defaults `reload-delay mlag` to the platform's recommended value and uses it for non-MLAG links, so a missing line is not a missing delay. ARISTA-CTRL-001 now says that EOS applies `default-control-plane-acl`, which permits management protocols from any source, instead of claiming that no ACL is applied.
- **Fortinet: absent settings are judged by the FortiOS CLI Reference defaults** (6.4.16, 7.0, 7.2, 7.4, 7.6; sources in `docs/vendor-defaults.md`). `ntpsync` defaults to `disable`, so FGT-SYS-002 now reports a `config system ntp` without `set ntpsync enable` (it passed). `auto-install-config`/`auto-install-image` default to `disable`, so FGT-HARD-002 no longer reports them when absent (`error`). `strong-crypto` defaults to `enable` (FGT-SYS-005) and phase1 `dhgrp` to `14` (FGT-VPN-004), so an absent value passes instead of giving an `info` hint. FGT-HARD-004 reports an absent `admin-maintainer` at `info`: it defaults to `enable` up to 7.2.3, and 7.2.4 removed the maintainer account.
- **MikroTik: MIK-SEC-009 and MIK-SEC-003 follow the documented RouterOS defaults.** The default `discover-interface-list` is `static` (every configured interface), so an explicit `static` or `!dynamic` no longer counts as a restriction. RouterOS 7.24 exports the service restriction as `available-from`; MIK-SEC-003 reported such a restricted winbox as open to any address. Sources: `docs/vendor-defaults.md`.
- **Fortinet: FGT-SYS-004 and FGT-SYS-005 judge an absent `admintimeout` (5 minutes) and `admin-lockout-threshold` (3) by their FortiOS defaults**, so neither fails; FGT-SYS-002 reads custom NTP servers from `config ntpserver`. They reported every plain `show` export. (Absent `ntpsync` and `strong-crypto`: see the FortiOS defaults entry.)
- **Core: `fortinet.isPfsEnabled`** treats an absent `set pfs` as enabled, the FortiOS default; it reported PFS as disabled on every plain `show` export.
- **Cisco IOS: CISCO-BGP-002, CISCO-BGP-003 and CISCO-BGP-004 read settings from peer templates** (`template peer-session` / `template peer-policy`, `neighbor X inherit peer-session|peer-policy`, nested `inherit` inside templates). A password, `ttl-security` or `maximum-prefix` set in a template was reported missing (CISCO-BGP-002 at `error`). IPv6 neighbors written in different case or form (`2001:DB8::2`, `2001:db8::2`) are one neighbor.
- **Cisco IOS: WAN/external interface detection matches whole description words** (`cisco.isWanInterface`, `cisco.isExternalFacing`), as the Arista helper does since 0.7.0. A description such as "DISPLAY-WALL controller (knowledge base lan)" matched `isp` and `edge`, so CISCO-DATA-001..004, NET-SVC-005 and NET-SVC-006 reported an internal port as external. `cisco.isExternalFacing` now accepts `wan` as a word (it required `wan:`).
- **Arista EOS: ARISTA-BGP-005 fails only on an explicit `no bgp log-neighbor-changes`.** EOS logs BGP neighbor changes by default and leaves the default out of running-config, so the rule reported every EOS BGP configuration.
- **Cisco IOS: CISCO-SNMP-003 judges only SNMPv3 user lines.** `snmp-server user X G v2c` (or `v1`) was reported as an SNMPv3 user without auth-priv.
- **Cisco IOS: CISCO-MGMT-008 no longer flags the word "version" alone** ("see policy version 3"); a dotted software version number ("Version 15.2(4)M3") or the platform name (Cisco, IOS, IOS-XE) still fails.
- **Cisco IOS: CISCO-SVC-002 reaches `ip finger`, `ip bootp server` and `boot network`.** Its `service` selector meant only `service ...` lines were ever checked; it now selects `service`, `ip finger`, `ip bootp server` and `boot network` lines and judges the listed services, also with arguments (`boot network tftp://...`). `ip http server` stays with NET-MGMT-005. With `--fail-on error` these `error` findings can fail a CI job that passed before.
- **NET-IP-001 reads Arista EOS `ip address virtual <ip>/<n>`** (VARP) and validates the address after the keyword; it reported "Invalid IP address format: virtual" as an error.
- **JunOS set format**: `internet-options`, `ports console`/`auxiliary`, `web-management`, `chassis redundancy`, `tacplus-server` and `radius-server` holding a single statement are rebuilt as blocks, and NTP `server` options and `authentication-key` stay one statement, as in the brace display.
- `JUN-SYS-001` accepts a root `ssh-ed25519` key.
- Huawei VRP: `HUAWEI-SYS-003` treated the keyword `community` as a default community name, so every community line failed; it now compares the community name (`read`/`write`, optional `cipher`) with `public` and `private` whole, and also reads flat `snmp-agent community ...` lines.
- **MikroTik: defaults of missing paths are judged.** Rules that judge a RouterOS default (services, SSH strong-crypto, MAC server, bandwidth server, NTP, identity, login banner, neighbor discovery, filter rules, remote syslog, the default SNMP community) also run when the whole path is absent from a compact `/export`, reporting once at the first path line. `MIK-SEC-001` reports telnet, ftp, www and api left at their default (enabled). A factory configuration now gets these findings; with `--fail-on warning` a CI job can fail that passed before.
- **MikroTik: quoted values are not properties.** `comment="note disabled=yes"` no longer disables a firewall rule for the rules (a false `MIK-FW-001` error), and a property named in a comment no longer narrows a drop rule.
- Interface descriptions with numbered keywords ("WAN1", "ISP2 backup", "DMZ2") count as external again on Cisco IOS and Arista EOS, restoring CISCO-DATA-001..004 and NET-SVC-005/006 findings lost earlier in this release.
- Parser: in indented configs, a `!` or blank line ends a block that has no indented lines, so a following line such as `ip default-gateway` is no longer nested inside it.
- Fortinet: FGT-VPN-002 fails only on `set dpd disable` (default `on-demand`, CLI Reference 6.4.16–7.6.0).
- Plugin load errors name the plugin as written in `SENTRIFLOW_PLUGINS`, without absolute paths or stack frames; `describePackError` no longer garbles relative paths.
- JUN-BGP-006 false positive when several `import`/`export` set lines are merged.
- JUN-BGP-006 accepts a missing import (export) policy when `defaults ebgp no-policy receive` (`advertise`) is `reject` or `reject-always`.
- PAN-SEC-001 fails `log-end no` and passes an absent `log-end` (default enabled, PAN-OS 10.1–12.1 help).
- JUN-MGMT-003: explicit `root-login allow` is an error; unset is info (default deny-password, or deny on MX from 17.4R1; allow on some MX before 17.4R1).
- JUN-FW-001: a final term without `from` and without a terminating action (only `count`/`log`, or empty `term X;`) accepts by default and is now a warning, not the "implicit discard" hint.
- CLI: pack and plugin errors also reduce quoted paths with spaces, paths with non-ASCII directory names, paths right after `:` and plugin paths with spaces to the file name (URLs are left as written).
- Suppressions: `sentriflow-enable RULE` also ends `sentriflow-disable RULE:word` ranges (they ran to the end of the file); `sentriflow-enable RULE:word` still ends only that word's range.
- **Parser (Arista EOS): sub-mode lines no longer open blocks.** `neighbor`, `network` and `redistribute` lines, and indented sub-commands that share words with top-level blocks (`spanning-tree portfast`, `lldp receive`, `ip pim sparse-mode`, `mpls ip`), opened blocks, so a second such line in a row moved the rest of its section to the parent or top level. They are now commands; `vrf X` is a block only under a router or management service, and `vlan` lines inside a `vlan-aware-bundle` stay under `router bgp`.
- Parser: an indented block starter takes its depth from the section it is indented under, not from a sibling block (AOS-CX `spanning-tree ...`, Aruba WLC `vlan 200` under `wlan virtual-ap` moved the rest of their section to the top level).
- Parser: in indented text, a top-level block that never has an indented body there (`ntp server ...`, `aaa ...`, IOS `control-plane`) ends at the next unindented line instead of adopting every following command.
- CLI: human output (`-f human`) line numbers are 1-based, like SARIF and editors (they were one line early).
- VS Code: the `sentriflow.defaultVendor` VyOS option uses the `vyos` id the engine accepts (`vyos-vyos` fell back to auto-detection).

## [0.7.0] - 2026-12-01

### Breaking

- **Core: `detectPackFormat` and `LocalPackProvider` removed** (decision 0004). Core now has zero runtime dependencies; the `IPackProvider` interface and registry stay. To restore: pin `@sentriflow/core@0.6.x`.
- **CLI: explicit rule sources that fail to load exit 2.** `--json-rules`, config `jsonRules` and `--pack` no longer skip a file that is missing, invalid or unsafe with a warning; the run stops with exit code 2.
- **CLI: `--strict-packs` is a no-op.** Failing closed is now the default for packs; the flag is still accepted for compatibility.

### Added

- **Cisco IOS: 14 rules ported** (decision 0001 S3a): `CISCO-MGMT-004`, `CISCO-MGMT-008`, `CISCO-SNMP-003`, `CISCO-SVC-002`, `CISCO-CTRL-002`, `CISCO-BGP-002`..`CISCO-BGP-005`, `CISCO-DATA-001`..`CISCO-DATA-005`. They keep their original ids; framework control mappings are not included.
- **Arista EOS: 34 rules ported** (decision 0001 S3a): `ARISTA-MGMT-001`..`ARISTA-MGMT-013`, `ARISTA-CTRL-001`..`ARISTA-CTRL-005`, `ARISTA-DATA-001`, `ARISTA-DATA-004`, `ARISTA-BGP-001`..`ARISTA-BGP-003`, `ARISTA-BGP-005`, `ARISTA-BGP-006`, `ARISTA-RPKI-001`, `ARISTA-SPOOF-001`, `ARISTA-MLAG-002`, `ARISTA-MLAG-003`, `ARISTA-VXLAN-002`, `ARISTA-LOG-002`, `ARISTA-LOG-003`, `ARISTA-HA-001`, `ARISTA-HA-002`. They keep their original ids; framework control mappings are not included.
- **Core helpers** `resolveBgpNeighbors` and `findBgpNeighborCommand` (also in the `cisco` and `arista` namespaces): BGP neighbors with the lines inherited from their peer group (IOS `peer-group`, EOS `peer group`), address-family and VRF lines included.
- **MikroTik: 42 rules ported** (decision 0001), keeping their IDs; RouterOS defaults, `/export terse` output and wrapped lines are taken into account. With `--fail-on error`, the new `error`-level rules (`MIK-SEC-006`, `MIK-SEC-013`, `MIK-FW-003`, `MIK-FW-007`, `MIK-BGP-001`, `MIK-VPN-001`, `MIK-VPN-002`) can fail a CI job that passed before.
- **CLI plugin hook**: plugins listed in `SENTRIFLOW_PLUGINS` export `registerCommands(program, context)` and can add commands, options and pack loaders (`context.registerPackLoader`). Contract in `packages/cli/src/plugins.ts`.
### Changed

- **Every rule defined in `@sentriflow/rules-default` now runs by default** (decision 0002): 261 rules instead of 57, on every vendor. With the default `--fail-on error`, newly active `error`-level rules can fail a CI job that passed before; run the new version once and review its findings before upgrading CI.
- **Cisco NX-OS** no longer runs rules written for IOS-only syntax. This removes `NET-TRUNK-001`, `NET-ACCESS-001` and `NET-AAA-003` from NX-OS scans.

### Fixed

- Arista helpers: `isExternalInterface` matches whole description words and no longer treats `uplink` as external; `hasPlaintextPassword` no longer reports a typed (hashed) `enable password sha512 ...`; `hasVrrpAuthentication` accepts `vrrp N peer authentication`; `hasBgpGracefulRestart` accepts the EOS `graceful-restart` command.
- `MIK-SEC-001` no longer reports an enabled `api-ssl` or `www-ssl` service as `api` or `www`.
- `MIK-SYS-001` and `MIK-FW-001` read `/export terse` output and wrapped lines instead of reporting a missing system identity or input drop rule that is present.
- `ARI-STP-001` reports a missing spanning-tree mode once per configuration instead of on every `spanning-tree` line.
- False positives found on the real-world corpus before export, in `NET-MGMT-001`, `NET-MGMT-003`, `NET-OSPF-001`, `NET-ROUTE-006` (NX-OS), `ARI-SYS-002`, `ARI-SYS-003`, `ARI-BGP-002`, `ARI-VXLAN-002`, `ARI-INT-002`, `ARI-API-001`, `JUN-IF-001`, `JUN-POL-001`, `VYOS-SYS-002` and `VYOS-IF-002` (see the rules-default changelog).

### Removed

- `ARI-MLAG-002`: duplicate of `NET-DOC-001` on MLAG Port-Channels.

## [0.6.0] - 2026-12-01

### Breaking

- **Config discovery**: the CLI auto-loads a config file only from the current working directory (parent directories are no longer searched). Use `--config <path>` to restore. The GitHub Action and Docker image default to `--no-config`; the Action has a new `config` input.
- **Exit codes**: the CLI exits 1 only for `error`-level failures by default (previously any failed rule). Use `--fail-on info` to restore the previous behaviour (`--fail-on warning` or `never` choose other thresholds). Exit code 2 is an error.
- **Vendor auto-detection no longer falls back to Cisco IOS**: files whose vendor cannot be detected are skipped with exit code 2. Pass `-v <vendor>` (for example `-v cisco-ios`) to scan them.
- **SARIF**: passed results are omitted by default; use `--include-passed` to restore them. CWE references use `run.taxonomies`.
- **Rule IDs**: the BGP router-id rule is now `NET-ROUTE-006` (it shared an ID with another rule). `JSON-CISCO-003`, `JSON-COMMON-001` and `ARI-INT-001` were removed; `NET-DOC-001` reports undocumented interfaces once.
- **Removed legacy pack loading arguments**:
  - `--rule-pack <path>` - Use `--pack <path>` instead

### Security

- **JSON rule expressions no longer execute code (High).** `expr` checks in JSON rules and `custom` checks in declarative rules were evaluated in a Node.js `vm` context that exposed host built-ins, so a crafted rule file could run arbitrary code with the scanner's privileges. They now run in a restricted expression interpreter (no `vm`, `eval` or `Function`; no host objects reachable) with per-evaluation resource limits. An evaluation that hits a limit produces an error-level "rule evaluation aborted" finding instead of passing; invalid or unsafe rules (bad expressions, unknown helpers, unsafe regexes, `g`/`y` flags) are rejected when the rule loads. Helper functions now escape arguments they put in regular expressions and clamp port-range expansion. Affects `@sentriflow/core` and `@sentriflow/cli` <= 0.5.1 and the VS Code extension <= 0.5.6. Rule packs, TypeScript/JavaScript rules and JS config files remain trusted code; see SECURITY.md.
- **Config discovery hardened**: a config file is code, so it is no longer searched for in parent directories or relative to the scanned path. `Using config: <path>` is printed to stderr when one is loaded automatically.
- **Suppression hardening**: directives inside banners and certificate blocks are ignored; trailing directives that the parser keeps as command text are rejected; `sentriflow-disable-file` is honoured only in the file header; impossible dates are rejected and offset-less timestamps are UTC; unclosed disable ranges produce a warning; suppressed findings are always reported on stderr. File-based suppressions require a `reason`.
- GitHub Action `suppressions: none` ignores inline and file suppressions (use it for fork pull requests and configurations you do not own).

### Added

- **GitHub Action, Docker image and pre-commit hook** for CI use. The Action has `suppressions` and `config` inputs and writes suppressed counts to the job summary.
- **`--fail-on <level>`** (`error`, `warning`, `info`, `never`) and **`--include-passed`** for SARIF.
- **Suppressions** in the CLI, core and VS Code: inline `sentriflow-disable-next-line`, `-line`, `disable`/`enable` ranges and `sentriflow-disable-file`, plus a committed `.sentriflow-suppressions.json`. VS Code shares the file and offers a migration command.
- **Parser warnings** are exposed by the incremental parser and shown in VS Code as Information diagnostics; undetected vendors show a hint with a "Choose vendor" quick fix instead of scanning as Cisco IOS.
- **Real-world config corpus harness** and baseline results (`docs/corpus-results.md`).
- Documentation: suppressions guide, rewritten JSON rules page, and doc tests that validate JSON rule examples and `sentriflow` commands in the docs.
- Unified `--pack <path...>` argument
  - Multiple packs can be specified with multiple `--pack` flags
- Pack priority: 100 + order index
- `--strict-packs` now applies uniformly to all pack types

### Changed

- Findings report precise locations instead of the parent section.
- The CLI accepts `--extensions` with or without a leading dot, in any case.
- SARIF is ready for GitHub Code Scanning: `partialFingerprints`, `ruleIndex`, stable fingerprints across line shifts.
- Docs: the action tag is the moving `v0`; contributions use a DCO sign-off instead of a CLA; conduct and private security reporting contacts are documented.

### Fixed

- Parser: brace lines are tokenized so compact blocks and quoted braces nest correctly; banner and certificate text no longer pollutes the config; set-format JunOS/VyOS/PAN-OS configs are structured and `delete`/`deactivate` lines apply; over-long lines are never silently dropped; indented sections end at a command indented no deeper; reference-only block starters are scoped to their parent; `set { }` blocks are not set commands; IOS-XR is no longer detected as IOS; SR OS MD-CLI flat lines are detected.
- Rules: JunOS JSON rules fire; `FGT-POL-001` no longer flags omitted `logtraffic`; type 0/7 passwords are flagged for `username` and `line`; `NET-IP-001` accepts CIDR and /31 and rejects non-contiguous masks; `VYOS-SEC-001` ignores an empty `plaintext-password`.
- `-f sarif` and `--version` no longer crash with `ReferenceError: __VERSION__ is not defined` when run from source.
- Build: core subpath exports are mapped in `tsconfig.json`.

### Deprecated

- Pack loading summary now shows "Packs: X of Y loaded (Z rules)" instead of format-specific messages

### Migration Guide

Update your CLI commands:

```bash
# Before (0.2.x)
sentriflow --rule-pack rules.js config.cfg

# After (0.3.0+)
sentriflow --pack rules.js config.cfg

# Multiple packs
sentriflow --pack a.js --pack b.js config.cfg

# Strict mode (applies to all packs)
sentriflow --pack rules.js --strict-packs config.cfg
```
