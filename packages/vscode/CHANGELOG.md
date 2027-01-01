# Changelog

All notable changes to SentriFlow for VS Code are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.28.2] - 2027-01-01

### Fixed

- Keep severity badges, column headings and common rule IDs on one line beside long paths in HTML assessments. On narrow screens, scroll within the table to see all columns.
- Show the rule ID first in the Action filter. Hover over Action, File or Device to read the full selection. Regenerate existing HTML reports to pick up the fix.

## [0.28.1] - 2027-01-01

### Fixed

- Refreshing captures or replacing a review asks before discarding an unfinished policy draft, even after the editor closes. Cancelling keeps the edits and any pending **Retry apply**.
- Policy imports warn about unsaved JSON edits. **Use saved copy** reads the saved version for this report only. A remembered file that fails verification shows **Approval needed**.
- Selecting a count under **Current policy** opens the devices for that setting and scope. A switch that fails DNS and passes Syslog appears only in the DNS mismatch list when filtering by setting.
- Site and Device requirements remain visible when their last eligible capture is missing or excluded. Their missing evidence is counted separately from checked and unchecked devices.

## [0.28.0] - 2027-01-01

### Changed

- The hierarchy editor keeps the selected platform and site when you switch to Role or Device. Search across all sites, return to a staged Site rule and review changes across multiple sites together.
- Choose **Save & apply…**, **Apply to review only** or **Save a copy…**. The editor and report show which policy is saved. A temporary review has a direct **Save policy…** action.
- Closing the policy editor keeps unfinished input in memory for the same review in this VS Code session.

### Fixed

- If SentriFlow verifies a saved file but cannot apply it, **Retry apply** rechecks the file without writing it again. Replacing a remembered policy still requires approval before a future scan can use the new contents.

## [0.27.1] - 2026-12-31

### Fixed

- VS Code now shows the applied hierarchy rule, values and coverage in Fleet coverage and Peer comparison. The editor distinguishes changed requirements from changed device outcomes and shows current totals after Apply.
- Engineers can edit a requirement at its source or stage an observed variant at an explicit scope and review its impact before applying.

## [0.27.0] - 2026-12-31

### Added

- Review banner and MOTD wording in VS Code before approving it. Compare observed variants against each other or the expected text and preview which hostname and field values can vary.
- Reuse named notice templates across policy scopes. Choose fingerprint-only storage or explicitly save approved wording. The CLI validates the wording against the fingerprint and keeps template metadata out of evaluation results.

## [0.26.0] - 2026-12-31

### Added

- Choose whether Site or Role takes priority in a hierarchy. Enforce individual settings without deleting saved exceptions. Inspect the effective policy for a device from the editor or Fleet coverage.

### Fixed

- Preserve shared requirements at Site or Role when converting peer groups to a hierarchy. Show the number of settings at each scope before creating the draft. Warn when narrower rules override a setting everywhere and offer to restore inheritance for that setting.
- Show the setting, observed values and reason behind whole-policy results. Separate missing VTY bindings from unrelated checks and summarize warning categories.
- Honor confirmed replacement of local policy, inventory and report files. Check the destination before committing the new file.

## [0.25.0] - 2026-12-31

### Added

- Configure repository layouts from Explorer or a consistency report. Preview scan exclusions, map folder names to custom fields and compare peers by combinations of those fields. Use mapped sites and roles when creating a hierarchy.
- Open the policy editor directly from the consistency report. Choose a scope before targeting a device, clear a selection without removing an override and preview inheritance on a device.
- Stage hierarchy setup before applying. Review coverage and new mismatches, switch between fleet, peer and device views, and undo the last in-memory application.

## [0.24.0] - 2026-12-30

### Added

- Build a version 3 policy with five levels of inheritance, a searchable inventory, affected-device counts and per-setting source labels. Convert existing choices into scoped rules and review the impact before saving version 3 JSON.
- **Edit Consistency Policy…** opens a draft editor for all 17 consistency settings across six platforms. The picker includes ordered AAA authentication, AAA authorization and SNMP security alongside each platform’s other supported settings. Edit exact sets, require absence or clear a requirement. Grouped policies support platform defaults and peer-group overrides.
- **Policy checks** identifies contradictory settings, redundant overrides and missing coverage. Resolve errors before saving, applying or importing. Warnings leave saving available.
- Inspect effective settings and group coverage in **Policy overview**. Compare setting and whole-policy impact side by side, then select a count to inspect source evidence and check the policy-only CLI exit code. Review the diff and undo draft edits before applying them to the active review or saving a new JSON policy with an optional attachment.

## [0.23.1]

### Changed

- The README now shows how to spot two campus switches using the old NTP server. Follow the 30-second walkthrough or use the still image and step-by-step instructions.

## [0.23.0]

### Added

- Compare grouping methods and check majority strength. Preview policy outcomes, navigate to evidence and revise expectations before export. Weak majorities filled automatically require acknowledgement.

## [0.22.0]

### Added

- Preview peer membership before applying a grouping method. Review platform defaults and peer-group overrides, then import or export the full grouping and expectations as a version 2 policy.
- Review declared management notices, SSH, AAA methods, session timeouts and SNMP security where supported. Open notice variants side by side in a trusted local workspace and approve an exact or template-based fingerprint with **Set as expected**.
- Keep new management settings with only empty observations out of policies filled from fleet majorities. Explicit expectations of absence remain available.

## [0.21.0]

### Added

- Select a platform group in mixed-capture consistency reviews, approve its settings and export a single-platform policy. Combined reports include all platform groups and current expectations.
- Include MikroTik RouterOS `.rsc` exports in folder scans. Switching platforms preserves your choices, and you can clear expectations if a platform disappears after refresh.

### Changed

- Find SentriFlow actions under the **SentriFlow** context submenu in Explorer and the editor. File and folder sanitisation and matching-file scans appear for eligible single selections in Explorer.

## [0.20.0]

### Added

- Compare IOS and IOS XE `server-private` IP endpoints inside TACACS+ and RADIUS groups. Matching named and global declarations retain their source lines and count once per device.
- Export a complete assessment, security results or configuration consistency from one saved-file review. Combined exports share the scan timestamp, current policy choices and device aliases.
- Display the captured hostname or filename in internal fleet evidence and retain the source path separately, even when hostnames repeat.
- Use the chart icon for **Export Report (HTML or Excel)…** and the braces icon for **Export Consistency Policy (JSON)…**. Choose internal, anonymised or executive detail when exporting a report.
- Open the exact VTY header missing an inbound ACL or the command referencing an undefined ACL from the consistency report and tree.
- Start a consistency check or import a saved JSON policy from the Command Palette or the Consistency welcome view. A fresh import asks for the policy file first, then an explicit folder or file selection. **Apply and scan** applies it to this report or remembers it for the exact selection after finding eligible peers. An open review also offers a window-wide default.
- See the majority DNS addresses and other observed values next to the approved sets. Distinguish an intentional requirement for no inbound VTY ACL from an unselected expectation.
- Review Cisco IOS and IOS XE configurations from Explorer in a searchable consistency report and a persistent tree. Inspect every variant, individual frequencies and unassessed settings, then open the source lines.
- Choose expected settings and export a JSON policy for the CLI. Use your selections alone or fill remaining settings from strict majorities.

### Changed

- Apply the Explorer scan's enabled rules, category filter, overrides and workspace suppressions when assessing saved files. From **Generate Report**, export the completed security scan or start a fresh combined review.
- Use the same local file checks for JSON policies and assessment reports. Export creates a new file and refuses to overwrite an existing destination.

## [0.19.3]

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

## [0.19.2]

### Changed

- The README, and so the Marketplace and Open VSX listings, opens its demo section with a short preview of fixing a Telnet finding that plays once and links to the full recording. Text links to the three full videos replace the table of thumbnails, so they stay available where a client does not animate images. The preview is served from www.sentriflow.com.au and the videos from docs.sentriflow.com.au, so the extension package does not grow.

## [0.19.1]

### Added

- The README, and so the Marketplace and Open VSX listings, shows three short captioned videos: fixing a Telnet finding, turning a folder scan into an executive HTML report, and sanitising a configuration copy before sharing it. The videos and their previews are served from docs.sentriflow.com.au, so the extension package does not grow.

## [0.19.0]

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

## [0.18.0]

### Added

- Choose **Generate Report** after **Scan Files or Folders** or **Scan Matching Files…** to export the same scan. Run **SentriFlow: Generate Assessment Report** for the active file. Both workflows support HTML and Excel.
- FortiGate checks from Fortinet's hardening guidance: static key ciphers left on (`FGT-SYS-007`), Diffie-Hellman exchanges below 2048 bits (`FGT-SYS-008`), no post-login banner (`FGT-SYS-010`), HTTPS and SSH administration on their default ports (`FGT-MGMT-010`), TLS older than 1.2 for HTTPS administration (`FGT-MGMT-012`) and an administrator account still named `admin` (`FGT-ADMIN-003`).
- FortiGate checks from the FortiOS 8.0 hardening guide: LDAP servers without LDAPS or STARTTLS, a CA certificate or the server identity check (`FGT-AUTH-001`), remote syslog or FortiAnalyzer logging without TLS or with low-strength ciphers (`FGT-LOG-002`), event, system or user authentication event logging turned off (`FGT-LOG-003`), SNMP communities that answer SNMPv1 or SNMPv2c (`FGT-MGMT-011`) and zones that allow traffic between their interfaces (`FGT-NET-004`).
- FortiGate checks for custom NTP servers without authentication (`FGT-SYS-009`) and OSPF interfaces without message-digest authentication or without a key for it (`FGT-ROUTE-001`), following the FortiOS 8.0.0 hardening guidance. Findings point to the server, OSPF interface or network entry and never repeat a key.
- Related controls for FortiGate rules in rule tooltips, finding hovers and framework grouping and filtering: 20 CIS FortiGate Benchmark mappings (7.4.x v1.0.1 and 7.0.x v1.4.0), six PCI DSS v4.0.1 mappings, among them the new requirement 8.3.6 for `FGT-MGMT-004`, and ten NIST CSF 2.0 mappings, among them the new subcategory PR.AA-05 for `FGT-ADMIN-001`.

### Changed

- `CISCO-BGP-005` is no longer listed under NIST CSF 2.0 PR.PS-04. Cisco documents logging to the buffer as off by default on most platforms, and IOS sends to no log host by default, so the rule passes devices that keep no log records.
- The NIST CSF 2.0 PR.AA-03 note for `ARUWLC-AAA-002` now says that the rule judges a RadSec profile by its key line and does not read its RadSec certificate settings.

### Fixed

- FGT-SYS-004 reports an administrator idle timeout above 15 minutes, down from 30, and follows the last `set admintimeout` or `unset admintimeout` line; an unset returns to the five-minute default. It also reports each access profile that overrides the global timeout (`set admintimeout-override enable`) with an `admintimeout` above 15 minutes or 0 (never times out).
- FGT-IF-002 reads the `allowaccess` list of each `config secondaryip` address and applies `set`, `select`, `append`, `unselect` and `unset` to the interface `allowaccess` list in order, as FGT-IF-001 does; the message names each setting that allows HTTP.
- FGT-POL-005 also reports policies that use the predefined `ALL_TCP` or `ALL_UDP` service and names each broad service it finds, reports a negated service list (`service-negate enable`) unless it holds ALL, since a negated ALL matches no service and is no longer reported, reports policy-based IPsec policies (`set action ipsec`) and NGFW `config firewall security-policy` entries that use the ALL service, follows the last `status`, `action` and `service` settings, and no longer reads `ALL` out of a quoted name such as `"ALL branch"`.
- FGT-ADMIN-001 reports an admin whose trusted hosts admit any address in any spelling, such as `0.0.0.0/0`, accepts `ip6-trusthost1` to `ip6-trusthost10` values as a restriction, and follows the last `set` or `unset` of each trusted host and `accprofile` setting.

## [0.17.2]

### Fixed

- NET-SVC-002 recognises the disabled source-routing default on IOS XE 26.1 and 26.2 and on Catalyst 9300 switches identified by a C9300- provision line running 17.12 or 17.18. Other 17.x and 26.x configurations with an omitted setting receive an informational check. Explicit enablement remains an error.
- NET-DOC-001 skips numbered AppGigabitEthernet ports used for Cisco application hosting. Ordinary switch ports still require descriptions.

## [0.17.1]

### Fixed

- Review sanitised folder copies one file at a time. See which source produced each copy, open it, and check why other entries were skipped. The review list stays in VS Code.

## [0.17.0]

### Added

- Create local sanitised configuration and folder copies from About, the Command Palette and context menus. Review the copies before sharing.

### Fixed

- Preserve tag types when grouping Rules view tags and explain filters with no matches.
- Explain why VS Code attaches a missing-setting finding to an existing line in the editor and the Cisco IOS walkthrough.

## [0.16.0]

### Added

- View Explorer scan coverage with per-file outcomes and reasons, and open or retry scans from the coverage list.
- Navigate introduced and resolved findings to the analyzed line in the candidate or baseline. Review unmatched findings and see the comparison policy in Output.

### Changed

- Show whether the vendor was detected, selected for the file, or supplied by settings. Choose or reset the vendor from the affected file.

## [0.15.0]

- Scan PAN-OS XML exports on open and from the Explorer. Scan a folder by filename pattern to include exports with custom suffixes.
- Identify SentriFlow actions in the editor context menu and offer vendor selection alongside scanning.

## [0.14.0]

### Added

- Compare the current configuration with a saved baseline and review introduced, resolved, and unchanged findings.

### Fixed

- Mark exports with no parsed statements as not analyzed, and explain when parser recovery leaves an analysis partial.
- Require two complete exports for baseline comparison and preserve existing editor diagnostics.

## [0.13.0]

### Added

- Open an editable Cisco IOS sample from the Getting Started walkthrough and follow a finding from detection through remediation.
- Open the official rule guidance from Quick Fix and read remediation first in the hover.
- Find the sanitised-configuration contribution guide under About in SentriFlow Settings.
- Show a partial-scan warning when Junos configuration group evaluation is incomplete, including scans with zero findings.

### Fixed

- Keep whole-file findings visible when checking a selection and identify selection findings separately.
- Explain unsupported configuration formats, including how to export Cumulus NVUE as commands.
- Include `running-config` and `startup-config` in recursive Explorer scans and accept explicitly selected files with other names.
- Show and run `NET-IP-001` on AOS-CX, AOS-Switch and Aruba WLC.

## [0.12.0] - 2026-12-11

### Fixed

- Mask quoted ArubaOS-Switch credentials and preserve masking when configuration excerpts omit surrounding lines.
- Improve rule results for flattened network configurations and FortiGate DNS, NTP, HA and VPN settings.

## [0.11.0] - 2026-12-10

Built with the SentriFlow engine and built-in rules 0.21.0.

### Added

- VyOS and EdgeOS checks for visible PPPoE passwords (`VYOS-SEC-002`) and dynamic DNS credentials (`VYOS-SEC-003`). Findings point to the password setting and redact its value.
- **SentriFlow: Explain Vendor Detection** shows the vendor evidence and any comparable alternative in the SentriFlow output. Open it from the Command Palette or the vendor status tooltip. It shows a manual override when one applies.

## [0.10.0] - 2026-12-07

### Breaking
- The extension no longer exports an API. `registerRulePack`, `registerRules` and the other functions that let another extension add, remove or switch rules are gone. Rules come from the built-in set and from your custom rule files.

### Changed
- Scans in the editor, on a selection and from the Explorer use the same pipeline as the command line tool.

### Removed
- The prompt and the warning that appeared when another extension's rule pack asked to disable rules, and the **Manage Vendors** item of the rule pack details menu. Turn a vendor off from the Rules view or with `sentriflow.packOverrides`.
- Setting `sentriflow.blockedPacks` and the Blocked packs field of the Settings view. Turn the built-in rules off with `sentriflow.enableDefaultRules` and custom rules with `sentriflow.customRules.enabled`. An existing entry naming the built-in pack (`sf-default`) or `Custom Rules` no longer turns those rules off, so they run after the update; use those two settings instead.

## [0.9.0] - 2026-12-06

Built with the SentriFlow engine and built-in rules 0.16.0, the same as `@sentriflow/cli` 0.16.0.

### Added
- The custom-rules completion and the bundled rules schema know the four top-level check types.

### Changed
- A Dell EMC Networking OS9 file that holds a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line is no longer scanned with the Cisco IOS rules: it gets the notice that its vendor could not be detected, because OS9 is not supported. Choose `cisco-ios` for the file to scan it as before.
- The suppression reason prompt asks for at least one letter or digit, as the suppression file requires.
- Findings now show the default SNMP community names `public` and `private` where they are the community value, and only there. Any other community name, and every other secret on the line, stays masked, and a password or key that happens to be spelled `public` or `private` is still masked.
- Findings now show words that are not secret values instead of masking them: password policy words such as the AOS-CX `password complexity` context and IOS `password encryption aes`, the AOS-Switch user level `all` in `password all`, and an SNMPv3 algorithm name with no key after it (VRP `authentication-mode sha`). A secret after any of these words stays masked.
- AOS-Switch statements written without indentation are read at the top level: a global statement such as `ip ssh`, `password` or `snmp-server` no longer takes the unindented lines after it, and a global-only statement ends an open `vlan`, `interface`, `router`, ACL or `area` block that has no indented body. Rules see these lines in flat and device text alike, so findings can be added or removed.
- An Aruba configuration is recognised as AOS-CX, AOS-Switch or ArubaOS from the platform with the most marker lines, not from the first marker, so one line that looks like another platform's no longer turns off the real platform's whole-configuration checks; on a tie, the platform whose first marker comes earlier wins.
- Banner rules now read the text of an unterminated banner whose first line holds only its delimiter (`banner login ^C` with no closing `^C`), up to the next blank line, comment line, block or line that starts with a lowercase letter. Every line after the banner is still checked as configuration, so an unterminated banner never hides the configuration that follows it.

### Fixed
- Suppression-file paths are resolved through symbolic links before they are written or matched, as the CLI does. An entry names a file's real location, and a scan through a linked file or folder applies the same entries as CI. Entries the extension wrote earlier under a link path no longer apply, so their findings show again.
- Extra spaces and tabs between the words of a statement, outside quoted text, no longer stop rules from matching it: a line written with repeated spaces or tabs is checked as if written with single spaces, so it can gain findings. The line text, line numbers and positions of findings are unchanged. Some Huawei VRP and Nokia SR OS checks still read the line as written.
- Vendor detection recognises brace-form VyOS configurations with no `;`-terminated statements (detected as Junos before), ArubaOS configurations whose only marker is a `version 6.x` or `version 8.x` line, and AOS-Switch exports whose header names a part number with two leading letters (`; JL322A Configuration Editor`); the last two were detected as Cisco IOS.
- **SentriFlow: Suppress...** in the Explorer now finds a path's workspace folder regardless of letter case on macOS and Windows, as scans do, so a path whose case differs from its folder's is no longer refused, and its entries go to the suppression file its scans read.

## [0.8.0] - 2026-12-05

Published to the Marketplace and Open VSX; earlier pre-releases 0.7.0 to 0.7.7 carried these changes for testing. Suppressions that cover all rules (`"ruleId": "*"`) and names with glob characters need `@sentriflow/cli` 0.15.0 or later in CI.

### Added
- Grouping by framework in the Rules view: `sentriflow.treeGrouping` `framework` (also in the Settings view) lists each pack's rules as Pack → Framework → Control → Rules for NIST Cybersecurity Framework 2.0 and PCI DSS v4.0.1, then a **No related controls** node with the pack's other rules. Only built-in rules have related controls: other packs, and custom rules that reuse a built-in rule's id, list their rules under **No related controls**. The PCI DSS node shows, as its first line, that its requirement titles are SentriFlow's own short labels. Framework and control nodes put their state first in the description and in the tooltip.
- **Enable** and **Disable** on framework and control nodes: Disable adds their rules to `sentriflow.disabledRules` (`sentriflow.customRules.disabledRules` for custom rules), Enable turns them fully on. A rule under several controls is one rule, so its other controls show *partly disabled*, or *disabled* when it was their only enabled rule.
- A built-in rule's tooltip in the Rules view and the hover on its finding list its related controls, with a link to each framework's page on the website.
- **SentriFlow: Filter by Framework...**, also a filter button in the Rules view title bar: a quick pick of **All rules**, NIST Cybersecurity Framework 2.0 and PCI DSS v4.0.1 that narrows the Rules view, under every grouping and in the By Tag section, to the rules related to the chosen framework's controls. It is stored in the new setting `sentriflow.frameworkFilter` (`all` by default, also in the Settings view), and the view's description names the active filter. It changes what the Rules view shows, not what is scanned. Under a filter, other packs and custom rules (which have no related controls) are hidden, labels show no rule counts, nodes keep the state of all their rules, pack, vendor and category tooltips say that their **Enable** and **Disable** also act on the rules the filter hides, and tag tooltips say that their state includes those rules. The tag-type filter applies on top of it. A value that names no framework shows all rules, with a warning.
- A scan you start yourself (**Scan Configuration** from the editor context menu, the Command Palette, the status bar item or the walkthrough, **Scan Selected Text**, or **Scan with SentriFlow** in the Explorer) now shows its results: a notification such as "SentriFlow: 3 findings in edge.cfg" with a **Show** button, or "SentriFlow: No findings in edge.cfg", and the Problems panel opens when there are findings. After an editor scan the cursor stays in the editor. Scans that run as you open, edit or save a file never open a panel or show a notification. An empty file, an untitled document, a document that is not a file on disk, a vendor that cannot be detected and a scan that fails each get their own message. **Select Vendor** and **Set as Network Config** scan the file again and say what they found the same way, and the notification's **Select Vendor** button and the vendor quick fix act on the file they are about; if that file has been closed, they say so instead of acting on another file.
- New setting `sentriflow.revealResultsOnScan` (default `true`, also **Open Problems After a Scan** in the Settings view): set it to `false` to keep the Problems panel closed after a scan you start. The notification and its **Show** button stay.
- **SentriFlow: Get Started**, in the Command Palette and in the `...` menu of the Rules view, opens the Get Started walkthrough.
- The Settings panel has an About section with the extension, engine and rule set versions, the number of built-in rules, a contact address (support@sentriflow.com.au) and links: Website, Documentation, GitHub, Email and **Get Started**.
- **SentriFlow: Suppress...** in the Explorer context menu, on configuration files, folders and workspace folders, one or several: pick the rules (those with findings there first, with how many, then **All rules**, then the other built-in rules), give a reason, and one whole-file entry per rule and path goes to `.sentriflow-suppressions.json`: the file's relative path, `<folder>/**` for a folder, `**` for a workspace folder. In a multi-root workspace each path goes to its own folder's file; paths outside every workspace folder are refused. The findings disappear at once, also from files scanned with **Scan with SentriFlow** that are not open.
- **All rules** writes a single `"ruleId": "*"` entry, which suppresses every rule for those paths (also rules added later). The Suppressions view shows it as **All rules — `<path>`**, and removes it like any other entry; **Remove** and **Clear** scan again the files the entries applied to, open or not, so their findings come back at once. A folder or workspace entry is listed under its pattern (`lab/**`, `**`). The CLI honours such entries from 0.15.0; 0.14.0 and earlier ignore them.
- A walkthrough step, **Suppress findings for a file or folder**, after **Read and handle a finding**.
- Suppressions for a file or folder whose name contains `*`, `?`, `[`, `]`, `{`, `}` or `\` are written with a backslash before that character (`lab\?/**`), from **SentriFlow: Suppress...** and from the quick fixes, so they apply to that path only. The CLI reads such entries from 0.15.0. CLI 0.14.0 and earlier, and this extension up to 0.7.6, read the backslash as a folder separator, so an entry for one rule does not apply to the path it names there and can apply to other paths instead (`lab\?/**` as `lab/?/**`). Upgrade the CLI to 0.15.0 before relying on such entries.

### Changed
- The Get Started walkthrough is rewritten as seven steps, each with a page of its own: open or paste a configuration, check the detected vendor, scan and find the results, read and handle a finding, suppress findings for a file or folder, turn rules on and off (grouping and Filter by Framework included), and custom rules and settings. Before, the side pages did not load (VS Code reported an error reading the markdown document). Each step checks itself off when you do what it describes, such as starting a scan, suppressing a finding or turning a rule off. The walkthrough opens by itself once, the first time the extension starts: after a new install, and once after updating to this version. Opening it keeps a file opened with a single click in its tab, so the walkthrough's buttons can act on it. The step ids changed, so earlier progress is not kept.
- `sentriflow.packVendorOverrides` is renamed `sentriflow.packOverrides`, and each pack entry now also holds `disabledCategories`. The old setting is not read; turn the vendors off again in the Rules view.
- A vendor switch now applies per file vendor, also in packs from other extensions: turning off `cisco-ios` stops a rule shared by IOS and NX-OS on IOS files only (such a rule was skipped only when all its vendors were off).
- `sentriflow.disabledRules` now also turns off custom rules, and `sentriflow.customRules.disabledRules` turns off a rule of any pack: both lists are one set of disabled rule ids.
- The By Tag section now lists the rules of a pack that is turned off, shown as disabled, instead of leaving them out.
- Pack nodes in the Rules view show the state of their rules (enabled, partly disabled or disabled), not only the pack switch. **Enable** on a pack that is turned off only turns it back on, keeping its vendor, category and rule switches; on a pack that is on but partly disabled it turns all its rules on, including rules disabled one by one. **SentriFlow: Show Rule Packs** and **Toggle Pack** do the same as the Rules view, and decide from the same state: **Disable Pack** on a pack from another extension now turns the pack off instead of turning off each of its vendors, and **Toggle Pack** enables a pack the Rules view shows as disabled.
- A pack from another extension named in `sentriflow.blockedPacks` is now registered turned off instead of refused, so it stays in the Rules view and **SentriFlow: Show Rule Packs** after a reload, shown as disabled, and **Enable** turns it back on. `registerRulePack` returns `true` for such a pack, and its rules count toward the limit of 2,000 rules from other extensions.
- The status bar and scan tooltips are now titled **SentriFlow**, the product name.
- **SentriFlow: Show Rule Packs** lists each pack with its state (enabled, partly disabled or disabled), as the Rules view shows it.
- The Settings view's pack switches and its Blocked packs field turn packs off and on through the same **Disable** and **Enable** as the Rules view. A switch shows the pack's state from its rules; `sf-default` entered in Blocked packs turns the built-in rules off with `sentriflow.enableDefaultRules`. The Settings view no longer writes pack or rule switches directly.
- An **Enable** that cannot turn anything on (because another rule pack asks to disable the rules, the pack is off, or a custom rule names no vendor) changes no setting and says why.
- **Scan Selected Text** says "SentriFlow: N findings in the selection" instead of "Selection scanned (vendor) - N errors, N warnings", counts findings of every severity, and uses the vendor chosen for the file with **Select Vendor**.
- **Scan with SentriFlow** in the Explorer says "SentriFlow: N findings in N files" instead of "Scanned N files - N errors, N warnings", counting findings of every severity in the files it scanned, and opens the Problems panel when there are findings. Files it did not scan (vendor not detected, over 500,000 characters, or an error) are no longer counted as scanned: the notification names them, for example "Not scanned: 1 file whose vendor could not be detected.", and they are always written to the SentriFlow output channel, which the notification's **Show Log** button opens. It also uses the vendor chosen for a file with **Select Vendor**, as Scan Configuration does.
- **Scan Configuration**, **Scan Selected Text**, **Select Vendor** and **Set as Network Config** act on the file you used last when the active tab is not a text editor (the Get Started page, for example). With no file open they say "SentriFlow: Open a configuration file first." **Set as Network Config** said nothing before; it now says what the scan found instead of "Language set to Network Config".
- **Suppress This Occurrence** and **Suppress Rule in This File** in a file outside every open folder now say to open the folder that holds the file before asking for a reason, instead of failing after it.
- Notifications, quick pick and input box titles and the status bar item now start with "SentriFlow" instead of "SENTRIFLOW" (for example "SentriFlow: No rules are disabled", **SentriFlow: Filter Rules by Framework** and **SentriFlow: 3** in the status bar). Messages and titles that had no prefix, such as "Created custom rules file" and **Filter Tags by Type**, have it too, and the custom rules file prompts now have a title.

### Fixed
- **Scan Selected Text** on a selection that does not start at line 1 now puts each finding on its own line. Line numbers were counted from the selection twice, so findings landed further down the file or were dropped.
- Turning off a vendor in the built-in `sf-default` pack now stops its rules in scans; it was saved but ignored.
- Turning off a category in the Rules view now works: its rules stop running and show as disabled under every grouping, and vendors and tags holding them show *partly disabled*.
- Enabling a vendor that is turned off in user settings now works while a folder is open: the Rules view writes the full value to the workspace settings instead of removing the workspace value.
- A custom rule with an empty vendor list (`"vendor": []`) shows as disabled, with the reason in its tooltip; it never runs.
- Turning off a pack now also stops its `disables` requests at once; they applied until the window was reloaded. Turning it back on restores them.
- **Enable** on the built-in or custom rules pack also takes its name off a hand-edited `sentriflow.blockedPacks`, and says so.
- The warning about rules that another rule pack asks to disable no longer names a pack that is turned off.
- After a pack is turned back on, its message counts rules still off for some of their vendors apart from rules that stay fully off.
- A built-in rule is listed in the Rules view only under the vendors whose scans run it, and only those vendors' switches change its state. `NET-IP-001`, which names the Aruba platforms that do not run it, no longer shows under them.
- The Rules view now redraws when `sentriflow.treeGrouping`, `sentriflow.showTagsSection` or `sentriflow.tagTypeFilter` changes; it kept the old layout until something else refreshed it.
- **SentriFlow: Filter Tags by Type...** with no folder open now writes to user settings; it failed because there were no workspace settings to write.
- A suppression is no longer written through a `.sentriflow-suppressions.json` that is a symbolic link; the action says so instead.
- Entries for the same rule and file that differ in `message` are separate: **Remove Suppression** on one keeps the other, and suppressing the whole rule is no longer refused as "already there". Suppressing again what an expired entry suppressed replaces that entry instead of saying it exists.
- A cancelled **Scan with SentriFlow** now counts only the files it scanned in "Scan cancelled (N/M files scanned)", and still writes the files it did not scan to the output channel.

### Removed
- Suppressions stored only in VS Code by versions before 0.6.0 are no longer read, and the **SentriFlow: Migrate Suppressions to Shared File** command and its prompt are gone. Only `.sentriflow-suppressions.json` and inline comments suppress findings.

## [0.6.1] - 2026-12-04

### Changed
- Store page rewritten for first-time visitors: what the extension checks, getting started, supported platforms and file types, and reference tables for every command and setting.
- New extension icon, gallery banner, homepage and issue tracker links. The display name is now "SentriFlow — Network Config Linter" and the description lists the supported vendors. The welcome walkthrough and one setting description were reworded to match.
- No change to the extension's behaviour, rules or settings.

## [0.6.0] - 2026-12-04

### Security
- **Custom JSON rules no longer execute code** - `expr` checks in custom JSON rules (`~/.sentriflow/rules`) are evaluated by a restricted expression interpreter instead of Node.js `vm`; affected versions <= 0.5.6. See the [security policy](https://github.com/sentriflow/sentriflow/blob/main/SECURITY.md).

### Added
- Bundles the 0.11.0 rule set: 569 rules, including the FortiGate, Juniper JunOS and Palo Alto PAN-OS rules ported in 0.8.0 and the Cisco IOS, Juniper, Arista and Aruba rules ported in 0.11.0. The rule, parser and vendor-detection changes are those of SentriFlow 0.11.0; see the [project changelog](https://github.com/sentriflow/sentriflow/blob/main/CHANGELOG.md).
- Built-in rule ids in the Problems panel link to `https://www.sentriflow.com.au/rules/<ID>/`. Rules from custom JSON rules and other extensions' rule packs keep a plain id.
- Rules that inspect many entries report one diagnostic per offending entry at its own line, instead of one for the first.
- **Inline suppressions** - `sentriflow-disable-next-line`, `sentriflow-disable-line`, `sentriflow-disable`/`sentriflow-enable` and `sentriflow-disable-file` comments in configurations hide the matching diagnostics, exactly as in the CLI. `RULE:word` silences one of several findings on a line; `sentriflow-enable RULE` also ends `RULE:word` ranges.
- **Migrate Suppressions to Shared File** command - Moves suppressions stored only in VS Code workspace state by earlier versions to `.sentriflow-suppressions.json` (offered once per workspace). Until migrated they still apply and are shown as "workspace only".
- JSON schema validation for `.sentriflow-suppressions.json`.
- Rule details list every selector of a rule that has several.

### Changed
- **Undetected vendors are reported instead of guessed** - When auto-detection finds no vendor, SentriFlow no longer scans the file as Cisco IOS. It shows an Information hint at line 1 (with a "Choose vendor for this file..." quick fix) and a "Vendor: undetected" status bar item; low-confidence detections show a hint too.
- **Parser warnings are visible** - Unbalanced braces, unterminated banners and set/brace format mixes now appear as Information diagnostics (source `sentriflow-parser`) at the affected lines.
- **Suppressions are shared with the CLI** - "Suppress This Occurrence" and "Suppress Rule in This File" now ask for a reason and write to `.sentriflow-suppressions.json` at the root of the workspace folder, which the CLI and CI honour when run from that folder. Commit the file to share suppressions with your team.

### Fixed
- `sentriflow.defaultVendor` offered `vyos-vyos`, which the engine does not recognise, so VyOS silently fell back to auto-detection; the option is now `vyos`. If you chose VyOS before, select it again.
- Diagnostics no longer go stale after editing a line inside a block: the incremental parser re-parses the whole edited section.

## [0.5.6] - 2026-01-17

### Fixed
- **Bulk Scan Respects Suppressions** - File Explorer "Scan with SentriFlow" now honors existing suppressions
- **Race Condition Prevention** - Suppress commands now validate file path matches active editor

### Changed
- **Activity Bar Reordering** - Suppressions panel moved below IP Addresses
- Internal: event emitters and subscriptions are disposed properly, `diagnostic.code` is handled with type guards, and `document.lineAt()` calls are bounds-checked

## [0.5.5] - 2026-01-17

### Added
- **Diagnostic Suppression System** - Suppress diagnostics without modifying config files:
  - **Line-level suppression** - Suppress specific occurrences on individual lines
  - **File-level suppression** - Suppress all occurrences of a rule within a file
  - **Hover tooltip actions** - Click "Suppress this occurrence" or "Suppress in file" links
  - **Quick fix menu** - Use Cmd+. / Ctrl+. to access suppression actions
  - **Suppressions TreeView** - View and manage all active suppressions in dedicated panel
  - **Bulk operations** - Clear all suppressions for a file or entire workspace
  - **Persistence** - Suppressions survive VS Code restarts (stored in workspace state)
  - **Content-based tracking** - Line suppressions track content hash, not line numbers
- **Status bar suppression indicator** - Shows active suppression count in tooltip
- **Context key** - `sentriflow.hasSuppressions` available for keyboard shortcut when clauses

### Changed
- Internal: suppressions are managed by a dedicated service that drives the Suppressions view and the quick fix menu

## [0.5.4] - 2026-01-16

### Added
- **Per-Document Vendor Override** - Manual vendor selection now persists per file:
  - Select vendor via status bar or command palette → applies only to current file
  - Switching to another file uses auto-detection (unless that file also has an override)
  - Returning to a file with override restores your vendor choice
  - Status bar shows "(override)" indicator when per-document override is active
  - Overrides persist across VS Code sessions (stored in workspace state)

### Changed
- **Immediate Status Bar Updates** - Vendor selection now updates status bar instantly without requiring editor switch

## [0.5.3] - 2026-01-16

### Fixed
- **Manual Vendor Selection Ignored** - Fixed bug where manually selecting a vendor was overridden by auto-detection. The scanner was passing vendor ID as a raw string instead of converting it to a VendorSchema object, causing the parser to fall back to default behavior.

## [0.5.2] - 2026-01-13

Maintenance release.

## [0.5.0] - 2026-01-11

### Changed
- **Major Internal Refactoring** - Modularized extension.ts (5,200+ lines) into organized modules:
  - `commands/` - Scanning, rules, packs, and custom rules commands (6 modules)
  - `services/` - Scanner, rule manager, and pack manager
  - `handlers/` - Event handlers (editor, config, file watcher)
  - `state/` - Centralized singleton state management
  - `ui/` - Status bar management
  - `utils/` - Helper functions
- **Improved Code Organization** - All 29+ command handlers extracted to specialized modules
- **Better Maintainability** - No circular dependencies, cleaner separation of concerns; bundle size unchanged
- **Custom Rules System Directory** - Custom rules now stored in system directory instead of workspace:
  - Unix/macOS: `~/.sentriflow/rules/`
  - Windows: `%USERPROFILE%\.sentriflow\rules\`
  - Rules are shared across all workspaces

### Fixed
- **Pack Toggle Icon Not Updating** - Fixed DEFAULT_PACK_NAME mismatch that caused enable/disable toggle to not update tree view icon
- **Custom Rules Pack Toggle** - Custom Rules pack now properly responds to enable/disable toggle with correct icon state
- **Custom Rules Pack Visibility** - Pack now shows as disabled instead of disappearing when custom rules are disabled


## [0.4.0] - 2026-01-11

### Added
- **Custom JSON Rules** - Create organization-specific validation rules without TypeScript:
  - Load custom rules from `.sentriflow/rules/*.json` files in your workspace
  - Full JSON schema validation with IntelliSense support
  - Auto-completion for vendors, properties, check types, and helper functions
  - File watching with live reload on changes
  - Custom rules override built-in rules with the same ID
  - Duplicate rule ID warnings with detailed output panel
  - Debounced file watcher for rapid saves
- **Custom Rules Management Commands**:
  - "Create Custom Rules File" - Create new rule file from command palette or tree view title bar
  - "Copy Rule to Custom" - Copy any rule to custom rules file (context menu)
  - "Edit Custom Rule" - Open source JSON file and navigate to rule definition (context menu)
  - "Delete Custom Rule" - Remove rule from source file with confirmation (context menu)
- **Enable/Disable Custom Rules** - Toggle custom rules on/off with inline icons, same as built-in rules
- **Smart Rule Copying** - When copying a custom rule, preserves the full JSON including check logic; built-in rules get a template placeholder
- `sentriflow.customRules.enabled` setting - Enable/disable custom rules loading (default: true)
- `sentriflow.customRules.disabledRules` setting - List of custom rule IDs to disable

### Fixed
- **Custom Rules Not Applied Immediately** - When editing a custom rules JSON file, config files are now rescanned immediately instead of waiting until you switch editors
- **Blocked Packs Still Scanning** - Packs in `blockedPacks` setting were not being excluded from scans
- **Custom Rules Pack Disappearing** - Pack no longer disappears from tree when all custom rules are disabled
- **Disabled Custom Rules Not Tracked** - Custom rules now properly show disabled state in tree view

### Security
- **XSS Prevention** - Removed `isTrusted` and `supportHtml` from hover markdown to prevent XSS
- **Secure Nonce** - Replaced `Math.random()` with `crypto.randomBytes()` for the Settings view's CSP nonce

### Changed
- **Tags Caching** - The By Tag section is cached, so the Rules view refreshes faster
- Internal: rule sorting and comma-separated rule id parsing share common helpers

## [0.3.6] - 2026-01-08

### Added
- **Persistent Debug Setting** - New `sentriflow.debug` setting that persists across window reloads:
  - Enable via Settings UI or "Toggle Debug Logging" command
  - Setting and command stay synchronized
  - Output channel auto-opens when debug is enabled

## [0.3.5] - 2026-01-06

### Added
- **Bulk Scanning from Explorer** - Right-click context menu support for scanning folders and multiple files:
  - Scan entire folders recursively for network configuration files
  - Multi-select support for scanning multiple files at once
  - Progress notification with cancel button
  - Results displayed in Problems panel with summary toast
  - Supports 15 config file extensions (.cfg, .conf, .ios, .junos, .nx-os, etc.)

### Changed
- **Packs Settings UI** - Improved settings interface:
  - Added blocked packs input field
  - Blocked packs now reload immediately on setting change

## [0.3.2] - 2025-12-29

### Added
- **IP Address Range Filtering** - Filter out special IP ranges from extraction results:
  - New `sentriflow.ipAddresses.filterSpecialRanges` setting
  - Toggle in Settings webview panel
  - When enabled, filters out loopback, multicast, reserved, broadcast, and documentation ranges
  - Keeps only public, private, and CGNAT addresses

## [0.3.0] - 2025-12-29

### Fixed
- **Tags View Pack Filtering** - Tags section now only shows rules from enabled packs, properly respecting `enableDefaultRules` and `blockedPacks` settings

## [0.2.3] - 2025-12-27

### Fixed
- **TreeView Unique IDs** - Fixed "Data tree node not found" error by adding unique IDs to tree items
- **Logging Separation** - Split logging into `logInfo()` (always visible) and `log()` (debug only) for cleaner output

## [0.2.2] - 2025-12-26

### Added
- **IP Addresses TreeView** - New dedicated "IP Addresses" panel in the Activity Bar that automatically extracts and displays all IP addresses and subnets from the current file:
  - Organized by type: IPv4 Addresses, IPv6 Addresses, IPv4 Subnets, IPv6 Subnets
  - Network addresses from subnets are included in the Addresses lists (e.g., `10.0.0.0` from `10.0.0.0/24` appears in IPv4 Addresses)
  - Click any IP to copy it to clipboard
  - "Copy All" button in the view title to copy all IPs at once
  - "Copy All" button on each category to copy only that category (e.g., just IPv4 Subnets)
  - Automatically updates when switching between files
- **Hover Provider** - Hovering over diagnostics now shows rich tooltips with:
  - Rule ID and category with severity icons
  - All typed tags with their types and scores
  - Full description and remediation guidance
  - OBU and owner information
- **Multi-Diagnostic Hover** - When multiple diagnostics are stacked on the same line, hovering now shows details for ALL violations, not just the first one
- **Category Filter Command** - New `SENTRIFLOW: Filter Diagnostics by Category` command to filter diagnostics by rule category
- **Enhanced Diagnostic Messages** - Diagnostic messages now include rule ID and category: `[RULE-ID] (category) message`

### Changed
- Diagnostic format updated to include category information for better filtering
- IP address commands moved from context menu to dedicated Activity Bar panel for better UX

### Removed
- `Copy IP Addresses` and `Show IP Addresses` context menu items (replaced by IP Addresses TreeView)

## [0.2.1] - 2025-12-25

### Added
- **Typed Tags** - Tags now have a `type` field for multi-dimensional categorization:
  - `security` - Security vulnerabilities and hardening (e.g., vlan-hopping, access-control)
  - `operational` - Operations and monitoring (e.g., logging, metrics)
  - `compliance` - Compliance frameworks (e.g., nist-ac-3, pci-dss)
  - `general` - General categorization (e.g., best-practice, deprecated)
- **Tag Type Filter** - New `sentriflow.tagTypeFilter` setting to filter tags by type in the tree view
- **Filter Tags Command** - New `SENTRIFLOW: Filter Tags by Type...` command for quick filtering via Command Palette
- **Tag Tooltips** - Hovering over a tag in the tree view now shows its type and score (if set)
- **Settings Panel Update** - Tag Type Filter dropdown added to the Settings webview panel

### Changed
- "By Security Tag" section renamed to "By Tag" to reflect support for all tag types
- Tags are now displayed with their type in tooltips (e.g., `[security]`, `[operational]`)

## [0.2.0] - 2025-12-25

### Added
- **Activity Bar with Rules TreeView** - Dedicated SentriFlow icon in the Activity Bar with a hierarchical view of all rules organized by Pack > Vendor > Rule
- **Security Tags Section** - New collapsible "By Tag" section in the TreeView that groups rules by their typed tags (e.g., `vlan-hopping`, `access-control`, `network-security`). Rules with multiple tags appear under each tag they belong to.
- **Flexible Tree Grouping** - Configure how rules are organized in the tree view:
  - `Vendor > Rules` (default)
  - `Category > Rules`
  - `Category > Vendor > Rules`
  - `Vendor > Category > Rules`
- **1-Click Rule Toggle** - Enable/disable rules, vendors, or entire packs directly from the TreeView with inline toggle icons
- **Settings Webview Panel** - Visual configuration interface for all settings without editing JSON
- **Direct Commands for Rule Management**:
  - `SentriFlow: Disable Rule...` - Fuzzy search to find and disable any rule
  - `SentriFlow: Enable Disabled Rule...` - Re-enable previously disabled rules
  - `SentriFlow: Enable/Disable Pack...` - Toggle entire rule packs
  - `SentriFlow: Enable/Disable Vendor...` - Toggle vendors within packs
  - `SentriFlow: Show All Disabled Items` - View summary of all disabled packs, vendors, and rules
  - `SentriFlow: Show Rules Panel` - Focus the Rules TreeView
- **Enhanced Status Bar Tooltips** - Rich markdown tooltips with:
  - Clickable links to common actions
  - Disabled rules count
  - Current vendor and scan status
- **Context Menu Actions** - Right-click on TreeView items for:
  - Toggle Enable/Disable
  - Copy Rule ID (for rules)
  - View Details
- **New Settings**:
  - `sentriflow.treeGrouping` - Choose how to organize rules in the tree view
  - `sentriflow.showTagsSection` - Toggle the "By Tag" section visibility

### Changed
- Rule management is now accessible in 1-2 clicks instead of 5+ clicks through nested menus
- Settings can be configured visually without editing `settings.json`
- TreeView automatically refreshes when settings change
- Categories and security tags are now treated as separate concepts (tags no longer used as fallback for missing categories)

## [0.1.7] - 2025-12-24

### Fixed
- Support comma-separated rule IDs in `disabledRules` setting

### Changed
- Version bump for all workspace packages

## [0.1.6] - 2025-12-22

### Changed
- Documentation clarification: SentriFlow checks configurations against security and operational rules; it does not check syntax

## [0.1.5] - 2025-12-21

### Added
- CI workflows for VS Code Marketplace publishing

### Fixed
- Skip scanning virtual documents from git extensions

## [0.1.4] - 2025-12-20

### Added
- Setting to disable individual rules
- Comma-separated values support in `disabledRules` setting

### Changed
- Updated README with actual settings and features

## [0.1.3] - 2025-12-20

### Changed
- Build system switched to Bun
- Fixed CLI usage examples in documentation

## [0.1.1] - 2025-12-19

### Fixed
- Normalized package.json fields per npm standards

## [0.1.0] - 2025-12-19

### Added
- Initial release
- Real-time compliance validation for network configurations
- Support for 12+ network vendors (Cisco IOS/NX-OS, Juniper, Arista, Aruba, Fortinet, Palo Alto, and more)
- 100+ built-in compliance rules
- Auto-detection of vendor from configuration content
- Rule pack registration API for third-party extensions
- SARIF export support
- Status bar indicators for scan results, vendor, and active rules
- QuickPick menus for vendor selection and pack management
