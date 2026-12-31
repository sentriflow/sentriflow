# Changelog

All notable changes to @sentriflow/cli will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.34.0] - 2026-12-31

### Added

- Validate approved banner and message templates in version 1, 2 and 3 consistency policies. Keep template names, wording and sample hostnames out of scan workers, results and saved reports.

## [0.33.0] - 2026-12-31

### Added

- Support optional version 3 policy precedence and enforcement in the CLI and assessment reports. Show the winning scope and distinguish overridden rules from rules blocked by enforcement.

### Fixed

- Report fully overridden hierarchy settings during policy validation and include the updated Cisco IOS consistency parser.

## [0.32.0] - 2026-12-31

### Added

- Apply `.sentriflow-layout.json` during directory scans. Set `--layout` for a reviewed file or use `--no-layout` to disable discovery. Inspect mapped groups and skipped paths in human and JSON output.

### Changed

- Separate platform peer comparisons from version 3 policy checks in human output. Show checked, unchecked and unavailable inventory members in the CLI, HTML and Excel. An empty hierarchy shows that no requirements are defined. JSON fields and exit codes are unchanged.

## [0.31.0] - 2026-12-30

### Added

- Validate and enforce version 3 policies with Global → Vendor → Site → Role → Device inheritance. CLI output and fleet reports show the source scope of effective settings.
- Use `--validate-policy <file>` to check a policy separately. Directory scans with `--consistency-policy` reject conflicts before scanning and include coverage diagnostics in `policyValidation`.

## [0.30.0] - 2026-12-30

### Added

- Consistency output includes grouping comparisons and majority strength. Policy scans include unique device totals, per-setting results and coverage gaps in `policyImpact`.

## [0.29.0] - 2026-12-29

### Added

- Use `--peer-group-by` for explicit peer grouping. Enforce version 2 policies with platform defaults and group overrides, and see the effective expectation in fleet reports.
- Report declared management notices, SSH, AAA methods, session timeouts and SNMP security where supported. Use `--consistency-policy` to enforce approved settings and exact or template-based notice fingerprints from VS Code.

## [0.28.0] - 2026-12-29

### Added

- Compare explicit endpoint settings by platform with `--consistency`. Use `--consistency-policy` to enforce one supported platform’s expected sets, including in mixed-platform scans.
- Discover MikroTik RouterOS `.rsc` exports in directory scans. Keep mixed-platform evidence separate in JSON, HTML and Excel.

## [0.27.0] - 2026-12-29

### Added

- Compare IOS and IOS XE `server-private` IP endpoints inside TACACS+ and RADIUS groups. Matching named and global declarations retain their source lines and count once per device.
- Choose the content of saved reports with `--report-scope complete|security|consistency`. Existing scan output and policy gates remain independent of the selected scope.
- Show fleet counts alongside rule results on the combined HTML overview and Excel Brief. Internal fleet evidence separates device hostnames or filenames, source paths and inventory IDs.
- Add fleet consistency to HTML and Excel assessments when a directory scan uses `--consistency` or `--consistency-policy`. See peer agreement, policy matches and coverage gaps in the chosen report audience.
- Show missing inbound VTY bindings and undefined ACL references by device and range in human and JSON consistency reports, including switches with partial coverage.
- Use `-D <directory> --consistency` to compare Cisco IOS and IOS XE peer settings in human or JSON output. The report shows every observed set, device frequencies, source lines and reasons for unassessed settings. Optional inventory `peerGroup` labels separate sites or roles. The advisory comparison leaves rule gates unchanged.
- Use `--consistency-policy <file>` to enforce explicit Cisco IOS expected sets, including policies exported from the VS Code **Current expected settings only** and **Fill settings without an expectation from fleet majorities** workflows. Enforcement checks the saved sets independently of peer majorities and existing rule gates.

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

- Use `--report` to save HTML or Excel assessments alongside normal scan output. Choose internal, executive or anonymised detail.
- FortiGate checks from Fortinet's hardening guidance: static key ciphers left on (`FGT-SYS-007`), Diffie-Hellman exchanges below 2048 bits (`FGT-SYS-008`), no post-login banner (`FGT-SYS-010`), HTTPS and SSH administration on their default ports (`FGT-MGMT-010`), TLS older than 1.2 for HTTPS administration (`FGT-MGMT-012`) and an administrator account still named `admin` (`FGT-ADMIN-003`).
- FortiGate checks from the FortiOS 8.0 hardening guide: LDAP servers without LDAPS or STARTTLS, a CA certificate or the server identity check (`FGT-AUTH-001`), remote syslog or FortiAnalyzer logging without TLS or with low-strength ciphers (`FGT-LOG-002`), event, system or user authentication event logging turned off (`FGT-LOG-003`), SNMP communities that answer SNMPv1 or SNMPv2c (`FGT-MGMT-011`) and zones that allow traffic between their interfaces (`FGT-NET-004`).
- FortiGate checks for custom NTP servers without authentication (`FGT-SYS-009`) and OSPF interfaces without message-digest authentication or without a key for it (`FGT-ROUTE-001`), following the FortiOS 8.0.0 hardening guidance. Findings point to the server, OSPF interface or network entry and never repeat a key.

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

- `--compare <baseline>` compares findings from two complete exports in human or JSON output.
- `--gate-rule <id>` makes selected rules affect the severity gate while retaining advisory findings.
- `--provenance` reports CLI, core and bundled rules versions, rule selection and scan policy.
- `--inventory <path>` reports directory scan coverage and capture freshness.

### Fixed

- Return exit code 2 for unsupported exports, missing batch inputs, exports without parsed statements and parser recovery that leaves analysis incomplete.

## [0.23.1] - 2026-12-12

### Fixed

- Junos scans evaluate active statements marked as protected, and `sanitize` masks credentials in protected statements.

## [0.23.0] - 2026-12-12

### Added

- Report partial Junos group evaluation in scan output and return exit status 2 for an incomplete scan.
- VyOS and EdgeOS checks for visible PPPoE passwords (`VYOS-SEC-002`) and dynamic DNS credentials (`VYOS-SEC-003`). Findings point to the password setting and redact its value.

### Fixed

- File and directory scans accept relative paths with Windows separators on POSIX and give Docker path guidance for Windows drive paths.
- Directory scans include XML by default. An explicit `--glob` overrides the extension filter.
- JSON and SARIF IP summaries report and deduplicate IPv4 and IPv6 subnets by network address.
- `sanitize` masks Slack and Discord webhook credentials and more dense tokens while preserving element and attribute names in recognised PAN-OS XML.
- Built-in FortiGate checks apply the final NTP and administrator lockout and strong-crypto settings, including resets.
- Built-in Junos checks read SSH protocol versions across continuation lines and warn about conflicting source-quench settings. The NX-OS NTP finding reports disabled global authentication when an NTP source is configured.
- Run `NET-IP-001` on AOS-CX, AOS-Switch and Aruba WLC in single-file scans and when a vendor is specified.

## [0.22.1] - 2026-12-11

### Fixed

- Respect FortiGate hostname and DNS resets and ignore unrelated DNS and HA blocks.

## [0.22.0] - 2026-12-11

### Fixed

- Mask quoted ArubaOS-Switch credentials and preserve masking when configuration excerpts omit surrounding lines.
- Improve rule results for flattened network configurations and FortiGate DNS, NTP, HA and VPN settings.

## [0.21.0] - 2026-12-10

### Added

- `--explain-vendor` prints vendor evidence, source line numbers and any comparable alternative to stderr during a scan.

### Fixed

- `sanitize --keep-text` masks recognised values inside supported Net-SNMP and Junos comments, bounded Junos block-comment openers, complete quoted descriptions, RouterOS notes and supported compact banners.
- The sanitiser preserves the parser-owned Junos `inactive:` marker, masks credentials in documented SR OS SNMP user forms, and keeps the delimiters of a single complete multiline `password` CDATA body directly under PAN-OS `config` when its lines fit the sanitiser limit.
- The sanitiser preserves quote delimiters and replays identical output for supported RouterOS `/user add` continuations.

## [0.20.0] - 2026-12-09

### Breaking

- Findings, masked text and the sanitiser mask more words that are secrets in context; SARIF `primaryLocationLineHash` values change on those lines (0 of 51,124 failed results on the test corpus).
- `sanitize --keep-text` now replaces recognised secrets in comments and supported banners. Commented-out Net-SNMP directives, `ike-key` and `community-name` can still expose values.

### Security

- The CLI inherits the core masking fixes for keys after type, marker, index and option words, values that run over lines, secrets in deactivated Junos blocks and in Junos communities outside `snmp`, OSPFv3 IPsec keys, supported Net-SNMP directives and values read across two listed statements. These fixes apply to output, the sanitiser and SARIF fingerprints. The sanitiser also replaces recognised secrets inside supported banners and comments (`sanitize --keep-text`) and a name ending in base64 padding wherever it stands. Check EXOS and SR OS `authentication … privacy` lines before sharing. If the authentication key looks like a keyword, both keys can remain visible.

## [0.19.1] - 2026-12-09

### Security

- Ships `@sentriflow/core` 0.19.1: an SNMPv3 key or other secret spelled like a keyword (`auth md5 example-auth-key`), an EXOS key after its key number and the keys of a Net-SNMP `createUser` line are masked in output, the sanitiser and SARIF fingerprints.

## [0.19.0] - 2026-12-08

### Breaking

- SARIF `primaryLocationLineHash` values change for lines whose secret depends on their section (an SNMP community block, a value below a bare secret keyword, also when other statements share its line), for quoted lines whose finding's node id is masked, for `set` lines the parser cuts into several statements (a VyOS `set … password <v>` line now hashes `password ****`), and for every finding after a lone carriage return, whose line SARIF now numbers as the parser does. The scan masks each line, in context and as it reads alone (21 of 51,124 fingerprints on the test corpus against 0.18.0). `buildSarif` and `generateSarif` take `maskedLines` in place of `sourceText`, and `FileResults.maskedLines` replaces `FileResults.content`. GitHub Code Scanning shows such an alert as closed and opened once.

### Security

- A SARIF fingerprint no longer hashes a secret written below a bare secret keyword (Junos `secret { <value>; }`) as written, also when other statements share its line, and no longer holds a secret that only the line's section or node id marked when a quote on the line made another word read as a value. A file with a lone carriage return no longer has a neighbouring line, secret included, hashed in place of the reported one.

## [0.18.0] - 2026-12-07

### Changed

- Every scan path uses the same pipeline function; a multi-file scan builds its rule index once per vendor instead of once per file.

## [0.16.0] - 2026-12-06

### Added

- Inline directives naming an unknown rule ID print `Warning: <file> line N: unknown rule ID "<id>" in sentriflow-<kind>` in every scan mode, scan workers included; every built-in rule of every vendor and every rule from the packs and rules files given counts as known, before vendor filtering and disable lists.

## [0.15.0] - 2026-12-05

### Added

- **`sentriflow version`:** prints the CLI, core engine and Node.js versions and the number of built-in rules. `-v` or `--vendor` without a value keeps its error and exit code and now adds a hint (the same hint follows an unknown vendor given with `-v` when scanning one file or stdin, with `sanitize`, or with no file; directory and multi-file scans report the unknown vendor per file, without it) that `-v` is short for `--vendor` and the version is printed by `-V`, `--version` or `sentriflow version`. `sentriflow --help` starts with the version. `-V` and `--version` are unchanged and still print the bare version number. A file named `version` in the current directory is scanned as `./version`, like `sanitize`.
- **`"ruleId": "*"` in `.sentriflow-suppressions.json`** suppresses every rule for the entry's files (through `@sentriflow/core`): suppressed findings do not count towards `--fail-on`, and SARIF marks each with an `external` suppression and the entry's reason. A `reason` is still required. 0.14.0 and earlier ignore such an entry.
- **Escaped names in `.sentriflow-suppressions.json`** (through `@sentriflow/core`): `\` before `*`, `?`, `[`, `]`, `{`, `}` or `\` makes it literal, so an entry can name a file or folder such as `lab?` exactly. 0.14.0 and earlier read the escaping backslash as a folder separator, so such an entry for one rule does not apply to the path it names there and applies to other paths instead (`lab\?/**` reads as `lab/?/**`); upgrade before relying on such entries. On Linux and macOS a backslash in a file name is part of the name. A folder whose name starts with two dots (`..lab`) is now inside the suppression file's directory; such entries were ignored.

### Changed

- **A `\` separator right before `*`, `?`, `[`, `]`, `{`, `}` or `\` in a suppression-file `file` value is now an escape** (through `@sentriflow/core`): `configs\*.cfg` and `sub\**` no longer match `configs/r1.cfg` or `sub/deep/r1.cfg`; write `configs/*.cfg` and `sub/**`.
- **`sentriflow -v <file>` or `-v <unknown>` with nothing else** now reports the unknown vendor with the hint and exits 2; it printed the help and exited 0.

## [0.14.0] - 2026-12-05

See the root CHANGELOG for the rule changes in this release. Several rules now report settings that are missing, and some findings changed level, so `--fail-on` results can change (see Breaking there).

## [0.13.0] - 2026-12-04

See the root CHANGELOG for the new NX-OS rules, the rules that now also run on NX-OS, and the parser and vendor-detection changes. They can raise new findings on NX-OS configurations (see Breaking there).

## [0.12.0] - 2026-12-04

### Breaking

- **The CLI no longer loads a built-in default plugin;** plugins load only from `SENTRIFLOW_PLUGINS`. No plugin is loaded when it is unset or empty.

### Changed

- **A `--pack` file that is not a JS/TS module** (`.js`, `.ts`, `.mjs`, `.cjs`) and that no plugin loader claims is reported as `unsupported pack format: <file>` (it was a `Failed to load pack …` error naming the invalid file extension); the exit code is 2, as before. A programmatic `resolveRules` caller that passes `strictPacks: false` now gets this error instead of a warning and a skipped pack.

## [0.11.0] - 2026-12-04

See the root CHANGELOG for rule, parser and vendor-detection changes.

### Added

- **`sentriflow sanitize <file>`** prints a copy of a config with passwords, keys, SNMP communities, PPPoE and dynamic-DNS credentials, public IP addresses, MAC addresses, serial numbers and host names replaced by stable placeholders (the same value gets the same placeholder throughout the file). Structure and statement order are kept, and so are private, loopback, link-local and documentation addresses, public NTP pools and DNS resolvers, AS numbers, factory-default account names, the SNMP communities `public`, `private`, `community`, `snmp` and `default`, and the names of interfaces, VLANs, VRFs, zones, policies and objects. The report of what was replaced goes to stderr: it counts replacements by category and never shows a value; `-q, --quiet` suppresses it (notices and errors still print). `--keep-text` keeps descriptions, remarks, comments and banners (a config you contribute is sanitised without it); `-v <vendor>` sets the platform. A line longer than 16 KiB is replaced whole. A value that stands where a secret stands is replaced even when it looks like a placeholder already (`$WINTER_2024`, `xxxx`, `removed`, `<anything>`, `****`), since it can be the real password: it becomes `$SF_SECRET_N` or `<sf-secret-N>`, which rules skip as they skipped the value. Also replaced where a statement names them: PPPoE, dial-out and dynamic-DNS user names, static host entries (`ip host`), a person's `full-name`, the values of certificate subjects and LDAP distinguished names (organisation, unit, common name, domain components; the country code is kept), chassis and appliance serial numbers, and call-home contact data (street address, telephone number, customer, site and contract ids). A sanitiser can miss a secret it does not know: read the output before sharing it.
- SARIF rule descriptors link each built-in rule to `https://www.sentriflow.com.au/rules/<RULE-ID>/`: `helpUri` is the address, and `help` gives the remediation, a blank line and the link (only the link when a rule has no remediation). Custom rules and rule packs get no link, even when their id is shaped like a built-in one.

### Changed

- Set-form text with only statements that both VyOS and Junos write now gets the low-confidence vendor warning (`Use -v <vendor> to set it explicitly`).

### Known issues

- An unknown secret format can be missed by the sanitiser. Your own reading of the output is the check before you share a config.
- The sanitiser can miss a long unknown key when no keyword such as `password` or `key` stands before it: a passphrase or key that is a word followed only by digits (`MySuperSecretPassphrase2024`), a base64url string with many `-` or `_` (about 17% of random 24-character ones), and a token inside a URL path. A value after a secret keyword is replaced whatever its shape.

## [0.10.0] - 2026-12-02

### Breaking

- Requires Node.js 22 or later (`engines.node: ">=22"`, was `>=18.0.0`; decision 0017). The bundle targets `node22`. Bun, the standalone binaries and the Docker image are unaffected.

### Added

- `--jobs <n|auto>`: parallel scanning in worker threads for directory and multi-file scans, with output identical to `--jobs 1`. Works in the npm package, the Docker image and the standalone binaries. Default 1. A worker that cannot start falls back to a serial scan with a note; a worker that fails mid-scan exits 2.
- `--changed-only [git-ref]` (with `-D`): scan only changed files (default ref `origin/HEAD`, else `HEAD`). Exits 2 outside a git repository, for an unknown ref, or when a shallow clone lacks the history; exits 0 with an empty report when no configuration changed.

### Changed

- `xml` is not a default `-D` extension; use `--extensions xml,...` for PAN-OS XML exports (see README).
- SARIF fingerprints hash the reported line with its secret words masked and the words around them kept.

### Fixed

- Output piped to another program is complete when the exit code is 1 or 2 (Node cut it at the pipe buffer, often 64 KiB).
- Very large JSON/SARIF reports no longer exit 2 with "An unexpected error occurred" under Node; they are written in pieces, byte-identical to before.
- `-D` scans files in path order (character-code sort) on every runtime and filesystem.

## [0.9.0] - 2026-12-02

See the root CHANGELOG for rule, parser and vendor-detection changes (540 rules; a file whose vendor is now detected as unsupported, such as IOS-XR, exits 2 with `-v auto`).

### Changed
- An unknown `--list-format` value exits 2 and lists the allowed formats (table, json, csv) instead of silently printing the table. Format names are case-insensitive, so `--list-format JSON` now prints JSON.

## [0.8.0] - 2026-12-02

See the root CHANGELOG for rule and engine changes.

### Breaking
- **CLI: a plugin that fails to load exits 2.** A module named in `SENTRIFLOW_PLUGINS` that throws on load used to print a warning and continue without it.
- **CLI: `--rules` with an invalid entry exits 2** (it skipped the entry with a warning), like `--pack` and `--json-rules`. Config `rules` entries were already rejected.
- **CLI API: `loadPlugins()` no longer takes a `warn` option**; plugin load failures throw `PluginLoadError` (exit 2).
- **SARIF fingerprints change once** (they now include the finding message), so GitHub code scanning re-opens existing alerts as new ones after upgrading.

### Added
- Suppressions: inline `RULE:word` and a suppression-file `message` field target one of several results on a line (a bare rule id still suppresses all of that rule's results on the line).

### Changed
- SARIF `primaryLocationLineHash` now includes the finding's message (digits ignored), so results on one line are told apart and stay stable; absent-config findings (new `RuleResult.absent`) hash without the anchor line. Existing code-scanning alerts get new fingerprints once.
- An unknown `-f`/`--format` value exits 2 and lists the allowed formats (json, human, sarif) instead of silently printing JSON. Format names are case-insensitive.

### Fixed
- Plugin load errors name the plugin as written in `SENTRIFLOW_PLUGINS`, without absolute paths or stack frames; `describePackError` no longer garbles relative paths.
- CLI: pack and plugin errors also reduce quoted paths with spaces, paths with non-ASCII directory names, paths right after `:` and plugin paths with spaces to the file name (URLs are left as written).
- Suppressions: `sentriflow-enable RULE` also ends `sentriflow-disable RULE:word` ranges (they ran to the end of the file); `sentriflow-enable RULE:word` still ends only that word's range.
- Human output (`-f human`) printed 0-based line numbers, one line before the finding; it now prints 1-based lines like SARIF and editors. A finding without a location still prints `0:1`.

## [0.7.0] - 2026-12-01

### Breaking
- **Rule sources you name explicitly now fail closed (exit 2).** A `--json-rules` file or `--pack` path that cannot be loaded (invalid JSON, schema error, a rule rejected at load time such as an unsafe expression, an unreadable pack) now prints the validation message and exits with code 2 before scanning, instead of warning and continuing with exit 0. The same applies to `rules`, `rulePacks` and `jsonRules` entries in a `--config` file and in a config auto-loaded from the working directory. `--strict-packs` is deprecated: it is still accepted but has no effect, since strict is now the default.

### Added
- **Plugin hook** - The CLI imports every module in `SENTRIFLOW_PLUGINS` (comma-separated package names or file paths; failures are reported). A plugin exports `registerCommands(program, context)`; `context.registerPackLoader({ name, canLoad, load, basePriority? })` adds a `--pack` loader. See `src/plugins.ts`.

### Changed
- `--pack` load failures show the underlying error message (paths reduced to file names) instead of a generic "Pack load failed".

## [0.6.0] - 2026-12-01

### Breaking
- **Exit code 1 only for `error`-level failures.** Previously any failed rule, including `warning` and `info`, caused exit 1. Use `--fail-on info` to restore the old behaviour.
- **Undetectable vendor exits 2 instead of scanning as Cisco IOS.** A file whose vendor cannot be auto-detected is skipped with a warning naming the file, and the run exits with code 2. Pass `-v <vendor>` (for example `-v cisco-ios`) to scan it.
- **Config in a parent directory is no longer loaded.** Restore the old behaviour for a project by passing `--config <path>` (for example `--config ../sentriflow.config.ts`). Action users with a repository config must set the new `config` input; Docker users pass `--config <path>` (it overrides the image default).

### Security
- **Config discovery hardened**: a config file is code. The CLI no longer walks up parent directories looking for `sentriflow.config.*` / `.sentriflowrc.*`, and never looks relative to the scanned path. It auto-loads a config only from the current working directory and prints `Using config: <path>` to stderr when it does. The GitHub Action and the Docker image now run with `--no-config` by default.

### Added
- GitHub Action `config` input (empty by default, passed as `--config`).
- **`--fail-on <level>`** - Choose the severity at which the CLI exits with code 1: `error` (default), `warning`, `info`, or `never`. Exit codes: 0 = no failed rules at/above the threshold, 1 = failed rules at/above the threshold, 2 = error.
- **`--include-passed`** - Opt back in to passed results in SARIF output.
- **Suppressions** ([docs](https://docs.sentriflow.com.au/cli/suppressions)) - Inline `sentriflow-disable-next-line`, `sentriflow-disable-line`, `sentriflow-disable`/`sentriflow-enable` and `sentriflow-disable-file` comments (in each vendor's comment syntax, optional `-- reason`) and a committed `.sentriflow-suppressions.json` (required `reason`, optional `match`/`line`/`expires`), loaded from the working directory only (like the config file, ADR 0008; `Using suppressions: <path>` is printed to stderr) and shared with the VS Code extension. Applied in single-file, multi-file, directory and stdin modes; `--suppressions <path>` picks a file and `--no-suppressions` ignores all suppressions. Suppressed findings do not affect the exit code, are omitted from human output, are counted on stderr in every format (inline vs suppression file), are listed in a per-file `suppressed` array in JSON, and carry SARIF `suppressions` (`inSource`/`external`, `justification`) so Code Scanning shows them as dismissed. An invalid suppression file exits 2.

### Changed
- **SARIF output is ready for GitHub Code Scanning**: passed results are omitted by default (regardless of `-q`); each result has `partialFingerprints.primaryLocationLineHash` (stable across line shifts and absolute paths, so re-runs do not create duplicate alerts) and a `ruleIndex`; CWE references use `run.taxonomies` with `taxa` (ids are bare CWE numbers) and relationship kind `relevant` instead of `superset`. Output is validated against the SARIF 2.1.0 schema in tests.

### Fixed
- `-f sarif` no longer crashes with `ReferenceError: __VERSION__ is not defined` when running from source.
- `--extensions` accepts extensions with or without a leading dot and is case-insensitive (`.cfg`, `cfg`, `.CFG`).
- Running the CLI from source (`bun packages/cli/index.ts --version`) no longer crashes with `ReferenceError: __VERSION__ is not defined`.

## [0.2.0] - 2025-12-26

### Added
- **JSON Output Enrichment** - JSON output now includes rule category and tags for each result
- **SARIF Category Support** - SARIF output now includes rule category in the `properties` block
- **List Categories Command** - New `--list-categories` option to list all available rule categories with rule counts
- **Category Filter** - New `--category <name>` option to filter `--list-rules` output by category
- **List Format Option** - New `--list-format <format>` option for `--list-rules` (table, json, csv)
- **IP/Subnet Extraction** - New `--extract-ips` and `--copy-ips` options to extract IP addresses from configurations

### Changed
- `--list-rules` output now includes category column
- JSON output includes `category` and `tags` fields on each result object
- IP extraction now includes subnet network addresses in the addresses lists (e.g., `10.0.0.0` from `10.0.0.0/24` appears in `ipv4Addresses`)

### Security
- **Input Validation Error Handling** - CLI now properly handles `InputValidationError` from core library with user-friendly messages
- **Size Limit Enforcement** - Large file processing is rejected with clear error message when exceeding 50MB limit

## [0.1.7] - 2025-12-24

### Added
- **File Filtering** - New options for filtering files during directory scan:
  - `--glob <pattern>` - Glob pattern for file matching
  - `--extensions <exts>` - File extensions to include
  - `--exclude <patterns>` - Exclude patterns
- **Stdin Support** - Read configuration from stdin with `-` argument

### Changed
- Version bump for all workspace packages

## [0.1.6] - 2025-12-23

### Added
- ESLint 9.x configuration with TypeScript support
- Refactored file loaders for DRY compliance

### Changed
- Documentation clarification: SentriFlow is a compliance checker, not a syntax linter

## [0.1.5] - 2025-12-22

### Fixed
- `__VERSION__` injection in CLI binary builds

## [0.1.4] - 2025-12-21

### Added
- CI workflows for npm publishing with OIDC trusted publishing

### Fixed
- JSON rules included in vendor-specific lookups
- Separate versioning for npm packages and VS Code extension

## [0.1.3] - 2025-12-21

### Added
- GitHub Actions for CI and releases

## [0.1.1] - 2025-12-19

### Fixed
- Normalized package.json fields per npm standards
- Updated README to match actual CLI implementation

## [0.1.0] - 2025-12-19

### Added
- Initial release
- Multi-vendor configuration parsing (Cisco, Juniper, Arista, etc.)
- JSON and SARIF output formats
- Directory scanning with recursive support
- Rule pack loading (JSON)
- Configuration file support (`.sentriflowrc`)
