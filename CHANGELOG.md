# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

<!-- release: fold rc.1-relative entries into Added -->

### Breaking

- **More findings from existing rules:** SRX `logical-systems` are now checked, so configurations that use them can get new `JUN-ZONE-001`, `JUN-ZONE-002` and `JUN-LOG-002` findings, and `CISCO-CTRL-003` now reports each non-md5 HSRP group. Either can fail runs that use `--fail-on warning`.

### Changed

- Rule ids in SARIF output (`helpUri`) and VS Code diagnostics now open the rule's own page on www.sentriflow.com.au, served by the website; the address no longer redirects to the rule catalogue in the documentation.
- `JUN-LOG-002` now says what a missing `security log` stanza means: no security log stream to a log host is configured (the SRX keeps its default logging mode; event-mode logs stay on the device unless forwarded). Checked against the Junos documentation (see `docs/vendor-defaults.md`); the rule stays a `warning`. The message and remediation change, so SARIF fingerprints for it change too.
- `NET-SVC-006` is reported at `info` instead of `warning` on Cisco IOS and IOS XE when the configuration has neither `lldp run` nor `no lldp run`, because Cisco documents a different LLDP default by platform (off on the Catalyst 9500, on on the Cisco IE3500). The message now says so, so SARIF fingerprints for these findings change (see `docs/vendor-defaults.md`).
- `CISCO-BGP-005` has a new message when the configuration has neither `bgp log-neighbor-changes` nor `no bgp log-neighbor-changes`: it says Cisco documentation is not consistent on whether neighbor changes are logged by default, and asks to set the command explicitly. The level stays `info`; an explicit `no bgp log-neighbor-changes` keeps the old message. SARIF fingerprints for these findings change (see `docs/vendor-defaults.md`).
- The IOS parser now treats `line con <n>` and `line tty <n>` as sections, as it already did `line console`, `line aux` and `line vty`. Custom rules and AST consumers see `line con 0` as a `section` with its children, not a `command`.

### Fixed

- `JUN-ZONE-001`, `JUN-ZONE-002` and `JUN-LOG-002` now evaluate `logical-systems <name> { security { ... } }`: each logical system that holds SRX security statements is judged on its own and reported on its own `security` stanza. A router with logical systems and no SRX security statements is still not reported.
- `CISCO-CTRL-003` now checks each HSRP group: it reports every `standby <group> authentication` line (a line without a group number is group 0) whose authentication is not `md5`, even when another group on the interface uses `md5`. A group with no authentication line is still left to `NET-FHRP-002`. The message changes and the finding moves from the `interface` line to the `standby ... authentication` line, so SARIF fingerprints for it change; an inline `sentriflow-disable-next-line CISCO-CTRL-003` placed above the `interface` line, and suppression-file entries keyed to that line, stop matching.
- `NET-SVC-005` no longer reports interfaces on a configuration that disables CDP globally (`no cdp run` on IOS and IOS XE, `no cdp enable` at the top level on NX-OS): those findings disappear. CDP is on by default, so a configuration without the line is still checked.
- `NET-SVC-006` no longer reports interfaces on a configuration that disables LLDP globally (`no lldp run` on IOS and IOS XE, or no `feature lldp` on NX-OS, where LLDP is off until the feature is enabled): those findings disappear. Configurations with `lldp run` or `feature lldp` are checked as before.
- `NET-SVC-005` and `NET-SVC-006` no longer read an IOS or IOS XE configuration as NX-OS because it has a top-level `feature <x>` line: a top-level `lldp run`, `no lldp run`, `cdp run` or `no cdp run` makes it IOS, whatever the other markers say.
- `NET-SEC-001` now gives the line-password message (use `login local` or AAA) for a password under `line con` and `line tty`, and under an absolute `line <n>`; it gave the general "use secret" message (`line vty`, `line console` and `line aux` already had the line-password message). SARIF fingerprints for those findings change.

### Known issues

- `NET-FHRP-002` is interface-level, so an HSRP group with no authentication line, on an interface where another group has authentication, is reported by neither `NET-FHRP-002` nor `CISCO-CTRL-003`.

## [0.11.0-rc.1] - 2026-12-02

### Breaking

- **New error-level findings:** `CISCO-SNMP-001` and `ARISTA-MGMT-014` fail CI with the default `--fail-on error`.
- **New warning-level findings:** `ARU-WIFI-002`, `CISCO-CTRL-003`, `JUN-BGP-004`, `JUN-CTRL-001`, `JUN-LOG-001`, `JUN-LOG-002`, `JUN-ZONE-001` and `JUN-ZONE-002` can fail runs that use `--fail-on warning`.
- **New info-level findings:** `JUN-CTRL-004` reports about 90% of the Junos files in the real-world corpus (285 of 314), and `JUN-BGP-004` reports multihop eBGP peers at `info`; both can fail runs that use `--fail-on info`.
- **`NET-MGMT-001` now reports on the `transport input` line** instead of the `line vty` line: an inline `sentriflow-disable-next-line NET-MGMT-001` placed above `line vty …` and suppression-file entries keyed to that line stop matching, and SARIF fingerprints for it change.
- **`JSON-CISCO-005` has a new message,** so its SARIF fingerprints change (the fingerprint hashes the normalised message).
- **`ARI-API-001` findings change:** it reports eAPI `protocol http` and `protocol http port <n>` without HTTPS, and no longer reports `protocol http localhost [port <n>]` (loopback only) or HTTP switched off by `no protocol http`. A `no protocol https` line no longer counts as HTTPS.
- **Rule links:** SARIF rule descriptors gain `helpUri` and `help`, and VS Code diagnostics gain a link, for built-in rules (see Added); tools that compare SARIF output byte for byte see the new fields.

### Added

- SARIF results and VS Code diagnostics link each built-in rule to `https://www.sentriflow.com.au/rules/<RULE-ID>/` (SARIF `helpUri`, and `help` with the remediation followed by the link). Custom rules and rule packs get no link, even when their id is shaped like a built-in one. The browser bundle's findings carry the same address as `docsUrl`. New `@sentriflow/core` exports: `ruleDocsUrl(id)`, which formats the address for an id shaped like a built-in rule id, and `RULE_DOCS_BASE`.
- Of the 75 remaining commercial-only rule ids, 11 are opened, 32 are already covered by open rules, 32 were not ported (they reported vendor defaults or could not match real syntax).
- **Cisco IOS: 2 rules opened from the former commercial set** (`CISCO-SNMP-001`, `CISCO-CTRL-003`). They keep their original ids; framework control mappings are not included. `CISCO-SNMP-001` reports only the extra default community names (`community`, `snmp`, `admin`, `cisco`, `secret`, `test`, `default`); `public` and `private` stay with `NET-SNMP-002`. `CISCO-CTRL-003` reports HSRP authentication that is not `md5` on an interface with a `standby [group] ip [address]` group; an interface with no HSRP authentication stays with `NET-FHRP-002`.
- **Juniper: 7 rules opened from the former commercial set** (`JUN-CTRL-001`, `JUN-CTRL-004`, `JUN-BGP-004`, `JUN-ZONE-001`, `JUN-ZONE-002`, `JUN-LOG-001`, `JUN-LOG-002`). They keep their original ids; framework control mappings are not included. `JUN-CTRL-001` reports each OSPF interface without authentication in an area where other interfaces have it; loopback, passive and disabled interfaces are skipped, and an area with none stays with `JSON-JUNOS-004`. `JUN-CTRL-004`: ICMPv4 rate limiting is not configured unless `icmpv4-rate-limit` is set (CIS Juniper 6.5.1); reported at `info`. A missing `system internet-options` is reported with its own remediation next to `JUN-DATA-003`. `JUN-BGP-004` accepts `ttl 255` or `apply-macro ttl-security` on an eBGP group; a multihop group or neighbor is reported at `info` instead (TTL security does not apply to multihop sessions). `JUN-LOG-001` reports a syslog that sends to a remote host but keeps no local file; a missing `archive` is not reported, because Junos archives syslog files by default (`docs/vendor-defaults.md`), and a missing syslog or remote host stays with `JUN-SYS-003` and `JSON-JUNOS-005`. `JUN-ZONE-001`, `JUN-ZONE-002` and `JUN-LOG-002` are SRX only: they run on a `security` stanza that holds SRX statements (zones, policies, screen, NAT, flow and the like; not `forwarding-options`, which routers in packet mode use) and never on routers or switches.
- **Arista: 1 rule opened from the former commercial set** (`ARISTA-MGMT-014`). It keeps its original id; framework control mappings are not included. `ARISTA-MGMT-014` reports eAPI `protocol http` or `protocol http port <n>` enabled alongside HTTPS (`protocol http localhost [port <n>]` and `no protocol http` pass); HTTP without HTTPS stays with `ARI-API-001`.
- **Aruba: 1 rule opened from the former commercial set** (`ARU-WIFI-002`). It keeps its original id; framework control mappings are not included. `ARU-WIFI-002` reports an ArubaOS WLC SSID profile that offers a WPA3-SAE opmode but has no `wpa-passphrase`; it does not judge passphrase length.

### Changed

- Documentation is served at https://docs.sentriflow.com.au again (the `sentriflow.github.io/sentriflow` address redirects there); `sentriflow.com.au` stays as the open project's website. JSON schema `$id`s, the Code of Conduct contact and the VS Code extension are unchanged from 0.10.0.
- `@sentriflow/rules-default` is no longer published to npm (it is marked private; its 0.1.x releases were already deprecated). The rules are bundled in `@sentriflow/cli` and the VS Code extension as before; the docs now say so, and the release workflow no longer tries to publish the package.

### Fixed

- `JSON-CISCO-005` no longer prints a doubled word ("VTY line line vty 0 4"); the message is now `"line vty 0 4" is missing access-class for SSH access control`.
- `NET-MGMT-001` now points at the `transport input` line when VTY allows Telnet or lacks SSH, instead of the `line vty` line. The line number of that finding changes, so SARIF fingerprints for it change too; a missing `transport input` still reports on the `line vty` line.
- `ARI-API-001` no longer fires on `no protocol http` (HTTP disabled) or on `protocol http localhost [port <n>]` (loopback only); it still reports `protocol http` and `protocol http port <n>` without HTTPS, and `no protocol https` no longer counts as HTTPS.

### Known issues

- An SRX with no `security` stanza is not reported by `JUN-ZONE-*`: without one the configuration cannot be identified as an SRX. (The other three rc.1 known issues are fixed in 0.11.0; see Unreleased.)

## [0.10.0] - 2026-12-02

### Breaking

- **CISCO-REF-001 (`error`) is new**: an `ip access-group` or `access-class` naming an ACL that is not defined in the file now fails CI with the default `--fail-on error`. Scanning a partial IOS configuration (a fragment without its ACL definitions) reports those references as undefined; pass complete configurations or suppress the rule for fragments.
- **New warning- and info-level findings:** CISCO-REF-002, -003, -004 (`warning`) and CISCO-REF-005 (`info`) can fail runs that use `--fail-on warning` or `--fail-on info`.
- **Files that produced no findings now do:** Nokia SR OS MD-CLI full-context (`/configure ...`) files and MD-CLI `info` output taken below the root are now detected and rebuilt, so the Nokia rules judge them; PAN-OS XML files passed to the CLI are now scanned instead of exiting 2.
- **Core API: wider unions.** `ParseInputFormat` / `getInputFormat()` gains `'xml'` and `'flat'`, and `ParseWarning.code` gains `XML_MALFORMED` and `XML_DTD_IGNORED`; exhaustive `switch` statements over them need new cases.
- **New error-level secret storage rules** (gecko#60): `CISCO-SEC-001`, `CISCO-SEC-002`, `JUN-SEC-002`, `HUAWEI-SEC-001`, `NOKIA-SEC-003`, `AOSSW-SEC-004` and `ARISTA-SEC-001` fail CI with the default `--fail-on error` on configurations that store secrets in plain text (for example IOS `crypto isakmp key` or keyring pre-shared keys without type 6, IOS `neighbor … password` without a type, Junos templates with clear-text secrets, AOS-Switch `include-credentials` without `encrypt-credentials`). Type 7 / `$9$` / `cipher` findings are `warning` (Arista EOS type 7 is `info`), which can fail runs that use `--fail-on warning`.
- **Node.js 22 or later is required** for `@sentriflow/cli`, `@sentriflow/core` and `@sentriflow/rules-default` (`engines.node: ">=22"`, decision 0017); Node 18 and Node 20 are both past end of life. On older Node, npm warns (or fails with `engine-strict`); upgrade Node, or use Bun, the Docker image (`ghcr.io/sentriflow/cli`) or a standalone binary, which do not use the host Node. The GitHub Action now sets up Node 22.
- **Some files are judged as a different vendor:** NX-OS configurations with a `version N.N(N)` line that were auto-detected as Cisco IOS, and configurations behind a long comment preamble (Oxidized backups) that were detected as no vendor, now get the right vendor's rules, so their findings change. Pass `--vendor` to keep the old behaviour for a file.
- **CISCO-BGP-003 and ARISTA-BGP-002 judge more peers:** they now pick eBGP peers by session type (neighbor or VRF `local-as`, asdot), so a neighbor whose `local-as` differs from its `remote-as`, or a peer in an EOS VRF with its own `local-as`, can get a TTL-security finding it did not get before.
- **Masked output and SARIF fingerprints:** JSON `nodeId` values change for lines that hold a secret: from the secret's value to the end of the line becomes `****`, trailing options included (`port 1812`, `hash2`, `access <acl>`). Messages and remediations change only where a finding names a secret of a line it reports on (for example `Default SNMP community "****"`); a finding about another line keeps its text even when the same word is a password elsewhere in the file. Suppressions that match a message still match. SARIF `primaryLocationLineHash` now hashes the reported line with only its secret words masked (`snmp-server community **** RO`), so findings on lines that hold a secret get new fingerprints once (GitHub Code Scanning closes and reopens those alerts); later runs stay stable, also when a secret is rotated, and findings that differ only by an option after the secret (`RO`/`RW`) keep different fingerprints.

### Added

- **PAN-OS: XML configurations** (gecko#48). `running-config.xml`, saved or exported configurations, `show config running` in XML and XML API responses are auto-detected and give the same findings as the brace (`show config running`) and `set` exports. The XML is read without DTD processing (no external entities, no entity expansion). JunOS XML is reported as unsupported instead of being guessed.
- **Experimental reference resolution for Cisco IOS / IOS XE** (gecko#59): rules can read a symbol table of the ACLs, prefix-lists, route-maps and other named objects a configuration defines and the commands that use them, and five new rules report undefined and unused references: CISCO-REF-001 (`error`) interface or line filter naming an undefined ACL, which IOS treats as permit-all; CISCO-REF-002 (`warning`) other undefined ACL references; CISCO-REF-003 (`warning`) undefined route-map; CISCO-REF-004 (`warning`) undefined prefix-list; CISCO-REF-005 (`info`) unused ACL, prefix-list or route-map.
- **Nokia SR OS: MD-CLI full-context flat configurations** (`info full-context`, every line `/configure ...`) are rebuilt into the MD-CLI hierarchy and judged by the Nokia rules like `info` output. Flat lines mixed with other text, or whose blocks are not kept together, are still reported as `FLAT_FORMAT_UNSTRUCTURED_LINES`.
- **`--jobs <n|auto>`** scans the files of a directory or multi-file run in worker threads (`auto`: one per CPU core, at most 8). Results, their order, stderr messages and the exit code are the same for any value. The default stays `--jobs 1` until the feature has been through one release (decision 0016). The GitHub Action has a matching `jobs` input (gecko#52).
- **`--changed-only [git-ref]`** limits a directory scan to files changed since the merge base with the ref, plus uncommitted and untracked files, for pull request pipelines (check out with `fetch-depth: 0`). Git runs with the repository's filter, diff and hook commands disabled, so scanning an untrusted checkout cannot execute commands from its git configuration. The GitHub Action has a matching `changed-only` input (gecko#52).
- **Cisco NX-OS and Cumulus Linux are Tier 1** (gecko#43): 859 public device configurations from 7 more licence-compatible sources were added to the real-world corpus; NX-OS (53 device files, 4 sources) and Cumulus (30 files, 2 sources) now meet the decision 0013 bar.
- **Juniper Junos and PAN-OS are Tier 1** (gecko#43): with the parser and detection fixes below, Junos (314 device files, 7 sources) and PAN-OS (27 files, 3 sources) detect and parse every device configuration in the real-world corpus and meet the decision 0013 bar.
- **Secret storage rules** (gecko#60): one rule per vendor reports secrets kept in plain text where the platform can encrypt or hash them (`error`), and reversible encodings where a stronger form exists (`warning`), one finding per line with the secret masked: `CISCO-SEC-001` (IOS/IOS XE RADIUS/TACACS+, BGP, OSPF, IS-IS, key chain, NTP and IKE keys: type 0 or untyped `error`, type 7 `warning`), `CISCO-SEC-002` (NX-OS RADIUS/TACACS+ keys), `JUN-SEC-002` (Junos plain-text secrets; `$9$` secrets without `system master-password`, one `warning` per file), `HUAWEI-SEC-001` (`simple`/`plain` keys; SNMP communities without `cipher` and `local-user … password cipher` as `warning`), `NOKIA-SEC-003` (secrets without `hash`/`hash2`/`custom`, `write-algorithm cleartext`), `AOSSW-SEC-004` (credentials shown without `encrypt-credentials`), `CUM-SEC-001` (`warning`: NVUE secret encryption disabled) and `ARISTA-SEC-001` (type 0 or untyped keys; type 7 at `info`). Platforms that always encrypt (PAN-OS, FortiOS, EXOS, VOSS, AOS-CX, ArubaOS) or have no encrypted form (MikroTik, VyOS) get no rule. Sources and unconfirmed details are in `docs/vendor-defaults.md`.

### Changed

- CLI: `xml` stays out of the default `-D` extensions (unrelated XML files such as `pom.xml` would make a scan exit 2); pass `--extensions xml,...` to scan PAN-OS XML exports in a directory.
- CISCO-BGP-002 and ARISTA-BGP-001 judge BGP session authentication by session type: an eBGP neighbor without TCP-AO or TCP MD5 is now a `warning` (BCP 194 / RFC 7454 §5.1 recommends session protection and prefers TCP-AO, but does not require it), so these findings no longer fail CI with the default `--fail-on error`, an iBGP neighbor (same AS, or the neighbor's `local-as`) is now an `info` hint, and TCP-AO counts as authentication (IOS XE `neighbor X ao <key-chain>` on the neighbor, peer-group or peer-session template; EOS `neighbor X password shared-secret profile`). Confederation peers and neighbors whose session type cannot be determined are treated as eBGP. On the real-world corpus, CISCO-BGP-002 had 93 errors on 32 of 43 IOS files; it now gives 39 warnings on 25 files and 54 info hints. ARISTA-BGP-001 goes from 125 errors to 111 warnings and 14 info hints (gecko#43).
- Configuration lines up to 16,384 characters (was 2,048) are parsed whole; longer lines are still shortened and reported as `LINE_TOO_LONG` (gecko#43).

### Fixed

- Nokia SR OS MD-CLI `info` output taken below the root (for example `system { name "pe1" ... }`) is detected as SR OS instead of JunOS.
- ARU-RAD-001 / ARU-TAC-001 no longer report a missing key when a global `radius-server key` / `tacacs-server key` follows the host lines in a configuration with no indented lines.
- An escaped quote (`\"`) no longer ends an AOS-Switch `banner motd "..."` early, and ArubaOS (WLC) `banner motd #` … `#` text is one free-text node instead of configuration lines.
- An undocumented Nokia SR OS router or service interface is reported once, by NOKIA-IF-001; NET-DOC-001 no longer judges Nokia interfaces (including the optional `system` interface description).
- **CLI: reports piped to another program are no longer cut short.** Under Node, a JSON or SARIF report (and long stderr) written to a pipe was truncated (often at 64 KiB) whenever the exit code was 1 or 2; the CLI now exits only after stdout and stderr are flushed. Exit codes are unchanged.
- **CLI: very large JSON and SARIF reports no longer fail with "An unexpected error occurred" (exit 2) under Node.** Reports are written in pieces instead of as one string; the output is byte-identical.
- **CLI: directory scans list files in path order** (sorted by character code), so Node, Bun, the binaries and every filesystem give the same output order.
- Junos `show configuration | display set` captured from a switch or cluster no longer reports its trailing CLI context line (`{master:0}`, `{primary:node0}`, `{master:0}[edit]`) as unstructured: context lines, `[edit ...]` lines and prompts (`user@host>`) are skipped like comments in set and brace format, and PAN-OS `[edit]` lines and prompts are too (gecko#43).
- A PAN-OS set-format configuration with a value quoted over several lines (a verbatim `login-banner "`) is read as set format instead of brace format with every `set` line reported (gecko#43).
- Vendor auto-detection finds the configuration after a long comment preamble, such as the `show version` and inventory output an Oxidized backup puts first (AOS-CX, AOS-Switch, ArubaOS, Junos and RouterOS backups were detected as no vendor). ArubaOS controller configurations that open with `netservice` lines are detected, and an NX-OS `version 10.4(5)` line is no longer read as Cisco IOS (gecko#43).
- Nokia SR OS: NOKIA-MGMT-004, NOKIA-CPM-002, NOKIA-DATA-001 and NOKIA-URPF-001 are linear in whitespace runs (a line-key regex took about 4 s per rule for 40 lines of 16 KB), and the indentation tree the ported Nokia rules read is built in linear time (40,000 lines under one section took 1.8 s, now about 30 ms); AOSCX-L2-002 strips `multi-chassis` in linear time (gecko#60).
- Arista EOS: ARISTA-BGP-001 judges VRF neighbors against the VRF's `local-as` (`router bgp` → `vrf X` → `local-as M`); iBGP and eBGP were swapped in such VRFs. CISCO-BGP-003 and ARISTA-BGP-002 pick eBGP peers by the same session type as the authentication rules (neighbor `local-as`, VRF `local-as` on EOS, asdot), so a neighbor whose `local-as` differs from its `remote-as` is checked for TTL security (gecko#60).
- Secret storage rules no longer report objects named like a secret keyword (`user secret`, `group "secret"`, `term secret`), EOS TCP-AO `password shared-secret profile` (the profile's own `secret` lines are judged instead), the SR OS MACsec `pre-shared-key <index>`, or VRP free text (`description`, `remark`, `alias`, `header`, `sysname`).
- Rules that worked out a whole-configuration value again for each matching line now work it out once: NOKIA-MGMT-003 (10,000 SNMP `community` lines took about 45 s, now well under a second), NOKIA-SEC-001, HUAWEI-IF-009, HUAWEI-SYS-002, HUAWEI-NTP-001, HUAWEI-SYS-005, ARI-SYS-002, ARI-SYS-003, ARI-STP-001, ARISTA-MGMT-008, ARISTA-LOG-003, ARISTA-CTRL-003, ARISTA-CTRL-004, ARISTA-BGP-003 and ARISTA-VXLAN-002 (1 s to 55 s for 10,000 matching lines; each now under half a second). Findings are unchanged.
- ARISTA-SEC-001 judges a BGP neighbor password that is the word `shared-secret` (only `password shared-secret profile ...`, TCP-AO, is skipped); HUAWEI-SEC-001 judges a secret that is the word `description`, `remark` or `alias`.
- **Secrets are masked in every rule result, not only by the secret storage rules** (gecko#85). Before JSON, SARIF or human output, the engine masks each result's `nodeId` from the value of the first secret keyword to the end of the line (fail closed; storage words such as `0`, `7`, `cipher`, `sha512` stay visible while a value follows), and its message and remediation wherever a secret value of a line the result reports on appears as a whole word. Hashes and encrypted values (`$1$`…`$9$`, `$2y$`, `%^%#`, `ENC`, PAN-OS `-AQ==`, type 7 hex), URL passwords and PAN-OS XML secret elements are masked anywhere. The secret keywords cover passwords, secrets, keys, pre-shared keys, SNMP communities and SNMPv3 authentication and privacy passwords of every supported vendor; the full list is under "Secret masking" in the rule engine API docs. CISCO-REF-002 no longer prints SNMP communities and SNMPv3 passwords for an undefined ACL, and the engine's timeout and error logs (the VS Code output channel) are masked the same way.

## [0.9.0] - 2026-12-02

### Breaking

- **Extreme EXOS: EXOS-EAPS-001 and EXOS-MLAG-001 (`error`) can now fail.** An EAPS domain with no control VLAN, or an MLAG peer with no peer IP address, used to pass and now fails CI with the default `--fail-on error`. EXOS-SYS-001..004, EXOS-SEC-001 and EXOS-SEC-002 (`warning`) also report missing settings, for example a configuration without `disable telnet`.
- **Extreme VOSS: VOSS-SPBM-001 and VOSS-ISIS-001 (`error`) can now fail.** VOSS-SPBM-001 fails an SPBM instance without `spbm <n> b-vid`, and VOSS-ISIS-001 fails IS-IS configuration without `router isis enable`. Both used to pass every configuration.
- **New `error`-level rules can fail CI with the default `--fail-on error`.** Aruba ARU-HARD-002 (fails every AOS-CX configuration without a `password complexity` block) and ARU-LOG-003 (SNMP enabled with no community); Cumulus CUM-MLAG-002, CUM-MLAG-004, CUM-EVPN-004; Extreme EXOS EXOS-MGMT-007, EXOS-MGMT-008, EXOS-BGP-001, EXOS-OSPF-001; Huawei HUAWEI-BGP-003, HUAWEI-AAA-003; Nokia NOKIA-MGMT-002 and NOKIA-MGMT-003 (`error` for a `public`/`private` community); Extreme VOSS VOSS-MGMT-001, VOSS-MGMT-004, VOSS-MGMT-008, VOSS-MGMT-009, VOSS-ISIS-003, VOSS-HA-002. Run the new version once and review its findings before upgrading CI.
- **Some findings are reported on a different line**, so line-anchored suppressions and SARIF baselines for them need updating: JSON-JUNOS-001/002/004 report the offending child line (`protocol-version`, `telnet`, the OSPF `area`) instead of the block header, and the reworked open EXOS, VOSS and Nokia rules report once per configuration at the first or deciding line.
- **Custom rules: parse trees change for Huawei VRP, Nokia SR OS and Extreme VOSS.** VOSS one-line commands (`snmp-server ...`, `vlan create ...`, `mlt 1 ...`, `ip vrrp ...`) are `command` nodes, not sections; Nokia classic `exit` lines are no longer nodes and MD-CLI input reports format `brace`; Huawei global lines after `#` are top-level; Aruba AOS-CX banners (and AOS-Switch banners that span lines) are one node whose text is no longer parsed as commands. Rules that relied on the old nesting need updating.
- **Huawei VRP: HUAWEI-AAA-001 (`error`) now reports an inline `local-user <name> password simple ...`** as a plaintext password; it used to miss one-line `local-user` commands.

### Added

- **Cumulus Linux: 16 rules ported from the former commercial set** (decision 0001 S3b): CUM-MGMT-001, CUM-IF-004, CUM-IF-005, CUM-VLAN-003, CUM-MLAG-002, CUM-MLAG-003, CUM-MLAG-004, CUM-MLAG-005, CUM-BGP-004, CUM-BGP-005, CUM-EVPN-001, CUM-EVPN-002, CUM-EVPN-003, CUM-EVPN-004, CUM-EVPN-005, CUM-DATA-001. They read ifupdown2 `iface` stanzas and FRR `router bgp` blocks; CUM-DATA-001 reads NVUE `nv set interface ... storm-control` and `/etc/cumulus/switchd.conf`. Absent settings are judged by the Cumulus Linux defaults in `docs/vendor-defaults.md` (MTU 9216, BGP multipath 64 paths, ARP suppression on); undocumented defaults give `info` hints. CUM-HA-001 and CUM-HA-002 were not ported (covered by CUM-IF-001 and CUM-MLAG-002).
- JSON rules can point a finding at a child line with the new optional `locate` field (a selector, or `{ selector, where }`). JSON-JUNOS-002 and JSON-JUNOS-004 report the offending `telnet` and OSPF `area` lines (gecko#63).
- **Aruba: 29 rules ported from the former commercial set** (decision 0001 S3b): AOS-CX ARU-HARD-001..004, ARU-HARD-006, ARU-MGMT-001, ARU-MGMT-004, ARU-MGMT-005, ARU-L2-001..003, ARU-STP-001, ARU-STP-003..005, ARU-DOT1X-001, ARU-RTG-001, ARU-RTG-002, ARU-HA-001, ARU-MACSEC-001, ARU-LOG-002, ARU-LOG-003 (the commercial AOS-CX "ARU-LOG-001" SNMPv3 rule; that id is the common syslog rule); AOS-CX and AOS-Switch ARU-AAA-003; AOS-Switch ARU-HTTP-001; ArubaOS WLC ARU-WLC-001, ARU-WLC-004, ARU-WLC-005, ARU-WIFI-001, ARUWLC-WLAN-004. Absent AOS-CX, AOS-Switch and ArubaOS settings are judged by their documented defaults (`docs/vendor-defaults.md`).
- **Huawei VRP: 20 rules ported from the former commercial set** (decision 0001 S3b): HUAWEI-BGP-003..007, HUAWEI-OSPF-003, HUAWEI-ISIS-001, HUAWEI-ISIS-002, HUAWEI-VRRP-001, HUAWEI-IF-005..009, HUAWEI-NTP-001, HUAWEI-CTRL-001, HUAWEI-AAA-003, HUAWEI-AAA-004, HUAWEI-SYS-005, HUAWEI-SYS-006. Huawei defaults could not be verified against Huawei documentation, so absent settings give `info` hints.
- **Nokia SR OS: 27 rules ported from the former commercial set** (decision 0001 S3b): NOKIA-MGMT-001..005, NOKIA-CTRL-001..004, NOKIA-BGP-005, NOKIA-CPM-001..003, NOKIA-DATA-001, NOKIA-URPF-001, NOKIA-VPRN-001, NOKIA-VPRN-002, NOKIA-HA-001, NOKIA-HA-002, NOKIA-LOG-002..004, and, under new ids because the commercial ids are used by other open rules, NOKIA-BGP-006 (BGP authentication, was NOKIA-BGP-001), NOKIA-BGP-007 (TTL security, was NOKIA-BGP-002), NOKIA-BGP-008 (import policy, was NOKIA-BGP-003), NOKIA-BGP-009 (prefix limit, was NOKIA-BGP-004) and NOKIA-LAG-003 (LACP, was NOKIA-LAG-001). They read MD-CLI and classic CLI output; defaults follow the SR OS 25.10 command references (`docs/vendor-defaults.md`).
- **Extreme EXOS: 23 rules ported from the former commercial set** (decision 0001 S3b): EXOS-MGMT-004, EXOS-MGMT-007..010, EXOS-CTRL-001, EXOS-CTRL-003, EXOS-CTRL-004, EXOS-DATA-002..005, EXOS-BGP-001..005, EXOS-OSPF-001..003, EXOS-SYS-005, EXOS-NAC-001, EXOS-NAC-002 (idle timeouts, SNMPv3 and SNMPv1/v2c access, login lockout, banner, DoS protection, MAC learning limits and locking, DHCP snooping and trust, ARP validation, source IP lockdown, BGP authentication, prefix limits, inbound policy, router ID and graceful restart, OSPF authentication, router ID and passive VLANs, sFlow, 802.1X). Command paths were corrected against the Switch Engine 32.3 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Extreme VOSS: 19 rules ported from the former commercial set** (decision 0001 S3b): VOSS-MGMT-001, VOSS-MGMT-003, VOSS-MGMT-004, VOSS-MGMT-005, VOSS-MGMT-008..011, VOSS-DATA-002..004, VOSS-ISIS-003, VOSS-ISIS-005, VOSS-HA-001, VOSS-HA-002, VOSS-LOG-002..004, VOSS-NAC-001 (Telnet boot flag, web-server secure-only, RADIUS/TACACS+, SNMPv3 auth/priv, login lockout, logon banner, DHCP snooping, IP Source Guard, MAC learning limit, IS-IS hello authentication, Auto-sense IS-IS authentication (CVE-2025-11192), VRRP critical IP, SMLT virtual IST, sFlow, CLI and SNMP logging, EAPoL). Command paths were corrected against the VOSS 9.1 command reference; missing settings are judged by the defaults in `docs/vendor-defaults.md`.
- **Vendor support tiers published** (gecko#43): the README and docs home mark Cisco IOS/IOS-XE, Arista EOS and VyOS as Tier 1 (at least 20 device configurations from 2 public sources, 99% parse without warnings, 95% detected correctly on the real-world corpus); every other platform is Experimental. Per-vendor results are in `docs/corpus-results.md`.
- Core: `VendorSchema` options `delimiterEndsBlocks`, `braceFormatLine` and `nestByIndentation`, and the `nokia.getAdminState()` helper.

### Changed

- Documentation moved to https://sentriflow.github.io/sentriflow/; the former `.com.au` website domain is no longer used (docs links, JSON schema `$id`s, Code of Conduct contact, VS Code terms/privacy links).
- CLI: an unknown `--list-format` value exits 2 and lists the allowed formats (table, json, csv) instead of silently printing the table. Format names are case-insensitive, so `--list-format JSON` now prints JSON.
- Core helpers changed meaning: `juniper.isSshV2Only` is true when `protocol-version` is absent (v2 only is the default); `nokia.isAdminStateEnabled`/`isAdminStateDisabled` read classic `[no] shutdown` and take a default; `nokia.isSshEnabled` is true unless the SSH server is disabled; `nokia.isTelnetEnabled` reads only `telnet-server`. See `packages/core/CHANGELOG.md`.
- JSON rules: a `locate` selector with leading or trailing whitespace is rejected by the validator, the compiler and the rule schema (it was accepted and never matched). Use `where` for a word boundary.

### Fixed

- Documentation site builds again: `zod` is pinned to 4.3.6 (root `overrides`) because `nextra-theme-docs` 4.6.1 fails to prerender any page with zod 4.4 or later. CI now builds the docs, and `bun.lock` is committed so CI installs pinned versions.
- JSON-JUNOS-001 no longer flags SSH without an explicit `protocol-version v2` (v2 only is the Junos OS default since 11.4); it fires only when `protocol-version` lists v1, and reports that line (gecko#63).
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
- Vendor detection no longer reports VyOS configs that start with a long `firewall { … }` block as Juniper JunOS: the VyOS/Vyatta version footer at the end of the file and VyOS firewall groups and numbered rules are recognised (gecko#43).
- Nokia SR OS MD-CLI configs without the `# TiMOS` header (`info` output, or a config with its comments removed) are detected as Nokia SR OS instead of Juniper JunOS, so Nokia rules run instead of JunOS rules (gecko#43).
- Aruba AOS-CX `banner motd`/`banner exec` text, and AOS-Switch quoted banners that span lines, are no longer parsed as configuration; an AOS-CX banner with no closing delimiter line is reported (gecko#43).
- An IOS-XR config with `import route-target` / `export route-target` blocks is no longer detected as Cisco IOS (gecko#43). IOS-XR is unsupported, so with `-v auto` such a file now exits 2 instead of being scanned with IOS rules.
- NET-IP-001 no longer reports Arista EOS `ip address virtual source-nat vrf X address A` or Extreme VOSS `ip address 1 A/M.M.M.M` as invalid addresses: it validates the address in each form, and skips forms with no address such as `ip address unnumbered` (gecko#43).
- NET-DOC-001 judges interface definitions only: `interface X` references inside VyOS, JunOS and Nokia protocol and service blocks, and in IOS XR router blocks, are no longer reported as undocumented interfaces (gecko#43).
- JUN-RE-001 judges a JunOS configuration once, even when interfaces are written as separate top-level `interfaces <name> { }` stanzas, and finds the lo0 input filter when written inline or under `family { inet { } }` (gecko#43).
- ARU-RAD-001 and ARU-TAC-001 accept a key given on the server line (AOS-CX `key ciphertext|plaintext …`, AOS-Switch `key "…"`) or globally (`tacacs-server key …`), and no longer judge settings lines such as `tacacs-server timeout` (gecko#43).
- Nokia SR OS: NOKIA-SVC-001/002 accept the customer anywhere in a classic service header, including `vprn 100 name "cust-a" customer 1 create`. NOKIA-BGP-001 accepts the base router's router-id for a VPRN, which inherits it (classic reference, `configure service vprn router-id`). NOKIA-BGP-006/007/008/009 skip BGP neighbors that are shut down or in a shut-down group. A classic configuration with one line ending in `{` is no longer parsed as MD-CLI braces.
- Huawei VRP: HUAWEI-SYS-002 judges one-line `ntp-service` commands once and passes with any `ntp-service unicast-server` line; HUAWEI-AAA-001 reads one-line `local-user <name> password ...` commands and reports a user without a password once; HUAWEI-OSPF-001 no longer judges interface `ospf` commands.
- Extreme EXOS: EXOS-VLAN-002 accepts a tag set by `configure vlan <name> tag <id>`. Aruba AOS-CX: AOSCX-L2-001 passes `vlan trunk allowed all`.
- The incremental parser (used by the VS Code extension) no longer keeps a stale tree after a line is inserted, deleted or changed inside a block (for example a line added under `line vty`, a Junos brace block or a Nokia classic block); edits re-parse the section's full span. Edits stay incremental where the file has several top-level sections; a Nokia classic file under a single `configure` block is re-parsed in full.
- ARU-RAD-001 and ARU-TAC-001 accept the AOS-Switch `encrypted-key` form (written when `encrypt-credentials` is on), on the host line or globally.

## [0.8.0] - 2026-12-02

### Breaking

- **CLI: a plugin that fails to load exits 2.** A module named in `SENTRIFLOW_PLUGINS`, or the default `@sentriflow/licensing/cli` plugin when it is installed but throws on load, used to print a warning and continue without it. An absent default plugin stays silent.
- **CLI: `--rules` with an invalid entry exits 2** (it skipped the entry with a warning), like `--pack` and `--json-rules`. Config `rules` entries were already rejected.
- Fortinet: FGT-SYS-002, FGT-LOG-001 (`warning`) and FGT-HA-001 (`info`) also run when plain `show` leaves their block out, reporting once at `config system global` (also under `config global` in a VDOM layout); the new FGT-MGMT-004 (password policy, `error`) and FGT-DOS-001 (`warning`) work the same way. A file without `config system global` is a fragment and gets no absent-block findings. FGT-PROF-001..004 still judge only a profile block that is present, since FortiOS ships predefined profiles. With `--fail-on error`, a config with no `config system password-policy` now fails. Exact block match: `system ha-monitor` and `password-policy-guest-admin` no longer count; `DoS-policy6` counts.
- **Core API: `RuleExecutor.execute()` returns `RuleResult[]`** (empty when the rule is disabled) instead of `RuleResult | null`, and `IRule.check` may return an array (`RuleCheckResult`). Use `toRuleResults()` to normalise.
- **CLI API: `loadPlugins()` no longer takes a `warn` option**; plugin load failures throw `PluginLoadError` (exit 2).
- **More findings can fail CI with the default `--fail-on error`:** newly ported rules (FortiGate, Juniper, PAN-OS), aggregate rules now reporting one finding per offender, CISCO-SVC-002 reaching `ip finger`/`ip bootp server`/`boot network`, and the FortiGate change above. Run the new version once and review its findings before upgrading CI.
- **SARIF fingerprints change once** (they now include the finding message), so GitHub code scanning re-opens existing alerts as new ones after upgrading.

### Added

- **Juniper JunOS: 23 rules ported from the former commercial set** (decision 0001 S3b): `JUN-MGMT-002`..`JUN-MGMT-006`, `JUN-MGMT-008`, `JUN-MGMT-009`, `JUN-CTRL-002`, `JUN-CTRL-003`, `JUN-DATA-002`, `JUN-DATA-003`, `JUN-BGP-003`, `JUN-BGP-005`..`JUN-BGP-008`, `JUN-RE-001`, `JUN-ZONE-003`, `JUN-VPN-001`..`JUN-VPN-003`, `JUN-LOG-003`, `JUN-HA-001`. They keep their original ids; framework control mappings are not included. Each was checked against JunOS defaults (a statement whose default is safe is not required) and gives the same findings on brace and `set` format. With `--fail-on error`, the new `error`-level rules `JUN-MGMT-002` (finger, ftp, xnm-clear-text, web-management http) and `JUN-MGMT-003` (SSH root login allowed) can fail a CI job that passed before.
- **Palo Alto PAN-OS: 15 rules ported from the former commercial set** (decision 0001 S3b): `PAN-MGMT-001`..`PAN-MGMT-003`, `PAN-DEC-001`, `PAN-DEC-002`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-DOS-001`, `PAN-DOS-002`, `PAN-UID-001`, `PAN-HA-002`, `PAN-HA-003`, `PAN-LOG-001`, `PAN-UPD-001`, `PAN-PROF-006`. They keep their original ids; framework control mappings are not included. Each has fail and pass fixtures that give the same findings in brace and `set` format, and absent settings are judged by their PAN-OS default: password complexity is read from `mgt-config` (off unless enabled), `flood tcp-syn enable no` is a warning and an unset value an `info` hint (no documented default), IKE/IPsec crypto profiles are judged only when a gateway or tunnel uses them (one that names no profile uses the predefined weak `default`), HA checks run when an HA group is configured and not disabled (`enabled` defaults to yes), link and path monitoring count only with `enabled yes`, an unset decryption `min-version` is the default `tls1-0` (RC4/3DES are judged only below TLS 1.2, where the firewall does not block them itself), an unset password `minimum-length` and a WildFire schedule that is not real time are `info` hints, and settings a Panorama template leaves out are not required. Aggregate rules report each offending profile, zone or rule. With `--fail-on error`, the new `error`-level rules (`PAN-MGMT-001`, `PAN-MGMT-003`, `PAN-DEC-001`, `PAN-VPN-001`, `PAN-VPN-002`, `PAN-UID-001`) can fail a CI job that passed before.
- **Fortinet FortiGate: 17 rules ported from the former commercial set** (decision 0001 S3b): `FGT-HARD-002`, `FGT-HARD-004`, `FGT-HARD-006`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-006`, `FGT-MGMT-009`, `FGT-MGMT-009B`, `FGT-SSL-002`, `FGT-DOS-001`, `FGT-SDW-002`, `FGT-VPN-003`..`FGT-VPN-006`, `FGT-NET-003`, `FGT-POL-006`. They keep their original ids; framework control mappings are not included. Settings that plain `show` omits are judged by their FortiOS default; where the default differs between FortiOS releases (SSL inspection minimum TLS version, IPsec DH groups) an unset value is reported at `info` level. With `--fail-on error`, the new `error`-level rules (`FGT-HARD-002`, `FGT-MGMT-004`, `FGT-MGMT-005`, `FGT-MGMT-009`, `FGT-SSL-002`, `FGT-VPN-004`, `FGT-VPN-006`, `FGT-NET-003`) can fail a CI job that passed before.
- **Core: more FortiOS defaults** in `FORTINET_VENDOR_DEFAULTS` (system global, auto-install, password policy, admin, SNMP, interface, SD-WAN, DoS policy, IPsec, SSL VPN), read with `getEffectiveSetting(node, key, undefined, path)`.
- Suppressions: inline `RULE:word` and a suppression-file `message` field target one of several results on a line (a bare rule id still suppresses all of that rule's results on the line).
- Core: rules can declare several selectors with optional `IRule.selectors`.

### Changed

- **Core: a rule's `check` may return several results** (gecko#62). `IRule.check` now returns `RuleResult | RuleResult[]` (`RuleCheckResult`); the engine flattens arrays, and an empty array adds no result. Rules that inspect many entries at once report one finding per offending entry, each with its own line, so editors, SARIF and per-line suppressions can address each one. Existing rules returning a single result are unaffected. TypeScript code that calls `rule.check()` directly can normalise the output with the new `toRuleResults()`; `RuleExecutor.execute()` now returns `RuleResult[]` (empty for a disabled rule) instead of `RuleResult | null`.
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
- Huawei VRP: `HUAWEI-SYS-003` treated the keyword `community` as a default community name, so every community line failed; it now compares the community name (`read`/`write`, optional `cipher`) with `public` and `private` whole, and also reads flat `snmp-agent community ...` lines (gecko#62).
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
- **Parser (Arista EOS, gecko#83): sub-mode lines no longer open blocks.** `neighbor`, `network` and `redistribute` lines, and indented sub-commands that share words with top-level blocks (`spanning-tree portfast`, `lldp receive`, `ip pim sparse-mode`, `mpls ip`), opened blocks, so a second such line in a row moved the rest of its section to the parent or top level. They are now commands; `vrf X` is a block only under a router or management service, and `vlan` lines inside a `vlan-aware-bundle` stay under `router bgp`.
- Parser: an indented block starter takes its depth from the section it is indented under, not from a sibling block (AOS-CX `spanning-tree ...`, Aruba WLC `vlan 200` under `wlan virtual-ap` moved the rest of their section to the top level).
- Parser: in indented text, a top-level block that never has an indented body there (`ntp server ...`, `aaa ...`, IOS `control-plane`) ends at the next unindented line instead of adopting every following command.
- CLI: human output (`-f human`) line numbers are 1-based, like SARIF and editors (they were one line early).
- CLI: the "unsupported pack format" error for encrypted packs (`.grx2`, `.grpx`) names the file without its absolute path, like other pack and plugin errors.
- VS Code: the `sentriflow.defaultVendor` VyOS option uses the `vyos` id the engine accepts (`vyos-vyos` fell back to auto-detection).

## [0.7.0] - 2026-12-01

### Breaking

- **Core: `@sentriflow/core/grx2-loader` export removed** (decision 0004), together with the legacy `.grpx` loader, `detectPackFormat` and `LocalPackProvider`. Core now has zero runtime dependencies (`node-machine-id` dropped); the `IPackProvider` interface and registry stay. To restore: pin `@sentriflow/core@0.6.x`.
- **CLI: licensing moved behind the plugin hook** (decision 0004). `--license-key`, `SENTRIFLOW_LICENSE_KEY` and `--show-machine-id` are removed, as are the `activate`, `update`, `offline` and `license` stub commands and their upsell text. Without a plugin, a `.grx2` or `.grpx` file passed to `--pack` stops the run with `unsupported pack format (encrypted packs need the SentriFlow licensing plugin)` and exit code 2. To restore: install a plugin that registers a loader for those packs (`@sentriflow/licensing/cli` is picked up automatically; others via `SENTRIFLOW_PLUGINS`).
- **VS Code extension: licence and cloud pack features removed** (decision 0004). The License view, the licence, update and pack-reload commands and the `sentriflow.packs.*` settings are gone, along with encrypted pack loading. The extension makes no network calls. The `registerRulePack` API is unchanged.

- **CLI: explicit rule sources that fail to load exit 2.** `--json-rules`, config `jsonRules` and `--pack` no longer skip a file that is missing, invalid or unsafe with a warning; the run stops with exit code 2.
- **CLI: `--strict-packs` is a no-op.** Failing closed is now the default for packs; the flag is still accepted for compatibility.

### Added

- **Cisco IOS: 14 rules ported from the former commercial set** (decision 0001 S3a): `CISCO-MGMT-004`, `CISCO-MGMT-008`, `CISCO-SNMP-003`, `CISCO-SVC-002`, `CISCO-CTRL-002`, `CISCO-BGP-002`..`CISCO-BGP-005`, `CISCO-DATA-001`..`CISCO-DATA-005`. They keep their original ids; framework control mappings are not included.
- **Arista EOS: 34 rules ported from the former commercial set** (decision 0001 S3a): `ARISTA-MGMT-001`..`ARISTA-MGMT-013`, `ARISTA-CTRL-001`..`ARISTA-CTRL-005`, `ARISTA-DATA-001`, `ARISTA-DATA-004`, `ARISTA-BGP-001`..`ARISTA-BGP-003`, `ARISTA-BGP-005`, `ARISTA-BGP-006`, `ARISTA-RPKI-001`, `ARISTA-SPOOF-001`, `ARISTA-MLAG-002`, `ARISTA-MLAG-003`, `ARISTA-VXLAN-002`, `ARISTA-LOG-002`, `ARISTA-LOG-003`, `ARISTA-HA-001`, `ARISTA-HA-002`. They keep their original ids; framework control mappings are not included.
- **Core helpers** `resolveBgpNeighbors` and `findBgpNeighborCommand` (also in the `cisco` and `arista` namespaces): BGP neighbors with the lines inherited from their peer group (IOS `peer-group`, EOS `peer group`), address-family and VRF lines included.
- **MikroTik: 42 rules ported from the former commercial set** (decision 0001), with their `sf-essentials` IDs; RouterOS defaults, `/export terse` output and wrapped lines are taken into account. With `--fail-on error`, the new `error`-level rules (`MIK-SEC-006`, `MIK-SEC-013`, `MIK-FW-003`, `MIK-FW-007`, `MIK-BGP-001`, `MIK-VPN-001`, `MIK-VPN-002`) can fail a CI job that passed before.
- **CLI plugin hook**: plugins listed in `SENTRIFLOW_PLUGINS` (or `@sentriflow/licensing/cli`, if installed) export `registerCommands(program, context)` and can add commands, options and pack loaders (`context.registerPackLoader`). Contract in `packages/cli/src/plugins.ts`.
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
  - `--encrypted-pack <path...>` - Use `--pack <path...>` instead
  - `--grx2-pack <path...>` - Use `--pack <path...>` instead
  - `--rule-pack <path>` - Use `--pack <path>` instead
  - `--strict-grx2` - Use `--strict-packs` instead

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
- **Cloud Licensing Integration** (VS Code & CLI):
  - 24-hour offline mode with entitlement caching for uninterrupted scanning
  - Cloud connection status indicator in VS Code License panel (online/offline with cache time remaining)
  - Graceful degradation when cloud API is unreachable - uses cached entitlements automatically
  - "Get License" link in VS Code sidebar for easy access to licensing page
  - CLI fallback commands (`activate`, `update`, `offline`, `license`) with helpful installation message when `@sentriflow/licensing` not installed
- Unified `--pack <path...>` argument that auto-detects pack format from magic bytes
  - Supports GRX2 (.grx2) and unencrypted (.js/.ts) packs
  - Format is detected from file content, not extension
  - Multiple packs can be specified with multiple `--pack` flags
- Format-based priority assignment:
  - Unencrypted packs: priority 100 + order index
  - GRX2 packs: priority 300 + order index
- `--strict-packs` now applies uniformly to all pack types

### Changed

- Findings report precise locations instead of the parent section.
- The CLI accepts `--extensions` with or without a leading dot, in any case.
- SARIF is ready for GitHub Code Scanning: `partialFingerprints`, `ruleIndex`, stable fingerprints across line shifts.
- `--strict-packs` now applies to GRX2 and unencrypted packs
- Docs: the action tag is the moving `v0`; contributions use a DCO sign-off instead of a CLA; conduct and private security reporting contacts are documented.

### Fixed

- Parser: brace lines are tokenized so compact blocks and quoted braces nest correctly; banner and certificate text no longer pollutes the config; set-format JunOS/VyOS/PAN-OS configs are structured and `delete`/`deactivate` lines apply; over-long lines are never silently dropped; indented sections end at a command indented no deeper; reference-only block starters are scoped to their parent; `set { }` blocks are not set commands; IOS-XR is no longer detected as IOS; SR OS MD-CLI flat lines are detected.
- Rules: JunOS JSON rules fire; `FGT-POL-001` no longer flags omitted `logtraffic`; type 0/7 passwords are flagged for `username` and `line`; `NET-IP-001` accepts CIDR and /31 and rejects non-contiguous masks; `VYOS-SEC-001` ignores an empty `plaintext-password`.
- `-f sarif` and `--version` no longer crash with `ReferenceError: __VERSION__ is not defined` when run from source.
- Build: core subpath exports are mapped in `tsconfig.json`.

### Deprecated

- **GRPX format** (`.grpx`) - GRPX files are now treated as unencrypted format. Use GRX2 (`.grx2`) for encrypted packs.
- Pack loading summary now shows "Packs: X of Y loaded (Z rules)" instead of format-specific messages

### Migration Guide

Update your CLI commands:

```bash
# Before (0.2.x)
sentriflow --grx2-pack rules.grx2 --license-key $KEY config.cfg
sentriflow --rule-pack rules.js config.cfg

# After (0.3.0+)
sentriflow --pack rules.grx2 --license-key $KEY config.cfg
sentriflow --pack rules.js config.cfg

# Multiple packs
sentriflow --pack a.grx2 --pack b.grx2 --pack c.js --license-key $KEY config.cfg

# Strict mode (applies to all packs)
sentriflow --pack rules.grx2 --strict-packs --license-key $KEY config.cfg
```
