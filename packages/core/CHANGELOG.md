# Changelog

All notable changes to @sentriflow/core will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.34.0] - 2026-12-31

### Added

- Support named fingerprints and optional approved wording in all three consistency policy formats. Validate the comparison mode and wording when parsing, and expose notice variants for a selected set of devices. Evaluation omits private template metadata.

### Fixed

- Hide inline banner wording in finding identifiers while retaining the command and source location.

## [0.33.0] - 2026-12-31

### Added

- Version 3 policies can give Site priority over Role and enforce individual requirements. The resolution API exposes effective settings, their scope and blocked declarations. Validation identifies overrides blocked by enforcement.

### Fixed

- Flag hierarchy settings overridden for every inventory member in their scope.
- Recognize additional Cisco IOS standard ACL and dual-stack SNMP declarations. Recover supported global endpoints after separated empty line and control-plane sections while retaining uncertain observations for ambiguous syntax.

## [0.32.0] - 2026-12-31

### Added

- Parse repository layouts, match root-relative exclusions and turn named path fields into peer inventory entries. Paths with several matches stay unassigned.

## [0.31.0] - 2026-12-30

### Added

- Resolve version 3 consistency requirements per setting across Global, Vendor, Site, Role and Device. Validate exact membership and retain the winning scope on findings.
- Use `validatePolicy` on parsed consistency policies to check requirements and optional fleet coverage. Use `assertValidPolicy` to reject conflicts at import or enforcement time.

## [0.30.0] - 2026-12-30

### Added

- Compare peer grouping coverage, classify majority strength and compute policy impact and evidence from a version 1 or 2 evaluation.

## [0.29.0] - 2026-12-29

### Added

- Group peers from capture paths, configured hostnames or explicit inventory metadata. Parse and evaluate version 2 policies with platform defaults, group overrides and per-group notice modes.
- Extract platform-specific management notices, banner display modes, SSH settings, AAA methods, session timeouts and SNMP security. Report explicit declarations and one-based evidence without exporting notice text, credentials or SNMP identities.
- Compare exact notice fingerprints or templates that allow the configured hostname, selected field values or both to vary. Version 1 policy evaluation reads the selected mode from the approved fingerprint.

## [0.28.0] - 2026-12-29

### Added

- Extract NTP, DNS, syslog and AAA endpoint evidence from Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS. Compare devices by platform within each peer group and evaluate version 1 policies for each supported platform.
- Distinguish unsupported settings and ambiguous capture scope from an observed empty endpoint set. A policy with no eligible target platform returns an incomplete result.

## [0.27.0] - 2026-12-29

### Added

- Compare IOS and IOS XE `server-private` IP endpoints inside TACACS+ and RADIUS groups. Matching named and global declarations retain their source lines and count once per device.
- Preserve an unambiguous top-level Cisco IOS or IOS XE hostname as optional display metadata on the consistency profile.
- Track uncovered VTY ranges and undefined inbound ACL references separately from the observed bindings in Cisco IOS consistency reports.
- Compare explicit Cisco IOS and IOS XE settings with `extractConsistency`, `analyzeConsistency` and `formatConsistency`. Reports expose observed sets, individual frequencies and reasons with source lines for unassessed settings.
- Parse and apply fixed expectations with `parseConsistencyPolicy` and `evaluateConsistencyPolicy`. Each selected setting must match the full approved set, even for a single device.

### Changed

- Share order-independent policy matching across the CLI, VS Code and report exports. Compare complete sets and keep an expectation of no values distinct from an unset expectation.

### Fixed

- Use verified IOS global boundaries consistently for hostname, NTP, DNS, logging and AAA. Flag conflicting nested AAA addresses and keep quoted key values out of endpoint evidence.
- Reject leading or trailing single colons on compressed IPv6 addresses in the shared validator.

## [0.26.1] - 2026-12-21

### Changed

- Align the package version with CLI 0.26.1. This release leaves the core API unchanged.

## [0.26.0] - 2026-12-16

### Changed

- Align the package version with CLI 0.26.0. This release leaves the core API unchanged.

## [0.25.0] - 2026-12-15

### Changed

- Align the package version with CLI 0.25.0. This release leaves the core API unchanged.

## [0.24.1] - 2026-12-14

### Changed

- Align the package version with CLI 0.24.1. This release leaves the core API unchanged.

## [0.24.0] - 2026-12-13

### Added

- Shared masked, placement-aware finding comparison for configuration baselines.
- A shared classifier for parser warnings that make analysis partial.

### Fixed

- Skip rule evaluation for recognized unsupported exports.

## [0.23.1] - 2026-12-12

### Fixed

- Parse active protected Junos statements with canonical command names and preserve the original source positions for credential masking.

## [0.23.0] - 2026-12-12

### Added

- Resolve supported Junos configuration group applications with scoped precedence and explicit exclusions. Preserve source locations for inherited statements and expose warnings for unresolved applications.

### Fixed

- The standalone configuration sanitiser now masks Slack and Discord webhook credentials and more dense tokens while preserving element and attribute names in recognised PAN-OS XML.
- `extractIPSummary()` normalises IPv4 and IPv6 subnets to their network addresses and avoids listing subnet inputs again as standalone addresses.
- The Junos SSH helper reads protocol version lists across continuation lines.
- Junos group resolution preserves both source-quench alternatives when they come from different sources.
- Junos `JUN-MGMT-008` now reads one-line console and auxiliary settings, repeated ports blocks and compact system ports headers.

## [0.22.1] - 2026-12-11

### Fixed

- The npm package ships JavaScript ES modules for the root and helper imports so Node 22 can load them directly.

## [0.22.0] - 2026-12-11

### Added

- Add `ConfigDocument.hasGlobalBoundary(node)` for rules that require definite global placement after one-line settings.

### Fixed

- Mask quoted ArubaOS-Switch credentials and preserve masking when configuration excerpts omit surrounding lines.
- Group a final flat sequence of `shutdown` and `no shutdown` commands with the adjacent EOS interface and bare `ntp serve`. Recognise `no ip routing` and `undo stelnet server enable` in supported global command sequences.
- Keep flat hostnames global after Aruba WLC IPv4 NTP servers with or without `iburst`. Recognise mixed global device names and `ip routing` on IOS and EOS or `stelnet server enable` on VRP after supported one-line commands.
- Keep flat IOS hostnames at global scope after complete SNMP views and IPv4 prefix-list entries. Preserve masking across edits and filtered copies.
- Keep one or more flat EOS `hostname` commands after `aaa authentication login default local`, `spanning-tree mode` or `ip virtual-router mac-address` and VRP `sysname` commands after `vlan batch` or `dhcp enable` at global scope, including after edits.
- Parse unindented Arista EOS `ip routing vrf` commands at the global scope while preserving configuration masking.
- Parse supported Arista EOS `snmp-server` settings at the global scope and preserve masking in filtered trees and excerpts.
- Keep global Arista EOS NTP settings from taking the next command as a child in flattened configurations.
- Attach a bare EOS `ntp serve` to the interface on the preceding line when it is the last statement in a flat configuration.
- Recognise a global EOS `ntp serve ssl profile` setting when its scope is clear. Preserve masking for values quoted in findings on that setting.

## [0.21.0] - 2026-12-10

### Added

- `explainVendorDetection` reports the existing vendor selection, the matching markers and their source lines, and the closest comparable alternative. Its advisory confidence is separate from the confidence used for parsing and scanning.

### Changed

- Masking rule messages skips section-wide hash setup for short command lists and skips reading descendant words when the message has no usable quote pair.
- Sanitising reuses equivalent line contexts and stops the second quote reader earlier when both readers reach the same masking state.

### Fixed

- Mask credentials in supported Net-SNMP trap sessions, community and user directives, numeric OSPFv3 ESP key slots, and documented SNMP user statements. The classic SR OS SNMP authentication child uses its actual parsed ancestry and preserves the real algorithm when a credential has the same spelling.
- Preserve masking when a finding combines adjacent listed statements, keeping independent IDs and separators visible.
- Preserve parser-owned Junos deactivation markers and mask the proved detached child value. Treat a standalone Junos community with a direct detached access statement as an SNMP community for masking.
- Read bounded comments, quoted descriptions, RouterOS notes and supported banners in the sanitiser. Cover compact Junos and VyOS banners and the proved closing line of a multiline VyOS banner in default mode.
- Mask a supported PAN-OS set-style password after a closed leading comment. Direct source projections cover the opening payload of complete multiline PAN-OS XML password elements under `config`. Within its line limit, the sanitiser preserves delimiters of a single complete CDATA body in that element and replays the output without adding replacement spans.
- The sanitiser preserves quote delimiters and replays identical output for supported RouterOS `/user add` continuations.

## [0.20.0] - 2026-12-09

### Breaking

- Findings, masked text and the sanitiser mask more words that are secrets in context; SARIF `primaryLocationLineHash` values change on those lines (0 of 51,124 failed results on the test corpus).
- `SecretIndex.lineContext(line)` and `SecretIndex.contextOf(node)` give `whole: true` for a line inside a secret value that runs over lines and for each statement that starts on one; `lineContext` does so also when no statement starts on the line (it gave `{}`).

### Added

- `SchemaAwareParser.getInactive()` returns the statements a Junos configuration in the brace layout marks `inactive:`, parsed but kept out of the tree. Pass them as `ConfigDocument.from({ inactive })`, as `scan()` and `sanitizeConfig()` do, and `ConfigDocument.inactive` keeps them so their secrets are masked.

### Security

- A key written after a type, key-id or marker word (`text`, `clear`, `encrypted`, `key-id <n>`, `plain`/`cipher` after `usual`, `nonstandard`, `rfc2453` or `rfc2082`, `config-key password-encrypt`) and a number written after a type number are masked in every output.
- An SNMP community written after an index (EXOS `snmpv3 add community <index> name`, Junos `snmp-community <index> community-name`), the word after `ike-key` where it starts a line, an SNMPv3 key spelled like a keyword in the `auth … priv` form, and a community after `encrypted` that is spelled like a keyword are masked in every output. `ike-key` and `community-name` are read so after a Junos `inactive:`, `replace:` or `protect:` annotation too. In the EXOS and SR OS `authentication … privacy` form, an authentication key spelled like a keyword can leave both keys visible.
- OSPFv3 IPsec authentication and encryption keys are masked after any algorithm. On Net-SNMP lines that start with the directive, the `trapsess` values after `-A`, `-X` and `-c`, `def*Passphrase` values, `rocommunity`/`rwcommunity`/`trapcommunity` and `com2sec` communities, and `createUser` privacy keys after `AES-192-C` or `AES-256-C` are masked in every output.
- A secret value that runs over several lines (in double quotes over lines, continued after a `\`, or XML element text on its own line) is masked on the lines it covers, in findings, masked text, SARIF fingerprints and the sanitiser. Read as before: a quote left open on platforms whose quotes stay on one line (Cisco IOS and NX-OS, Arista EOS, Aruba, Cumulus) or in `set` input, and every line after the first of a value over three or more lines whose later lines the parser places at the top level, outside the section that opened it: those lines show in findings and in the engine's masked text, words, spans and lines as in 0.19.1 (the sanitiser replaces them).
- Secrets inside deactivated Junos blocks and below a bare secret keyword marked `replace:` or `protect:` are masked, and so is the name of a Junos community written outside an `snmp` section when a secret or an access statement stands below it.
- With `keepText` (the CLI's `sanitize --keep-text` and the playground's keep-text mode) the sanitiser replaces recognised secrets in comments and banner blocks. It can miss commented-out Net-SNMP directives, `ike-key` and `community-name`. Supported one-line banners include `banner`, Junos `message` and `announcement`, VyOS `pre-login` and `post-login`, PAN-OS `login-banner`, FortiOS `set buffer`, Huawei `header ... information`, and the SR OS classic CLI's `motd text` and `pre-login-message`. In brace layouts, write the banner statement on its own line. In the default mode, a one-line FortiOS message buffer (`set buffer "..."`), a one-line VyOS banner in brace form (`pre-login "..."`, `post-login "..."`) and an SR OS classic `motd text "..."` are replaced as text. A statement after the `*/` that closes a comment written over several lines is read, and its secrets are replaced. A VyOS banner in brace form written on one line with a quote inside its text is replaced as one text.
- The configuration sanitiser replaces the secrets that findings mask on a line that starts with markup in a file not read as XML, wherever they stand outside a tag. The sanitiser distinguishes policy words (an authentication order, a permission list, a password limit and its number) from recognised secrets in the same statement. A Junos `system login password` section is kept as before. In routing policy only a BGP community is kept, and any other secret is replaced. The Huawei password-policy words (`password expire`, `history`, `alert`) are policy only in a Huawei configuration, or one whose platform the sanitiser cannot tell for certain. Elsewhere such a word is a password and is replaced.
- A finding that lists the statements below a section keeps masked a value that reads across two of them: two statements with nothing between them, or a type 7 or `ENC` storage word at the end of one and the value at the start of the next.

### Changed

- In `password strength-check <word>` (at the top level) and `ip bgp-community new-format <word>`, where one plain word follows the policy word and ends the line, that word is read as the value. The policy word is no longer masked in masked words, spans and messages. Other forms are read as before. A word that resembles another secret keyword can remain visible.
- Inside a section, `password strength-check` is read as a password: the sanitiser replaces the word and any value after it.
- Building a document's secret index does less work: a section header that holds nothing that may be a secret is no longer split into words, every other header is split once, and statements below nested `community` sections are read once.
- Sanitising reads a line a second way only where a quote inside a word can change its reading, which makes it faster.
- Sanitising splits the name of a section into words once, not again for every line of the section.

### Fixed

- Sanitised SNMPv3 user statements with `auth` keep the word `priv` or `privacy` after a key that looks like a keyword, so scanning the sanitised text gives the same findings. Findings and masked lines show that word too.
- A collected value (a user name, secret or community) ending in `=` or `==` (base64 padding) is replaced wherever its text before the padding stands as another setting's value or word.

## [0.19.1] - 2026-12-09

### Security

- A secret value spelled like a keyword, such as an SNMPv3 key `example-auth-key` after `auth md5` or a password `Example-Secret` followed by more words, was read as a keyword and the next word taken for the value, so the value showed in masked text, node ids, result messages, the configuration sanitiser and SARIF fingerprints, and at the end of a line in masked words. Such a word is now the value wherever a value starts, and the words that were read as the value before stay masked. An SNMPv3 key is also found after an algorithm spelled as the tables did not list it (NX-OS `sha-224` and `sha-384`, VRP `sha2-224` and `3des168`, VOSS `sha256`), and a key after a `clear` or `hex` marker after any keyword (`ntp authentication-key 1 md5 clear <v>`). An EXOS key after its key number (`authentication encrypted md5 <id> <v>`) showed when written in one case, and the keys of a Net-SNMP `createUser` line (`createUser <user> SHA-512 <v> AES <v>`) were not found at all; both are masked now. SARIF `primaryLocationLineHash` values change for the lines this affects.

## [0.19.0] - 2026-12-08

### Breaking

- `parseInlineDirectives` takes the parsed document as `options.document` in place of the node list `options.ast`, and throws a `SentriflowError` with the code `SCAN_NO_TEXT` for a document without its text.
- `secretValueOffset` now gives where a line's first secret starts, also a URL password, an XML secret element or a blob outside a keyword's value, starting at the word that holds it, so a value of 0 or more no longer means that the line holds a keyword's value; on such a line `maskSecretText` still masks that secret where it stands.
- Findings may show `****` where 0.18.0 showed a word that is a secret in context.

### Added

- Statements that open a banner, certificate or other free-text block carry a `block` record (how it ends, its delimiter, whether it was terminated or guessed), and `freeTextOf(node)` returns the text between its delimiters.
- `ConfigDocument.lineTable()` says of every line whether it is blank, a comment, a statement, free text or other syntax.
- Statements that the parser placed by its knowledge of the vendor's blocks rather than by indentation carry `placedBy: 'schema'`. `ConfigDocument.uncertainTopLevel(node)` says when a statement's level is a guess: it may belong to a section before it (including the statements after a header without children, up to the next section), or it may be top level although a block holds it; a terminated banner takes no statement after it. `ConfigDocument.hierarchy()` says whether a document was placed by explicit syntax, by indentation, by the vendor's blocks or by both.
- A statement the parser joins from several lines of `set` or XML input carries `lastLine`, its last line; the line table counts the lines up to it as that statement's.
- `secretsOf(context)` gives a rule the document's secret index (`SecretIndex.of(doc)`): each line's secret spans and context, and a statement masked as the engine masks it.
- `SecretLineContext.whole`: the line is all part of another secret's value (below a bare secret keyword); where no keyword of its own is read, each word is masked.
- `SecretLineContext.guessed` marks a line read as nested only because its level is a guess.
- `ConfigDocument.startLine`, and `startLine` in `ConfigDocumentInit`: the number of the text's first line (a snippet's line in the file it was cut from), from which the line table and the secret index number lines as `loc` does.
- The `SecretSpan` and `SecretSpanKind` types are exported: the spans `SecretIndex.lineSpans` gives, frozen.

### Changed

- A `sentriflow-` directive inside the text of a one-line banner (ASA, AOS-CX `banner motd <text>`) is now reported as ignored inside a banner, not as part of the command; it was not honoured before either.
- `SecretLineContext` gains `continues` and `markup`. Only the configuration sanitiser reads them, and the engine never sets them.

### Fixed

- A control character between the two halves of a surrogate pair no longer makes a statement's id and its words read a following quote differently.
- The config sanitiser masks secrets in a statement written after a banner's closing delimiter on the same line, for `^C` and one-character delimiters, with or without kept text.
- A `sentriflow-disable` line written inside a value that `set` commands or an XML export spread over several lines (PAN-OS, Junos) is part of that value and no longer suppresses anything; the CLI warns that it is ignored.
- On NX-OS, `password strength-check` and `no password strength-check` keep their words in findings where the statement's level is a guess (for example after `feature bgp` when the engine runs without the vendor); a password on such a line is still masked.

### Security

- A Junos value below a bare `secret` keyword is masked on a line that also opens a section, closes one, or is joined to the next by a lone carriage return, and the secret index's masked line also hides a value that a statement on the line reads as a line password (a VyOS `set … password <v>` line). An SNMPv3 key is a value after a `hex` or `clear` marker, a privacy key also after its algorithm and key size, and with no algorithm when an authentication key comes before it (NX-OS `auth md5 <a> priv <p>`, IOS `priv aes 128 hex <p>`, IOS XR `… clear <p>`, EXOS `authentication md5 [hex] <a> privacy [<alg> [<size>]] [hex] <p>`). Before this, these values could show in masked output, the configuration sanitiser and SARIF fingerprints.
- Masked text, masked words, secret spans and the value offset now come from one reading of each line, so a short XML secret after a `/key` piece is masked in every output, `secretValueOffset` also covers URL passwords, XML secret elements and blobs, and a value on its own line below a bare secret keyword is masked when its context says so. A user name that holds quotes and `=` no longer hides the password after it from masked text, masked words, secret spans, result messages, node ids or SARIF fingerprints; a blob that runs into a URL password or an XML secret element is masked whole; of two blobs glued so that one runs over the storage word of the next, both are masked; the CDATA section around a secret XML element's text is masked with it in masked text and masked words; a value below a bare secret keyword is masked in result messages also where its only piece long enough to be a secret is the word with its quotes removed; and the sanitiser replaces a keyword's small-number value also behind a quoted string that is glued to more text.
- A finding about a section, or a group of top-level commands, masks each line below it that its message quotes. A short value or small number standing alone after a storage word such as `7` or `ENC` is masked when a rule repeats it. In flat text, a statement that may belong to the section before it is masked as if nested.
- The configuration sanitiser takes each line's secret context from the same index as findings, and replaces that index's secrets on statement lines outside XML markup and policy statements: a password after a user name that holds quotes and `=`, and a secret XML element after an element named in an SNMP section, are now replaced.
- An EXOS community after its access word (`configure snmp add community readonly|readwrite <name>`, and `delete`) is masked in masked text, masked words, secret spans, findings, the configuration sanitiser and SARIF fingerprints; 0.18.0 showed it everywhere but masked text and node ids. The access word, which 0.18.0 took for the community, stays masked.
- Not changed in this release: a line inside banner text that the configuration sanitiser keeps (`keepText`, and the playground's shared text with text kept) is kept as written, also when it looks like a secret statement (`enable password <value>` typed into a banner), as in 0.18.0. Findings and masked output mask it.

## [0.18.0] - 2026-12-07

### Breaking

- The unused declarative rule format is removed: `SandboxedExecutor`, `createSandboxedExecutor`, `DeclarativeRule`, `isDeclarativeRule`, `isDeclarativeCheck` and its check types. Write JSON rules or TypeScript rules.
- `MAX_RULES_WITHOUT_INDEX` and `MAX_EXTERNAL_RULES` are removed; nothing read them.
- `getIndexStats()` no longer reports `exactBuckets`; the index it counted was never used for matching.

### Added

- `ConfigDocument`: one object per parsed configuration that computes top-level statements, parents and first-word groups once; `defineFact` lets a rule family add its own. Rules reach it as `context.doc`.
- `IncrementalParser.parseDocument`: the parse as a `ConfigDocument`, with its text, vendor, input format and warnings.
- Rules can set `scope: 'config'` to be called once per configuration, at the first statement or at the node `anchor` returns, and `at: 'top'` to be called only for top-level statements.
- `scan(text, options)`: vendor detection, parsing, rules and suppressions in one call, returning the document, the kept and suppressed results and the warnings. `scanDocument` for a document you already hold. `RuleSet` keeps one rule list per vendor.

### Changed

- `RuleEngine.run` also accepts a `ConfigDocument`.
- Symbol-table entries (definitions, references and their locations) are now read-only; a rule that writes to one gets an execution error.
- `getSymbols()` and the document's facts are kept for a root array across runs; a tree must not be changed in place between runs (parse the changed text again).
- `RuleEngine` keeps one selector index per rule array it is given, so runs that alternate between rule lists do not rebuild them; an array changed in place keeps its old index and needs `buildIndex()` again. `clearIndex` drops every kept index.

## [0.17.0] - 2026-12-07

### Breaking

- `isCpuDefendPolicyApplied`, `isFtpDisabled`, `isHttpDisabled`, `isTftpDisabled` and `isIpSourceRouteDisabled` in `@sentriflow/core/helpers/huawei` now take the statement's `ConfigNode` instead of a string. JSON rules and `expr` checks that pass `node.rawText` or `node.id` to these helpers now get an `error` result; pass `node` instead (`{"$ref":"node"}`).
- `collapseStatementSpacing` is removed from `@sentriflow/core`; use `lexLine(line).id`.
- `ConfigNode` has a new required field, `words`: a rule pack that builds `ConfigNode` objects by hand must set it (for example `lexLine(id).words`).

### Security

- A secret written after a word holding an apostrophe or an inch mark, such as a user name `l'admin`, was shown in masked text, rule results and sanitised output, and its line was not judged: the apostrophe started a quoted string that ran to the end of the line. A quote right after a letter or a digit is now part of its word, and masking (the sanitiser and result messages too) also reads such a line the old way, so nothing is masked less than before.

### Added

- `lexLine`, `scanWords` and the `Word` type: one scanner gives the words of a line with their offsets in the raw text and whether each was quoted, and `params` (via `paramsOf`) is now taken from these words. A `"` or `'` right after a letter, digit or backslash is part of its word and does not open a quoted string; once a word holds such a quote its later quotes are characters too.
- `ConfigNode.words`: the words of a statement's line as the lexer reads them (text without quotes, whether it was quoted, offsets into `rawText`, or into `id` for a statement rebuilt from set or XML input); `id` and `params` derive from the same reading.
- `scanWordsOpeningEveryQuote(text)`: the words of `text` when every quote outside a quoted string opens one, also a quote inside a word; for readers that must not miss a value and read a line both ways.

### Changed

- `params` and the public `parseParameters` no longer split a line at U+1680, U+2028, U+2029 or U+FEFF. These characters now belong to the word around them, as they always did for secret masking; at either end of a line they are still trimmed.
- Parsing tests a line only against the block starters that can match it, found by the literal text each pattern requires at the start of a line; parse results are unchanged.
- `detectInputFormat(vendor, text)` is exported: it returns the layout `SchemaAwareParser` reads a configuration in (`indent`, `brace`, `set`, `xml` or `flat`), the value `getInputFormat()` gives after a parse; the incremental parser uses it, and the full and the incremental parser now classify lines with one module.
- **ancestorsOf is linear**: a lookup now costs the depth of the node instead of the width of every block above it, so rules that ask for the enclosing blocks of each node no longer slow down quadratically on wide blocks (thousands of routing instances). Results are unchanged.
- In `params` and the public `parseParameters`, a `"` or `'` right after a letter, digit or backslash no longer opens a quoted string, and once a word holds such a quote its later quotes are characters too: `a"b c"d` is now the words `a"b` and `c"d` (it was `ab cd`), and `l'admin` keeps its apostrophe. A quote at the start of a word or after punctuation (`name="a b"`, `["a b"]`) opens one as before.

### Fixed

- An edit to a VyOS brace configuration that holds a `set {` block (a route-map rule's action block) is parsed incrementally; the incremental parser no longer takes such a file for a set-command configuration and parses it in full.
- After an edit near a banner, the incremental parser could end a section where a full parse does not; it now judges which kinds of block have an indented body from the same statement lines as the parser, leaving out banner text.
- A Huawei `snmp-agent` line whose next word follows a tab, not a space, stays in the bare `snmp-agent` section, as it does with a space.
- After an edit to a line holding `^C` (Cisco IOS, NX-OS, Aruba WLC and AOS-Switch), the incremental parser could keep a banner opened by `^C` ending where a full parse no longer ends it; such an edit is now parsed in full.
- In a brace configuration holding a `{` that opens a block with no statement before it, the incremental parser could re-parse part of the text on its own and miss an unbalanced brace or misplace a block; such a configuration is now parsed in full after each edit.
- The end of a banner (Cisco IOS and NX-OS, Aruba WLC, AOS-Switch and AOS-CX) is found in time linear in the configuration's length: before, a search for each banner's end delimiter could read every later line again, so a configuration of many banners whose delimiter no other line holds, or with a long line after banners that never end, took far longer as it grew. The parse result is unchanged.
- A statement's `id` now collapses repeated spaces and tabs after an apostrophe inside a word, so a respaced `local-user l'admin password  cipher ...` is read like the line written with single spaces.

## [0.16.0] - 2026-12-06

### Breaking

- A suppression `reason` must contain at least one letter or digit, in any script. A file whose reason is only punctuation or invisible characters (for example `"reason": "-"`) is now invalid, and the CLI exits 2 where 0.15.0 exited 0. `isUsableReason` is exported.

### Added

- `collapseStatementSpacing`, the function the parser uses to build a statement's `id`.
- JSON check types `top_level_exists`, `top_level_not_exists`, `top_level_matches` and `top_level_contains` work on the configuration's top-level statements: the AST roots, with the content of virtual roots in their place. The selector is matched like a child selector. They are known to `isJsonCheck`, the validator and `schema.json`. Run without the AST, such a check gives an aborted result.
- `parseInlineDirectives` accepts `knownRuleIds`; a directive naming an ID outside it gets the warning `line N: unknown rule ID "<id>" in sentriflow-<kind>` and is still returned.
- `SecretLineContext.nested`: whether a line sits inside a section. The result masker and the sanitiser set it; with no context given, an indented line counts as nested.

### Fixed

- `ArubaAOSSwitchSchema`: one-line global statements hold no unindented lines, and an indented continuation such as a wrapped password hash stays under its statement. The new `topLevelStatements` ends any open block without an indented body, including `vlan`, `interface`, `router`, ACL and `area` blocks.
- The parser collapses each run of spaces and tabs outside quoted strings in a statement's `id` to one space (`rawText`, `params` and locations keep the line as written). Rule selectors, JSON and declarative child checks, `locate` and `notUnder` compare by words too, and the Huawei helper `hasAaaAuthentication` reads the statement id. Prefix matching is unchanged (`ip address` still matches `ip address-pool`).
- Parser: an unterminated delimited banner whose first line holds only the delimiter keeps its guessed text (up to the next blank line, comment line, unindented block opener or line that starts with a lowercase letter) in its node's `rawText` and `loc`. Those lines are still parsed as statements and sanitised as statements. Guessed texts never nest, and the warning has its own `UNTERMINATED_BLOCK` message naming the lines.
- Suppression-file `file` globs are matched in time linear in the path length, so a pattern with many wildcards can no longer stall a scan, and ordinary globs match about as fast as before. `**` now also matches names that contain a line break.
- Every masking path (`maskSecretText`, `maskSecretWords`, result masking and the sanitiser) reads a nested `password` line alike, taking every word from its value on as the password. Each masks at least what the earlier reading masked. The sanitiser keeps its own list of policy words inside a line section, as before.

## [0.15.0] - 2026-12-05

### Added

- Escapes in suppression-file `file` values: a backslash makes the next `*`, `?`, `[`, `]`, `{`, `}` or `\` literal, so `lab\?/**` matches the folder `lab?` only. Any other backslash is still a path separator. New `escapeSuppressionPath(path)` writes such a value. A host on `@sentriflow/core` 0.14.0 or earlier (CLI 0.14.0, VS Code extension 0.7.6) reads the escaping backslash as a folder separator, so an escaped entry for one rule does not apply to the path it names and applies to other paths instead (`lab\?/**` reads as `lab/?/**`). For example, with `{ "ruleId": "NET-DOC-001", "file": "lab\\?/**" }` and the files `lab?/r1.cfg` and `lab/x/r1.cfg`, CLI 0.14.0 suppresses the finding in `lab/x/r1.cfg` and reports it in `lab?/r1.cfg`; 0.15.0 does the reverse. Use 0.15.0 to read such entries.
- A suppression-file entry with `"ruleId": "*"` matches every rule in `applySuppressions`. `file`, `line`, `match` and `message` narrow it as for any entry, a `reason` is still required, inline directives are still checked first, and the first matching entry is still the one reported. The `ruleId` description in `suppressions/schema.json` says so. Hosts on 0.14.0 or earlier ignore such an entry (CLI 0.14.0, VS Code extension 0.7.6).

### Changed

- `matchSuppressionGlob` and `normalizeSuppressionPath` take the path to match with `/` separators and keep a backslash in it as part of a name, and in a pattern a backslash right before `*`, `?`, `[`, `]`, `{`, `}` or `\` is an escape: `configs\*.cfg` and `sub\**` no longer match `configs/r1.cfg` or `sub/deep/r1.cfg` (write `configs/*.cfg` and `sub/**`).

## [0.14.0] - 2026-12-05

### Added

- `getIdleTimeoutParts(node)` (Huawei VRP helpers): the idle timeout of a `user-interface` as `{ minutes, seconds }` (`idle-timeout 0 30` is 0 minutes 30 seconds; the last `idle-timeout` line counts), or `undefined`. `getIdleTimeout` is unchanged: it still returns the minutes of the first `idle-timeout` line.
- `getTelnetAccessSettings(interface)` (FortiGate helpers): the names of the settings that allow Telnet on an interface (`allowaccess`, `ip6-allowaccess`, `secondaryip allowaccess`), empty when none does.
- `junosStatements(nodes)` (Juniper helpers): every leaf statement under the nodes as its full path (`stream SIEM host 192.0.2.50`), with the nodes along it, so a block, a one-line statement and `set` lines read the same; a `protect:` prefix is left out.
- `getSecurityLog(security)` (Juniper helpers): the `log` settings of a `security` stanza: whether a `log` statement exists, the `disable` statement, the last `mode` (undefined when none is set, so the model's default applies), and the streams with a host address (a quoted stream name is kept as written).
- `getRpkiValidation(routingOptions)` (Juniper helpers): whether a `validation` statement exists, its first RPKI cache session (`group <g> session <address>`, a group name may be quoted) and whether it has static records in the default database.

### Changed

- `isDangerousService(node)` (Cisco helpers) no longer lists `service call-home` and `boot network`: no source names them unsafe. The other services are unchanged.
- `hasSecurityLogging(security)` (Juniper helpers) is true only when a security log stream has a host address, logging is not disabled and the mode is not `event`. It was true for any `log` statement.
- `hasRpkiValidation(routingOptions)` (Juniper helpers) is true only with an RPKI cache session or static records (see `getRpkiValidation`). It was true for any `validation` statement, one with only `traceoptions` included.
- `isBgpGroupExternal(group)` (Juniper helpers) reads only the group's own `type` statement (the last one wins). It was true when any statement of the group contained "type external", a description included.
- `hasTelnetAccess(interface)` (FortiGate helpers) also reads `config ipv6` (`set ip6-allowaccess`) and the `allowaccess` of each `config secondaryip` entry, and reads each list in order (`set`, `select`, `append`, `unselect`, `unset`; a later `set` replaces the list). It used to read only the interface's own `set allowaccess` lines. Its only caller in this repository is `FGT-IF-001`.

### Fixed

- FortiOS parser: a `config` table inside an `edit` entry that sits in another table (`config ipv6` > `config ip6-extra-addr`, `config ip6-prefix-list`; BGP `config neighbor` > `edit` > `config conditional-advertise`) stays in its block. It used to become a top-level section, which pulled the interfaces and entries that follow out of their `config system interface` (or `config router bgp`) section, so rules did not see them. Six corpus FortiOS files change; no other vendor does.
- `sanitizeConfig`: the key number after `key` on an NTP line (`ntp server 192.0.2.1 key 12345`) is kept at any length up to ten digits. Only one to three digits were kept, so the NX-OS key 12345 became a secret placeholder and `NXOS-NTP-003` reported the sanitised file differently from the original.

### Removed

- `hasOspfAuthentication(node)` (Cisco helpers), and with it the JSON rule helper `cisco.hasOspfAuthentication`: no built-in rule uses it since `CISCO-CTRL-002` reads the OSPF authentication type itself. The Nokia helper of the same name is unchanged.

## [0.13.0] - 2026-12-04

The root CHANGELOG.md also lists the NX-OS rule changes.

### Breaking

- NX-OS parse trees change (see Changed): custom rules that read a neighbour's `route-map <name> in|out` as a `section`, that read a childless `line console` or `line vty` as a `command`, or that expect the lines after a `feature` or `vrf member` line in unindented text as its children, need updating.

### Added

- `isNxosInterfaceEnabled(node)` (`@sentriflow/core/helpers/cisco`, and `cisco.isNxosInterfaceEnabled` in JSON rules): whether an NX-OS interface is administratively enabled. `shutdown` means disabled; an `interface Ethernet...` (subinterfaces included) or `interface Vlan...` is enabled only with `no shutdown`, because these interfaces are shut by default on Nexus 9000 switches (other platforms, such as the Nexus 5000 family, enable Ethernet ports by default); any other interface is enabled unless it has `shutdown`. Unlike `isShutdown`, it reads a missing `shutdown` line as down for Ethernet and Vlan interfaces, so use it to skip ports, not to report them.
- `NXOS_STATEMENT_MARKERS`: the statements that identify Cisco NX-OS among the supported vendors (a `version n.n(n)` line, `switchname`, `copp profile`, `nxapi http|https|ssl`, `userpassphrase`, `[no] password strength-check`), as `RegExp`s anchored at line start. Vendor detection and the NX-OS inference of the Cisco rules use the same list.
- `VendorSchema.topLevelStatements` (optional `RegExp`): statements that exist only at the top level. In text not laid out by indentation, an unindented line that matches ends every open block that has no indented body. Indented lines, and blocks with an indented body, are not affected. Only the NX-OS schema sets it (`hostname`, `switchname`, `version`, `feature`, global `logging`, `ntp`, `clock`, `snmp-server`, `aaa`, `tacacs-server` and `radius-server`, `username`, `userpassphrase`, `password` policy, `ssh`, `login`, `nxapi`, `copp profile`, `boot`, `ip source-route`, `system default switchport` and the global `spanning-tree port type ... default` forms, each also with `no`).
- `BlockStarterDef.body` (optional `RegExp | false`): what a block holds of the lines that are not indented under it. `false`: nothing (a one-line statement that still ends the blocks before it); a `RegExp`: only the commands that match it, and the first other command ends the block. Without it, a block holds every command up to the next block starter, as before.

### Changed

- **NX-OS detection:** a top-level `switchname`, `copp profile`, `nxapi http|https|ssl`, `userpassphrase` or `[no] password strength-check` line identifies NX-OS with high confidence. A short configuration without `feature`, `vrf context`, `vdc` or a `version n.n(n)` line was detected as Cisco IOS with low confidence.
- **NX-OS schema:**
  - `feature`, `install feature-set`, `snmp-server user`, `ip prefix-list`, `ipv6 prefix-list` and `vrf member` have no body (`body: false`): in unindented text the lines after them are never their children.
  - `vlan` (`name`, `state`, `shutdown`, `mode`, `vn-segment`, `private-vlan`, `remote-span`, `xconnect`), `role name` (`rule`, `description`, the VLAN and VSAN policy lines), `aaa group server` (`server`, `use-vrf`, `source-interface`, `deadtime`) and `line console` and `line vty` (`exec-timeout`, `session-limit`, `[ip|ipv6] access-class`, `absolute-timeout`, `logout-warning`, `databits`, `parity`, `speed`, `stopbits`) list the commands of their body.
  - `line console` and `line vty` open a block also without a line range, as NX-OS writes them, so a childless one is a `section`. The `interface policy deny` and `vrf policy deny` sub-modes of a role are blocks under the role.
  - `template peer-session` and `template peer-policy` open blocks under `router bgp`, as `template peer` did, and the `address-family` of a neighbour under a `vrf` (depth 3) is a block of that neighbour.
  - Only the global `route-map <name> [permit|deny|pbr-statistics] [<seq>]` opens a route-map block; a neighbour's `route-map <name> in|out` line is a command (it was a `section` without children).

### Fixed

- Secret masking no longer hides the NX-OS key types in `ssh key dsa` and `ssh key ecdsa <bits>`, or the password policy commands `password strength-check`, `password secure-mode` and `password prompt username`; a `password prompt` line followed by any other value is still masked.
- In NX-OS text without indentation, global statements after an interface, ACL, `vrf context`, routing or QoS block, or after a one-line statement, were read as part of that block. They are now top-level, and the lines after an interface's `vrf member` stay in the interface.

## [0.12.0] - 2026-12-04

### Breaking

- Exports and the `IPackProvider` and `PackLoadResult` members listed under Removed are gone; code that uses them no longer compiles.

### Removed

- `ALLOWED_ENCRYPTED_PACK_EXTENSIONS`, `ALLOWED_GRX2_PACK_EXTENSIONS` and `MAX_ENCRYPTED_PACK_SIZE` (constants); the types `PackUpdateInfo` and `PackProviderLicenseStatus`; the optional `IPackProvider` methods `checkForUpdates`, `applyUpdates` and `getLicenseStatus`; and the optional `PackLoadResult.validUntil` field. `IPackProvider` keeps `loadPacks` and `destroy`, and `setPackProvider`, `getPackProvider`, `hasPackProvider` and `clearPackProvider` are unchanged.

## [0.11.0] - 2026-12-04

The root CHANGELOG.md also lists rule, parser and vendor-detection changes.

### Breaking

- `ParseWarning.code` gains `UNSUPPORTED_FORMAT`; exhaustive `switch` statements over it need a new case.
- `getApplications` (PAN-OS helpers) returns the members of an inline list: `application [ any web-browsing ]` gives `['any', 'web-browsing']` (it gave `['[ any web-browsing ]']`).

### Added

- `sanitizeConfig(text, options?)` returns a copy of a configuration with secrets and identifying values replaced by stable placeholders, a report of what was replaced by category (never the values) and the spans of the replaced values in the output. Structure, statement order and private, loopback, link-local and documentation addresses, public NTP pools and DNS resolvers, AS numbers, factory-default account names, the SNMP communities `public`, `private`, `community`, `snmp` and `default`, and the names of interfaces, VLANs, VRFs, zones, policies and objects are kept. New exports: `sanitizeConfig`, the types `SanitizeOptions`, `SanitizeResult`, `SanitizeReport`, `SanitizedSpan`, `SanitizeCategory` and `SanitizeNotice`, the constant `SANITIZE_CATEGORIES` and the error class `SanitizeError`. A value that stands where a secret stands is replaced even when it looks like a placeholder already (`$WINTER_2024`, `xxxx`, `removed`, `<anything>`, `****`), since it can be the real password: it becomes `$SF_SECRET_N` or `<sf-secret-N>`, which rules skip as they skipped the value. Also replaced where a statement names them: PPPoE, dial-out and dynamic-DNS user names, static host entries (`ip host`), a person's `full-name`, the values of certificate subjects and LDAP distinguished names (organisation, unit, common name, domain components; the country code is kept), chassis and appliance serial numbers, and call-home contact data (street address, telephone number, customer, site and contract ids). Also exported: `isPlaceholderValue`, the test for a value that is a template variable or a placeholder, which the rules use to skip such a value. `SanitizeError` is thrown on misuse (an unknown vendor id) and on an internal failure; its message never holds input. A sanitiser can miss a secret it does not know: read the output before sharing it.
- `ruleDocsUrl(id)`, which formats the address of a built-in rule's page, `https://www.sentriflow.com.au/rules/<RULE-ID>/`, for an id shaped like a built-in rule id, and `RULE_DOCS_BASE`. SARIF output and VS Code diagnostics link built-in rules to these pages.
- `ancestorsOf(ast, node)`: the blocks enclosing a node of a parsed configuration, outermost first (`[]` for a top-level node, `undefined` when the node is not in the tree). A rule uses it with `context.getAst()` to tell a top-level stanza from one inside Junos `groups` or a Panorama `template`. The parents of a tree are read once per tree.
- Optional `topLevelOnly` (boolean) and `notUnder` (list of block ids) on JSON rules, and the `isJsonNotUnder` guard. A rule's `selector` matches at any depth; with `topLevelOnly: true` the rule judges only a top-level node, and with `notUnder: ["groups"]` it skips a node inside a block with one of those ids, at any depth (a name matches an enclosing block whose id is the name or begins with the name and a space, without regard to case: `"groups"` matches `groups` and `groups g1`, not `group-a`; `"router bgp"` matches `router bgp 65000`). For a skipped node the compiled `check` returns an empty array, so the rule gives no result. Both are checked when the rule is loaded (validator errors at `/rules/N/topLevelOnly` and `/rules/N/notUnder`; `RuleCompileError` at `/topLevelOnly` or `/notUnder`), and `json-rules/schema.json` and the VS Code rules schema accept them. A rule file that uses them needs this release: earlier releases ignore the fields when they load the file and run the rule at every depth, and their `schema.json` rejects them as unknown properties. A check called without `context.getAst` judges the node it is given.
- `VendorSchema.unsupportedFormats` (`{ pattern, message }` entries): `SchemaAwareParser.parse` checks them once on the input text and reports one `UNSUPPORTED_FORMAT` parse warning at the first matching line. `CumulusLinuxSchema` declares NVUE `startup.yaml`, so parsing it with `-v cumulus-linux` warns that the file is not read.
- `detectVendor` / `detectVendorWithConfidence` list Cumulus Linux NVUE `startup.yaml` as an unsupported platform: "Looks like Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands"), which is not yet supported" (it was "No vendor-specific syntax recognised"). The CLI skips the file and exits 2 with `-v auto`, as for Cisco ASA and IOS-XR.

### Changed

- **Vendor detection ends its 2,000-character sample on a line break** when that keeps most of the sample, so a line cut mid-way no longer matches another vendor's pattern: an IOS file with `interface Ethernet1/0` cut to `interface Ethernet1` was detected as Arista EOS. A sample that is one long line, or whose last line is long, is cut as before. Detection of the 2,512 files of the corpus is unchanged.
- **Set-form text that holds only statements both VyOS and Junos write is now reported at low confidence:** a file such as `set system host-name r1` with no marker for either vendor (no JunOS-only or VyOS-only statement in the first 1 MiB) is still detected as `juniper-junos`, but `detectVendorWithConfidence` now returns `low` instead of `high`, so the CLI prints its low-confidence warning (`Use -v <vendor> to set it explicitly`) and the playground shows its uncertain banner. The vendor choice does not change. Set text with a Junos marker is still Junos at `high`, set text with a VyOS marker is still VyOS at `high`, and brace-form Junos is unchanged. Of 3,289 fixture and corpus files, 43 changed from `high` to `low`, all shared-only set files.
- `hasAnySource`, `hasAnyDestination` and `hasAnyService` (PAN-OS helpers) find `any` inside an inline member list, such as `source [ any 10.0.0.0/8 ]`.
- `resolveBgpNeighbors` reads the Cisco NX-OS form: a `neighbor <id>` section keeps its header as its first line and adds every line below it, at any depth (`address-family` included), in neighbor form; `template peer` is a template kind, so `inherit peer T` expands it together with the `inherit peer-session` inside it; template lines are read at any depth. IOS and EOS input resolves as before.
- The IOS parser now treats `line con <n>` and `line tty <n>` as sections, as it already did `line console`, `line aux` and `line vty`. Custom rules and AST consumers see `line con 0` as a `section` with its children, not a `command`.

### Fixed

- `detectVendor` / `detectVendorWithConfidence` returned `juniper-junos` for an EdgeOS `show configuration commands` export that begins with a long `set firewall` block: the 2,000-character sample held only `set firewall` lines, which the Junos set-form check accepted. VyOS and EdgeOS set statements that Junos does not have (the firewall globals and groups, `set service gui`, `ubnt-discover`, `unms`, `nat rule`, `snmp`, `dhcp-server`, `set interfaces switch switch0`, `set system offload`, `set port-forward`, …) now give `vyos`; the Junos set-form check needs a Junos-only statement (`set version`, a Junos interface name, `set firewall family`, `filter` or `policer`, `routing-options`, …). When the sample holds only `set system`, `set interfaces`, `set protocols` or `set firewall` lines, the first statement of either vendor in the first 1 MiB decides, line by line; with none, the result is `juniper-junos` as before, at `low` confidence (see Changed).

### Known issues

- An unknown secret format can be missed by the sanitiser. The preview in the playground and your own reading of the output are the checks before you share a config.
- The sanitiser can miss a long unknown key when no keyword such as `password` or `key` stands before it: a passphrase or key that is a word followed only by digits (`MySuperSecretPassphrase2024`), a base64url string with many `-` or `_` (about 17% of random 24-character ones), and a token inside a URL path. A value after a secret keyword is replaced whatever its shape.

## [0.10.0] - 2026-12-02

### Breaking

- `ParseInputFormat` / `getInputFormat()` gains `'xml'` and `'flat'`, and `ParseWarning.code` gains `XML_MALFORMED` and `XML_DTD_IGNORED`; exhaustive `switch` statements over them need new cases.
- Declares `engines.node: ">=22"` (no Node version was declared before; decision 0017). Use Node.js 22 or later, or Bun.

### Added

- PAN-OS XML input: `SchemaAwareParser` converts XML into the brace-display hierarchy (`getInputFormat()` returns `'xml'`; node `loc` and `rawText` are the element's XML line), with the new optional `VendorSchema.xmlFormat` (`XmlFormatHints`) and the parse warnings `XML_MALFORMED` and `XML_DTD_IGNORED`. `detectVendor` / `detectVendorWithConfidence` detect PAN-OS XML and return no vendor for other XML (JunOS XML is listed as unsupported). `IncrementalParser` re-parses XML documents in full.
- Experimental `context.getSymbols()` (Cisco IOS / IOS XE only) and `buildCiscoIosSymbolTable()`: definitions and references of ACLs (numbered, named, IPv6, MAC), prefix-lists, route-maps, community/as-path lists, class-maps and policy-maps, with `undefinedReferences()` and `unusedDefinitions()`. The engine builds the table on first use, once per run.
- `OpaqueBlockDef.escape` (an escape character for `end: 'delimiter'` blocks) and `VendorSchema.flatFormat` (`FlatPathHints`) with `parser/flatPathFormat.ts`: the Nokia SR OS schema rebuilds full-context `/configure` lines, and `getInputFormat()` returns the new value `'flat'`. Rebuilt nodes keep the line number of the line that introduced them; their `rawText` is the statement as `info` shows it, indented 4 spaces per level.
- `maskSecretText` (masks a line from the secret's value to its end, fail closed), `maskSecretWords` (masks only the secret words of a line, as SARIF fingerprints use), `maskSecretParams`, `secretValueOffset` and `SECRET_MASK`: secret masking for every vendor; the keywords are listed under "Secret masking" in the rule engine docs.

### Changed

- `MAX_LINE_LENGTH` is 16,384 (was 2,048): real configurations have longer lines. Rule regexes stay linear per byte at this length, and the brace-format tokenizer is now linear in the line length.
- `RuleEngine.run()` masks the `nodeId`, `message` and `remediation` of every result: the node id fail closed from the value of the first secret keyword, the message and remediation by the secret values of the lines the result reports on, never by secrets of other lines. The `onTimeout`/`onError` callbacks receive a masked node id and a masked copy of the error (a thrown non-`Error` value becomes masked text); `RuleExecutor.execute()` takes an optional `maskLine` argument; `applySuppressions` matches the message as the rule wrote it, before masking.

### Fixed

- `detectVendorWithConfidence` recognises headerless MD-CLI sub-tree `info` output and indented `/configure` lines as Nokia SR OS (the VyOS version footer is checked first); AOS-Switch banners honour `\"`; ArubaOS (WLC) `banner motd` is a free-text block.
- The Junos schema's `commentPatterns` skip CLI context lines (`{master:0}`, `{backup}`, `{primary:node0}`, optionally followed by `[edit ...]`), `[edit ...]` lines and prompts; the PAN-OS schema skips `[edit]` lines and prompts.
- Set format: a double-quoted value that spans several lines is joined to its `set` command up to the closing quote, keeping line numbers; never past another set or operation line, bounded by `MAX_LINE_LENGTH`, linear time.
- `detectVendorWithConfidence` / `detectVendor` read 2,000 characters of configuration after a leading blank or comment preamble (`!`, `#`, `;`, `//`; up to 256 KB skipped), plus the first 2,000 characters of the text. `netservice` lines are an Aruba WLC marker and `version N.N(N)` an NX-OS marker.

## [0.9.0] - 2026-12-02

### Breaking

- Parse trees change for Huawei VRP (`#` ends top-level views), Nokia SR OS (MD-CLI parsed as braces, classic by indentation, `exit` lines dropped) and Extreme VOSS (blocks only at configuration modes; one-line commands are `command` nodes). Custom rules that relied on the old nesting need updating.

### Added

- Optional `locate` on JSON rules (`string | { selector, where? }`), the `JsonLocate` type and the `isJsonLocate` guard. Checked when the rule is loaded (validator error at `/rules/N/locate`; `RuleCompileError` at `/locate` or `/locate/where`). On failure, the result's `loc` and `nodeId` are the first matching descendant (depth-first); `{nodeId}` in messages is still the matched node. `json-rules/schema.json` gains `locate` and `category`; the VS Code schema copy is identical to it.
- `nokia.getAdminState()` reads `admin-state` and classic `[no] shutdown`.
- `VendorSchema.delimiterEndsBlocks` (an unindented delimiter line ends every open block), `VendorSchema.braceFormatLine` (a pattern that switches a file to brace parsing) and `VendorSchema.nestByIndentation` (nest indented text by indentation alone).

### Changed

- `juniper.isSshV2Only` is true for an `ssh` stanza with no `protocol-version` listing v1 (v2 only is the default since Junos OS 11.4); it required an explicit `protocol-version v2`. It also reads the set-format list form.
- Nokia helpers: `isAdminStateEnabled(node, defaultEnabled?)` takes the element's documented default, and `isAdminStateDisabled` reads `shutdown`; `isPhysicalPort` accepts connector, breakout, XIOM and Ethernet satellite ports but not PXC sub-ports; `getPortAssignment` and `getSapId` keep breakout port names whole; `isSshEnabled` is true unless the SSH server is disabled; `isTelnetEnabled` is true only for classic `telnet-server`/`telnet6-server` or MD-CLI `telnet-server true` (it matched any line containing "telnet"). The schema no longer treats `name "X"` as a block starter.
- JSON rules: `isJsonLocate`, the validator, the compiler and `schema.json` reject a `locate` selector with leading or trailing whitespace.

### Fixed

- `aruba.hasAosCxStormControl` reads the AOS-CX `rate-limit broadcast|multicast|unknown-unicast` commands.
- Huawei VRP schema: an unindented `#` ends every open view (new `VendorSchema.delimiterEndsBlocks`), and BGP `group` lines are commands, not sections.
- Nokia SR OS schema: MD-CLI brace output is detected per file (new `VendorSchema.braceFormatLine`; `getInputFormat()` returns `'brace'`) and parsed like JunOS; classic CLI output is nested by indentation (new `VendorSchema.nestByIndentation`; `exit` lines are not kept as nodes); brace parsing honours `BlockStarterDef.parents`.
- `nokia.hasIpAddress` and `nokia.getIpAddress` also read addresses in an interface's `ipv4`/`ipv6` blocks (MD-CLI `ipv4 > primary > address`, `ipv6 > address`); `getIpAddress` appends the MD-CLI `prefix-length` as `/N`. `nokia.hasCustomer` and `nokia.getCustomerId` read the customer in a classic service header, and `getCustomerId` reads the quoted MD-CLI `customer "X"`. Classic CLI results are unchanged.
- `ExtremeVOSSSchema` starts blocks only at VOSS configuration modes, which end at `exit`. `router isis enable`, `router bgp <as> enable`, `i-sid name …`, `mlt N …`, `ssh`, `boot …`, `snmp-server …`, `logging …`, `radius server …` and `ip vrrp …` are commands, so unindented running-configs keep global lines at the top level and `ip vrrp` inside its `interface Vlan` block; VRF route-maps nest under `router vrf`.
- `detectVendor`/`detectVendorWithConfidence`: VyOS configs that start with a `firewall` block are detected as VyOS (the VyOS/Vyatta version footer is checked, and VyOS firewall groups and numbered `rule N {` count as VyOS syntax); Nokia SR OS MD-CLI brace text without the TiMOS header is detected as `nokia-sros` (SR OS-only statements are scored against JunOS `;` statements); indented `import route-target` / `export route-target` lines mark IOS-XR, which is unsupported.
- Aruba AOS-CX banners (`banner motd !` … `!`) are opaque blocks via a new `OpaqueBlockDef` end mode, `'delimiter-line'` (the block ends at a line holding only the delimiter). AOS-Switch `banner motd|exec "…"` may span lines.
- `nokia.hasCustomer` and `nokia.getCustomerId` find `customer <id>` anywhere in a classic service header, ignoring quoted names. Nokia brace (MD-CLI) parsing needs the first configuration line to open a block, or a block-opening line followed by a closing `}` line, so one classic line ending in `{` no longer switches a file to braces.
- The incremental parser (used by the VS Code extension) no longer keeps a stale tree after a line is inserted, deleted or changed inside a block (for example a line added under `line vty`, a Junos brace block or a Nokia classic block); edits re-parse the section's full span and stay incremental.

## [0.8.0] - 2026-12-02

### Breaking
- **`RuleExecutor.execute()` returns `RuleResult[]`** (empty when the rule is disabled) instead of `RuleResult | null`.
- **`IRule.check` returns `RuleCheckResult`** (`RuleResult | RuleResult[]`). Code that calls `rule.check()` itself must accept an array; `toRuleResults()` normalises any check output.

### Added
- `FORTINET_VENDOR_DEFAULTS` (Fortinet helpers) lists more FortiOS defaults that plain `show` omits: NTP, system global, auto-install, password policy, admin, SNMP community and user, interface role, SD-WAN, DoS policy and anomaly, IPsec phase 1/2 and SSL VPN settings. Read them with `getEffectiveSetting(node, key, undefined, path)`.
- `RuleCheckResult` type and `toRuleResults()`. The engine flattens an array of results; an empty array adds no result. Aggregate rules report one result per offender, located with `locOf(entry)`.
- `RuleResult.absent` marks a finding about configuration that is missing (the CLI's SARIF fingerprint then leaves the line text out).
- `IRule.selectors`: a rule can run on several selectors (validated as non-empty strings; a rule runs once per node even when two of its selectors match).
- Suppressions: an inline `RULE:word` id and a suppression-file `message` field target one of several results on a line; a bare rule id still suppresses all of that rule's results there.
- Juniper helpers for the ported JunOS rules: `getSshRootLogin`, `getAuthenticationOrder`, `getNtpServersWithoutKey`, `hasLoginLockout`, `hasIsisLevelHelloAuth`, `hasBgpFamily`, `getBgpPeers` and `bgpPeerHas`, with the type `JunosBgpPeer` (BGP settings inherited from `protocols bgp` and the group).

### Fixed
- `FORTINET_VENDOR_DEFAULTS` now matches the FortiOS CLI Reference (6.4.16-7.6): `system ntp.ntpsync` is `disable` (was `enable`), `system auto-install.auto-install-config`/`auto-install-image` are `disable` (were `enable`); adds `system global.strong-crypto` (`enable`), IPsec phase1/phase2 `dhgrp` (`14`) and `vpn ssl settings.ssl-min-proto-ver` (`tls1-2`); removes `system global.admin-maintainer`, whose default depends on the release (removed in 7.2.4)
- Fortinet `isPfsEnabled` treats an absent `set pfs` as enabled (the FortiOS default); it reported PFS as disabled on every plain `show` export.
- `resolveBgpNeighbors` resolves Cisco IOS peer templates: `neighbor X inherit peer-session T` / `inherit peer-policy T` adds the lines of template `T` and of the templates it inherits (any depth), in neighbor form (`neighbor X password ...`) with the template line's location. IPv6 neighbor keys are canonical (lowercase, compressed), so `2001:DB8::2` and `2001:db8::2` are one neighbor.
- Cisco `isWanInterface` and `isExternalFacing` match whole description words (split at any non-alphanumeric character, as Arista `isExternalInterface` does), not substrings: "display" no longer matches `isp`, "knowledge" no longer matches `edge`. `isExternalFacing` accepts the word `wan` (it required `wan:`).
- Cisco `isDangerousService` also matches a listed command followed by arguments (`boot network tftp://...`, `ip finger rfc-compliant`); it matched the bare command only.
- MikroTik `parseProperty`, `hasProperty` and `isDisabledResource` read properties named inside another quoted value: `comment="note disabled=yes"` made a rule look disabled, and `comment="protocol=tcp"` narrowed a drop rule. Text inside a quoted value is no longer a property; the requested property's own quoted value is still read, escaped quotes included. `maskQuotedValues` (new) blanks out quoted values for checks on bare words.
- **Parser (Arista EOS): sub-mode lines no longer open blocks.** `neighbor`, `network` and `redistribute` lines, and indented sub-commands that share words with top-level blocks (`spanning-tree portfast`, `lldp receive`, `ip pim sparse-mode`, `mpls ip`), opened blocks, so a second such line in a row moved the rest of its section to the parent or top level. They are now commands; `vrf X` is a block only under a router or management service, and `vlan` lines inside a `vlan-aware-bundle` stay under `router bgp`.
- Parser: an indented block starter takes its depth from the section it is indented under, not from a sibling block (AOS-CX `spanning-tree ...`, Aruba WLC `vlan 200` under `wlan virtual-ap` moved the rest of their section to the top level).
- Parser: in indented text, a top-level block that never has an indented body there (`ntp server ...`, `aaa ...`, IOS `control-plane`) ends at the next unindented line instead of adopting every following command.
- Suppressions: `sentriflow-enable RULE` also ends `sentriflow-disable RULE:word` ranges (they ran to the end of the file); `sentriflow-enable RULE:word` ends only that word's range.
- Cisco and Arista description matching splits at digits too, so numbered keywords ("WAN1", "ISP2 backup", "DMZ2") count as external again.
- Juniper BGP helpers read `import`/`export` policy lists merged from several set lines.
- Palo Alto `hasLogging` reads `log-start`/`log-end` values (`yes`/`no`); an absent `log-end` counts as enabled and an absent `log-start` as disabled, the PAN-OS defaults.
- Palo Alto `hasZoneProtectionProfile` reads `zone-protection-profile` from the zone's `network` block, where PAN-OS stores it, as well as directly under the zone.
- Parser: in indented configs, a `!` or blank line ends a block that has no indented lines, so a following line such as `ip default-gateway` is no longer nested inside it.
- Parser (JunOS set format): `internet-options`, `ports console`/`auxiliary`, `web-management`, `chassis redundancy`, `tacplus-server` and `radius-server` holding a single statement are rebuilt as blocks, and NTP `server` options and `authentication-key` stay one statement, as in the brace display.

## [0.7.0] - 2026-12-01

### Breaking
- **Pack-format code removed** (decision 0004). `detectPackFormat`/`FORMAT_PRIORITIES` and `LocalPackProvider`/`createLocalPackProvider`/`createAndSetLocalProvider` are gone.
- **Zero runtime dependencies** (a test enforces an empty `dependencies`).

### Added
- `resolveBgpNeighbors` and `findBgpNeighborCommand` (common helpers, also in the `cisco` and `arista` namespaces) with the type `BgpNeighborTable`: BGP neighbors with the lines inherited from their peer group (IOS `peer-group`, EOS `peer group`), address-family and VRF lines included.
- `getCommandText` (MikroTik helpers): the full text of a RouterOS command, with `/export` line wrapping undone and the RouterOS 7 dotted shorthand (`remote.address=... .as=...`) expanded. The node-based MikroTik helpers use it, so a property on a wrapped line is found.

### Fixed
- MikroTik `parseProperty` / `hasProperty` matched a property name at the end of a longer one (`address` in `dst-address=`, `name` in `default-name=`, `enabled` in `ddns-enabled=`) and returned the two quote characters for an empty quoted value (`address=""`). They now match whole property names and return an empty string.

### Unchanged
- The `IPackProvider` interface and `setPackProvider`/`getPackProvider`/`hasPackProvider`/`clearPackProvider` remain, as do `RulePack` validation and JSON rule compilation.

## [0.6.0] - 2026-12-01

### Security

- **JSON rule expressions no longer execute code (High).** `expr` checks in JSON rules and `custom` checks in declarative rules were evaluated in a Node.js `vm` context that exposed host built-ins, so a crafted rule file could run arbitrary code with the scanner's privileges. They now run in a restricted expression interpreter (no `vm`, `eval` or `Function`; no host objects reachable) with per-evaluation resource limits. An evaluation that hits a limit produces an error-level "rule evaluation aborted" finding instead of passing; invalid or unsafe rules (bad expressions, unknown helpers, unsafe regexes, `g`/`y` flags) are rejected when the rule loads. Helper functions now escape arguments they put in regular expressions and clamp port-range expansion. Affects `@sentriflow/core` and `@sentriflow/cli` <= 0.5.1 and the VS Code extension <= 0.5.6. Rule packs, TypeScript/JavaScript rules and JS config files remain trusted code; see SECURITY.md.

### Added
- **Suppressions** - Pure functions shared by the CLI and the VS Code extension: `parseInlineDirectives(configText, vendor)` finds `sentriflow-disable*` directives in every vendor's comment syntax, `loadSuppressionFile(jsonText)` validates `.sentriflow-suppressions.json` (reason required, expiry dates), and `applySuppressions(results, options)` splits results into kept and suppressed ones with a SARIF-ready `suppression` (`inSource`/`external`, `justification`). The JSON schema is exported as `@sentriflow/core/suppressions/schema.json`.

## [0.2.0] - 2025-12-26

### Added
- **IRule.category Field** - Rules can now specify a category (single string or array) for grouping and filtering
- **Typed Tags** - Tag interface now includes `type` field with values: `security`, `operational`, `compliance`, `general`
- **IP/Subnet Extraction** - New `extractIPs()` function to extract IP addresses and subnets from configuration text
- **Tag Score Support** - Tags can now include optional `score` (0-10) and `text` description fields
- **includeSubnetNetworks Option** - New `ExtractOptions.includeSubnetNetworks` to include subnet network addresses (e.g., `10.0.0.0` from `10.0.0.0/24`) in the addresses lists

### Changed
- Tag interface expanded from simple string to structured object with `type`, `label`, `text`, `score`

### Security
- **Input Size Limits** - IP extraction now enforces 50MB input size limit (configurable via `maxContentSize`) to prevent DoS attacks
- **InputValidationError** - New typed error class with error codes (`SIZE_LIMIT_EXCEEDED`, `INVALID_FORMAT`) for proper error handling
- **Zone ID Handling** - Centralized IPv6 zone ID stripping via `stripZoneId()` utility
- **Regex Factory Functions** - Replaced global regex constants with factory functions to prevent `lastIndex` state issues
- **Defensive Validation** - Added bounds checking in `ipv4ToNumber()` and format validation in `parseSubnet()`
- **CIDR Boundary Fix** - IPv6 CIDR regex now correctly rejects invalid prefixes (e.g., `/129`) using negative lookahead

## [0.1.7] - 2025-12-25

### Added
- **Generalized Tags** - Tags converted from string arrays to typed Tag objects
- **IP Extraction Module** - New module for extracting IP addresses from configurations

## [0.1.6] - 2025-12-24

### Changed
- Version bump for all workspace packages

## [0.1.5] - 2025-12-22

### Added
- PackProvider interface
- Transparency documentation

## [0.1.4] - 2025-12-21

### Fixed
- JSON rules included in vendor-specific lookups

## [0.1.3] - 2025-12-21

### Added
- GitHub Actions for CI and releases

## [0.1.1] - 2025-12-19

### Fixed
- Normalized package.json fields per npm standards

## [0.1.0] - 2025-12-19

### Added
- Initial release
- Multi-vendor configuration parsing
- AST-based rule engine
- Support for 12+ network vendors
- Rule result types and interfaces
- Vendor detection from configuration content
