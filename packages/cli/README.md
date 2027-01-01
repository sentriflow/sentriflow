# @sentriflow/cli

Command-line interface for SentriFlow - validate network configurations against best practices or organization-specific policies.

## Installation

```bash
# Using npm
npm install -g @sentriflow/cli

# Using bun
bun add -g @sentriflow/cli
```

**Requirements:** Node.js 22+ or Bun 1.0+. The standalone binaries for Linux and Windows on [GitHub Releases](https://github.com/sentriflow/sentriflow/releases) and the Docker image (`ghcr.io/sentriflow/cli`) need neither.

## Quick Start

```bash
# Check a single configuration file
sentriflow router.conf

# Check with specific vendor
sentriflow -v cisco-ios router.conf

# Scan a directory of configs
sentriflow -D configs/

# Scan directory recursively
sentriflow -D configs/ -R

# Save an offline assessment and an Excel register alongside the usual JSON
sentriflow -D configs/ -R --report reviews/branch --report-format html,xlsx > scan.json

# Human-readable output for the terminal
sentriflow -f human router.conf

# Output results in SARIF format
sentriflow router.conf -f sarif

# List available vendors
sentriflow --list-vendors

# List active rules
sentriflow --list-rules

# List rules by category
sentriflow --list-rules --category Authentication

# List all categories
sentriflow --list-categories

# Print a copy of a config that is safe to share
sentriflow sanitize router.conf > router.sanitised.cfg

# Print the CLI, core engine and Node.js versions and the rule count
sentriflow version

# Read from stdin
cat router.conf | sentriflow -
```

## Usage

```
Usage: sentriflow [options] [command] [files...]

SentriFlow Network Configuration Validator, version 0.34.1

Arguments:
  files                           Path(s) to configuration file(s) (supports
                                  multiple files)

Commands:
  sanitize [options] <file>       Print a config with secrets and identity
                                  replaced, and a report by category on stderr
  version                         Print the CLI, core engine and Node.js
                                  versions and the number of built-in rules
```

The head of `sentriflow --help` is shown above; run it for every option. Use `-` as the file to read from stdin.

### Version

`sentriflow -V` (or `--version`) prints the CLI version number and nothing else. `sentriflow version` adds the core engine and Node.js versions and the number of built-in rules, which is what to paste into a bug report:

<!-- rule-sample:start -->
```
SentriFlow CLI    0.34.1
@sentriflow/core  0.34.1
Built-in rules    613
Node.js           22.23.5
```
<!-- rule-sample:end -->

Under Bun, the last line also names the Bun version, for example `Node.js           24.3.0 (Bun 1.3.4)`. `-v` is short for `--vendor`, not for the version: without a value the CLI prints a hint pointing to `-V`. A file named `version` in the current directory is scanned as `./version`; `--` does not escape the word, so `sentriflow -- version` still prints the version block and scans nothing.

### Output Options

| Option | Description |
|--------|-------------|
| `--report <directory>` | Save [assessment reports](https://docs.sentriflow.com.au/cli/commands/#assessment-reports) to a new location |
| `--report-format <formats>` | `html` (default), `xlsx` or `html,xlsx` |
| `--report-scope <scope>` | `complete`, `security` or `consistency`. Applies to saved reports only. |
| `--report-audience <audience>` | `internal` (default), `executive` or `anonymised`. Only affects report files. |
| `--report-title <text>` | Custom title for an internal report |
| `-f, --format <format>` | Output format: `json` (default), `human`, `sarif` |
| `-q, --quiet` | Only output failures (suppress passed results) |
| `--include-passed` | Include passed results in SARIF output (omitted by default) |
| `--fail-on <level>` | Exit 1 only if a failed rule is at/above this severity: `error` (default), `warning`, `info`, `never` |
| `--suppressions <path>` | Suppression file (default: `.sentriflow-suppressions.json` in the current directory, never parent directories) |
| `--no-suppressions` | Ignore inline `sentriflow-disable` comments and the suppression file |
| `--ast` | Output the parsed AST instead of rule results |
| `--relative-paths` | Use relative paths in SARIF output |

### Vendor Options

| Option | Description |
|--------|-------------|
| `-v, --vendor <vendor>` | Vendor type (default: `auto`) |
| `--list-vendors` | List all supported vendors and exit |

Supported vendors: `cisco-ios`, `cisco-nxos`, `juniper-junos`, `aruba-aoscx`, `aruba-aosswitch`, `aruba-wlc`, `paloalto-panos`, `arista-eos`, `vyos`, `fortinet-fortigate`, `extreme-exos`, `extreme-voss`, `huawei-vrp`, `mikrotik-routeros`, `nokia-sros`, `cumulus-linux`.

With `auto`, a file whose vendor cannot be detected is skipped with a warning and the run exits with code 2. Pass `-v <vendor>` to scan it. Cisco ASA, IOS-XR and Dell EMC Networking OS9 are not yet supported. An OS9 file is recognised by a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line and skipped in the same way; other OS9 text is still read as Cisco IOS. Pass `-v cisco-ios` to check an OS9 file with the Cisco IOS rules, as earlier releases did.

### Rule Configuration

| Option | Description |
|--------|-------------|
| `-c, --config <path>` | Path to config file (default: auto-detect in the current directory only) |
| `--no-config` | Ignore config file and automatic repository layout discovery |
| `-d, --disable <ids>` | Comma-separated rule IDs to disable |
| `--list-rules` | List all active rules and exit |
| `--list-categories` | List all rule categories with counts |
| `--category <name>` | Filter `--list-rules` by category (case-sensitive, e.g. `Authentication`) |
| `--list-format <fmt>` | Format for `--list-rules`: `table` (default), `json`, `csv` |
| `--json-rules <path...>` | Path(s) to JSON rules file(s) |
| `-r, --rules <path>` | Additional rules module (`.js`/`.ts`/`.mjs`/`.cjs`, legacy) |

### IP Summary

JSON and SARIF output include an `ipSummary` of the IP addresses and subnets found in each file.

| Option | Description |
|--------|-------------|
| `--filter-special-ips` | Leave loopback, multicast, reserved and broadcast addresses out of the IP summary |

### Rule Packs and Plugins

| Option | Description |
|--------|-------------|
| `--pack <path...>` | Path(s) to rule pack module(s) (`.js`/`.ts`), or formats a plugin handles |
| `--strict-packs` | Deprecated no-op: a rule source that fails to load always exits 2 |

A rule source you name must load, or the CLI prints the reason and exits with code 2 before scanning: a `--pack`, `--json-rules` or `--rules` entry that is missing, invalid or unsafe, and the `rules`, `rulePacks` and `jsonRules` entries of a config file.

The CLI loads plain JS/TS rule packs (`.js`, `.ts`, `.mjs`, `.cjs`). Any other pack file is rejected with `unsupported pack format: <file>` and exit code 2, unless a plugin has registered a loader for it.

Plugins are ES modules the CLI imports before parsing the command line, only from `SENTRIFLOW_PLUGINS` (comma-separated package names or file paths); no plugin is loaded when it is unset. A plugin exports `registerCommands(program, context)`; it may add commands and options to `program` and call `context.registerPackLoader({ name, canLoad, load })` to handle extra pack formats. Plugins are trusted code. The contract is documented in [`src/plugins.ts`](src/plugins.ts).

A plugin that fails to load stops the run with exit code 2 and a message such as `Failed to load plugin './my-plugin.js': <reason>`, naming the plugin as written in `SENTRIFLOW_PLUGINS`.

### Directory Scanning

| Option | Description |
|--------|-------------|
| `-D, --directory <path>` | Scan all config files in a directory |
| `-R, --recursive` | Scan directories recursively |
| `--glob <pattern>` | Glob pattern for file matching (e.g., `"*.cfg"`) |
| `--extensions <exts>` | File extensions to include (comma-separated; leading dot optional) |
| `--layout <path>` | Read repository layout JSON with paths relative to `-D`. Defaults to `.sentriflow-layout.json` in the scan root. |
| `--no-layout` | Ignore automatic layout discovery. |
| `--exclude <patterns>` | Exclude patterns (comma-separated glob patterns) |
| `--exclude-pattern <pattern...>` | Regex pattern(s) to exclude files |
| `--max-depth <number>` | Maximum recursion depth (use with `-R`) |
| `--progress` | Show progress during directory scanning |
| `--consistency` | Compare peer settings by platform in a directory (human or JSON). |
| `--peer-group-by <method>` | Choose platform, directory, hostname, site, role, site-role or inventory grouping (human or JSON). |
| `--validate-policy <file>` | Check a version 1, 2 or 3 consistency policy without scanning captures (human or JSON). |
| `--consistency-policy <file>` | Enforce a version 1, 2 or 3 policy and include the advisory comparison (human or JSON). |
| `--jobs <n>` | Scan files in `n` worker threads (1 to 64), or `auto` for one per CPU core (at most 8). Default `1` |
| `--changed-only [git-ref]` | Scan only files changed since the merge base with `git-ref` (default `origin/HEAD`, else `HEAD`), plus uncommitted and untracked files |

Files found with `-D` are scanned and reported in order of their path, compared by character code (so `B.cfg` sorts before `a.cfg`), on every platform and runtime.

PAN-OS XML exports are not picked up by `-D` unless you list the extension, for example `--extensions xml,cfg,txt` (this replaces the default list). `xml` is left out of the defaults because unrelated XML files such as `pom.xml` would be skipped as undetectable vendors and make the run exit 2. An XML file passed as an argument is always scanned.

`--jobs` gives the same output (results, order, stderr messages, exit code) for any value; each worker loads the same rules, packs, plugins, config and suppressions, and what rules print while a file is scanned is printed after that file, in input order. Scans of fewer than 8 files, `--ast`, stdin and single files stay serial. Worker start-up takes about 0.1 s: on 4 cores, 200 files of 9,200 lines took 11.1 s with `--jobs 1` and 4.0 s with `--jobs 4`, while a directory of small files (under about 1 MB in total) gains nothing. If a worker cannot start, the scan runs serially with a note on stderr; if one fails mid-scan, the CLI exits 2.

`--changed-only` needs `git` and `-D`; the normal file selection (extensions, `--glob`, excludes) still applies, deleted files are skipped, and an empty selection writes an empty report and exits 0. It exits 2 outside a git repository, for an unknown ref, or when a shallow clone lacks the history (in GitHub Actions, check out with `fetch-depth: 0`). In CI, always pass the ref (for example `--changed-only origin/main`). The scanned repository's git configuration cannot make these git calls run programs: filter drivers (clean, smudge, process), fsmonitor, textconv, external diff and transports are disabled for them.

#### Map folders and exclude backups

For a capture such as `fleet/Sydney/Cisco/access/sw01.cfg`, save `fleet/.sentriflow-layout.json`.

```json
{
  "version": 1,
  "exclude": ["**/history/**"],
  "patterns": ["{site}/{vendor}/{role}/{device}.*"],
  "groupBy": ["site", "role"]
}
```

Run `sentriflow -D ./fleet -R --consistency -f human`. History folders are skipped before scanning. The switch joins the `Sydney · access` group within its detected platform. Inspect `layout.counts` and `layout.paths` with `-f json`. A file that matches several patterns still receives a security scan and has no vote in a layout group. In CI, supply a reviewed layout with `--no-config --layout ./approved/layout.json`. Using `--no-config` alone also disables automatic layout discovery. [Patterns, precedence and policy membership](https://docs.sentriflow.com.au/cli/commands/#repository-layout)

#### Find configuration outliers

[Work through a fleet assessment](https://docs.sentriflow.com.au/guides/fleet-policy/) with downloadable captures and a policy. See how to distinguish an approved setting from a common one and verify the result in CI.

Run `sentriflow --validate-policy ./policies/fleet.json -f human` to check requirements before scanning. Policy errors exit 2. Warnings such as an override that repeats its default leave the exit code at 0. Use JSON output for `policyValidation.diagnostics` on parsed policies. A directory scan with `--consistency-policy` adds coverage warnings alongside `policyImpact`. Its exit code also accounts for device differences, incomplete coverage and the security gate.

Run `sentriflow -D ./fleet --consistency -f human` on complete saved configurations from comparable devices. The report groups Cisco IOS and IOS XE, Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS separately. It compares explicit NTP, DNS, syslog and AAA endpoints, plus platform-specific management notices, SSH, AAA methods, timeouts and SNMP security. Cisco IOS and IOS XE also include inbound VTY ACL references. It shows all observed sets, device counts and source lines where available. A majority requires at least three comparable devices and more than half in agreement. Agreement is **Unanimous** at 100%, **Strong** at 95% or more, **High** at 80% or more and **Weak** for other strict majorities. Human output gives the agreeing fraction and how many eligible group members contributed to the check. Verify observed differences against the intended design. The comparison is advisory and leaves exit codes unchanged. Approve an exact or template-based notice variant in VS Code and export its fingerprint in a JSON policy for `--consistency-policy`. [Supported settings and notice modes](https://docs.sentriflow.com.au/cli/commands/#supported-management-settings)

**AAA servers** compares protocol, address, supported explicit ports and endpoint scopes. On Cisco IOS and IOS XE, an indented `server-private` under `aaa group server tacacs+` or `aaa group server radius` contributes an endpoint. A global host or named server with the same endpoint contributes another source line and the device still votes once. Group names, keys, group membership and authentication order stay outside the comparison. Preserve indentation in the saved configuration. Ambiguous declarations leave AAA unassessed for that capture.

The **Inbound VTY ACLs** check also lists observed VTY ranges missing an inbound binding and references with no matching ACL definition in the capture. For example, VTY 0–4 can lack a binding while VTY 5–15 references an undefined ACL 20. The same device appears in both lists and votes once for `vty 5-15 ipv4 20`. JSON includes `vtyIssues` on the `managementAcl` check when evidence exists, with `kind` (`missing` or `undefined`), device ID, range, reason and one-based source lines. Unresolved references include the ACL name or number and address family. These observations are advisory. Version 1 policies compare the declared binding set.

Specify `--peer-group-by directory` to compare captures within each root-relative parent directory. Add `-R` to include subdirectories. Hostname, site, role and site-role methods can use compatible configured hostnames. For explicit groups, use `--peer-group-by inventory --inventory ./devices.json` and supply a `peerGroup` on each device. [Grouping methods and inventory schema](https://docs.sentriflow.com.au/cli/commands/#choose-comparable-devices)

The human output suggests a grouping and compares cohort sizes across methods. JSON adds `peerGrouping` with `suggestion` and `comparisons` alongside the `consistency` evidence. Comparisons count vendor-separated groups, devices in groups of three or more, devices in smaller groups and excluded devices. A recommendation preserves platform coverage and favors useful subdivisions, starting with explicit inventory groups. The scan continues to use the selected or default grouping. Internal addresses and identifiers can appear in the output.

#### Enforce approved settings

Export a policy from VS Code or write it directly. In version 2, specify a grouping method and any platform defaults or peer-group overrides. In this example IOS and IOS XE devices in `branches/lab` inherit the NTP setting and are expected to have no explicit syslog destination. Junos devices use their own default.

```json
{
  "version": 2,
  "grouping": { "by": "directory" },
  "platforms": {
    "cisco-ios": {
      "expected": { "ntp": ["192.0.2.10"], "syslog": ["192.0.2.50"] },
      "groups": { "branches/lab": { "syslog": [] } }
    },
    "juniper-junos": {
      "expected": { "ntp": ["192.0.2.20"] }
    }
  }
}
```

```bash
sentriflow -D ./fleet -R --consistency-policy ./policies/fleet.json -f json
```

You can supply `--peer-group-by` alongside a version 2 policy when the method matches the policy. Use `"platforms": {}` to save a grouping without settings.

Version 3 policies declare capture paths and by default inherit settings through **Global → Vendor → Site → Role → Device**. Each rule selects a level by supplying consecutive fields in that order. Each later declaration replaces the entire inherited set unless an earlier level enforces it. An empty array expects no explicit setting and overrides an inherited set. A global setting must be supported by every vendor listed in the policy.

```json
{
  "version": 3,
  "members": [
    { "vendor": "cisco-ios", "site": "campus", "role": "access", "path": "campus/access-01.cfg" },
    { "vendor": "juniper-junos", "site": "campus", "role": "edge", "path": "campus/edge-01.cfg" }
  ],
  "rules": [
    { "expected": { "ntp": ["192.0.2.10"], "syslog": ["192.0.2.50"] } },
    { "vendor": "cisco-ios", "expected": { "ntp": ["192.0.2.20"] } },
    { "vendor": "cisco-ios", "site": "campus", "role": "access", "expected": { "syslog": [] } }
  ]
}
```

Use paths relative to the directory passed to `-D`. Missing members, unexpected captures and vendor mismatches leave policy coverage incomplete, including when `rules` is empty. The policy supplies its own membership. An optional `--inventory` may add device IDs and freshness information when it lists the same paths and any supplied site and role agree. If you supply `--peer-group-by`, its value must be `inventory`.

For a version 3 policy, the human summary separates advisory platform comparisons from device requirements. In JSON, check `policyImpact.devices` and `policyImpact.untargeted` alongside the exit code. If one switch has a DNS rule and 403 have none, a matching result covers one device. With no requirements, membership alone can pass. Unchecked devices do not count as matches. Missing captures are separate coverage gaps.

Choose `"precedence": "site-wins"` at the top level to evaluate Global → Vendor → Role → Site → Device. The default is `"role-wins"`. Grouping and membership stay fixed. A Role selector still includes both `vendor` and `site`. Device exceptions take priority in either order unless an earlier rule enforces the setting.

Add `"enforced": ["syslog"]` to a Global, Vendor, Site or Role rule that declares `expected.syslog`. The first enforced declaration wins for that setting. Later declarations stay in the policy and can become active again when enforcement is removed. An empty expected set can also be enforced. Supply a nonempty list of unique setting keys from the same rule, or omit `enforced` entirely.

The `precedence` and `enforced` fields require CLI and core 0.33.0 or later and SentriFlow for VS Code 0.26.0 or later. Older readers reject these fields. Before enabling them, update CI and run `sentriflow --validate-policy ./policy.json` before scanning.

With these controls in use, JSON includes `consistencyPolicy.hierarchyOrder` and `precedence`. Each effective check records `enforced`, `overriddenScopes` and `blockedScopes`. The authored rules can contain sensitive values, including inactive exceptions. Keep the JSON private.

Human output and saved fleet reports show where each effective expectation came from. For scripts, `consistencyPolicy.checks` lists the effective expectations with `vendor`, `path`, `dimension`, `expected` and `hierarchyScope` (`global`, `vendor`, `site`, `role` or `device`). Source scope also appears on setting-level enforcement findings. Anonymised fleet exports show scope labels and alias member identifiers and setting values.

For a version 1 review, export with **Current expected settings only** or **Fill settings without an expectation from this platform’s majorities**. Both workflows save the same JSON format with fixed expected sets. Each version 1 policy declares one platform. The CLI checks that platform’s captures against the saved sets, regardless of peer majorities. Other supported platforms appear in the advisory report. A missing policy platform or excluded capture can leave coverage incomplete. You can also write the policy directly.

```json
{
  "version": 1,
  "vendor": "cisco-ios",
  "expected": { "ntp": ["192.0.2.10"], "syslog": [] }
}
```

```bash
sentriflow -D ./access -v cisco-ios --consistency-policy ./access-policy.json -f human
```

Use the version 2 format to enforce settings across several platforms in one scan. With no required peer groups, `--glob access-03.cfg` can select one capture. Each included setting matches its exact normalized set. An empty array expects no explicit setting. All policy versions emit the detailed `consistencyPolicy` result and a compact `policyImpact` summary. The summary counts targeted devices as matched, mismatched or unassessed, counts untargeted devices separately, and lists per-setting counts and coverage gaps. A targeted device with any unassessed expectation counts as unassessed even when another expectation mismatches. Policy exit codes are 0 for pass, 1 for mismatch and 2 for incomplete coverage. Invalid policy input also exits 2. CI should check the process exit code because the ordinary rule gate applies independently. Use `--fail-on never` to make the explicit policy the only findings gate. See the [policy format and coverage details](https://docs.sentriflow.com.au/cli/commands/#enforce-approved-settings).

#### Review approved banners and messages

Policies with the optional `noticeTemplates` field require CLI and core 0.34.0 or later and SentriFlow for VS Code 0.27.0 or later. Older readers reject this field even when a template contains only a name and fingerprint.

A policy can keep just the fingerprint of an approved message. To give engineers a readable reference, export a named notice from VS Code. Include the approved text only if everyone with access to that file may read it. This version 1 example stores the wording of a login banner.

```json
{
  "version": 1,
  "vendor": "cisco-ios",
  "expected": { "loginBanner": ["sha256:ab266f85ec031caab35cdd7e2f5fbdacf6977c627b231eedfe2a6e816a1f7779"] },
  "noticeTemplates": [{
    "fingerprint": "sha256:ab266f85ec031caab35cdd7e2f5fbdacf6977c627b231eedfe2a6e816a1f7779",
    "name": "Corporate login",
    "text": "Authorised access only."
  }]
}
```

Omit `text` to retain just the name and fingerprint. Versions 2 and 3 accept the same top-level array, including templates for overridden rules. The CLI validates saved wording against the declared comparison mode and full fingerprint. A disagreement, duplicate fingerprint or unreferenced entry exits 2. Run `sentriflow --validate-policy ./policies/fleet.json -f human` before scanning.

Template names, stored wording and sample hostnames stay out of CLI results and HTML and Excel reports. The policy file itself contains any text you chose to save. Older readers reject `noticeTemplates`. For older CI installations, remove that optional array and leave the fingerprint expectations intact.

#### Export fleet consistency reports

Choose the scope of the saved files with `--report-scope`. Use **complete** to include both sections, **security** for rule findings and coverage or **consistency** for fleet analysis alone. Complete and consistency reports require a directory of comparable captures. The consistency-only format uses the standard fleet title and does not accept `--report-title`. Files keep the names `assessment.html` and `assessment.xlsx`.

Without a scope, a scan with `--consistency`, `--peer-group-by` or `--consistency-policy` writes a complete report. Other scans write security reports. The scope controls the saved report. Add `--consistency` for peer results on stdout or `--consistency-policy <file>` to enforce expectations, including when saving a security-only report. The regular rule and policy exit codes still apply.

```bash
sentriflow -D ./access -v cisco-ios --report-scope complete --report reviews/access --report-format html,xlsx
```

Open **Fleet consistency** in HTML or start with **Fleet Summary** in Excel. Internal and anonymised workbooks also include **Configuration Variants**, **Device Exceptions** and **Coverage Gaps**. Peer outliers differ from a strict majority. Policy mismatches differ from an explicit expected set. Coverage gaps flag evidence to review, including missing settings that may be intentional. Executive reports include fleet summary counts. See the [fleet export guide](https://docs.sentriflow.com.au/cli/commands/#export-fleet-consistency-reports). Use the **+** beside an Excel variant or expand its device list in HTML to see which switches share it, even when there is no majority.

For a combined run, the HTML overview and Excel **Brief** show rule results and fleet counts separately. A switch can appear in several categories, so adding these counts would overstate the number of affected switches.

In internal fleet evidence, **Device** shows the Cisco IOS or IOS XE hostname when the capture has one clear declaration. Otherwise it shows the filename, including the extension. **Source file** keeps the relative path where available. Files with the same hostname still count separately. Inventory scans also show **Inventory ID** separately.

Both consistency modes require a directory scan and human or JSON output. Keep the policy outside the capture directory. Policy JSON and scan output may contain device IDs, internal addresses and ACL names. Only the saved reports use the selected report audience. See the [GitHub Actions JSON workflow](https://docs.sentriflow.com.au/integrations/github-actions/#enforce-configuration-consistency).

### Security Options

| Option | Description |
|--------|-------------|
| `--allow-external` | Allow reading files outside the current directory |

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | The scan completes and passes the configured rule gate and any explicit consistency policy. |
| `1` | A failed rule meets the configured rule gate and `--fail-on` severity (default `error`), or an explicit consistency policy detects a mismatch. |
| `2` | Error: for example a file that cannot be read, a file whose vendor cannot be detected, a rule source (`--rules`, `--pack`, `--json-rules`, config file entries) or plugin that fails to load, an invalid suppression file or consistency policy, incomplete policy coverage, a `--changed-only` git error, or a scan worker that fails during a `--jobs` scan |

Use `--fail-on warning` or `--fail-on info` for a stricter rule threshold, or `--fail-on never` to report findings without triggering the rule gate. The explicit consistency policy still applies. Exit code 2 takes precedence over known mismatches.

When SentriFlow detects unresolved Junos configuration groups, it keeps the available findings and exits 2, even with `--fail-on never`. Check the warnings on stderr.

In brace syntax, the scanner recognises compact statements only at known hierarchy levels. An `apply-groups` directive embedded in an unsupported one-line path can go unrecognised, with no warning. To review inherited values, export `show configuration | display inheritance` from the device and scan that output.

## Suppressions

Accepted findings can be suppressed with comments in the configuration or in a committed `.sentriflow-suppressions.json` (each entry needs a `reason`):

```text
! sentriflow-disable-next-line NET-SNMP-002 -- lab router, read-only community
snmp-server community public RO
```

Directives: `sentriflow-disable-next-line`, `sentriflow-disable-line`, `sentriflow-disable` / `sentriflow-enable` ranges and `sentriflow-disable-file`. When a rule reports several findings on one line, `RULE:word` (inline) or the `message` field (suppression file) targets the finding whose message contains that word; a bare rule ID suppresses all of them. `sentriflow-enable RULE` also ends `RULE:word` ranges.

In the suppression file, `"file": "lab/**"` applies to every file under `lab`, `"file": "**"` to every file under the file's directory, and `"ruleId": "*"` to every rule (also rules added later, so use it sparingly). A backslash before `*`, `?`, `[`, `]`, `{`, `}` or `\` makes it literal, for names that contain them (`"lab\\?/**"` applies to the folder `lab?` only); use `/` between folders. 0.14.0 and earlier read that backslash as a folder separator, so such an entry does not apply to the path it names there; use 0.15.0 or later with them. The suppression file is read from the current working directory only (`--suppressions <path>` picks another; `--no-suppressions` ignores all suppressions). Suppressed findings do not affect the exit code and are counted on stderr. See the [suppressions guide](https://docs.sentriflow.com.au/cli/suppressions).

## Output Formats

### JSON (default)

```json
{
  "vendor": {
    "id": "cisco-ios",
    "name": "Cisco IOS/IOS-XE"
  },
  "results": [
    {
      "passed": false,
      "message": "Default SNMP community string \"****\" detected. Use a complex string.",
      "ruleId": "NET-SNMP-002",
      "nodeId": "snmp-server community ****",
      "level": "error",
      "loc": { "startLine": 25, "endLine": 25 },
      "category": "Protocol-Security",
      "tags": [
        { "type": "general", "label": "snmp" },
        { "type": "general", "label": "default-credentials" }
      ]
    }
  ],
  "suppressed": [],
  "ipSummary": { ... }
}
```

`loc` line numbers are 0-based (SARIF and human output are 1-based).

### JSON (multiple files or directory mode)

```json
{
  "summary": {
    "filesScanned": 3,
    "totalResults": 15,
    "failures": 5,
    "passed": 10,
    "suppressed": 0
  },
  "files": [
    {
      "file": "/path/to/router.conf",
      "vendor": { "id": "cisco-ios", "name": "Cisco IOS/IOS-XE" },
      "results": [...],
      "suppressed": [],
      "ipSummary": { ... }
    }
  ]
}
```

A file whose vendor cannot be detected appears with `"skipped": true` and a `skipReason`.

A partial Junos scan includes `"partial": true` and a `warnings` array on each affected file. Each warning has a `code`, a `message` and zero-based `lines`. A multi-file report also marks its `summary` as partial.

### SARIF

Produces SARIF 2.1.0 output for GitHub Code Scanning and other tools. Passed results are left out unless you add `--include-passed`. A partial Junos scan sets `executionSuccessful` to `false` and lists the affected lines in `toolExecutionNotifications`, even when there are no findings.

```bash
sentriflow router.conf -f sarif --relative-paths > results.sarif
```

Each rule carries its category and tags in `properties`; rules with a CWE also carry a `security-severity` and a CWE relationship (`run.taxonomies`). Each result has a `partialFingerprints.primaryLocationLineHash` built from the rule ID, the message (digits ignored), the text of the reported line with its secret words masked and the relative file path, so alerts survive line shifts.

> Upgrading from 0.7.x or earlier: fingerprints now include the finding message, so after the upgrade GitHub Code Scanning closes the existing SentriFlow alerts and opens the same findings again as new alerts, once. See the [SARIF guide](https://docs.sentriflow.com.au/cli/sarif).

## Rule Categories

List all available categories:

```bash
sentriflow --list-categories
```

Filter rules by category (the name is case-sensitive, as `--list-categories` prints it):

```bash
# List only authentication rules
sentriflow --list-rules --category Authentication

# Output as JSON
sentriflow --list-rules --category VPN --list-format json
```

## CI/CD Integration

### GitHub Actions

The SentriFlow Action runs the CLI, uploads SARIF to Code Scanning and fails the job by `--fail-on`:

```yaml
- uses: sentriflow/sentriflow@v0
  with:
    path: configs/
```

Or call the CLI yourself:

```yaml
- name: Check network config compliance
  run: npx @sentriflow/cli --no-config -D configs/ -R -f sarif --relative-paths > results.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

For pull requests, scan only the changed files: check out with `fetch-depth: 0` and add `--changed-only origin/${{ github.base_ref }}` (or the action's `changed-only` input).

A Docker image (`ghcr.io/sentriflow/cli`) and a pre-commit hook are also available. See the [integration docs](https://docs.sentriflow.com.au/integrations/).

## Configuration File

SentriFlow automatically loads a config file (`sentriflow.config.ts`, `sentriflow.config.js`, `.sentriflowrc.ts` or `.sentriflowrc.js`) from the **current working directory only** and prints `Using config: <path>` to stderr. Use `--config <path>` to load executable configuration from another location. Directory scans can independently discover the [JSON layout](#map-folders-and-exclude-backups) in the scan root.

> A config file is trusted code. Do not run the tool from inside a directory you do not trust without `--no-config`. The GitHub Action and the Docker image run with `--no-config` unless you opt in (`config` input / `--config <path>`).

```js
// sentriflow.config.js
export default {
  disable: ['NET-DOC-001'],
  jsonRules: ['./rules/org-rules.json'],
  directory: { recursive: true, extensions: ['cfg', 'conf'] },
};
```

See the [configuration reference](https://docs.sentriflow.com.au/cli/configuration) for all options.

## Related Packages

- [`@sentriflow/core`](https://github.com/sentriflow/sentriflow/tree/main/packages/core) - Core parsing and compliance engine
- [`@sentriflow/rules-default`](https://github.com/sentriflow/sentriflow/tree/main/packages/rules-default) - Default validation rules (bundled in the CLI and VS Code extension; not published to npm)

## Disclaimer

SentriFlow provides automated configuration validation. Validation results indicate technical alignment with security standards but do not constitute compliance certification. Consult qualified auditors for official compliance assessments.

## License

Apache-2.0
