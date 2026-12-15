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

SentriFlow Network Configuration Validator, version 0.14.0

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
SentriFlow CLI    0.14.0
@sentriflow/core  0.14.0
Built-in rules    600
Node.js           22.23.5
```
<!-- rule-sample:end -->

Under Bun, the last line also names the Bun version, for example `Node.js           24.3.0 (Bun 1.3.4)`. `-v` is short for `--vendor`, not for the version: without a value the CLI prints a hint pointing to `-V`. A file named `version` in the current directory is scanned as `./version`; `--` does not escape the word, so `sentriflow -- version` still prints the version block and scans nothing.

### Output Options

| Option | Description |
|--------|-------------|
| `--report <directory>` | Save [assessment reports](https://docs.sentriflow.com.au/cli/commands/#assessment-reports) to a new location |
| `--report-format <formats>` | `html` (default), `xlsx` or `html,xlsx` |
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
| `--no-config` | Ignore config file |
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
| `--exclude <patterns>` | Exclude patterns (comma-separated glob patterns) |
| `--exclude-pattern <pattern...>` | Regex pattern(s) to exclude files |
| `--max-depth <number>` | Maximum recursion depth (use with `-R`) |
| `--progress` | Show progress during directory scanning |
| `--jobs <n>` | Scan files in `n` worker threads (1 to 64), or `auto` for one per CPU core (at most 8). Default `1` |
| `--changed-only [git-ref]` | Scan only files changed since the merge base with `git-ref` (default `origin/HEAD`, else `HEAD`), plus uncommitted and untracked files |

Files found with `-D` are scanned and reported in order of their path, compared by character code (so `B.cfg` sorts before `a.cfg`), on every platform and runtime.

PAN-OS XML exports are not picked up by `-D` unless you list the extension, for example `--extensions xml,cfg,txt` (this replaces the default list). `xml` is left out of the defaults because unrelated XML files such as `pom.xml` would be skipped as undetectable vendors and make the run exit 2. An XML file passed as an argument is always scanned.

`--jobs` gives the same output (results, order, stderr messages, exit code) for any value; each worker loads the same rules, packs, plugins, config and suppressions, and what rules print while a file is scanned is printed after that file, in input order. Scans of fewer than 8 files, `--ast`, stdin and single files stay serial. Worker start-up takes about 0.1 s: on 4 cores, 200 files of 9,200 lines took 11.1 s with `--jobs 1` and 4.0 s with `--jobs 4`, while a directory of small files (under about 1 MB in total) gains nothing. If a worker cannot start, the scan runs serially with a note on stderr; if one fails mid-scan, the CLI exits 2.

`--changed-only` needs `git` and `-D`; the normal file selection (extensions, `--glob`, excludes) still applies, deleted files are skipped, and an empty selection writes an empty report and exits 0. It exits 2 outside a git repository, for an unknown ref, or when a shallow clone lacks the history (in GitHub Actions, check out with `fetch-depth: 0`). In CI, always pass the ref (for example `--changed-only origin/main`). The scanned repository's git configuration cannot make these git calls run programs: filter drivers (clean, smudge, process), fsmonitor, textconv, external diff and transports are disabled for them.

### Security Options

| Option | Description |
|--------|-------------|
| `--allow-external` | Allow reading files outside the current directory |

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed with no failed rule at or above the `--fail-on` severity |
| `1` | At least one failed rule at or above the `--fail-on` severity (default `error`) |
| `2` | Error: for example a file that cannot be read, a file whose vendor cannot be detected, a rule source (`--rules`, `--pack`, `--json-rules`, config file entries) or plugin that fails to load, an invalid suppression file, a `--changed-only` git error, or a scan worker that fails during a `--jobs` scan |

By default only `error`-level findings exit 1. Use `--fail-on warning` or `--fail-on info` for a stricter threshold, or `--fail-on never` to report findings without exiting 1.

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
  run: npx @sentriflow/cli -D configs/ -R -f sarif --relative-paths > results.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

For pull requests, scan only the changed files: check out with `fetch-depth: 0` and add `--changed-only origin/${{ github.base_ref }}` (or the action's `changed-only` input).

A Docker image (`ghcr.io/sentriflow/cli`) and a pre-commit hook are also available. See the [integration docs](https://docs.sentriflow.com.au/integrations/).

## Configuration File

SentriFlow automatically loads a config file (`sentriflow.config.ts`, `sentriflow.config.js`, `.sentriflowrc.ts` or `.sentriflowrc.js`) from the **current working directory only** and prints `Using config: <path>` to stderr. Parent directories and the scanned path are never searched; use `--config <path>` for any other location.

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
