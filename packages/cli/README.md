# @sentriflow/cli

Command-line interface for SentriFlow - validate network configurations against best practices or organization-specific policies.

## Installation

```bash
# Using npm
npm install -g @sentriflow/cli

# Using bun
bun add -g @sentriflow/cli
```

**Requirements:** Node.js 18+ or Bun 1.0+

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

# Output results in SARIF format
sentriflow router.conf -f sarif

# List available vendors
sentriflow --list-vendors

# List active rules
sentriflow --list-rules

# List rules by category
sentriflow --list-rules --category authentication

# List all categories
sentriflow --list-categories

# Read from stdin
cat router.conf | sentriflow -
```

## Usage

```
Usage: sentriflow [options] [file]

SentriFlow Network Configuration Validator

Arguments:
  file                          Path to the configuration file (use - for stdin)

Options:
  -V, --version                 output the version number
  -h, --help                    display help for command
```

### Output Options

| Option | Description |
|--------|-------------|
| `-f, --format <format>` | Output format: `json` (default), `sarif` |
| `-q, --quiet` | Only output failures (suppress passed results) |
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

Supported vendors: `cisco-ios`, `juniper-junos`, `palo-alto`, `fortinet`, `arista-eos`, `mikrotik`, and more.

### Rule Configuration

| Option | Description |
|--------|-------------|
| `-c, --config <path>` | Path to config file (default: auto-detect in the current directory only) |
| `--no-config` | Ignore config file |
| `-d, --disable <ids>` | Comma-separated rule IDs to disable |
| `--list-rules` | List all active rules and exit |
| `--list-categories` | List all rule categories with counts |
| `--category <name>` | Filter `--list-rules` by category |
| `--list-format <fmt>` | Format for `--list-rules`: `table` (default), `json`, `csv` |
| `-p, --rule-pack <path>` | Rule pack file to load |
| `--json-rules <path...>` | Path(s) to JSON rules file(s) |
| `-r, --rules <path>` | Additional rules file (legacy) |

### IP Extraction

| Option | Description |
|--------|-------------|
| `--extract-ips` | Extract and display all IP addresses/subnets from configuration |
| `--copy-ips` | Copy extracted IPs to clipboard (requires xclip/pbcopy) |

### Rule Packs and Plugins

| Option | Description |
|--------|-------------|
| `--pack <path...>` | Path(s) to rule pack module(s) (`.js`/`.ts`), or formats a plugin handles |
| `--strict-packs` | Deprecated no-op: a pack or JSON rules file that fails to load always exits 2 |

The CLI loads plain JS/TS rule packs. Encrypted pack files (`.grx2`, `.grpx`) are rejected with `unsupported pack format (encrypted packs need the SentriFlow licensing plugin)` and exit code 2, unless a plugin has registered a loader for them.

Plugins are ES modules the CLI imports before parsing the command line: `@sentriflow/licensing/cli` if it is installed, plus any listed in `SENTRIFLOW_PLUGINS` (comma-separated package names or file paths). A plugin exports `registerCommands(program, context)`; it may add commands and options to `program` and call `context.registerPackLoader({ name, canLoad, load })` to handle extra pack formats. Plugins are trusted code. The contract is documented in [`src/plugins.ts`](src/plugins.ts).

### Directory Scanning

| Option | Description |
|--------|-------------|
| `-D, --directory <path>` | Scan all config files in a directory |
| `-R, --recursive` | Scan directories recursively |
| `--glob <pattern>` | Glob pattern for file matching (e.g., `"*.cfg"`) |
| `--extensions <exts>` | File extensions to include (comma-separated; leading dot optional) |
| `--exclude <patterns>` | Exclude patterns (comma-separated glob patterns) |
| `--progress` | Show progress during directory scanning |

### Security Options

| Option | Description |
|--------|-------------|
| `--allow-external` | Allow reading files outside the current directory |

## Output Formats

### JSON (default)

```json
{
  "vendor": {
    "id": "cisco-ios",
    "name": "Cisco IOS"
  },
  "results": [
    {
      "ruleId": "SEC-001",
      "passed": false,
      "message": "Telnet is enabled - use SSH instead",
      "line": 12,
      "column": 1,
      "category": "authentication",
      "tags": [
        { "type": "security", "label": "plaintext-protocol" }
      ]
    }
  ]
}
```

### JSON (directory mode)

```json
{
  "summary": {
    "filesScanned": 3,
    "totalResults": 15,
    "failures": 5,
    "passed": 10
  },
  "files": [
    {
      "file": "/path/to/router.conf",
      "vendor": { "id": "cisco-ios", "name": "Cisco IOS" },
      "results": [...]
    }
  ]
}
```

### SARIF

Produces SARIF 2.1.0 compliant output for integration with GitHub Code Scanning, VS Code, and other tools.

```bash
sentriflow router.conf -f sarif > results.sarif
```

SARIF output includes rule categories and tags in the `properties` block:

```json
{
  "rules": [{
    "id": "SEC-001",
    "properties": {
      "category": "authentication",
      "tags": ["security:plaintext-protocol"]
    }
  }]
}
```

## Rule Categories

List all available categories:

```bash
sentriflow --list-categories
```

Filter rules by category:

```bash
# List only authentication rules
sentriflow --list-rules --category authentication

# Output as JSON
sentriflow --list-rules --category encryption --list-format json
```

## CI/CD Integration

### GitHub Actions

```yaml
- name: Check network config compliance
  run: |
    npx @sentriflow/cli -D configs/ -R -f sarif > results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: results.sarif
```

## Configuration File

SentriFlow automatically loads a config file (`sentriflow.config.ts`, `sentriflow.config.js`, `.sentriflowrc.ts` or `.sentriflowrc.js`) from the **current working directory only** and prints `Using config: <path>` to stderr. Parent directories and the scanned path are never searched; use `--config <path>` for any other location.

> A config file is trusted code. Do not run the tool from inside a directory you do not trust without `--no-config`. The GitHub Action and the Docker image run with `--no-config` unless you opt in (`config` input / `--config <path>`).

```json
{
  "extends": "@sentriflow/rules-default",
  "rules": {
    "SEC-001": "error",
    "NET-003": "off"
  }
}
```

## Related Packages

- [`@sentriflow/core`](https://github.com/sentriflow/sentriflow/tree/main/packages/core) - Core parsing and compliance engine
- [`@sentriflow/rules-default`](https://github.com/sentriflow/sentriflow/tree/main/packages/rules-default) - Default validation rules

## Disclaimer

SentriFlow provides automated configuration validation. Validation results indicate technical alignment with security standards but do not constitute compliance certification. Consult qualified auditors for official compliance assessments.

## License

Apache-2.0
