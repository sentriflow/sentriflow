# SentriFlow

**Policy validation for network device configurations.**

**[Documentation](https://docs.sentriflow.com.au)** | **[Discussions](https://github.com/sentriflow/sentriflow/discussions)**

---

## What is SentriFlow?

SentriFlow is an open-source validation tool for network device configurations. It checks configurations against security best practices and policy rules — either industry standards or your company-specific requirements.

[Watch the full VS Code walkthrough (14 seconds)](https://docs.sentriflow.com.au/vscode-demos/fix-telnet.mp4)

<a href="https://docs.sentriflow.com.au/vscode-demos/fix-telnet.mp4">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="packages/site/public/vscode-demos/fix-telnet-still.png">
    <img src="packages/site/public/vscode-demos/fix-telnet-preview.gif" alt="SentriFlow flags Telnet in VS Code. Switching to SSH only clears the error.">
  </picture>
</a>

**Compare saved device configurations.** Review declared NTP, DNS, syslog and AAA endpoints across Cisco IOS and IOS XE, Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS. Supported management settings include notices, SSH, authentication and authorisation, session timeouts and SNMP. [Compare banner and MOTD wording](https://docs.sentriflow.com.au/vscode/consistency/#compare-notice-variants) in VS Code and reuse named templates. Keep fingerprints only or opt in to saving approved text in the policy. Cisco IOS and IOS XE also include inbound VTY ACLs. Open **Consistency** in the SentriFlow sidebar, or run `sentriflow -D ./fleet --consistency -f human` to compare devices within each platform. Use **Peer groups…** in VS Code or `--peer-group-by` in the CLI to compare sites, roles or other peer groups separately. Compare group sizes and agreement, preview policy impact on individual devices and export HTML or Excel. Use **Edit Consistency Policy…** in SentriFlow for VS Code 0.28.1 to preview requirements from Global to Device. Select a site to filter roles and devices. Review the affected paths and choose **Save & apply…** or **Apply to review only**. Choose which takes priority between Site and Role, enforce individual settings and inspect each device’s effective policy. Save the version 3 JSON, validate it with `sentriflow --validate-policy ./policy.json` and enforce it in CI with CLI 0.34.0. [VS Code workflow](https://docs.sentriflow.com.au/vscode/consistency/) · [CLI reference](https://docs.sentriflow.com.au/cli/commands/#check-configuration-consistency)

**Keep backups out of comparisons.** In a trusted local workspace, use **Configure Repository Layout…** to [map folders and exclude backups](https://docs.sentriflow.com.au/vscode/consistency/#map-folders-and-exclude-backups). Compare by site and role, device type or your own fields. The CLI can reuse `.sentriflow-layout.json` with `sentriflow -D ./fleet -R --consistency -f human`. In CI, use `--no-config --layout ./approved/layout.json` to load only a reviewed layout. Docker and the GitHub Action default to `--no-config`, which disables layout discovery.

[Try a fleet assessment](https://docs.sentriflow.com.au/guides/fleet-policy/) with six sample configurations. Compare peer groups, choose the intended NTP servers and check the exported policy in CI. Even a unanimous choice can be wrong for your network.

**Assessment reports.** In VS Code, right-click files or folders and choose **SentriFlow → Scan Files or Folders**, then **Generate Report** to export the security results or open a new security and consistency review of saved captures. In the CLI, add `--report reviews/run-01 --report-format html,xlsx` to a scan. Both produce an offline review and an editable Excel action register. [Choose a report audience](https://docs.sentriflow.com.au/cli/commands/#assessment-reports).

**Example:** Given this Cisco IOS configuration with security gaps:

```text
hostname R1
!
interface GigabitEthernet0/0           ← No description (undocumented)
  ip address 192.168.1.1 255.255.255.0
!
line vty 0 4                           ← No access-class (unrestricted access)
  transport input ssh
```

**SentriFlow identifies the issues:**

```json
{
  "results": [
    {
      "ruleId": "NET-DOC-001",
      "level": "warning",
      "message": "Interface \"GigabitEthernet0/0\" is missing a description.",
      "loc": { "startLine": 2 }
    },
    {
      "ruleId": "JSON-CISCO-005",
      "level": "error",
      "message": "\"line vty 0 4\" is missing access-class for SSH access control",
      "loc": { "startLine": 5 },
      "remediation": "Add 'access-class <acl> in' to restrict VTY access"
    }
  ]
}
```

*Output formats: JSON (default), human-readable for terminal, or SARIF for CI/CD integration. JSON `loc` lines are 0-based; human and SARIF output count from 1.*

**CI/CD:** use the GitHub Action (`uses: sentriflow/sentriflow@cli-v0.23.1`), the Docker image (`docker run -v "${PWD}:/work" ghcr.io/sentriflow/cli:0.23.1 -D . -R`) or the pre-commit hook (`id: sentriflow`). See the [integration docs](https://docs.sentriflow.com.au/integrations/).

**Use cases:**
- Pre-deployment validation in CI/CD pipelines
- Security hardening checks
- Configuration drift detection
- Enforcing organizational standards

> **Note**: SentriFlow is a linter. It checks configuration settings; it does not assess or certify compliance with any standard.

---

## Quick Start

```bash
# Install
npm install -g @sentriflow/cli

# Validate a config file (JSON output, default)
sentriflow router.conf

# Human-readable output for terminal
sentriflow -f human router.conf
# Output (router.conf has an interface without a description on line 3
# and "line vty 0 4" with no access-class on line 6):
#   /path/to/router.conf
#     3:1       warning  Interface "GigabitEthernet0/0" is missing a description.  NET-DOC-001
#     6:1       error    "line vty 0 4" is missing access-class for SSH access control  JSON-CISCO-005
#
#   ✖ 2 problems (1 error, 1 warning)
#
# Format: <line>:<column>  <severity>  <message>  <rule-id>

# Validate with specific vendor
sentriflow -v cisco-ios switch.conf

# Output as SARIF (for GitHub Advanced Security)
sentriflow -f sarif router.conf
```

**Exit codes:** `0` when the scan completes and passes the configured gates, `1` when the rule gate or an explicit consistency policy fails, and `2` on an error or incomplete policy coverage. The rule gate defaults to `--fail-on error` and runs independently of the policy. See [exit codes](https://docs.sentriflow.com.au/cli/commands#exit-codes).

**VS Code Extension:** Install SentriFlow for live validation and fleet policy editing from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=sentriflow.sentriflow-vscode) or [Open VSX](https://open-vsx.org/extension/sentriflow/sentriflow-vscode).

---

## Supported Vendors

| Vendor | Platforms | Support |
|--------|-----------|---------|
| Cisco | IOS, IOS-XE | Tier 1 |
| Cisco | NX-OS | Tier 1 |
| Juniper | JunOS | Tier 1 |
| Arista | EOS | Tier 1 |
| Palo Alto | PAN-OS | Tier 1 |
| Fortinet | FortiOS | Experimental |
| Aruba | AOS-CX, AOS-Switch, WLC | Experimental |
| Nokia | SR OS | Experimental |
| Huawei | VRP | Experimental |
| MikroTik | RouterOS | Experimental |
| VyOS | VyOS | Tier 1 |
| Cumulus | Linux | Tier 1 |
| Extreme | EXOS, VOSS | Experimental |
| Dell | EMC Networking OS9 | Not supported |

### Vendor support

**Tier 1** platforms are validated on a corpus of public real-world configurations: at least 20 device configurations from at least 2 independent sources, of which 99% parse without parser warnings and 95% are auto-detected as the right vendor. The bar covers parsing and detection, not the accuracy of every rule.

**Experimental** platforms run on the same engine and rules but have not met that bar, mostly because few public device configurations exist for them. Expect more parser gaps and false positives, and pass `--vendor` if auto-detection gets it wrong.

Per-vendor numbers, the method and known gaps are in [docs/corpus-results.md](docs/corpus-results.md). Public or sanitised configurations for an Experimental platform are the fastest way to promote it.

PAN-OS configurations are read in brace (`show config running`), `set` and XML (`running-config.xml`) format, and give the same findings in each. Directory scans include `.xml` files only when asked (`--extensions xml`); a file passed by name is always read.

Cisco ASA, Cisco IOS-XR and Dell EMC Networking OS9 are not yet supported. Vendor auto-detection reports these as unrecognised (it will not silently treat them as Cisco IOS); the CLI skips such files with a warning and exits with code 2. A Dell OS9 file is recognised by a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line; other OS9 text is still read as Cisco IOS. Pass `-v cisco-ios` to check an OS9 file with the Cisco IOS rules, as earlier releases did.

---

## Packages

| Package | Description |
|---------|-------------|
| [@sentriflow/core](packages/core) | Parsing engine and rule runtime. Zero dependencies. |
| [@sentriflow/cli](packages/cli) | Command-line interface with JSON/SARIF output. |
| [@sentriflow/rules-default](packages/rules-default) | <!-- rule-count:total -->613<!-- /rule-count --> built-in rules for every supported vendor. Bundled in the CLI and the extension; not published to npm. |
| [sentriflow-vscode](packages/vscode) | VS Code extension for real-time validation. |

---

## Programmatic Usage

This example runs in a checkout of this repository: `@sentriflow/rules-default` is a workspace package and is not published to npm. From npm you get `@sentriflow/core` and pass it your own rules.

```typescript
import { SchemaAwareParser, RuleEngine, getVendor } from '@sentriflow/core';
import { getRulesByVendor } from '@sentriflow/rules-default';

const config = `
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
`;

const parser = new SchemaAwareParser({ vendor: getVendor('cisco-ios') });
const nodes = parser.parse(config);

// Run only the rules for this vendor (allRules holds every vendor's rules)
const engine = new RuleEngine();
const results = engine.run(nodes, getRulesByVendor('cisco-ios'));

for (const result of results.filter((r) => !r.passed)) {
  console.log(`${result.level} ${result.ruleId}: ${result.message}`);
}
// warning NET-DOC-001: Interface "GigabitEthernet0/0" is missing a description.
```

---

## Writing Custom Rules

SentriFlow supports **JSON rules** (portable, no code execution) and **TypeScript rules** (full flexibility).

> TypeScript/JavaScript rules, rule packs and JS config files run as ordinary code with full privileges. Only load them from sources you trust. See [SECURITY.md](SECURITY.md).

### JSON Example

```json
{
  "id": "CORP-001",
  "selector": "interface",
  "vendor": "cisco-ios",
  "metadata": {
    "level": "warning",
    "obu": "NetOps",
    "owner": "Team",
    "tags": [{ "type": "operational", "label": "documentation" }]
  },
  "check": {
    "type": "child_not_exists",
    "selector": "description"
  },
  "failureMessage": "Interface {nodeId} missing description"
}
```

### TypeScript Example

```typescript
import type { IRule, ConfigNode, RuleResult } from '@sentriflow/core';
import { hasChildCommand } from '@sentriflow/core';

export const interfaceDescription: IRule = {
  id: 'CORP-001',
  selector: 'interface',
  vendor: 'cisco-ios',
  metadata: { level: 'warning', obu: 'NetOps', owner: 'Team' },
  check: (node: ConfigNode): RuleResult => {
    const passed = hasChildCommand(node, 'description');
    return {
      passed,
      message: passed ? 'Has description' : `${node.id} has no description`,
      ruleId: 'CORP-001',
      nodeId: node.id,
      level: 'warning',
      loc: node.loc,
    };
  },
};
```

See the **[Rule Authoring Guide](docs/RULE_AUTHORING_GUIDE.md)** for complete documentation.

---

## Open Source

SentriFlow is open source under the Apache License 2.0. The engine, CLI, VS Code extension and every built-in rule are in this repository; each check ships with its severity, description, remediation text and security metadata in `@sentriflow/rules-default`.

The website lists the [related NIST CSF 2.0 controls](https://www.sentriflow.com.au/frameworks/nist-csf/) and the [related PCI DSS v4.0.1 controls](https://www.sentriflow.com.au/frameworks/pci-dss/): which rules check a setting that relates to a NIST CSF 2.0 subcategory or a PCI DSS v4.0.1 requirement, each mapping checked against its source (NIST CSWP 29, PCI DSS v4.0.1). The PCI DSS requirement titles are SentriFlow's own short labels. The data is in [`packages/rules-default/content/frameworks/`](packages/rules-default/content/frameworks/). They are related controls only: SentriFlow does not assess or certify a network against a framework, and the rules themselves carry no framework tags. See [LICENSING.md](LICENSING.md).

---

## Custom Rule Packs

```bash
# Load a rule pack module
sentriflow --pack ./baseline.js router.conf

# Combine packs and scan a directory
sentriflow --pack ./baseline.js --pack ./custom.ts -D configs/ -R
```

A rule pack is a JS or TS module (`.js`, `.ts`, `.mjs`, `.cjs`) that exports rules; JSON rule files load with `--json-rules`. Other pack file formats are reported as unsupported unless a plugin named in `SENTRIFLOW_PLUGINS` registers a loader for them.

---

## Development

### Prerequisites

- [Bun](https://bun.sh/) 1.4.4 or later for the workspace install and tests
- [Node.js](https://nodejs.org/) 22 for the CLI and extension builds, or 24 for the whole workspace including the website

### Setup

```bash
git clone https://github.com/sentriflow/sentriflow.git
cd sentriflow
bun install --frozen-lockfile
```

### Commands

```bash
bun run type-check    # Type checking
bun run test          # Run tests
bun run build:cli     # Build standalone CLI
```

---

## Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.

---

## Community

- [GitHub Discussions](https://github.com/sentriflow/sentriflow/discussions) — Questions, ideas and show and tell
- [GitHub Issues](https://github.com/sentriflow/sentriflow/issues) — Bug reports and feature requests
- [Documentation](https://docs.sentriflow.com.au) — Guides and API reference
- [Changelog](CHANGELOG.md) — Release history

---

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.

---

<p align="center">
  <a href="https://sentriflow.com.au">sentriflow.com.au</a> ·
  <a href="https://docs.sentriflow.com.au">Documentation</a> ·
  <a href="https://github.com/sentriflow/sentriflow/discussions">Discussions</a>
</p>
