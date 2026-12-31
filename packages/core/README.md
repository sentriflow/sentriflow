# @sentriflow/core

Core engine for SentriFlow - a network configuration validator.

## Overview

`@sentriflow/core` provides the fundamental building blocks for parsing and analyzing network device configurations across multiple vendors, validating them against policy rules—whether industry best practices or your organization's specific requirements.

SentriFlow is a validation tool that assesses configuration alignment with policies and standards.

## Installation

```bash
npm install @sentriflow/core
# or
bun add @sentriflow/core
```

## Features

- **Multi-vendor support**: Cisco IOS/NX-OS, Juniper JunOS, Arista EOS, Fortinet FortiGate, Palo Alto PAN-OS, and more
- **AST-based parsing**: Converts configurations into a vendor-agnostic Abstract Syntax Tree
- **Extensible rule engine**: Define validation rules for best practices or organization-specific policies
- **Rule helpers**: Vendor-specific helper functions for rule authors (`@sentriflow/core/helpers/<vendor>`)
- **IP/Subnet Extraction**: Extract and deduplicate IP addresses and CIDR subnets from configurations
- **Configuration consistency**: Extract declared NTP, DNS, syslog, AAA endpoints and supported management settings from Cisco IOS and IOS XE, Cisco NX-OS, Arista EOS, Juniper Junos, Fortinet FortiOS and MikroTik RouterOS captures with `extractConsistency`. Management settings vary by platform and include notice fingerprints, SSH, AAA methods, session timeouts and SNMP security. Cisco IOS and IOS XE also provide inbound VTY ACL evidence. Use `groupPeers` to group captures by directory, configured hostname, site, role or explicit inventory. `analyzeConsistency` compares devices independently per platform and peer group. Use `parsePolicyDocument` to read policies in versions 1, 2 and 3. `analyzePeerPolicy` and `evaluatePeerPolicy` apply version 2 grouping, platform defaults and group overrides or version 3 inheritance across Global, Vendor, Site, Role and Device. Version 3 defaults to `role-wins`. To give Site priority over Role, set `precedence` to `site-wins`. Role selectors remain local to their site. A rule can list its own settings in `enforced` to preserve them against later overrides, including explicit absence. Use `resolveHierarchySettings(hierarchyLayers(policy, member))` to inspect each effective requirement and its origin. Call `validatePolicy` for diagnostics on a parsed policy and optional consistency report. Use `assertValidPolicy` to throw on the first policy error. `parseConsistencyPolicy` and `evaluateConsistencyPolicy` also support the existing single-platform version 1 workflow. These APIs operate locally on the supplied documents and include source evidence in the result. [Consistency settings and scope](https://docs.sentriflow.com.au/cli/commands/#check-configuration-consistency)
- **Zero runtime dependencies**. The package bundles `@noble/hashes` for notice fingerprints.
- **TypeScript native**: Full type safety with comprehensive type definitions

## Peer advice and policy impact

- Read [repository layouts](https://docs.sentriflow.com.au/cli/commands/#repository-layout) with `parseRepositoryLayoutJson(text)`. Call `isLayoutExcluded(layout, path)` before opening a capture. Use `mapLayoutPath(layout, path)` for match details and `layoutMembers(layout, paths)` for peer inventory entries. Paths are relative to the selected repository root. When `groupBy` has fields, use `groupPeers(devices, { by: 'inventory', members })` to apply those entries.
- `comparePeerGroupings(devices, members?, patterns?)` returns a suggested method and coverage counts per method. Within each method, cohorts are vendor-separated. `comparable` counts devices in cohorts of at least three, `insufficient` counts those in smaller cohorts, and `excluded` includes unassigned and missing members. A suggested subdivision preserves platform coverage and exclusions and forms at least two comparable cohorts for a vendor. The preference order is explicit inventory, site-role, site, role, directory and hostname, with platform as the fallback. `suggestPeerGrouping(devices, members?)` returns the corresponding grouping input for callers to review or apply.
- `agreementLevel(count, compared)` classifies a strict majority from at least three comparable observations. `analyzeConsistency` adds the resulting `agreement` to those checks. Thresholds are **Unanimous** at 100%, **Strong** at 95% or more, **High** at 80% or more and **Weak** for the remaining strict majorities. Compare `compared` with the group's eligible device count to gauge coverage.
- `buildPolicyImpact(report, result)` summarizes an evaluated version 1, 2 or 3 policy. Top-level outcomes partition targeted devices, with unassessed expectations taking precedence over mismatches. Each row counts device outcomes for a vendor, group and expected setting. Untargeted eligible devices and coverage gaps have separate fields. `getPolicyImpactEvidence(report, result, row, bucket)` retrieves the source lines and reasons available for that row and outcome. Policy status maps to exit codes 0 for pass, 1 for mismatch and 2 for incomplete coverage.

## Comparing approved notices

Use `analyzeNoticeVariants(peers, dimension, mode)` to review distinct eligible captures in a chosen scope. Each peer supplies a `deviceId` and an extracted `profile`. The check groups fingerprints and source lines. To inspect wording locally, pass a callback as the third argument of `extractConsistency`. The callback receives the notice dimension, exact fingerprint and normalized text. Treat that text as sensitive.

From core 0.34.0, policies in versions 1, 2 and 3 can attach `noticeTemplates` to the document. A `NoticeTemplate` pairs one full, mode-qualified `fingerprint` with a `name` of 1–80 characters. Add `text` only when the policy should carry approved wording. For `hostname` and `hostname+fields`, include the sample `hostname` when substitution is needed. The `exact` and `fields` modes reject a hostname.

Call `parseNoticeTemplate(entry)` to check and normalize a single entry. `parsePolicyDocument` also rejects duplicate fingerprints and templates without a declared expectation. After edits, use `referencedNoticeTemplates(document, candidates)` to keep entries referenced anywhere, including blocked and overridden rules. Omit `candidates` to filter the document’s own templates. A policy accepts up to 1,024 entries, 65,536 UTF-16 code units per body and 1,048,576 across all bodies.

`serializePolicyDocument` preserves names, sample hostnames and any stored text. Protect that JSON as private data. Evaluation, policy impact and diagnostic results omit template metadata.

## Supported Vendors

| Vendor | Platform | Status |
|--------|----------|--------|
| Cisco | IOS, IOS-XE, NX-OS | Supported |
| Juniper | JunOS | Supported |
| Arista | EOS | Supported |
| Fortinet | FortiGate | Supported |
| Palo Alto | PAN-OS | Supported |
| Nokia | SR-OS | Supported |
| Huawei | VRP | Supported |
| MikroTik | RouterOS | Supported |
| Cumulus | Linux | Supported |
| VyOS | VyOS | Supported |
| Extreme | EXOS, VOSS | Supported |
| Aruba | AOS-CX, AOS-Switch, WLC | Supported |
| Dell | EMC Networking OS9 | Not supported |

`getAvailableVendors()` returns the vendor ids. Dell EMC Networking OS9 has no schema: `detectVendorWithConfidence` returns `vendor: null` for a file with a `boot system stack-unit`, `stack-unit <n> provision` or `interface fortyGigE <slot>/<port>` line, and the CLI skips such a file with exit code 2 (`-v cisco-ios` checks it with the Cisco IOS rules). Other OS9 text is still read as Cisco IOS.

## Basic Usage

The built-in rules (`@sentriflow/rules-default`) are not published to npm; they ship inside `@sentriflow/cli` and the VS Code extension. This example imports them in a checkout of the [sentriflow repository](https://github.com/sentriflow/sentriflow); with only `@sentriflow/core` installed, pass your own rules.

```typescript
import { scan, RuleSet } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';

const config = `
hostname edge1
!
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
 no shutdown
`;

// Detect the vendor (or pass { vendor: getVendor('cisco-ios') }), parse,
// run the rules for that vendor and apply inline suppressions
const { detection, document, results } = scan(config, { rules: new RuleSet(allRules) });
if (!document) throw new Error(detection.reason);

for (const result of results.filter((r) => !r.passed)) {
  console.log(`${result.level} ${result.ruleId}: ${result.message}`);
}
```

## API Reference

### `scan(text, options): ScanResult`

Detects the vendor (unless `options.vendor` is given), parses, runs the rules of `options.rules` for that vendor and applies suppressions. Returns `{ detection, document, results, suppressed, warnings, directiveWarnings }`; `document` is `null` when no vendor was found. `new RuleSet(rules)` hands out one rule list per vendor; pass one `engine` to many scans to build each vendor's index once. `scanDocument(doc, options)` does the same for a `ConfigDocument` you already hold.

### `new SchemaAwareParser(options?)` / `parser.parse(configText): ConfigNode[]`

Parses a configuration string into an AST. `options.vendor` is a `VendorSchema` (default: Cisco IOS); the parser does not detect the vendor itself. `parser.getWarnings()` lists non-fatal parse problems.

### `detectVendorWithConfidence(configText): VendorDetectionResult`

Detects the vendor from configuration content. Returns `{ vendor, confidence, reason }`; `vendor` is `null` when nothing matched. `detectVendor()` returns a schema and falls back to Cisco IOS.

### `new RuleEngine(options?)` / `engine.run(nodes, rules, context?): RuleResult[]`

Runs rules against an AST. A rule runs on every node whose id starts (case-insensitively) with its `selector` or one of its `selectors`, or on every node when it has neither. With `{ enableTimeoutProtection: true }` rules run through a `RuleExecutor`; its `execute(rule, node, context)` returns `RuleResult[]` (empty for a disabled rule).

### Rules: `IRule` and `RuleResult`

A rule's `check(node, context)` returns a `RuleCheckResult`: one `RuleResult`, or an array of them. A rule that inspects many entries at once returns one failed result per offending entry, each located with `locOf(entry)`. An empty array adds no result. `toRuleResults()` turns any check output into an array.

```typescript
import { locOf, hasChildCommand } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';

export const PolicyDescription: IRule = {
  id: 'ORG-POL-001',
  selector: 'rules',
  vendor: 'paloalto-panos',
  metadata: { level: 'info', obu: 'Security', owner: 'secops@example.com' },
  check(node) {
    const findings: RuleResult[] = node.children
      .filter((policy) => !hasChildCommand(policy, 'description'))
      .map((policy) => ({
        passed: false,
        message: `Policy "${policy.id}" has no description.`,
        ruleId: 'ORG-POL-001',
        nodeId: policy.id,
        level: 'info',
        loc: locOf(policy),
      }));
    if (findings.length > 0) return findings;
    return { passed: true, message: 'All policies have descriptions.', ruleId: 'ORG-POL-001', nodeId: node.id, level: 'info' };
  },
};
```

`RuleResult.absent` marks a finding about configuration that is missing (judged by the vendor's defaults); its `loc` only anchors it to a line, so SARIF fingerprints leave that line's text out. `validateRule()` checks a rule's shape, including `selectors`.

### Helpers

Common helpers (`hasChildCommand`, `getChildCommand`, `parseIp`, `locOf`, `resolveBgpNeighbors`, ...) are exported from `@sentriflow/core` and `@sentriflow/core/helpers/common`. Vendor helpers are in `@sentriflow/core/helpers/<vendor>` (`cisco`, `juniper`, `arista`, `fortinet`, `paloalto`, `mikrotik`, ...) and in the `helpers` namespace export. Fortinet's `FORTINET_VENDOR_DEFAULTS` and `getEffectiveSetting(node, key, undefined, path)` give the FortiOS default of a setting that plain `show` leaves out.

### Suppressions

`parseInlineDirectives(configText, vendor, options?)`, `loadSuppressionFile(jsonText)` and `applySuppressions(results, options)` implement inline `sentriflow-disable` directives and `.sentriflow-suppressions.json` for any host; `applySuppressions` returns `{ kept, suppressed }`. `parseInlineDirectives` honours a directive only on a line the document's line table calls a comment: never inside a banner, nor inside a value that `set` commands or an XML export spread over several lines (inside a quoted value of Junos brace text or of a FortiGate `set buffer` over several lines, a `#` line is still read as a comment); pass the parsed document of the same text as `options.document` to avoid a second parse (a document without its text is refused). A suppression-file entry with `"ruleId": "*"` matches every rule (its `file`, `line`, `match` and `message` still narrow it, and it still needs a `reason`). In `file`, a backslash makes the next `*`, `?`, `[`, `]`, `{`, `}` or `\` literal; `escapeSuppressionPath(path)` writes a path that way, and `matchSuppressionGlob(pattern, path)` matches a `/`-separated path against an entry.

### `extractIPSummary(content: string, options?: ExtractOptions): IPSummary`

Extracts all IP addresses and subnets from configuration text.

```typescript
import { extractIPSummary } from '@sentriflow/core';

const config = `
interface GigabitEthernet0/1
  ip address 192.168.1.1 255.255.255.0
  ip route 10.0.0.0/24 via 192.168.1.254
`;

const summary = extractIPSummary(config);
// {
//   ipv4Addresses: ['192.168.1.254'],
//   ipv6Addresses: [],
//   ipv4Subnets: ['10.0.0.0/24', '192.168.1.1/24'],
//   ipv6Subnets: [],
//   counts: { ipv4: 1, ipv6: 0, ipv4Subnets: 2, ipv6Subnets: 0, total: 3 }
// }
```

An address written with a mask is reported as a subnet (`192.168.1.1/24`).

**Options:**
- `maxContentSize`: Maximum input size in bytes (default: 50MB) - prevents DoS
- `includeSubnetNetworks`: Include subnet network addresses in address lists
- `skipIPv4`, `skipIPv6`, `skipSubnets`: Skip specific extraction types

## Rule Packs

Rule packs are plain objects (`RulePack`) validated with `validateRulePack` / `isValidRulePack`. Core does not read pack files. A host that loads packs from elsewhere can register an `IPackProvider` with `setPackProvider()`; core ships no provider of its own.

## Security

Rules written in TypeScript or JavaScript, and rule packs, are trusted code: they run with the privileges of the host. JSON rules cannot run code; their `expr` checks use a restricted expression interpreter. See [SECURITY.md](https://github.com/sentriflow/sentriflow/blob/main/SECURITY.md).

## Related Packages

- [`@sentriflow/cli`](https://github.com/sentriflow/sentriflow/tree/main/packages/cli) - Command-line interface
- [`@sentriflow/rules-default`](https://github.com/sentriflow/sentriflow/tree/main/packages/rules-default) - Default validation rules (bundled in the CLI and VS Code extension; not published to npm)
- [Rule Authoring Guide](https://github.com/sentriflow/sentriflow/blob/main/docs/RULE_AUTHORING_GUIDE.md) and [helper reference](https://github.com/sentriflow/sentriflow/tree/main/docs/helpers) - Writing rules

## Disclaimer

SentriFlow provides automated configuration validation. Validation results do not constitute compliance certification.

## License

Apache-2.0
