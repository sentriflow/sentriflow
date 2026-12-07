# SentriFlow Rule Authoring Guide

This guide walks you through creating custom validation rules for SentriFlow, from simple checks to complex multi-condition validations.

## Table of Contents

1. [Introduction](#introduction)
2. [Quick Start](#quick-start)
3. [Understanding the AST](#understanding-the-ast)
4. [JSON Rules Guide](#json-rules-guide)
5. [TypeScript Rules Guide](#typescript-rules-guide)
6. [Helper Functions Reference](#helper-functions-reference)
7. [Best Practices](#best-practices)
8. [Troubleshooting](#troubleshooting)

---

## Introduction

### What are SentriFlow Rules?

SentriFlow rules are validation checks that run against parsed network device configurations. Each rule inspects specific configuration elements and reports whether they align with your security policies and best practices.

### JSON vs TypeScript: When to Use Each

| Use JSON Rules When... | Use TypeScript Rules When... |
|------------------------|------------------------------|
| You need portable, shareable rules | You need complex logic or loops |
| Non-developers will author rules | You want full IDE support |
| Rules should work without compilation | You need custom helper functions |
| You want declarative, data-only rules | You need access to external data |

**Recommendation:** Start with JSON rules for most use cases. Move to TypeScript when you hit JSON's limitations.

### Prerequisites

- Node.js 22+ or Bun 1.0+
- Basic understanding of network device configurations
- For TypeScript rules: familiarity with TypeScript

---

## Quick Start

### Your First JSON Rule

Create a file `my-rules.json`:

```json
{
  "version": "1.0",
  "meta": {
    "name": "My Custom Rules",
    "author": "Your Name"
  },
  "rules": [
    {
      "id": "MY-001",
      "selector": "interface",
      "vendor": "cisco-ios",
      "metadata": {
        "level": "warning",
        "obu": "Network Team",
        "owner": "NetOps",
        "description": "Interfaces should have descriptions"
      },
      "check": {
        "type": "and",
        "conditions": [
          {
            "type": "helper",
            "helper": "cisco.isPhysicalPort",
            "args": [{ "$ref": "node.id" }]
          },
          {
            "type": "helper",
            "helper": "isShutdown",
            "args": [{ "$ref": "node" }],
            "negate": true
          },
          {
            "type": "child_not_exists",
            "selector": "description"
          }
        ]
      },
      "failureMessage": "Interface {nodeId} is missing a description"
    }
  ]
}
```

### Your First TypeScript Rule

Create a file `my-rules.ts`:

```typescript
import type { IRule, ConfigNode, RuleResult } from '@sentriflow/core';
import { hasChildCommand, isShutdown, isPhysicalPort } from '@sentriflow/core/helpers/cisco';

export const InterfaceDescription: IRule = {
  id: 'MY-001',
  selector: 'interface',
  vendor: 'cisco-ios',
  metadata: {
    level: 'warning',
    obu: 'Network Team',
    owner: 'NetOps',
    description: 'Interfaces should have descriptions',
  },
  check: (node: ConfigNode): RuleResult => {
    // Skip non-physical or shutdown interfaces
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return {
        passed: true,
        message: 'Not applicable',
        ruleId: 'MY-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check for description
    if (!hasChildCommand(node, 'description')) {
      return {
        passed: false,
        message: `Interface ${node.id} is missing a description`,
        ruleId: 'MY-001',
        nodeId: node.id,
        level: 'warning',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Interface has description',
      ruleId: 'MY-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};

// `--rules` loads the default export (or an export named `rules`): an array of rules
export default [InterfaceDescription];
```

### Running Your Rules

```bash
# With JSON rules (JSON output, default)
sentriflow router.conf --json-rules my-rules.json

# Human-readable output for terminal
sentriflow --json-rules my-rules.json -f human router.conf
# Output (router.conf has an interface without a description on line 3; the
# default rules run too, so NET-DOC-001 also reports it):
#   /path/to/router.conf
#     3:1       warning  Interface "GigabitEthernet0/0" is missing a description.  NET-DOC-001
#     3:1       warning  Interface interface GigabitEthernet0/0 is missing a description  MY-001
#
#   ✖ 2 problems (2 warnings)
#
# Format: <line>:<column>  <severity>  <message>  <rule-id>

# With TypeScript rules (after compilation)
sentriflow --rules ./dist/my-rules.js router.conf

# SARIF output for CI/CD integration
sentriflow --json-rules my-rules.json -f sarif router.conf
```

---

## Understanding the AST

SentriFlow parses configuration text into an Abstract Syntax Tree (AST). Understanding this structure is key to writing effective rules.

### The ConfigNode Interface

```typescript
interface ConfigNode {
  id: string;           // Node identifier (e.g., "interface GigabitEthernet1")
  type: NodeType;       // 'section' | 'command' | 'comment' | 'virtual_root'
  rawText: string;      // Original text from config
  params: string[];     // Parsed parameters
  words: Word[];        // The statement's words: text, quoted flag, offsets
  children: ConfigNode[];  // Child nodes
  source: 'base' | 'snippet';
  loc: {                // 0-based line numbers
    startLine: number;
    endLine: number;
  };
  indent: number;       // Indentation level
  blockDepth?: number;  // Nesting depth for sections
}
```

Match on `id`, `params` or `words`, never on `rawText`. `id` is the statement with each run of spaces and tabs outside quotes collapsed to one space, `params` are its words without their quotes, and `words` also say which word was quoted and where it sits in the line, so a statement written with repeated spaces or a tab between its words is judged like the single-spaced one. `rawText` is the text as written, for display only: a check that matches on it misses or misreports lines whose spacing differs. A test that a rule scales with the size of the configuration should count work, such as the tree reads the rule makes (see `countingTree` and `expectLinearWork` in `packages/core/test/helpers/work-counter.ts`), not measure time, so that machine load cannot fail it.

### Node Types

| Type | Description | Example |
|------|-------------|---------|
| `section` | Configuration block with children | `interface GigabitEthernet0/1` |
| `command` | Single configuration line | `ip address 10.0.0.1 255.255.255.0` |
| `comment` | Comment line (skipped) | `! This is a comment` |
| `virtual_root` | Holds a run of top-level commands that are not blocks | `hostname R1`, `ip routing` |

In indented configurations, a block with no indented lines ends at a `!` or blank line, so the next unindented command is not nested inside it.

### Example: Parsed Configuration

**Input:**
```
interface GigabitEthernet0/1
 description Uplink to Core
 ip address 10.0.0.1 255.255.255.0
 switchport mode trunk
```

**Resulting AST:**
```
ConfigNode {
  id: "interface GigabitEthernet0/1"
  type: "section"
  params: ["interface", "GigabitEthernet0/1"]
  children: [
    { id: "description Uplink to Core", type: "command", params: ["description", "Uplink to Core"] },
    { id: "ip address 10.0.0.1 255.255.255.0", type: "command", params: ["ip", "address", "10.0.0.1", "255.255.255.0"] },
    { id: "switchport mode trunk", type: "command", params: ["switchport", "mode", "trunk"] }
  ]
}
```

### Navigating the Tree

**Find a child by prefix:**
```typescript
const desc = node.children.find(c =>
  c.id.toLowerCase().startsWith('description')
);
```

**Check if child exists:**
```typescript
const hasDescription = node.children.some(c =>
  c.id.toLowerCase().startsWith('description')
);
```

**Get all matching children:**
```typescript
const ipAddresses = node.children.filter(c =>
  c.id.toLowerCase().startsWith('ip address')
);
```

---

> **Note:** the interface-description rule above is an authoring example only. The shipped description check is the TypeScript rule `NET-DOC-001`; do not ship a second rule for the same concern, or each finding is reported twice.

## JSON Rules Guide

### File Structure

```json
{
  "$schema": "https://raw.githubusercontent.com/sentriflow/sentriflow/main/packages/core/src/json-rules/schema.json",
  "version": "1.0",
  "meta": {
    "name": "Rule Pack Name",
    "description": "Description of rules",
    "author": "Author/Organization",
    "license": "Apache-2.0"
  },
  "rules": [
    { /* rule definitions */ }
  ]
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `version` | Yes | Must be `"1.0"` |
| `meta` | No | Metadata about the rule pack |
| `rules` | Yes | Array of rule definitions |

### Rule Definition

```json
{
  "id": "SEC-001",
  "selector": "interface",
  "vendor": "cisco-ios",
  "category": "NIST-AC",
  "metadata": {
    "level": "error",
    "obu": "Security Team",
    "owner": "SecOps",
    "description": "What this rule checks",
    "remediation": "How to fix violations",
    "security": {
      "cwe": ["CWE-319"],
      "cvssScore": 7.5
    },
    "tags": [
      { "type": "security", "label": "encryption" },
      { "type": "security", "label": "network-security", "score": 7.5 }
    ]
  },
  "check": { /* check definition */ },
  "failureMessage": "Custom message with {nodeId} and {ruleId}"
}
```

### Tag Types

Rules can have typed tags for multi-dimensional categorization:

| Type | Use For | Examples |
|------|---------|----------|
| `security` | Security vulnerabilities, hardening | vlan-hopping, weak-crypto, access-control |
| `operational` | Operations & monitoring | logging, metrics, alerting |
| `compliance` | Compliance frameworks | nist-ac-3, pci-dss-1.2, cis-benchmark |
| `general` | General categorization | best-practice, deprecated, critical |

Tag objects support:
- `type` (required): One of `security`, `operational`, `compliance`, `general`
- `label` (required): Short identifier for the tag
- `text` (optional): Extended description
- `score` (optional): Severity/priority score (0-10)

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique identifier (pattern: `^[A-Z][A-Z0-9_-]{2,49}$`) |
| `selector` | No | Node prefix to match (e.g., "interface", "router bgp") |
| `vendor` | No | Vendor identifier or "common" for all vendors |
| `category` | No | Category for tree view grouping (string or array of strings) |
| `metadata` | Yes | Rule metadata (level, obu, owner required) |
| `check` | Yes | The validation logic |
| `locate` | No | Report a failure at a descendant line instead of the matched node's header (see [Reporting a Child Line](#reporting-a-child-line)) |
| `topLevelOnly` | No | `true` to judge only a top-level node of the configuration (see [Limiting Where a Rule Runs](#limiting-where-a-rule-runs)) |
| `notUnder` | No | Ids of blocks whose content the rule does not judge, such as `["groups"]` (see [Limiting Where a Rule Runs](#limiting-where-a-rule-runs)) |
| `failureMessage` | No | Custom message for failures (supports `{nodeId}`, `{ruleId}` placeholders; `{nodeId}` is the matched node) |
| `successMessage` | No | Custom message for passes (supports `{nodeId}`, `{ruleId}` placeholders) |

### Category Field

The `category` field groups rules in the VS Code tree view. Useful for compliance frameworks:

```json
{
  "id": "CMP-NIST-001",
  "category": "NIST-AC",
  ...
}
```

Multiple categories are supported:

```json
{
  "id": "CMP-MULTI-001",
  "category": ["NIST-AC-3", "PCI-DSS-8.1", "CIS-4.2"],
  ...
}
```

When omitted, rules are grouped under "Uncategorized" if category grouping is enabled in VS Code settings.

Framework categories and `compliance` tags are for your own rules. The built-in rules carry none (see [CWE, CVSS and security categories](#cwe-cvss-and-security-categories)).

### Reporting a Child Line

A failing JSON rule is reported at the header line of the node it matched, which suits a missing statement. When a child statement is present but wrong, add `locate` so the finding points at that child. `locate` is a case-insensitive prefix of a descendant's id (matched like `selector`); descendants are searched depth-first in document order, and the first match is reported. With no match the finding stays on the matched node. Passes and aborted evaluations always stay on the matched node.

```json rule
{
  "id": "ORG-JUNOS-TELNET-001",
  "selector": "system",
  "vendor": "juniper-junos",
  "metadata": { "level": "error", "obu": "Security", "owner": "SecOps" },
  "check": { "type": "expr", "expr": "juniper.hasTelnetService(juniper.findStanza(node, 'services'))" },
  "locate": "telnet"
}
```

To choose among descendants with the same prefix, use `{ "selector": ..., "where": <check> }`: `where` is evaluated on each candidate, and the first one it holds for is reported (for example the first OSPF area without authentication, as `JSON-JUNOS-004` does). `where` uses the same check types as `check`. A blank selector, a selector with leading or trailing whitespace, unknown keys or an invalid `where` are rejected when the rule is loaded. The result's `nodeId` is the reported descendant.

### Limiting Where a Rule Runs

A `selector` matches a node at any depth, so a rule on `system` also runs on `groups <name> system` and `logical-systems <name> system`. Two optional fields limit that. For a node outside the limit the rule gives no result. With `topLevelOnly: true`, `notUnder` has no effect: a top-level node lies inside no block.

- `"topLevelOnly": true` judges only a top-level node of the configuration (`JSON-JUNOS-003` and `JSON-JUNOS-005` use it for the `system` stanza).
- `"notUnder": ["groups"]` skips a node that lies inside a block with one of the listed ids, at any depth (`JSON-JUNOS-004` uses it, so that an `ospf` stanza in a routing instance or a logical system is still judged). A name matches an enclosing block whose id is the name or begins with the name and a space, without regard to case: `"groups"` matches `groups` and `groups g1`, not `group-a`; `"router bgp"` matches `router bgp 65000`. It matches any enclosing block, whatever its role: a routing instance that is itself named `groups` (`routing-instances groups …`) is skipped as well.

```json rule
{
  "id": "ORG-JUNOS-NTP-001",
  "selector": "system",
  "vendor": "juniper-junos",
  "topLevelOnly": true,
  "metadata": { "level": "warning", "obu": "Network", "owner": "NetOps" },
  "check": { "type": "child_not_exists", "selector": "ntp" }
}
```

Both fields are checked when the rule is loaded. Neither reads the skipped content: a statement that a Junos group supplies through `apply-groups` is not seen as present.

### Supported Vendors

`cisco-ios`, `cisco-nxos`, `juniper-junos`, `aruba-aoscx`, `aruba-aosswitch`, `aruba-wlc`, `paloalto-panos`, `arista-eos`, `vyos`, `fortinet-fortigate`, `extreme-exos`, `extreme-voss`, `huawei-vrp`, `mikrotik-routeros`, `nokia-sros`, `cumulus-linux`, `common`

### Check Types Reference

#### Understanding Check Semantics

**CRITICAL:** Check conditions define **failure** conditions, not success conditions.

- Check returns `true` = failure detected = rule **FAILS**
- Check returns `false` = no failure = rule **PASSES**

#### String Pattern Matching

**`match`** - Regex pattern matches node.id
```json
{
  "type": "match",
  "pattern": "^interface Gigabit",
  "flags": "i"
}
```

**`not_match`** - Regex pattern does NOT match
```json
{
  "type": "not_match",
  "pattern": "^loopback",
  "flags": "i"
}
```

#### Text Containment

**`contains`** - Case-insensitive substring search
```json
{
  "type": "contains",
  "text": "description"
}
```

**`not_contains`** - Substring NOT found
```json
{
  "type": "not_contains",
  "text": "shutdown"
}
```

#### Child Node Operations

**`child_exists`** - Child with prefix exists
```json
{
  "type": "child_exists",
  "selector": "description"
}
```

**`child_not_exists`** - No child with prefix
```json
{
  "type": "child_not_exists",
  "selector": "description"
}
```

**`child_matches`** - Child's id matches pattern
```json
{
  "type": "child_matches",
  "selector": "ip",
  "pattern": "^ip address [0-9.]+$"
}
```

**`child_contains`** - Child's id contains text
```json
{
  "type": "child_contains",
  "selector": "switchport",
  "text": "vlan"
}
```

#### Top-Level Statements

These look at the statements at the top of the configuration, outside every block, whichever node the rule matched (statements the parser grouped under a virtual root count as top level; in block-structured formats such as Junos or PAN-OS, brace or `set` form, the top-level statements are the hierarchy roots such as `system`; comments are not statements). `selector` is compared like a child selector. They need the parsed configuration, which the engine passes to every rule; called without it, the result is reported as aborted.

| Type | True when |
|------|-----------|
| `top_level_exists` | A top-level statement starts with `selector` |
| `top_level_not_exists` | No top-level statement starts with `selector` |
| `top_level_matches` | A top-level statement starting with `selector` matches `pattern` (optional `flags`) |
| `top_level_contains` | A top-level statement starting with `selector` contains `text`, ignoring case |

```json
{
  "type": "top_level_not_exists",
  "selector": "spanning-tree portfast default"
}
```

#### Helper Functions

**`helper`** - Call a helper function
```json
{
  "type": "helper",
  "helper": "cisco.isTrunkPort",
  "args": [{ "$ref": "node" }],
  "negate": false
}
```

**Argument References:**

| Reference | Description |
|-----------|-------------|
| `{ "$ref": "node" }` | Full ConfigNode object |
| `{ "$ref": "node.id" }` | Node identifier string |
| `{ "$ref": "node.type" }` | Node type (`section`, `command`, `comment`) |
| `{ "$ref": "node.children" }` | Array of child nodes |
| `{ "$ref": "node.params" }` | Array of parameters |
| `{ "$ref": "node.rawText" }` | Original raw text from config |
| `"literal"` | Literal string value |
| `123` | Literal number |
| `true` / `false` | Literal boolean |
| `null` | Null value |

#### Expressions

**`expr`** - Restricted expression (JavaScript-like syntax, but not JavaScript)
```json
{
  "type": "expr",
  "expr": "node.id.includes('Gigabit') && node.params.length > 0"
}
```

Expressions are evaluated by a small interpreter; no JavaScript is executed.
Available in expressions:
- `node` - The current ConfigNode (read-only): `node.id`, `node.type`, `node.params[0]`, `node.children.length`, ...
- Helper function calls: `hasChildCommand(node, "shutdown")`, `cisco.isTrunkPort(node)`
- String methods: `includes`, `startsWith`, `endsWith`, `indexOf`, `lastIndexOf`, `toLowerCase`, `toUpperCase`, `trim`, `trimStart`, `trimEnd`, `split`, `slice`, `substring`, `charAt`, plus `.length` and `[index]`
- Array methods: `includes`, `indexOf`, `lastIndexOf`, `join`, `slice`, plus `.length` and `[index]`
- Literals: numbers, `'strings'`/`"strings"`, `true`, `false`, `null`, `undefined`
- Operators: `!`, `&&`, `||`, `? :`, `===`, `!==`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, parentheses

Not available: assignment, arrow functions/callbacks (`some`, `map`, ...), regex literals,
template literals, `new`, `typeof`, globals and built-ins (`Math`, `JSON`, `String`, `Object`, ...).
Use the `match`/`child_matches` check types for regular expressions.

Prefer the other check types where they are sufficient.

#### Logical Combinators

**`and`** - ALL conditions must be true
```json
{
  "type": "and",
  "conditions": [
    { "type": "child_exists", "selector": "shutdown" },
    { "type": "child_not_exists", "selector": "description" }
  ]
}
```

**`or`** - ANY condition must be true
```json
{
  "type": "or",
  "conditions": [
    { "type": "contains", "text": "loopback" },
    { "type": "contains", "text": "vlan" }
  ]
}
```

**`not`** - Negate a condition
```json
{
  "type": "not",
  "condition": { "type": "contains", "text": "shutdown" }
}
```

### Using Helper Functions

#### Common Helpers (No Namespace)

```json
{
  "type": "helper",
  "helper": "hasChildCommand",
  "args": [{ "$ref": "node" }, "switchport trunk allowed vlan"]
}
```

Common helpers: `hasChildCommand`, `getChildCommand`, `isShutdown`, `parseIp`, `isValidIpAddress`, `parseVlanId`, `isValidVlanId`, etc.

#### Vendor-Specific Helpers

```json
{
  "type": "helper",
  "helper": "cisco.isTrunkPort",
  "args": [{ "$ref": "node" }]
}
```

Namespaces: `cisco.`, `juniper.`, `arista.`, `aruba.`, `fortinet.`, `paloalto.`, `nokia.`, `huawei.`, `vyos.`, `mikrotik.`, `extreme.`, `cumulus.`

### Expression Limits

| Constraint | Limit |
|------------|-------|
| Max expression length | 1,000 characters |
| Max nesting depth | 64 levels |
| Max evaluation steps (AST nodes evaluated) | 10,000 per evaluation |
| Max length of a string the expression builds | 65,536 characters |
| Max length of an array the expression builds (`split`, `slice`) | 10,000 items |
| Max work (string building, method and helper calls, charged by input and result size) | 10,000,000 units per evaluation |
| Max regex pattern length | 500 characters |
| Nested quantifiers in regex patterns (`(a+)+`, `(a+){2,}`) | Rejected |
| Regex flags | `i`, `m`, `s`, `u` only (`g` and `y` are rejected) |

An expression is valid only if it parses under the grammar above and every name it uses is `node`, a registered helper, or an allowlisted method. `__proto__`, `constructor` and `prototype` can never be read. Invalid expressions are reported by the validator and rejected when the rule is loaded. If an evaluation fails at run time (e.g. reading a property of `undefined`, a helper that throws, or exceeding an evaluation limit), the rule's result is unknown: it is reported as an error-level finding, `<rule id>: rule evaluation aborted (<reason>); result unknown`, whatever `and`/`or`/`not` conditions surround the check. Guard optional data explicitly, e.g. `node.children.length > 0 && node.children[0].id.includes("x")`.

JSON rules cannot run arbitrary code. TypeScript/JavaScript rules and rule packs, by contrast, are trusted code that runs with full privileges; see [SECURITY.md](../SECURITY.md).

### Complete JSON Examples

#### Example 1: Cisco Trunk Port Validation

```json
{
  "id": "CISCO-TRUNK-001",
  "selector": "interface",
  "vendor": "cisco-ios",
  "metadata": {
    "level": "warning",
    "obu": "Network Engineering",
    "owner": "NetOps",
    "description": "Trunk ports should have explicit allowed VLAN list",
    "remediation": "Add 'switchport trunk allowed vlan <list>'"
  },
  "check": {
    "type": "and",
    "conditions": [
      {
        "type": "helper",
        "helper": "cisco.isTrunkPort",
        "args": [{ "$ref": "node" }]
      },
      {
        "type": "helper",
        "helper": "cisco.isPhysicalPort",
        "args": [{ "$ref": "node.id" }]
      },
      {
        "type": "helper",
        "helper": "isShutdown",
        "args": [{ "$ref": "node" }],
        "negate": true
      },
      {
        "type": "child_not_exists",
        "selector": "switchport trunk allowed vlan"
      }
    ]
  },
  "failureMessage": "Trunk port {nodeId} allows all VLANs - restrict with explicit list"
}
```

**Logic:** Rule FAILS if interface IS a trunk AND IS physical AND is NOT shutdown AND does NOT have allowed VLAN list.

#### Example 2: VTY Access Control

```json
{
  "id": "SEC-VTY-001",
  "selector": "line vty",
  "vendor": "cisco-ios",
  "metadata": {
    "level": "error",
    "obu": "Security",
    "owner": "SecOps",
    "description": "VTY lines must have access-class configured",
    "remediation": "Add 'access-class <acl> in'",
    "security": {
      "cwe": ["CWE-284"]
    },
    "tags": [
      { "type": "security", "label": "access-control" },
      { "type": "security", "label": "remote-access" }
    ]
  },
  "check": {
    "type": "child_not_exists",
    "selector": "access-class"
  },
  "failureMessage": "\"{nodeId}\" is missing access-class"
}
```

#### Example 3: Multi-Vendor Interface Check

```json
{
  "id": "ORG-DOC-001",
  "selector": "interface",
  "vendor": "common",
  "metadata": {
    "level": "info",
    "obu": "Documentation",
    "owner": "NetOps",
    "description": "All interfaces should be documented"
  },
  "check": {
    "type": "and",
    "conditions": [
      {
        "type": "expr",
        "expr": "node.type === 'section' && node.id.toLowerCase().startsWith('interface')"
      },
      {
        "type": "child_not_exists",
        "selector": "description"
      }
    ]
  }
}
```

---

## TypeScript Rules Guide

### The IRule Interface

```typescript
interface IRule {
  id: string;                              // Unique rule ID
  selector?: string;                       // Node prefix to match
  selectors?: readonly string[];           // More node prefixes to match
  vendor?: RuleVendor | RuleVendor[];      // Target vendor(s)
  category?: string | string[];            // Category for tree view grouping
  check: (node: ConfigNode, context: Context) => RuleCheckResult;
  metadata: RuleMetadata;
}

type RuleCheckResult = RuleResult | RuleResult[];  // one result, or one per finding
```

The `category` field works the same as in JSON rules - use it to group rules by compliance framework or custom categories in the VS Code tree view.

A rule runs on every node whose `id` starts (case-insensitively) with `selector` or with one of `selectors`; a rule with neither runs on every node. Use `selectors` when one check covers lines that start differently, for example `selector: 'service', selectors: ['ip finger', 'ip bootp server']`. A selector is a prefix, so `service` also matches `service-policy`. `validateRule()` rejects `selectors` that is not an array of non-empty strings.

### RuleResult Return Type

```typescript
interface RuleResult {
  passed: boolean;          // true = passed, false = failed
  message: string;          // Explanation of result
  ruleId: string;           // Your rule ID
  nodeId: string;           // Node being checked (node.id)
  level: 'error' | 'warning' | 'info';
  remediation?: string;     // Optional fix steps
  loc?: {                   // Source location (0-based line numbers)
    startLine: number;
    endLine: number;
  };
  absent?: boolean;         // Finding about missing configuration (see below)
}
```

Set `loc` with `locOf(node)` (from `@sentriflow/core`): it points at one line, the node's first. Point at the offending line itself, or at the parent's line when a child is missing.

### Reporting Several Findings

A check may return an array of results. A rule that inspects many entries at once (every policy in a rulebase, every BGP neighbor, every service) returns one failed result per offending entry, each at that entry's line with `locOf(entry)`. Editors, SARIF and per-line suppressions can then address each finding. When nothing is wrong, return one passed result; an empty array adds no result, which suits nodes the rule does not judge.

```typescript
import type { IRule, ConfigNode, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { hasChildCommand, locOf } from '@sentriflow/core';

export const PolicyDescription: IRule = {
  id: 'ORG-POL-001',
  selector: 'rules',
  vendor: 'paloalto-panos',
  metadata: { level: 'info', obu: 'Security', owner: 'SecOps' },
  check: (node: ConfigNode): RuleCheckResult => {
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

Code that calls `rule.check()` directly (tests, tools) can normalise the output with `toRuleResults()`, which always returns an array. `RuleExecutor.execute()` returns `RuleResult[]` (empty for a disabled rule).

### Settings Absent from the Configuration

Many exports leave out settings that are at their default: FortiOS plain `show`, MikroTik compact `/export`, Cisco and Arista `show running-config`. Judge an absent setting by the vendor's documented default:

- Read the effective value: the explicit line if present, otherwise the default. For FortiOS use `getEffectiveSetting(node, key, undefined, path)` from `@sentriflow/core/helpers/fortinet`, which falls back to `FORTINET_VENDOR_DEFAULTS` (for example `getEffectiveSetting(phase2, 'pfs', undefined, 'vpn ipsec phase2-interface')`).
- When the default differs between releases, report the unset value at `info` level with a remediation that says to set it explicitly.
- When a whole block or path can be missing because all its settings are at their defaults, the rule must still run. The built-in FortiGate and MikroTik rules do this: they judge an empty block and report once, at `config system global` (FortiGate) or at the first path line (MikroTik), adding a note that the block is not configured. A FortiGate file without `config system global` is a fragment and gets no such finding.
- Mark such a finding `absent: true`. Its line is only an anchor, so SARIF fingerprints leave that line's text out.

Record every default a rule relies on, with the source you checked and the quoted line, in [`docs/vendor-defaults.md`](./vendor-defaults.md).

### Context Object

```typescript
interface Context {
  doc?: ConfigDocument;  // The configuration and the facts read from it
  getAst?: () => ConfigNode[];  // Lazy getter for full AST (doc.roots)
  getSymbols?: (vendor?: 'cisco-ios') => SymbolTable;  // EXPERIMENTAL, Cisco IOS only
}
```

**Note:** Only use `context.getAst()` when you need cross-reference validation. Most rules should only inspect the current node.

**Symbol table (experimental, Cisco IOS / IOS XE only).** `context.getSymbols()` returns the named objects the configuration defines (numbered and named IPv4 ACLs, IPv6 and MAC ACLs, prefix-lists, route-maps, community and as-path lists, class-maps, policy-maps) and every recognised command that refers to them, each with `kind`, `name`, `node` and `loc`; references also carry `kinds` (every kind they can resolve to) and `usage` (for example `interface-filter`, `route-map-match`, `bgp-neighbor`). The engine builds it once per configuration, on the first call. Ask it `isDefined(kind, name)`, `definitionsOf()`, `referencesTo()`, `undefinedReferences(kinds?)` and `unusedDefinitions(kinds?)`. Names are compared exactly (IOS names are case-sensitive); a numbered ACL is the same object whichever syntax defines it. `unusedDefinitions()` is conservative: a name that appears on any other line (except comments, `description` and `remark`) counts as used. The table describes one file, so a snippet that uses objects defined elsewhere shows undefined references. The built-in rules `CISCO-REF-001` to `CISCO-REF-005` are built on it; see the TypeScript Rules page of the documentation site for an example.

**Limiting where a TypeScript rule runs.** A rule's `selector` matches a node at any depth, so a rule on `system` also runs on `groups <name> system`. A rule that judges only a top-level stanza, or only content outside some blocks, asks `ancestorsOf(ast, node)` from `@sentriflow/core` for the blocks that enclose the node, outermost first: `[]` for a top-level node, `undefined` when the node is not in that tree. Without `context.getAst`, judge the node you are given.

```typescript
import { ancestorsOf, type ConfigNode, type Context } from '@sentriflow/core';

// True for a node that lies outside Junos `groups`, or when there is no AST to tell
const isOutsideGroups = (node: ConfigNode, context: Context | undefined): boolean => {
  const ast = context?.getAst?.();
  if (!ast) return true;
  const path = ancestorsOf(ast, node);
  if (!path) return true; // not in this tree
  const outermost = path[0];
  return outermost === undefined || outermost.id.trim().toLowerCase() !== 'groups';
};
```

**A rule that judges the whole configuration.** A rule with no selector runs on every node. A rule that judges the configuration as a whole (a setting that must appear somewhere, a count over all interfaces) sets `scope: 'config'` instead: the engine calls it once, at the first top-level statement, or at the node its `anchor(doc)` returns, and the rule reports from that node. A rule that should only see top-level statements sets `at: 'top'`. Read what the rule needs from `context.doc` (`topLevel()`, `byFirstWord()`, `parentOf()`, or a fact of your own made with `defineFact` and read with `doc.memo`), or through `documentOf(context)` when the check may be called without the engine. Do not keep a map keyed on the tree: the document already holds one value per configuration.

### Importing Helpers

```typescript
// Common helpers (from core)
import {
  hasChildCommand,
  getChildCommand,
  getChildCommands,
  isShutdown,
  parseIp,
  isValidIpAddress,
  parseVlanId,
  isValidVlanId,
} from '@sentriflow/core';

// Cisco helpers
import {
  isPhysicalPort,
  isTrunkPort,
  isAccessPort,
  isTrunkToNonCisco,
  getBgpNeighbors,
} from '@sentriflow/core/helpers/cisco';

// Juniper helpers
import {
  findStanza,
  findStanzas,
  isSshV2Only,
  hasLoginBanner,
} from '@sentriflow/core/helpers/juniper';
```

### Security Metadata and Tags

For security-focused rules, include CWE, CVSS, and typed tags:

```typescript
metadata: {
  level: 'error',
  obu: 'Security',
  owner: 'SecOps',
  description: 'SSH must use version 2 only',
  remediation: 'Configure "ip ssh version 2"',
  security: {
    cwe: ['CWE-327'],           // Weak cryptography
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  },
  tags: [
    { type: 'security', label: 'ssh', score: 7.5 },
    { type: 'security', label: 'encryption' },
    { type: 'security', label: 'protocol-version' },
  ],
},
```

Tag types: `security`, `operational`, `compliance`, `general`

#### CWE, CVSS and security categories

- **CWE** (`security.cwe`): one or more ids formatted `CWE-<number>`. Every built-in rule whose category is a security category (`Authentication`, `Session-Management`, `Service-Hardening`, `Protocol-Security`, `Security-Profiles`, `VPN`) must have at least one; `packages/rules-default/test/security-metadata.test.ts` enforces this. A check that guards against no weakness belongs in a non-security category (for example `Documentation`) rather than carrying a forced CWE.
- **CVSS** (`security.cvssScore`, `security.cvssVector`): these values are **author-assigned rankings of a misconfiguration's worst plausible impact**, not scores of a published vulnerability (there is no CVE behind them). Set them only when you can defend the ranking; otherwise leave them out. SARIF `security-severity` then comes from a fixed table by level: `error` 8.0, `warning` 5.0, `info` 2.0 (rules with a CWE only).
- **Framework mappings**: built-in rules carry no framework tags (`compliance` type or labels starting `nist-`, `pci-dss-`, `cis-net-`). Their related framework controls live in the mapping files under `packages/rules-default/content/frameworks/`, where each mapping is checked against a cited source. Your own rules may use the tags.

### Complete TypeScript Examples

#### Example 1: Cisco Trunk Native VLAN

```typescript
import type { IRule, ConfigNode, RuleResult } from '@sentriflow/core';
import { isDefaultVlan } from '@sentriflow/core';
import {
  isPhysicalPort,
  isTrunkPort,
  isShutdown,
  getChildCommand,
} from '@sentriflow/core/helpers/cisco';

export const TrunkNativeVlanNotOne: IRule = {
  id: 'NET-TRUNK-002',
  selector: 'interface',
  vendor: 'cisco-ios',
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'Native VLAN must not be VLAN 1',
    remediation: 'Configure "switchport trunk native vlan <non-1-vlan>"',
  },
  check: (node: ConfigNode): RuleResult => {
    // Skip non-applicable interfaces
    if (!isPhysicalPort(node.id) || isShutdown(node)) {
      return {
        passed: true,
        message: 'Not applicable',
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Only check trunk ports
    if (!isTrunkPort(node)) {
      return {
        passed: true,
        message: 'Not a trunk port',
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Check for native VLAN configuration
    const nativeVlanCmd = getChildCommand(node, 'switchport trunk native vlan');

    if (!nativeVlanCmd) {
      return {
        passed: false,
        message: `Trunk port uses default native VLAN 1`,
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    // Check if explicitly set to VLAN 1
    const vlanNum = nativeVlanCmd.params[4];
    if (vlanNum && isDefaultVlan(vlanNum)) {
      return {
        passed: false,
        message: `Trunk port explicitly uses native VLAN 1`,
        ruleId: 'NET-TRUNK-002',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Native VLAN is not VLAN 1',
      ruleId: 'NET-TRUNK-002',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};
```

#### Example 2: Juniper Root Authentication

```typescript
import type { IRule, ConfigNode, RuleResult } from '@sentriflow/core';
import { hasChildCommand } from '@sentriflow/core';
import { findStanza } from '@sentriflow/core/helpers/juniper';

export const RootAuthRequired: IRule = {
  id: 'JUN-SYS-001',
  selector: 'system',
  vendor: 'juniper-junos',
  category: 'Authentication',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'SecOps',
    description: 'System must have root-authentication configured',
    remediation: 'Configure root-authentication with encrypted-password or ssh-rsa',
    security: {
      cwe: ['CWE-306'],
    },
    tags: [
      { type: 'security', label: 'authentication' },
      { type: 'security', label: 'root-access' },
    ],
  },
  check: (node: ConfigNode): RuleResult => {
    // Find root-authentication stanza
    const rootAuth = findStanza(node, 'root-authentication');

    if (!rootAuth) {
      return {
        passed: false,
        message: 'System missing root-authentication configuration',
        ruleId: 'JUN-SYS-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    // Check for password or SSH key
    const hasPassword = hasChildCommand(rootAuth, 'encrypted-password');
    const hasSshKey = hasChildCommand(rootAuth, 'ssh-rsa') ||
                      hasChildCommand(rootAuth, 'ssh-ecdsa') ||
                      hasChildCommand(rootAuth, 'ssh-ed25519');

    if (!hasPassword && !hasSshKey) {
      return {
        passed: false,
        message: 'Root authentication has no password or SSH key',
        ruleId: 'JUN-SYS-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: 'Root authentication is properly configured',
      ruleId: 'JUN-SYS-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};
```

#### Example 3: Multi-Vendor IP Validation

```typescript
import type { IRule, ConfigNode, RuleResult } from '@sentriflow/core';
import { parseIp, isMulticastAddress, isBroadcastAddress } from '@sentriflow/core';

export const NoMulticastBroadcastIp: IRule = {
  id: 'NET-IP-001',
  selector: 'ip address',
  vendor: 'common',  // Applies to all vendors
  metadata: {
    level: 'error',
    obu: 'Network Engineering',
    owner: 'NetOps',
    description: 'IP addresses must be valid unicast addresses',
    remediation: 'Configure a valid unicast IP address',
  },
  check: (node: ConfigNode): RuleResult => {
    const ipStr = node.params[2];

    // Skip dynamic assignments
    if (!ipStr || ['dhcp', 'negotiated', 'pool'].includes(ipStr.toLowerCase())) {
      return {
        passed: true,
        message: 'Dynamic IP assignment',
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'info',
        loc: node.loc,
      };
    }

    // Parse and validate IP
    const ipNum = parseIp(ipStr);

    if (ipNum === null) {
      return {
        passed: false,
        message: `Invalid IP format: ${ipStr}`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (isMulticastAddress(ipNum)) {
      return {
        passed: false,
        message: `${ipStr} is a multicast address`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    if (isBroadcastAddress(ipNum)) {
      return {
        passed: false,
        message: `${ipStr} is the broadcast address`,
        ruleId: 'NET-IP-001',
        nodeId: node.id,
        level: 'error',
        loc: node.loc,
      };
    }

    return {
      passed: true,
      message: `Valid unicast IP: ${ipStr}`,
      ruleId: 'NET-IP-001',
      nodeId: node.id,
      level: 'info',
      loc: node.loc,
    };
  },
};
```

---

## Helper Functions Reference

### Common Helpers

| Function | Signature | Description |
|----------|-----------|-------------|
| `hasChildCommand` | `(node, prefix) => boolean` | Check if child with prefix exists |
| `getChildCommand` | `(node, prefix) => ConfigNode?` | Get first matching child |
| `getChildCommands` | `(node, prefix) => ConfigNode[]` | Get all matching children |
| `isShutdown` | `(node) => boolean` | Check if interface is shutdown |
| `parseIp` | `(addr) => number \| null` | Parse IP to 32-bit integer |
| `isValidIpAddress` | `(value) => boolean` | Validate IP format |
| `isMulticastAddress` | `(ipNum) => boolean` | Check 224.x.x.x - 239.x.x.x |
| `isBroadcastAddress` | `(ipNum) => boolean` | Check 255.255.255.255 |
| `isPrivateAddress` | `(ipNum) => boolean` | Check RFC 1918 ranges |
| `parseCidr` | `(cidr) => { ip, prefix, mask }` | Parse CIDR notation |
| `isIpInCidr` | `(ip, cidr) => boolean` | Check if IP in range |
| `parseVlanId` | `(value) => number \| null` | Parse VLAN ID (1-4094) |
| `isValidVlanId` | `(id) => boolean` | Validate VLAN ID |
| `isDefaultVlan` | `(id) => boolean` | Check if VLAN 1 |
| `parsePort` | `(value) => number \| null` | Parse port number |
| `isValidPort` | `(num) => boolean` | Validate port 0-65535 |
| `isValidMacAddress` | `(addr) => boolean` | Validate MAC format |
| `locOf` | `(node) => { startLine, endLine }` | Location of the node's own line, for `RuleResult.loc` |
| `findParentSection` | `(ast, node) => ConfigNode?` | Section that directly holds a node |
| `resolveBgpNeighbors` | `(routerBgp) => BgpNeighborTable` | IOS/EOS BGP neighbors with lines inherited from peer groups and IOS peer templates |
| `findBgpNeighborCommand` | `(lines, ...keywords) => ConfigNode?` | Find `neighbor <id> <keywords>` among a neighbor's lines |

### Cisco Helpers (`cisco.` namespace)

| Function | Description |
|----------|-------------|
| `isPhysicalPort(name)` | Not loopback, vlan, tunnel, port-channel |
| `isTrunkPort(node)` | Has "switchport mode trunk" |
| `isAccessPort(node)` | Has "switchport mode access" |
| `isTrunkToNonCisco(node)` | Trunk to non-Cisco device |
| `isExternalFacing(node)` | WAN/external-facing interface (whole description words) |
| `isEndpointPort(node)` | Connected to user device |
| `hasBgpNeighborPassword(cmds)` | BGP neighbor has password |
| `hasVtyAccessClass(node)` | VTY has access-class |
| `getSshVersion(node)` | Returns SSH version (1 or 2) |
| `hasPasswordEncryption(node)` | Service password-encryption |

### Juniper Helpers (`juniper.` namespace)

| Function | Description |
|----------|-------------|
| `findStanza(node, name)` | Find child stanza by name |
| `findStanzas(node, pattern)` | Find stanzas matching regex |
| `isSshV2Only(node)` | SSH configured and accepting v2 only (no `protocol-version` lists v1; v2 only is the default) |
| `hasTelnetService(node)` | Telnet service enabled |
| `hasLoginBanner(node)` | Login banner configured |
| `hasOspfAreaAuth(node)` | OSPF area has authentication |
| `hasRemoteSyslog(node)` | Remote syslog configured |
| `getInterfaceUnits(node)` | Get all unit children |

### Other Vendor Helpers

Additional helpers available for: `arista`, `aruba`, `fortinet`, `paloalto`, `nokia`, `huawei`, `vyos`, `mikrotik`, `extreme`, `cumulus`

See the [Helper Functions Reference](./helpers/README.md) for comprehensive documentation of all helper functions, including complete function signatures, parameters, return types, and usage examples.

---

## Best Practices

### Rule Naming Conventions

| Pattern | Use For | Examples |
|---------|---------|----------|
| `SEC-XXX` | Security rules | `SEC-001`, `SEC-SSH-001` |
| `NET-XXX` | Network/general rules | `NET-TRUNK-001`, `NET-IP-001` |
| `CMP-XXX` | Compliance rules | `CMP-PCI-001` |
| `<VENDOR>-XXX` | Vendor-specific | `CISCO-001`, `JUN-SYS-001` |

### Performance Tips

1. **Always use selectors** - Reduces nodes the rule must check
   ```typescript
   selector: 'interface'  // Only runs on interface nodes
   ```

2. **Return early** - Skip non-applicable nodes immediately
   ```typescript
   if (!isPhysicalPort(node.id) || isShutdown(node)) {
     return { passed: true, message: 'Not applicable', ... };
   }
   ```

3. **Avoid `context.getAst()`** - Only use when cross-referencing is required

4. **Use helpers** - They're optimized and handle edge cases

### Testing Your Rules

```typescript
import { SchemaAwareParser, RuleEngine } from '@sentriflow/core';
import { MyRule } from './my-rules';

const config = `
interface GigabitEthernet0/1
 switchport mode trunk
`;

const parser = new SchemaAwareParser();
const nodes = parser.parse(config);

const engine = new RuleEngine();
const results = engine.run(nodes, [MyRule]);
console.log(results);
```

### Documentation Requirements

1. **Always include `description`** - What the rule checks
2. **Always include `remediation`** - How to fix violations
3. **Add `security` metadata** for security rules - CWE, CVSS scores
4. **Add typed `tags`** - Use appropriate type (security, operational, compliance, general)
5. **Use meaningful `failureMessage`** - Include `{nodeId}` for context

---

## Troubleshooting

### Common Errors

#### "Invalid rule ID format"

Rule IDs must match pattern `^[A-Z][A-Z0-9_-]{2,49}$`

```json
// Bad
"id": "my-rule-1"

// Good
"id": "MY-RULE-001"
```

#### "Unknown helper function"

Check the helper namespace and spelling:

```json
// Bad - wrong namespace
"helper": "isTrunkPort"

// Good - Cisco namespace
"helper": "cisco.isTrunkPort"

// Good - common helper (no namespace)
"helper": "hasChildCommand"
```

#### "Invalid or unsafe expression"

The expression uses syntax or names outside the expression language. Only `node`, helper functions and allowlisted string/array methods are available:

```json
// Bad - unknown identifier / not part of the grammar
"expr": "require('fs').readFileSync(...)"
"expr": "node.children.some(c => c.id.startsWith('shutdown'))"

// Good - use a helper instead of a callback
"expr": "hasChildCommand(node, 'shutdown')"

// Good - use allowed methods
"expr": "node.id.includes('Gigabit')"
```

#### "Check always fails/passes"

Remember: check defines **failure** condition, not success.

```json
// This FAILS when description DOES NOT exist
"check": { "type": "child_not_exists", "selector": "description" }
```

#### Rule not running

1. Check `selector` matches your target nodes
2. Verify `vendor` matches the config's vendor
3. Ensure the rule file is correctly loaded

### Expression Limits

If your expression is rejected:
- Max length: 1,000 characters
- Max nesting depth: 64
- Max regex pattern: 500 characters, no nested quantifiers such as `(a+)+`
- Evaluation limits: 10,000 steps, 65,536-character strings, 10,000-item arrays (see [Expression Limits](#expression-limits))
- Only the grammar, helpers and methods listed under [Expressions](#expressions) are supported

Break complex logic into multiple conditions using `and`/`or`.

---

## Next Steps

- Review example rules in `packages/rules-default/src/`
- Check JSON rule examples in `packages/rules-default/src/json/`
- See vendor-specific helpers in `packages/core/src/helpers/`
- Run `sentriflow --help` for CLI options
