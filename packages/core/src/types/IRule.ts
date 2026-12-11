// packages/core/src/types/IRule.ts

import type { ConfigNode } from "./ConfigNode";
import type { SymbolTable, SymbolTableVendor } from '../symbols/types';
import type { ConfigDocument } from '../engine/document';
import { getAvailableVendors } from '../parser/vendors';

/**
 * Represents the outcome of a rule check.
 */
export interface RuleResult {
    /**
     * True if the rule passed, false if it failed.
     */
    passed: boolean;
    /**
     * A message explaining the rule's outcome, especially on failure.
     */
    message: string;
    /**
     * The ID of the rule that was checked.
     */
    ruleId: string;
    /**
     * The ID of the node that was checked.
     */
    nodeId: string;
    /**
     * The level of the result (error, warning, info).
     */
    level: 'error' | 'warning' | 'info';
    /**
     * Optional: Remediation steps if the rule failed.
     */
    remediation?: string;
    /**
     * Optional: The specific lines in the configuration where the issue was found.
     */
    loc?: {
        startLine: number;
        endLine: number;
    };
    /**
     * Optional: true when the finding is about configuration that is absent
     * (judged by the vendor's defaults) and `loc` only anchors it to a line
     * of the file. The anchor line's text then does not identify the finding
     * (SARIF fingerprints leave it out).
     */
    absent?: boolean;
}

/**
 * What a rule's `check` returns: one result, or one result per finding.
 *
 * Return an array when a rule inspects many entries at once (for example
 * every security policy under a rulebase), so each offending entry gets its
 * own result with its own `loc`. Editors, SARIF and per-line suppressions can
 * then address each finding. An empty array adds no result; when nothing is
 * wrong, return a single passed result instead so the check still shows up
 * as evaluated.
 */
export type RuleCheckResult = RuleResult | RuleResult[];

/**
 * Normalises a check's output to a list of results: a single result becomes
 * a one-element list, an array is copied without missing entries, and a
 * missing output (null/undefined) becomes an empty list.
 */
export function toRuleResults(output: RuleCheckResult | null | undefined): RuleResult[] {
    if (!output) return [];
    if (!Array.isArray(output)) return [output];
    return output.filter((result): result is RuleResult => !!result);
}

/**
 * Contextual information passed to a rule's check function.
 * This might include global settings, other AST nodes, or environmental data.
 * RuleEngine.run builds one Context per run and passes it to every check of
 * that run, so a rule may keep work per Context (for example in a WeakMap keyed
 * on it) for as long as the run lasts. A host that runs checks itself, through
 * RuleExecutor.execute or a rule's check, passes a new Context for each tree.
 */
export interface Context {
    /**
     * The configuration being checked, with the facts read from it (top-level
     * statements, parents, first-word groups, and facts defined with
     * `defineFact`), each computed once per configuration. The engine always
     * sets it; a check called without the engine reads it through
     * `documentOf(context)`, which falls back to the document of `getAst()`.
     */
    doc?: ConfigDocument;

    /**
     * Lazy getter for the full configuration AST: the document's `roots`, the
     * same array on every call. Only call this if your rule needs
     * cross-reference validation (e.g., checking if an IP referenced in OSPF
     * exists on an interface). Simple single-node rules should not use this.
     */
    getAst?: () => ConfigNode[];

    /**
     * EXPERIMENTAL (Cisco IOS / IOS XE only): lazy getter for the symbol
     * table of the configuration, i.e. the named objects it defines (ACLs,
     * prefix-lists, route-maps, community/as-path lists, class-maps,
     * policy-maps) and every recognised command that refers to them. The
     * engine builds it on the first call, as a fact of the document, and
     * returns the same table for the document. `vendor` defaults to 'cisco-ios', the only resolver so
     * far; call it only from rules that target that vendor.
     */
    getSymbols?: (vendor?: SymbolTableVendor) => SymbolTable;
}

/**
 * Vendor identifiers that a rule can target.
 * Use 'common' for vendor-agnostic rules that apply to all vendors.
 */
export type RuleVendor =
    | 'common'
    | 'cisco-ios'
    | 'cisco-nxos'
    | 'juniper-junos'
    | 'aruba-aoscx'
    | 'aruba-aosswitch'
    | 'aruba-wlc'
    | 'paloalto-panos'
    | 'arista-eos'
    | 'vyos'
    | 'fortinet-fortigate'
    | 'extreme-exos'
    | 'extreme-voss'
    | 'huawei-vrp'
    | 'mikrotik-routeros'
    | 'nokia-sros'
    | 'cumulus-linux';

/**
 * Canonical list of valid vendor identifiers.
 * Dynamically derived from vendorSchemas - single source of truth.
 * SEC-004: Centralized vendor list to prevent synchronization issues.
 */
export const VALID_VENDOR_IDS: readonly RuleVendor[] = [
    'common',
    ...getAvailableVendors(),
] as readonly RuleVendor[];

/**
 * Type guard to check if a string is a valid vendor identifier.
 * SEC-004: Provides consistent validation across CLI and VSCode.
 *
 * @param id The string to check
 * @returns true if the id is a valid RuleVendor
 */
export function isValidVendorId(id: string): id is RuleVendor {
    return VALID_VENDOR_IDS.includes(id as RuleVendor);
}

/**
 * Specifies what to disable from the default rule pack.
 */
export interface PackDisableConfig {
    /**
     * Disable the entire default pack (all rules).
     * When true, no default rules will run unless explicitly re-enabled.
     */
    all?: boolean;

    /**
     * Disable all default rules for specific vendors.
     * Example: ['cisco-ios', 'cisco-nxos'] disables all Cisco rules.
     */
    vendors?: RuleVendor[];

    /**
     * Disable specific rules by ID.
     * Example: ['NET-IP-001', 'NET-DOC-001']
     */
    rules?: string[];
}

/**
 * Metadata for a rule pack.
 */
export interface RulePackMetadata {
    /**
     * Unique identifier for the pack (e.g., 'acme-secpack').
     * Used for registration, unregistration, and conflict resolution.
     */
    name: string;

    /**
     * Semantic version of the pack (e.g., '1.0.0').
     */
    version: string;

    /**
     * Publisher/vendor name (e.g., 'ACME Corp').
     */
    publisher: string;

    /**
     * Brief description of the pack's purpose.
     */
    description?: string;

    /**
     * License of the pack's rules (e.g., 'Apache-2.0', 'MIT').
     */
    license?: string;

    /**
     * Homepage or documentation URL.
     */
    homepage?: string;
}

/**
 * A rule pack containing multiple rules with shared metadata.
 */
export interface RulePack extends RulePackMetadata {
    /**
     * Priority for conflict resolution (higher wins).
     * Default pack has priority 0.
     * Recommended: 100+ for proprietary packs.
     */
    priority: number;

    /**
     * Rules included in this pack.
     */
    rules: IRule[];

    /**
     * Configuration for disabling default pack rules.
     * Allows disabling by: all, vendors, or specific rule IDs.
     */
    disables?: PackDisableConfig;
}

/**
 * Tag type classification for rule categorization.
 * Allows multi-dimensional tagging beyond security-only metadata.
 */
export type TagType = 'security' | 'operational' | 'compliance' | 'general';

/**
 * A typed classification object for categorizing rules.
 * Replaces the simpler string-based security tags with structured metadata.
 */
export interface Tag {
    /** Tag classification type */
    type: TagType;

    /** Short identifier/label for the tag (e.g., "vlan-hopping", "access-control") */
    label: string;

    /** Optional extended description */
    text?: string;

    /** Optional severity/priority score (0-10 range) */
    score?: number;
}

/**
 * SEC-007: Security metadata for SARIF integration.
 * Provides CWE mappings and CVSS scores for security-related rules.
 * Note: tags field has been moved to RuleMetadata.tags for generalization.
 */
export interface SecurityMetadata {
    /**
     * CWE (Common Weakness Enumeration) identifiers.
     * Example: ['CWE-798', 'CWE-259'] for hardcoded credentials.
     */
    cwe?: string[];

    /**
     * CVSS v3.1 base score (0.0 - 10.0).
     * Used by security scanners to prioritize findings.
     */
    cvssScore?: number;

    /**
     * CVSS v3.1 vector string.
     * Example: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
     */
    cvssVector?: string;
}

/**
 * Extended rule metadata including optional security fields.
 * SEC-007: Supports CWE/CVSS metadata for SARIF output.
 */
export interface RuleMetadata {
    /** Severity level of the rule */
    level: 'error' | 'warning' | 'info';
    /** Organizational Business Unit responsible for this rule */
    obu: string;
    /** Owner of the rule logic */
    owner: string;
    /** Brief description of what the rule checks */
    description?: string;
    /** Suggested steps to fix the violation */
    remediation?: string;
    /** SEC-007: Optional security metadata for SARIF integration */
    security?: SecurityMetadata;
    /** Typed tags for multi-dimensional rule categorization */
    tags?: Tag[];
}

/**
 * Defines the structure of a configuration validation rule.
 */
export interface IRule {
    /**
     * A unique identifier for the rule (e.g., "NET-SEC-001").
     */
    id: string;

    /**
     * An optional selector string (e.g., "interface", "router bgp")
     * that determines which `ConfigNode` types this rule should be applied to.
     * This is used for optimization to avoid running rules on irrelevant nodes.
     */
    selector?: string;

    /**
     * Optional: more selectors, for a rule that applies to nodes of several
     * kinds (e.g. `['service', 'ip finger', 'ip bootp server']`). The rule runs
     * on nodes matching `selector` or any of these. A rule with neither runs
     * on every node.
     */
    selectors?: readonly string[];

    /**
     * Where the engine calls the rule. `'node'` (the default): on every node
     * its selectors match, or on every node when it has none. `'config'`: once
     * per run, as `check(anchorNode, context)`, for a rule that judges the
     * whole configuration. A config-scope rule has no selector and no `at`.
     */
    scope?: 'node' | 'config';

    /**
     * Check statements as written, including unapplied Junos groups. The
     * default checks the effective settings after group inheritance.
     */
    junosView?: 'physical';

    /**
     * Only with `scope: 'config'`: the node the rule is called at and reports
     * from. Default: `doc.firstStatement()`. When it returns undefined, or a
     * node that is not in the document, the rule is not called; when it
     * throws, the run gets one execution-error result at the first statement.
     */
    anchor?: (doc: ConfigDocument) => ConfigNode | undefined;

    /**
     * `'top'`: call the rule only for the document's top-level statements
     * (`doc.isTopLevel(node)`: a root, or a statement in a group of top-level
     * commands), with or without a selector. Not with `scope: 'config'`.
     */
    at?: 'top';

    /**
     * Optional vendor(s) this rule applies to.
     * - Single vendor: 'cisco-ios'
     * - Multiple vendors: ['cisco-ios', 'cisco-nxos']
     * - All vendors: 'common' or omit this property
     *
     * When omitted, the rule is treated as vendor-agnostic and runs for all vendors.
     * This is useful for proprietary rule packs that want to override or extend
     * default rules for specific vendors only.
     */
    vendor?: RuleVendor | RuleVendor[];

    /**
     * Optional category/framework for grouping rules in the tree view.
     * Used for compliance frameworks (NIST, PCI-DSS, CIS) or custom categories.
     * - Single category: 'NIST-AC'
     * - Multiple categories: ['NIST-AC', 'PCI-DSS-8']
     *
     * When omitted, rules are grouped under 'Uncategorized' if category grouping is enabled.
     */
    category?: string | string[];

    /**
     * The function that contains the core logic of the rule.
     * It takes a `ConfigNode` and a `Context` object, and returns a `RuleResult`,
     * or an array of them when the rule reports several findings (one per
     * offending entry). See `RuleCheckResult`.
     */
    check: (node: ConfigNode, context: Context) => RuleCheckResult;

    /**
     * Metadata associated with the rule, used for reporting and categorization.
     * SEC-007: Extended to support security metadata for SARIF integration.
     */
    metadata: RuleMetadata;
}
