/**
 * Permanent documentation address for built-in rules.
 *
 * The scheme is fixed: https://www.sentriflow.com.au/rules/<RULE-ID>/
 * It must never change. SARIF output and VS Code diagnostics link to it.
 */

/** Base address of the rule documentation pages (trailing slash included). */
export const RULE_DOCS_BASE = 'https://www.sentriflow.com.au/rules/';

const BUILT_IN_RULE_ID = /^[A-Z0-9][A-Z0-9-]*$/;

/**
 * Documentation URL for a rule id, or undefined for ids that are not shaped
 * like built-in rules (custom rules get no link).
 */
export function ruleDocsUrl(ruleId: string): string | undefined {
  return BUILT_IN_RULE_ID.test(ruleId) ? `${RULE_DOCS_BASE}${ruleId}/` : undefined;
}
