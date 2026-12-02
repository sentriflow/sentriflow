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
 * Formats the documentation URL for a rule id, or returns undefined for ids
 * that are not shaped like built-in rule ids.
 *
 * This checks the shape only: a custom rule id such as `ACME-SEC-001` is
 * shaped like a built-in one and still gets a URL here. Links are for
 * built-in rules only, so callers that show a link must first check that the
 * id belongs to the default rule set.
 */
export function ruleDocsUrl(ruleId: string): string | undefined {
  return BUILT_IN_RULE_ID.test(ruleId) ? `${RULE_DOCS_BASE}${ruleId}/` : undefined;
}
