/**
 * Diagnostic code for a rule: links built-in rules to their documentation page;
 * any other rule id (custom rules, rule packs) stays a plain string.
 * Pure (no VS Code API) so it can be tested under bun.
 */
import { builtInRuleDocsUrl } from '@sentriflow/rules-default';

export function diagnosticCode(ruleId: string): string | { value: string; target: string } {
  const target = builtInRuleDocsUrl(ruleId);
  return target === undefined ? ruleId : { value: ruleId, target };
}

/** Rule id from a diagnostic code (plain string or linked `{ value }` form). */
export function ruleIdOf(code: unknown): string | undefined {
  if (typeof code === 'string') return code;
  if (typeof code === 'object' && code !== null && 'value' in code) {
    const value = (code as { value: unknown }).value;
    return typeof value === 'string' ? value : undefined;
  }
  return undefined;
}
