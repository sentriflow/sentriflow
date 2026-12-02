/**
 * Diagnostic code for a rule: links built-in rules to their documentation page.
 * Pure (no VS Code API) so it can be tested under bun.
 */
import { ruleDocsUrl } from '@sentriflow/core';

export function diagnosticCode(ruleId: string): string | { value: string; target: string } {
  const target = ruleDocsUrl(ruleId);
  return target === undefined ? ruleId : { value: ruleId, target };
}
