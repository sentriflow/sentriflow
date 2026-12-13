import type { ScopedFinding } from './compareFindings';
import type { ConfigDocument } from './engine/document';
import { SecretIndex } from './engine/secrets/secretIndex';
import type { RuleResult } from './types/IRule';

/** Attach stable, masked identities to failures with trustworthy structural anchors.
 * `scoped` and `findings` align by index. Keep `scoped` in-process; use `findings`
 * to present the matched results and `unmatched` to present uncertain findings.
 */
export function scopeFindings(
  document: ConfigDocument,
  results: readonly RuleResult[],
  scope: string,
) {
  const table = document.lineTable();
  const placements = new Map<number, number>();
  for (const node of document.statements()) {
    const line = node.loc.startLine;
    placements.set(line, (placements.get(line) ?? 0) + 1);
  }

  const secrets = SecretIndex.of(document);
  const scoped: ScopedFinding[] = [];
  const findings: RuleResult[] = [];
  const unmatched: RuleResult[] = [];
  for (const result of results) {
    if (result.passed) continue;
    const line = result.loc?.startLine;
    const node = line === undefined ? undefined : table?.statementAt(line);
    // An absence can be anchored on an unrelated line. Also abstain when a
    // line has multiple statements or placement cannot identify an object.
    if (result.absent || !node || line !== node.loc.startLine || placements.get(line) !== 1) {
      unmatched.push(result);
      continue;
    }
    const ancestors = document.ancestors(node);
    const path = ancestors && [...ancestors.filter((ancestor) => ancestor.type !== 'virtual_root'), node];
    if (!path || path.some((part) =>
      part.source !== 'base' || part.lexicalScope === 'possible' || document.uncertainTopLevel(part))) {
      unmatched.push(result);
      continue;
    }
    const objectIdentity = JSON.stringify(path.map((part) => secrets.maskedId(part)));
    scoped.push({
      scope, objectIdentity, ruleId: result.ruleId, level: result.level,
      message: result.message, passed: false,
    });
    findings.push(result);
  }
  return { scoped, findings, unmatched };
}
