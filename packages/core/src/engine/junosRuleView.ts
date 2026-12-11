import type { ConfigNode } from '../types/ConfigNode';
import type { RuleResult } from '../types/IRule';
import { formatLineList, type ParseWarning } from '../parser/SchemaAwareParser';
import type { JunosResolution } from './junosInheritance';
import { maskPieces } from './secrets/project';
import { rememberUnmasked } from './secrets/results';
import type { SecretIndex } from './secrets/secretIndex';

/** Only reason codes and coordinates leave the resolver. */
export function junosWarnings(resolution: JunosResolution): ParseWarning[] {
  const byReason = new Map<string, Set<number>>();
  for (const { line, reason } of resolution.unresolved) {
    let lines = byReason.get(reason);
    if (!lines) byReason.set(reason, (lines = new Set()));
    lines.add(line);
  }
  return Array.from(byReason, ([reason, values]) => {
    const lines = [...values].sort((a, b) => a - b);
    return {
      code: 'JUNOS_INHERITANCE_UNRESOLVED', lines,
      message: 'Partial Junos inheritance (' + reason + ', ' + formatLineList(lines) +
        '). Review the device configuration with show configuration | display inheritance.',
    };
  });
}

/**
 * A merged section can have several physical parents. Use the original
 * document for line masking and include values contributed from elsewhere
 * when a check quotes a descendant or reports it from the merged header.
 */
export function inheritedMasks(resolution: JunosResolution, secrets: SecretIndex) {
  const source = (node: ConfigNode) => resolution.sources.get(node)?.[0]?.node ?? node;
  // Every rule can read other branches through context.doc. Collect only
  // inherited source values once, regardless of anchor or finding count.
  let inherited: Set<string> | undefined;
  const pieces = () => {
    if (inherited) return inherited;
    const values = new Set<string>();
    const seen = new WeakSet<ConfigNode>();
    for (const node of resolution.effective.statements()) {
      for (const record of resolution.sources.get(node) ?? []) {
        if (!record.applications.length || seen.has(record.node)) continue;
        seen.add(record.node);
        for (const piece of secrets.pieces(record.node)) values.add(piece);
      }
    }
    inherited = values;
    return values;
  };
  return {
    text(node: ConfigNode, text: string) {
      return maskPieces(secrets.maskForNode(source(node), text), pieces());
    },
    result(node: ConfigNode, result: RuleResult) {
      const masked = secrets.maskResult(result, source(node));
      const extra = pieces();
      if (!extra.size) return masked;
      const message = maskPieces(masked.message, extra);
      const nodeId = maskPieces(masked.nodeId, extra);
      const remediation = masked.remediation && maskPieces(masked.remediation, extra);
      if (message === masked.message && nodeId === masked.nodeId && remediation === masked.remediation) return masked;
      const output = { ...masked, message, nodeId };
      if (remediation !== undefined) output.remediation = remediation;
      rememberUnmasked(output, result);
      return output;
    },
  };
}
