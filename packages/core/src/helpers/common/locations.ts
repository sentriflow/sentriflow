// packages/core/src/helpers/common/locations.ts
// Helpers for reporting precise finding locations.

import type { ConfigNode } from '../../types/ConfigNode';

/**
 * Location of a node's own header line (start === end).
 *
 * Use it for a finding about a present-but-wrong child (pass that child), or
 * for a finding about a MISSING child (pass the parent, so the finding anchors
 * on the parent's header line rather than the whole block).
 *
 * Aggregate rules that find several offenders return one result per offender
 * (a check may return `RuleResult[]`), each with `locOf(offender)`.
 */
export const locOf = (node: ConfigNode): { startLine: number; endLine: number } => ({
  startLine: node.loc.startLine,
  endLine: node.loc.startLine,
});
