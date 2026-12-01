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
 * `RuleResult.loc` is a single result per check, so aggregate rules that find
 * several offenders should report `locOf(offenders[0] ?? node)` and list every
 * offender in the message.
 */
export const locOf = (node: ConfigNode): { startLine: number; endLine: number } => ({
  startLine: node.loc.startLine,
  endLine: node.loc.startLine,
});
