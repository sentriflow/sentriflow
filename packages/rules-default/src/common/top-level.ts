// packages/rules-default/src/common/top-level.ts
// Whether a node is a top-level stanza of the parsed configuration.
//
// The engine runs a rule on every node whose id starts with the rule's
// selector, at any depth. A rule that judges a whole top-level stanza
// (Junos `system`, VyOS `service`, ...) therefore also runs on nested nodes
// of the same name, such as EdgeOS `service dns dynamic interface pppoe0
// service <name>`, which never hold what the rule looks for. Such a rule
// judges only the nodes this returns true for.

import type { ConfigNode, Context } from '@sentriflow/core';
import { documentOf } from '@sentriflow/core';

/**
 * True when `node` is one of the root nodes of the parsed configuration (a
 * virtual root is one, the statements it groups are not), or when the context
 * has no AST to tell (a check called without the engine judges the node it is
 * given). Reads the document's parent links: no scan of the roots.
 */
export const isTopLevel = (node: ConfigNode, context: Context | undefined): boolean => {
  const doc = documentOf(context);
  return !doc || doc.parentOf(node) === null;
};
