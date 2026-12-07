// packages/core/src/engine/ancestors.ts
// Where a node lies in a parsed configuration.

import type { ConfigNode } from '../types/ConfigNode';
import { ConfigDocument, rereadParents } from './document';

/**
 * The blocks enclosing `node` in the parsed configuration `ast`, outermost
 * first: `[]` for a top-level node, `undefined` when the node is not in the
 * tree.
 *
 * A rule's selector matches at any depth, so a rule uses this to tell where a
 * matched node lies, for example inside Junos `groups` or a Panorama
 * `template`:
 *
 * ```typescript
 * const path = ancestorsOf(context.getAst?.() ?? [], node);
 * const inGroup = path?.[0]?.id === 'groups';
 * ```
 *
 * It reads `ConfigDocument.of(ast).ancestors(node)`. The parents of a tree
 * are read once per document; a lookup that misses (a node not in the tree,
 * or a tree changed since) reads the document's parents again and asks once
 * more. The document and its other facts are kept.
 */
export function ancestorsOf(ast: ConfigNode[], node: ConfigNode): ConfigNode[] | undefined {
  const doc = ConfigDocument.of(ast);
  const path = doc.ancestors(node);
  if (path) return [...path];
  rereadParents(doc);
  const again = doc.ancestors(node);
  return again && [...again];
}
