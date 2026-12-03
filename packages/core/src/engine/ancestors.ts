// packages/core/src/engine/ancestors.ts
// Where a node lies in a parsed configuration.

import type { ConfigNode } from '../types/ConfigNode';

/** Parent of each node of a tree (null for a top-level node), per tree. */
const parentsByAst = new WeakMap<ConfigNode[], Map<ConfigNode, ConfigNode | null>>();

function readParents(ast: ConfigNode[]): Map<ConfigNode, ConfigNode | null> {
  const parents = new Map<ConfigNode, ConfigNode | null>();
  const stack: ConfigNode[] = [];
  for (const root of ast) {
    parents.set(root, null);
    stack.push(root);
  }
  let node = stack.pop();
  while (node) {
    for (const child of node.children) {
      parents.set(child, node);
      stack.push(child);
    }
    node = stack.pop();
  }
  return parents;
}

/** The path to `node` by the recorded parents, or undefined when a link no longer holds. */
function pathTo(
  ast: ConfigNode[],
  parents: Map<ConfigNode, ConfigNode | null>,
  node: ConfigNode
): ConfigNode[] | undefined {
  const path: ConfigNode[] = [];
  let current = node;
  for (;;) {
    const parent = parents.get(current);
    if (parent === undefined) return undefined;
    if (parent === null) return ast.includes(current) ? path.reverse() : undefined;
    if (!parent.children.includes(current)) return undefined;
    path.push(parent);
    current = parent;
  }
}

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
 * The parents of a tree are read once and kept while the tree is in use; a
 * tree that was changed since is read again.
 */
export function ancestorsOf(ast: ConfigNode[], node: ConfigNode): ConfigNode[] | undefined {
  const known = parentsByAst.get(ast);
  const path = known ? pathTo(ast, known, node) : undefined;
  if (path) return path;
  // Not found, or the tree changed: a lookup for a node that is not in the tree re-reads the whole tree.
  const parents = readParents(ast);
  parentsByAst.set(ast, parents);
  return pathTo(ast, parents, node);
}
