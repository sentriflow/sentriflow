// packages/core/src/engine/ancestors.ts
// Where a node lies in a parsed configuration.

import type { ConfigNode } from '../types/ConfigNode';

/** Where a node was read: its parent (null for a top-level node) and its index in the parent's children (or the tree). */
interface Link {
  parent: ConfigNode | null;
  index: number;
}

/** The link of each node of a tree, per tree. */
const linksByAst = new WeakMap<ConfigNode[], Map<ConfigNode, Link>>();

function readLinks(ast: ConfigNode[]): Map<ConfigNode, Link> {
  const links = new Map<ConfigNode, Link>();
  const stack: ConfigNode[] = [];
  ast.forEach((root, index) => {
    links.set(root, { parent: null, index });
    stack.push(root);
  });
  let node = stack.pop();
  while (node) {
    const parent = node;
    parent.children.forEach((child, index) => {
      links.set(child, { parent, index });
      stack.push(child);
    });
    node = stack.pop();
  }
  return links;
}

/**
 * The path to `node` by the recorded links, or undefined when a link no
 * longer holds. Each step checks one slot (the node is still at its recorded
 * index), so a lookup costs the depth of the node, not the width of its
 * blocks.
 */
function pathTo(ast: ConfigNode[], links: Map<ConfigNode, Link>, node: ConfigNode): ConfigNode[] | undefined {
  const path: ConfigNode[] = [];
  let current = node;
  for (;;) {
    const link = links.get(current);
    if (link === undefined) return undefined;
    const { parent, index } = link;
    if (parent === null) return ast[index] === current ? path.reverse() : undefined;
    if (parent.children[index] !== current) return undefined;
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
  const known = linksByAst.get(ast);
  const path = known ? pathTo(ast, known, node) : undefined;
  if (path) return path;
  // Not found, or the tree changed: a lookup for a node that is not in the tree re-reads the whole tree.
  const links = readLinks(ast);
  linksByAst.set(ast, links);
  return pathTo(ast, links, node);
}
