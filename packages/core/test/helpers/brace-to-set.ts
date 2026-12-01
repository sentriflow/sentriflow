// packages/core/test/helpers/brace-to-set.ts

import type { ConfigNode } from '../../src/types/ConfigNode';

/**
 * Options for flattening a brace-format AST into set commands.
 */
export interface BraceToSetOptions {
  /**
   * Expand JunOS-style bracket lists (`members [ a b ];`) into one set line
   * per value, as `show configuration | display set` does on JunOS.
   * When false, the bracket list is kept verbatim (PAN-OS style).
   * @default false
   */
  expandLists?: boolean;
}

const BRACKET_LIST = /^(.*?)\s+\[\s*(.*?)\s*\]$/;

/**
 * Flattens a brace-format AST (as produced by SchemaAwareParser for a
 * brace-hierarchy vendor) into the equivalent `set` command text.
 *
 * Every leaf (node without children, including empty blocks) becomes one
 * `set <path...> <leaf>` line, emitted in document order. This direction is
 * deterministic, which makes it a reliable oracle for testing the reverse
 * set → hierarchy conversion.
 */
export function braceAstToSet(ast: ConfigNode[], options: BraceToSetOptions = {}): string {
  const out: string[] = [];

  const visit = (nodes: ConfigNode[], path: string[]): void => {
    for (const node of nodes) {
      if (node.type === 'virtual_root') {
        visit(node.children, path);
        continue;
      }
      if (node.type === 'comment') continue;

      if (node.children.length > 0) {
        visit(node.children, [...path, node.id]);
        continue;
      }

      const list = options.expandLists ? BRACKET_LIST.exec(node.id) : null;
      if (list?.[1] && list[2] !== undefined) {
        for (const value of list[2].split(/\s+/).filter(Boolean)) {
          out.push(['set', ...path, list[1], value].join(' '));
        }
        continue;
      }

      out.push(['set', ...path, node.id].join(' '));
    }
  };

  visit(ast, []);
  return out.join('\n') + '\n';
}
