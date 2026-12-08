// packages/core/src/engine/secrets/contexts.ts
//
// Secret scopes: which lines sit in an SNMP section, hold a line password or sit nested.

import type { ConfigNode } from '../../types/ConfigNode';
import { type SecretLineContext, hasValue, isBareKeyword } from './spans';

/** Whether a node sits in an SNMP section and whether all of it is a secret value. */
export interface NodeScope {
  snmp: boolean;
  whole: boolean;
  /** Inside a section (`SecretLineContext.nested`). */
  nested: boolean;
}

const SNMP_SECTION = /(?:^|[\s/])snmp/i;

/**
 * Sections whose body holds a line password (`line vty 0 4` > `password <v>`). In a file that is not
 * indented a parser that nests by indentation (NX-OS) may leave the password at top level, so every
 * top-level statement after one is taken as nested: a password policy or user-level word after it
 * is masked (fail closed).
 */
const LINE_SECTION = /^(?:line\s|management\s+console\b)/i;

export const contextOf = (scope: NodeScope | undefined): SecretLineContext => {
  if (!scope) return {};
  return scope.snmp ? { snmp: true, nested: scope.nested } : { nested: scope.nested };
};

/**
 * The context of a node's id: as `contextOf`, and whether the node is all part of another secret's value.
 * The node's source line is read with `contextOf`: there the first community stands in its own place.
 */
export const idContextOf = (scope: NodeScope | undefined): SecretLineContext => (scope?.whole ? { ...contextOf(scope), whole: true } : contextOf(scope));

/** A node's scope as the secret index reads it, and whether it is nested only because its level is a guess (`SecretLineContext.guessed`). */
export type IndexScope = NodeScope & { guessed?: true };

/** The context the secret index reads a node's lines in: `contextOf` of its scope, and `guessed`. */
export const readContextOf = (scope: IndexScope | undefined): SecretLineContext => (scope?.guessed ? { ...contextOf(scope), guessed: true } : contextOf(scope));

/** The context the secret index reads a node's id in: `idContextOf` of its scope, and `guessed`. */
export const readIdContextOf = (scope: IndexScope | undefined): SecretLineContext => (scope?.guessed ? { ...idContextOf(scope), guessed: true } : idContextOf(scope));

/** XML (PAN-OS): a node's raw text may be a whole one-line document, so only its id is its line. */
export const isXmlText = (raw: string): boolean => raw.trimStart().startsWith('<');

/**
 * Visits every node with its scope: whether it sits in an SNMP section, and
 * whether all of it is part of a secret value (below a bare secret keyword,
 * or cut from the source line of a secret's value). `mayBeNested`, asked of
 * each top-level node not already read as nested, says whether it is a
 * statement that may belong to the section before it; such a statement is
 * read as nested (fail closed), its body too.
 */
export const walkSecretScopes = (
  nodes: readonly ConfigNode[],
  visit: (node: ConfigNode, scope: NodeScope) => void,
  mayBeNested?: (node: ConfigNode) => boolean
): void => {
  const walk = (list: readonly ConfigNode[], snmp: boolean, whole: boolean, nested: boolean): void => {
    /** A top-level `line vty` was seen: the statements after it may be its body. */
    let afterLine = false;
    for (const node of list) {
      const inSnmp = snmp || (node.type !== 'comment' && SNMP_SECTION.test(node.id));
      const here = nested || afterLine || !!mayBeNested?.(node);
      visit(node, { snmp: inSnmp, whole, nested: here });
      if (!nested && node.type !== 'comment' && LINE_SECTION.test(node.id)) afterLine = true;
      if (node.children.length === 0) continue;
      // Children of a real node sit inside a section; the virtual root's are top level
      const below = here || node.type !== 'virtual_root';
      if (node.type === 'comment') {
        walk(node.children, inSnmp, false, below);
      } else if (whole || isBareKeyword(node.id, inSnmp)) {
        // `secret {` > `<value>`
        walk(node.children, inSnmp, true, below);
      } else if (node.loc && hasValue(node.id, contextOf({ snmp: inSnmp, whole, nested: here }))) {
        // Children cut from the section's own source line belong to its value (SR OS `secret "a" {` > `b"`),
        // also after a default community name (Junos `set snmp community public` > `authorization read-only`)
        const line = node.loc.startLine;
        for (const child of node.children) walk([child], inSnmp, child.loc?.startLine === line, below);
      } else {
        walk(node.children, inSnmp, false, below);
      }
    }
  };
  walk(nodes, false, false, false);
};

/**
 * Per 0-based source line: whether it sits in an SNMP section, and whether
 * the whole line is a secret value (below a bare secret keyword). A line is
 * keyed by the nodes that start on it; when several do (a one-line brace
 * document, SR OS lines cut into nodes), it is in an SNMP section when any of
 * them is, and a whole secret value only when all of them are.
 */
export const lineSecretContexts = (nodes: readonly ConfigNode[]): Map<number, { snmp: boolean; whole: boolean }> => {
  const lines = new Map<number, { snmp: boolean; whole: boolean }>();
  walkSecretScopes(nodes, (node, scope) => {
    if (node.type === 'virtual_root' || !node.loc) return;
    const at = lines.get(node.loc.startLine);
    if (at) {
      at.snmp ||= scope.snmp;
      at.whole &&= scope.whole;
    } else {
      lines.set(node.loc.startLine, { snmp: scope.snmp, whole: scope.whole });
    }
  });
  return lines;
};

/**
 * The 0-based source lines that sit inside a section (`SecretLineContext.nested`): a line is nested when
 * any node that starts on it is. A view of the same walk as the secret index (`secretIndex.ts`), which
 * also reads a top-level statement whose level is a guess as nested; the config sanitiser reads the index.
 */
export const nestedSecretLines = (nodes: readonly ConfigNode[]): Set<number> => {
  const lines = new Set<number>();
  walkSecretScopes(nodes, (node, scope) => {
    if (node.type !== 'virtual_root' && node.loc && scope.nested) lines.add(node.loc.startLine);
  });
  return lines;
};
