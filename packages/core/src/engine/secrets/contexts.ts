// packages/core/src/engine/secrets/contexts.ts
//
// Secret scopes: which lines sit in an SNMP section, hold a line password or sit nested.

import type { ConfigNode } from '../../types/ConfigNode';
import { type ClassicSrosAuthSlot, type SecretLineContext, hasValue, headerWords, isBareKeyword, keepClassicSrosAuth } from './spans';

/** Whether a node sits in an SNMP section and whether all of it is a secret value. */
export interface NodeScope {
  snmp: boolean;
  whole: boolean;
  /** Inside a section (`SecretLineContext.nested`). */
  nested: boolean;
  /**
   * All part of a secret value that opened on a line above the node's own (below a bare secret keyword
   * there): its line starts inside that value, whatever else the line holds.
   */
  continued?: true;
}

const SNMP_SECTION = /(?:^|[\s/])snmp/i;

/** Junos marks before a statement: deactivated (`inactive:`), or kept as written on a load (`replace:`, `protect:`). */
const ANNOTATIONS = /^(?:(?:inactive|replace|protect):\s+)+/i;

/** A node's id without its annotations. */
const plainId = (node: ConfigNode): string => node.id.replace(ANNOTATIONS, '');

const SNMP_ACCESS = /^(?:authorization|clients|view)\b/i;

/** The same access heads on a detached statement require an exact ID word, delimited by a space or the end. */
export const isDetachedSnmpAccess = (node: ConfigNode): boolean => /^(?:authorization|clients|view)(?: |$)/i.test(plainId(node));

/**
 * Whether a statement of `list`, or one below it, says the `community` section over it is an SNMP
 * community: an access statement (`authorization`, `clients`, `view`), a secret value, or a bare secret
 * keyword over its value. `marks` keeps what each statement says, so a statement below nested `community`
 * sections is read once, not once for each of them.
 */
const marksSnmp = (list: readonly ConfigNode[], marks: Map<ConfigNode, boolean>, detached = false): boolean =>
  list.some((node) => {
    let marked = marks.get(node);
    if (marked === undefined) {
      marked =
        (detached ? isDetachedSnmpAccess(node) : SNMP_ACCESS.test(plainId(node))) ||
        hasValue(node.id, { nested: true }) ||
        (node.children.length > 0 && (isBareKeyword(plainId(node), false) || marksSnmp(node.children, marks, detached)));
      marks.set(node, marked);
    }
    return marked;
  });

export const marksDetachedSnmp = (node: ConfigNode): boolean => marksSnmp([node], new Map(), true);

/**
 * Whether a section is an SNMP community though no SNMP section holds it: a `community <name>` section with
 * an access statement or a secret below it (a Junos community written outside `snmp`). A routing-policy
 * community holds neither (`members`), and its name stays a name. A header with more words than the name
 * (SR OS `community "<v>" r version both`) is read as before: all of it after `community` is masked.
 */
const isSnmpCommunity = (node: ConfigNode, plain: string, marks: Map<ConfigNode, boolean>, inactiveOnly: boolean): boolean =>
  /^community\s+(?:"[^"]*"|\S+)$/i.test(plain) && (inactiveOnly || marksSnmp(node.children, marks));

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
export const idContextOf = (scope: IndexScope | undefined): SecretLineContext => {
  const context = scope?.whole ? { ...contextOf(scope), whole: true } : contextOf(scope);
  if (scope?.classicSrosAuth) keepClassicSrosAuth(context, scope.classicSrosAuth.id);
  return context;
};

/** A node's scope as the secret index reads it, and whether it is nested only because its level is a guess (`SecretLineContext.guessed`). */
export type IndexScope = NodeScope & { guessed?: true; classicSrosAuth?: { raw: ClassicSrosAuthSlot; id: ClassicSrosAuthSlot } };

/** The context the secret index reads a node's lines in: `contextOf` of its scope, and `guessed`. */
export const readContextOf = (scope: IndexScope | undefined): SecretLineContext => {
  const context = scope?.guessed ? { ...contextOf(scope), guessed: true } : contextOf(scope);
  if (scope?.classicSrosAuth) keepClassicSrosAuth(context, scope.classicSrosAuth.raw);
  return context;
};

/** The context the secret index reads a node's id in: `idContextOf` of its scope, and `guessed`. */
export const readIdContextOf = (scope: IndexScope | undefined): SecretLineContext => (scope?.guessed ? { ...idContextOf(scope), guessed: true } : idContextOf(scope));

/**
 * Platforms whose quoted values never run over several lines (their banners are the parser's free-text
 * blocks): a `"` left open on a line opens nothing on the next, for the secret index and the sanitiser alike.
 */
export const ONE_LINE_QUOTES: ReadonlySet<string> = new Set(['arista-eos', 'aruba-aoscx', 'aruba-aosswitch', 'aruba-wlc', 'cisco-ios', 'cisco-nxos', 'cumulus-linux']);

/** XML (PAN-OS): a node's raw text may be a whole one-line document, so only its id is its line. */
export const isXmlText = (raw: string): boolean => raw.trimStart().startsWith('<');

/** The scope a section gives a lexical child, and where that value opened. @internal */
export interface ChildScope extends NodeScope {
  opened: number;
}

interface DetachedScopes {
  children: ReadonlyMap<ConfigNode, readonly ConfigNode[]>;
  scopes: Map<ConfigNode, ChildScope>;
}

interface ScopeWalkOptions {
  mayBeNested?: (node: ConfigNode) => boolean;
  under?: ChildScope;
  inactiveAccess?: ReadonlySet<ConfigNode>;
  detached?: DetachedScopes;
  classicSros?: boolean;
}

const CLASSIC_SROS_SNMP_PATH = [/^configure$/i, /^system$/i, /^security$/i, /^user[ \t]+"[^"\r\n]+"$/i, /^snmp$/i];

/** An exact header advances the path in the existing walk; other branches stop carrying it. */
const nextClassicSrosDepth = (node: ConfigNode, depth: number | undefined): number | undefined => {
  if (depth === undefined || node.type !== 'section' || node.placedBy !== undefined) return;
  const header = node.rawText.trim();
  return header === node.id && CLASSIC_SROS_SNMP_PATH[depth]?.test(header) ? depth + 1 : undefined;
};

/**
 * Visits every node with its scope: whether it sits in an SNMP section (or is, or sits in, a `community`
 * section that reads as an SNMP community, `isSnmpCommunity`), and
 * whether all of it is part of a secret value (below a bare secret keyword,
 * or cut from the source line of a secret's value), and whether that value
 * opened on a line above the node's own. `mayBeNested`, asked of each
 * top-level node not already read as nested, says whether it is a statement
 * that may belong to the section before it; such a statement is read as
 * nested (fail closed), its body too. `under`: the scope of the section the
 * nodes were written in when they are not at the top level (deactivated
 * statements, which the tree does not hold): they are read inside it, in an
 * SNMP section or all part of a secret value when it is.
 */
export const walkSecretScopes = (
  nodes: readonly ConfigNode[],
  visit: (node: ConfigNode, scope: NodeScope, classicSnmpChild: boolean, header: number | undefined) => void,
  { mayBeNested, under, inactiveAccess, detached, classicSros }: ScopeWalkOptions = {}
): void => {
  /** What each statement says of the `community` section over it (`marksSnmp`), read once per statement. */
  const marks = new Map<ConfigNode, boolean>();
  // A detached lexical child follows its global header. A slice missing
  // that header keeps the possible SNMP reading.
  let nonSnmpHeader: number | undefined;
  /** `opened`: the line of the statement whose value the nodes of `list` are all part of (`whole`). */
  const walk = (list: readonly ConfigNode[], snmp: boolean, whole: boolean, nested: boolean, opened = -1, srosDepth?: number): void => {
    /** A top-level `line vty` was seen: the statements after it may be its body. */
    let afterLine = false;
    for (const node of list) {
      // Detached access establishes a standalone fragment only. It says nothing about a policy community.
      const inactiveOnly = !nested && inactiveAccess?.has(node) === true;
      const detachedChildren = detached?.children.get(node);
      const plain = node.children.length > 0 || detachedChildren || inactiveOnly ? plainId(node) : '';
      const header = lexicalParentLineOf(node);
      const fragment = header !== undefined;
      const at = node.loc?.startLine ?? -1;
      const inSnmp = snmp || (fragment && header !== nonSnmpHeader) || (node.type !== 'comment' && (SNMP_SECTION.test(node.id) || (plain !== '' && isSnmpCommunity(node, plain, marks, inactiveOnly))));
      if (node.blockDepth === 0) nonSnmpHeader = inSnmp ? undefined : at;
      const here = nested || afterLine || fragment || !!mayBeNested?.(node);
      const scope = whole && opened >= 0 && at > opened ? { snmp: inSnmp, whole, nested: here, continued: true as const } : { snmp: inSnmp, whole, nested: here };
      visit(node, scope, srosDepth === CLASSIC_SROS_SNMP_PATH.length, header);
      if (!nested && !fragment && node.type !== 'comment' && LINE_SECTION.test(node.id)) afterLine = true;
      if (node.children.length === 0 && !detachedChildren) continue;
      // Children of a real node sit inside a section; the virtual root's are top level.
      const below = here || node.type !== 'virtual_root';
      // The header is split once for both ways a child can belong to its value.
      const words = headerWords(plain, inSnmp);
      const wholeChild = node.type !== 'comment' && (whole || isBareKeyword(plain, inSnmp, words));
      const sameLine = !wholeChild && node.type !== 'comment' && node.loc !== undefined && words.length > 0 &&
        hasValue(node.id, contextOf({ snmp: inSnmp, whole, nested: here }), plain === node.id ? words : undefined);
      const childOpened = wholeChild && whole ? opened : at;
      if (detachedChildren && detached) {
        for (const child of detachedChildren) {
          detached.scopes.set(child, { snmp: inSnmp, nested: below, whole: wholeChild || (sameLine && child.loc?.startLine === at), opened: childOpened });
        }
      }
      if (node.children.length === 0) continue;
      const childDepth = nextClassicSrosDepth(node, srosDepth);
      if (sameLine) {
        // A child cut from its parent's own source line can belong to its value.
        for (const child of node.children) walk([child], inSnmp, child.loc?.startLine === at, below, at, childDepth);
      } else walk(node.children, inSnmp, wholeChild, below, childOpened, childDepth);
    }
  };
  walk(nodes, under?.snmp === true, under?.whole === true, under?.nested === true, under?.opened, classicSros ? 0 : undefined);
};

/** The original header line of a projected child, independent of the rule tree. */
export const lexicalParentLineOf = (node: ConfigNode): number | undefined =>
  typeof node.lexicalScope === 'number' ? node.loc.startLine + node.lexicalScope : undefined;

/**
 * Whether a line is read as all part of another secret's value, from the scopes of the nodes that start on
 * it: when all of them are, or when one is part of a value that opened on a line above
 * (`NodeScope.continued`), so the line starts inside that value and all of it is read as one (fail closed).
 */
export const isWholeLine = (scopes: Iterable<NodeScope | undefined>): boolean => {
  let all = true;
  for (const scope of scopes) {
    if (scope?.continued) return true;
    all &&= scope?.whole === true;
  }
  return all;
};
