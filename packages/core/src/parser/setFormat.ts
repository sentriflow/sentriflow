// packages/core/src/parser/setFormat.ts

/**
 * Set-format support for brace-hierarchy vendors (JunOS, VyOS, PAN-OS).
 *
 * These platforms can export their configuration either as a brace hierarchy
 * (`system { services { telnet; } }`) or as flat set commands
 * (`set system services telnet`). Rules are written against the hierarchy, so
 * set commands are rebuilt into the statements the brace display would show:
 *
 * 1. Every `set` line is tokenized (quoted strings and `[ ... ]` lists are
 *    single tokens) and inserted into a prefix trie, so all lines sharing a
 *    path end up under one node, in order of first appearance.
 * 2. The trie is rendered level by level. Whether a token opens a block, takes
 *    a name argument (`unit 0`), or starts a `keyword value` statement is
 *    decided from the vendor's SetFormatHints, then the vendor's block
 *    starters, then generic rules (a keyword with a single value is a
 *    statement, a keyword with nested content is a block).
 *
 * `delete`, `deactivate` and `activate` lines are applied to the trie in file
 * order: `delete` removes a path, `deactivate` hides it (like an `inactive:`
 * statement in the brace display, which the brace parser drops) until a
 * later `activate`.
 *
 * The result mirrors the brace format closely enough that the brace and set
 * forms of the same configuration produce the same AST for the test fixtures.
 * Exotic constructs fall back to the generic rules; every active set line is
 * always placed somewhere in the tree.
 */

declare const __SF_SANITIZE_ONLY__: boolean;

import type {
  VendorSchema,
  SetFormatHints,
  SetKeywordKind,
  SetKeywordRule,
} from './VendorSchema';
import { MAX_NESTING_DEPTH } from '../constants';
import { scanParameters } from './lexLine';

/**
 * A statement rebuilt from set commands, as it would appear in the brace display.
 */
export interface SetFormatStatement {
  /** Statement text without braces or terminator (becomes the node id). */
  text: string;
  /** True when the brace display shows this statement as a `{ }` block. */
  block: boolean;
  /** Index (0-based, relative to the parsed text) of the set line that introduced it. */
  lineIndex: number;
  children: SetFormatStatement[];
  /** Junos list members may come from different set commands. */
  memberLines?: number[];
  /** An implicit set prefix left behind by deactivating its last value. */
  emptiedValue?: boolean;
}

/**
 * A `set` command line to convert, or a `delete` / `deactivate` / `activate`
 * line to apply.
 */
export interface SetSourceLine {
  /** Sanitized line text, including the leading `set` (or operation) keyword. */
  text: string;
  /** Index of the line in the parsed text. */
  lineIndex: number;
}

/** Kind of a sanitized, non-comment configuration line. */
export type SetLineKind = 'set' | 'operation' | 'other';

/**
 * A `set` command: `set` followed by a path. `set {` is a block keyword (the
 * action block of a VyOS route-map rule), never a set command.
 */
const SET_COMMAND = /^set\s+[^\s{};]/i;

/**
 * Other configuration-mode commands that can appear in set-format exports
 * (`delete`, `deactivate`, ...). Only APPLIED_OPERATIONS change the
 * configuration that is evaluated; the others carry nothing to structure.
 */
const OTHER_OPERATION =
  /^(delete|deactivate|activate|annotate|protect|unprotect|insert|rename|copy|replace|edit|top|up|exit|commit)(\s|$)/i;

/** Operations applied to the rebuilt hierarchy (see applyCommand). */
const APPLIED_OPERATIONS = new Set(['delete', 'deactivate', 'activate']);

const DEFAULT_HINTS: SetFormatHints = {
  keywords: {},
  multiValue: 'block',
};

/**
 * Classifies a sanitized, non-comment line.
 */
export function classifySetLine(text: string): SetLineKind {
  if (SET_COMMAND.test(text)) return 'set';
  if (OTHER_OPERATION.test(text)) return 'operation';
  return 'other';
}

/**
 * Decides whether a configuration is in set format: the majority of its
 * meaningful lines are `set` (or other configuration-mode) commands.
 */
export function isSetFormat(counts: { set: number; operation: number; total: number }): boolean {
  return counts.set > 0 && (counts.set + counts.operation) * 2 > counts.total;
}

// ============================================================================
// Values quoted over several lines
// ============================================================================

/**
 * Whether a set command ends inside a double-quoted value, read as
 * tokenizeSetCommand reads it: backslash escapes inside double quotes, and
 * (with `singleQuoteStrings`) single-quoted tokens whose content is not
 * scanned for double quotes.
 */
export function endsInOpenQuote(text: string, singleQuoteStrings = false): boolean {
  let inQuote = false;
  let tokenStart = true;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] ?? '';
    if (inQuote) {
      if (c === '\\') i++;
      else if (c === '"') inQuote = false;
      continue;
    }
    if (c === '"') {
      inQuote = true;
    } else if (c === "'" && singleQuoteStrings && tokenStart) {
      const end = text.indexOf("'", i + 1);
      if (end === -1) return false;
      i = end;
    }
    tokenStart = /\s/.test(c);
  }
  return inQuote;
}

/** A configuration line in set format: a continued value never runs into one. */
const SET_FORMAT_COMMAND_LINE = /^\s*(?:set|delete|deactivate|activate)\s+[^\s{};]/;

/**
 * Finds the line that closes a double-quoted value left open at the end of a
 * set command (PAN-OS shows a multi-line `login-banner "...` verbatim over
 * several lines). The value is closed by the first line holding an unescaped
 * double quote, which must end that line; it is not continued past a set or
 * operation command, the end of the text, or `maxLength` characters in all.
 *
 * Every lookup is O(1) after a linear pass over the lines, which is made the
 * first time it is needed, so a text full of unclosed quotes stays linear.
 */
export class QuotedValueScanner {
  /** Per-line closing quote, next stopping line, and source offset. */
  #lookup: [closeAt: Int32Array, nextStop: Int32Array, offsets: Float64Array] | undefined;

  readonly #lines: readonly string[];
  readonly #maxLength: number;

  constructor(lines: readonly string[], maxLength: number) {
    this.#lines = lines;
    this.#maxLength = maxLength;
  }

  /** Index of the line that closes the value opened at the end of line `start`, or -1. */
  end(start: number): number {
    const [closeAt, nextStop, offsets] = this.#index();
    const stop = start + 1 < this.#lines.length ? (nextStop[start + 1] ?? -1) : -1;
    if (stop === -1) return -1;
    const close = closeAt[stop] ?? -1;
    if (close === -1) return -1; // a command line before any closing quote
    const line = this.#lines[stop] ?? '';
    if (line.slice(close + 1).trim().length > 0) return -1;
    const length = (offsets[stop] ?? 0) + line.length - (offsets[start] ?? 0);
    return length <= this.#maxLength ? stop : -1;
  }

  #index(): [closeAt: Int32Array, nextStop: Int32Array, offsets: Float64Array] {
    if (this.#lookup) return this.#lookup;
    const n = this.#lines.length;
    const closeAt = new Int32Array(n);
    const nextStop = new Int32Array(n);
    const offsets = new Float64Array(n);
    let offset = 0;
    for (let i = 0; i < n; i++) {
      offsets[i] = offset;
      offset += (this.#lines[i]?.length ?? 0) + 1;
    }
    let next = -1;
    for (let i = n - 1; i >= 0; i--) {
      const line = this.#lines[i] ?? '';
      const command = SET_FORMAT_COMMAND_LINE.test(line);
      const close = command ? -1 : closingQuote(line);
      if (command || close >= 0) next = i;
      closeAt[i] = close;
      nextStop[i] = next;
    }
    return (this.#lookup = [closeAt, nextStop, offsets]);
  }
}

/** Index of the first unescaped `"` in a line read from inside a quoted value, or -1. */
function closingQuote(line: string): number {
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '\\') i++;
    else if (c === '"') return i;
  }
  return -1;
}

// ============================================================================
// Tokenization
// ============================================================================

const NEEDS_QUOTES = /[\s;{}#]/;

/**
 * A value as the brace display writes it: double-quoted when it is empty or
 * holds whitespace or brace syntax, single-quoted when it holds a double quote.
 */
export function quoteValue(value: string): string {
  if (value.includes('"')) return `'${value}'`;
  if (value.length === 0 || NEEDS_QUOTES.test(value)) return `"${value}"`;
  return value;
}

/**
 * Splits a set command into tokens. Double-quoted strings and `[ ... ]` lists
 * are kept as single tokens (verbatim, lists with normalized spacing). With
 * `singleQuoteStrings`, single-quoted strings are unquoted and re-quoted with
 * double quotes only when the value needs it (VyOS displays `'10.0.0.1/24'`
 * as `10.0.0.1/24` and `'WAN link'` as `"WAN link"`).
 */
export function tokenizeSetCommand(text: string, singleQuoteStrings = false): string[] {
  const tokens: string[] = [];
  const n = text.length;
  let i = 0;

  while (i < n) {
    while (i < n && /\s/.test(text[i] ?? '')) i++;
    if (i >= n) break;

    const ch = text[i];

    if (ch === '[') {
      const end = text.indexOf(']', i + 1);
      if (end !== -1) {
        const values = text.slice(i + 1, end).trim().split(/\s+/).filter(Boolean);
        tokens.push(values.length > 0 ? `[ ${values.join(' ')} ]` : '[ ]');
        i = end + 1;
        continue;
      }
    }

    if (ch === "'" && singleQuoteStrings) {
      const end = text.indexOf("'", i + 1);
      const value = end === -1 ? text.slice(i + 1) : text.slice(i + 1, end);
      tokens.push(quoteValue(value));
      i = end === -1 ? n : end + 1;
      continue;
    }

    let token = '';
    let inQuote = false;
    while (i < n) {
      const c = text[i] ?? '';
      if (inQuote && c === '\\' && i + 1 < n) {
        token += c + (text[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (c === '"') {
        inQuote = !inQuote;
      } else if (!inQuote && /\s/.test(c)) {
        break;
      }
      token += c;
      i++;
    }
    tokens.push(token);
  }

  return tokens;
}

// ============================================================================
// Trie
// ============================================================================

interface TrieNode {
  children: Map<string, TrieNode>;
  /** Index of the first set line that reached this node. */
  lineIndex: number;
  /** A set line ends here (the node is configured on its own, not only as a prefix). */
  explicit?: boolean;
  /** Deactivated: left out of the hierarchy with everything below it. */
  inactive?: boolean;
  /** Had children, all of them deactivated: displayed as an empty block. */
  emptied?: boolean;
  /** A Junos list split into individual members for set operations. */
  splitList?: boolean;
}

function newTrieNode(lineIndex: number): TrieNode {
  return { children: new Map(), lineIndex };
}

function isBracketList(token: string): boolean {
  return token.startsWith('[') && token.endsWith(']');
}

function bracketValues(token: string): string[] {
  return token.slice(1, -1).trim().split(/\s+/).filter(Boolean);
}

// ============================================================================
// Rendering
// ============================================================================

interface ResolvedRule {
  kind: SetKeywordKind;
  args: number;
  /** True when the rule comes from the vendor's block starters, not the hints. */
  derived?: boolean;
}

class SetHierarchyBuilder {
  readonly #hints: SetFormatHints;
  readonly #terminator: string;
  readonly #bareBlockCache = new Map<string, boolean>();

  readonly #vendor: VendorSchema;

  constructor(vendor: VendorSchema) {
    this.#vendor = vendor;
    this.#hints = vendor.setFormat ?? DEFAULT_HINTS;
    this.#terminator = this.#hints.statementTerminator ?? '';
  }

  build(lines: readonly SetSourceLine[]): SetHierarchy {
    const root = newTrieNode(lines[0]?.lineIndex ?? 0);
    const singleQuotes = this.#hints.singleQuoteStrings ?? false;
    const unapplied: number[] = [];
    const junos = this.#vendor.id === 'juniper-junos';
    const memberPaths = junos ? operatedLists(lines) : undefined;

    for (const line of lines) {
      const tokens = tokenizeSetCommand(line.text, singleQuotes);
      const operation = (tokens.shift() ?? '').toLowerCase();
      const last = tokens.at(-1);
      if (memberPaths?.size && last && isBracketList(last) && memberPaths.has(listKey(tokens))) {
        const inner = last.slice(1, -1);
        let applied = true;
        for (const word of scanParameters(inner)) {
          tokens[tokens.length - 1] = inner.slice(word.start, word.end);
          if (!applyCommand(root, operation, tokens, line.lineIndex, junos, true)) applied = false;
        }
        if (!applied) unapplied.push(line.lineIndex);
      } else if (!applyCommand(root, operation, tokens, line.lineIndex, junos)) unapplied.push(line.lineIndex);
    }

    return { statements: this.#renderChildren(activeTrie(root), '', 0), unapplied };
  }

  #renderChildren(node: TrieNode, parentKw: string, depth: number): SetFormatStatement[] {
    const out: SetFormatStatement[] = [];
    for (const [token, child] of node.children) {
      out.push(...this.#renderKeyword(token, child, parentKw, depth));
    }
    return out;
  }

  #renderKeyword(
    kw: string,
    node: TrieNode,
    parentKw: string,
    depth: number
  ): SetFormatStatement[] {
    // Bound nesting: below the limit, keep each remaining path as one statement
    if (depth >= MAX_NESTING_DEPTH - 1) {
      return this.#renderPaths(kw, node);
    }

    if (node.children.size === 0) {
      // Bare keyword; contextual containers in the hints are (empty) blocks.
      return [this.#statement(kw, !this.#isPlainValue(parentKw, kw, node), node, [])];
    }

    const rule: ResolvedRule = node.splitList ? { kind: 'list', args: 0 } : this.#resolveRule(parentKw, kw, depth);

    switch (rule.kind) {
      case 'tag':
      case 'tag-oneliner':
        return this.#renderTag(kw, node, rule, depth);

      case 'container':
        if (rule.derived && depth > 0 && this.#holdsOnlyValues(kw, node)) {
          // Block starters name keywords that usually open a block, but a
          // nested one holding only plain values is displayed as statement(s)
          // (PAN-OS `protocol tcp;`). Top-level keywords are always blocks.
          return this.#renderAuto(kw, node, depth);
        }
        return [this.#statement(kw, true, node, this.#renderChildren(node, kw, depth + 1))];

      case 'container-oneliner': {
        const chain = singleChain(node);
        if (chain) {
          return [this.#statement(`${kw} ${chain.tokens.join(' ')}`, false, chain.last, [])];
        }
        return [this.#statement(kw, true, node, this.#renderChildren(node, kw, depth + 1))];
      }

      case 'collection': {
        const entries: SetFormatStatement[] = [];
        for (const [name, entry] of node.children) {
          if (entry.children.size === 0) {
            entries.push(this.#statement(name, false, entry, []));
          } else {
            entries.push(this.#statement(name, true, entry, this.#renderChildren(entry, name, depth + 2)));
          }
        }
        return [this.#statement(kw, true, node, entries)];
      }

      case 'values-block':
        return this.#renderAuto(kw, node, depth, 'block');

      case 'list': {
        if (allTerminal(node)) {
          const values = [...node.children.keys()].flatMap((v) =>
            isBracketList(v) ? bracketValues(v) : [v]
          );
          const last = lastChild(node);
          const text = values.length === 1 ? `${kw} ${values[0]}` : `${kw} [ ${values.join(' ')} ]`;
          const statement = this.#statement(text, false, last ?? node, []);
          if ((typeof __SF_SANITIZE_ONLY__ === 'undefined' || !__SF_SANITIZE_ONLY__) && this.#vendor.id === 'juniper-junos') {
            statement.memberLines = Array.from(node.children.values(), (entry) => entry.lineIndex);
          }
          return [statement];
        }
        return this.#renderAuto(kw, node, depth);
      }

      case 'leaf':
        return this.#renderPaths(kw, node);

      case 'auto':
        if (this.#isTagByBlockStarters(kw, node, depth)) {
          return this.#renderTag(kw, node, { kind: 'tag', args: 1 }, depth);
        }
        return this.#renderAuto(kw, node, depth);
    }
  }

  /**
   * Generic grouping: a keyword with one plain value is a `keyword value`
   * statement, several plain values follow the vendor's multi-value style,
   * anything with nested content is a block.
   */
  #renderAuto(
    kw: string,
    node: TrieNode,
    depth: number,
    multiValue: SetFormatHints['multiValue'] = this.#hints.multiValue
  ): SetFormatStatement[] {
    const entries = [...node.children];
    const allValues = this.#holdsOnlyValues(kw, node);

    if (allValues) {
      const single = entries.length === 1 ? entries[0] : undefined;
      if (single) {
        const [value, child] = single;
        return [this.#statement(`${kw} ${value}`, false, child, [])];
      }
      if (multiValue === 'repeat') {
        return entries.map(([value, child]) => this.#statement(`${kw} ${value}`, false, child, []));
      }
      return [
        this.#statement(
          kw,
          true,
          node,
          entries.map(([value, child]) => this.#statement(value, false, child, []))
        ),
      ];
    }

    return [this.#statement(kw, true, node, this.#renderChildren(node, kw, depth + 1))];
  }

  /**
   * Named entries: `unit 0 { ... }`, `rule 10 { ... }`.
   */
  #renderTag(
    kw: string,
    node: TrieNode,
    rule: ResolvedRule,
    depth: number
  ): SetFormatStatement[] {
    const out: SetFormatStatement[] = [];
    for (const { tokens, node: entry } of tagEntries(node, rule.args)) {
      const label = [kw, ...tokens].join(' ');
      if (entry.children.size === 0) {
        out.push(this.#statement(label, false, entry, []));
        continue;
      }
      if (rule.kind === 'tag-oneliner') {
        const chain = singleChain(entry);
        if (chain) {
          out.push(this.#statement(`${label} ${chain.tokens.join(' ')}`, false, chain.last, []));
          continue;
        }
      }
      out.push(this.#statement(label, true, entry, this.#renderChildren(entry, kw, depth + 1)));
    }
    return out;
  }

  /**
   * One statement per path below `kw` (used for 'leaf' keywords and as the
   * nesting-limit fallback).
   */
  #renderPaths(kw: string, node: TrieNode): SetFormatStatement[] {
    if (node.children.size === 0) {
      return [this.#statement(kw, false, node, [])];
    }
    const out: SetFormatStatement[] = [];
    const walk = (current: TrieNode, tokens: string[]): void => {
      for (const [token, child] of current.children) {
        const path = [...tokens, token];
        if (child.children.size === 0) {
          out.push(this.#statement(path.join(' '), false, child, []));
        } else {
          walk(child, path);
        }
      }
    };
    walk(node, [kw]);
    return out;
  }

  #statement(
    text: string,
    block: boolean,
    node: TrieNode,
    children: SetFormatStatement[]
  ): SetFormatStatement {
    const statement: SetFormatStatement = { text, block, lineIndex: node.lineIndex, children };
    if ((typeof __SF_SANITIZE_ONLY__ === 'undefined' || !__SF_SANITIZE_ONLY__) && this.#vendor.id === 'juniper-junos' && node.emptied && !node.explicit) statement.emptiedValue = true;
    return statement;
  }

  /**
   * A terminal token is a plain value unless the hints list it as an empty
   * block in this context (`ssh` in `services ssh` is a value; VyOS
   * `connected` in `redistribute connected` is an empty block). Only
   * contextual rules count: a global rule such as PAN-OS `allow` (a block of
   * URL categories) must not turn `action allow` into a block.
   */
  #isPlainValue(parentKw: string, token: string, node: TrieNode): boolean {
    if (node.children.size > 0 || node.emptied) return false;
    const rule = ownRule(this.#hints.keywords, `${parentKw} ${token}`);
    const kind = typeof rule === 'object' ? rule.kind : rule;
    return kind !== 'container' && kind !== 'collection';
  }

  #explicitRule(parentKw: string, kw: string): ResolvedRule | undefined {
    const rule =
      (parentKw ? ownRule(this.#hints.keywords, `${parentKw} ${kw}`) : undefined) ??
      ownRule(this.#hints.keywords, kw);
    if (rule === undefined) return undefined;
    return typeof rule === 'string'
      ? { kind: rule, args: 1 }
      : { kind: rule.kind, args: Math.max(1, rule.args) };
  }

  /**
   * Rule for a keyword that has content below it: the hints first, then the
   * vendor's block starters (a keyword that opens a block on its own).
   */
  #resolveRule(parentKw: string, kw: string, depth: number): ResolvedRule {
    const explicit = this.#explicitRule(parentKw, kw);
    if (explicit) return explicit;
    if (this.#matchesBareBlockStarter(kw, depth)) {
      return { kind: 'container', args: 1, derived: true };
    }
    return { kind: 'auto', args: 1 };
  }

  /** Whether every token below `kw` is a plain terminal value. */
  #holdsOnlyValues(kw: string, node: TrieNode): boolean {
    for (const [token, child] of node.children) {
      if (!this.#isPlainValue(kw, token, child)) return false;
    }
    return true;
  }

  /**
   * The vendor's block starters list keywords that open a block on their own
   * (`system`, `services`, `ssh`). Top-level patterns only apply at the top
   * level and nested patterns only below it.
   */
  #matchesBareBlockStarter(kw: string, depth: number): boolean {
    const key = `${depth === 0 ? 0 : 1}:${kw}`;
    const cached = this.#bareBlockCache.get(key);
    if (cached !== undefined) return cached;
    const result = this.#vendor.blockStarters.some(
      (def) => (depth === 0 ? def.depth === 0 : def.depth > 0) && def.pattern.test(kw)
    );
    this.#bareBlockCache.set(key, result);
    return result;
  }

  /**
   * A keyword is treated as taking a name argument when the vendor's block
   * starters recognise `keyword argument` as a statement (`unit 0`,
   * `ethernet eth0`, `host-name R1`).
   */
  #isTagByBlockStarters(kw: string, node: TrieNode, depth: number): boolean {
    for (const token of node.children.keys()) {
      if (isBracketList(token)) continue;
      const candidate = `${kw} ${token}`;
      const statement = candidate + this.#terminator;
      const matched = this.#vendor.blockStarters.some(
        (def) =>
          (depth === 0 ? def.depth === 0 : def.depth > 0) &&
          (def.pattern.test(candidate) || def.pattern.test(statement))
      );
      if (matched) return true;
    }
    return false;
  }
}

function junosListMember(path: readonly string[], index: number): boolean {
  const keyword = path[index - 1];
  return keyword === 'apply-groups' || keyword === 'apply-groups-except' ||
    (keyword === 'authentication-order' && path[index - 2] === 'system') ||
    (keyword === 'interface' && path[index - 2] === 'snmp');
}

// Index only the Junos lists targeted by an operation on a member. Split
// those lists on insertion, so even failed operations are direct trie lookups.
function operatedLists(lines: readonly SetSourceLine[]): Set<string> {
  const paths = new Set<string>();
  for (const line of lines) {
    if (!/^(?:delete|deactivate|activate)\s/i.test(line.text)) continue;
    const tokens = tokenizeSetCommand(line.text);
    if (junosListMember(tokens, tokens.length - 1)) paths.add(listKey(tokens.slice(1)));
  }
  return paths;
}

function listKey(tokens: readonly string[]): string {
  const path = tokens.slice(0, -1);
  if (path[0] === 'groups' && path[1]) path[1] = path[1].replace(/^"(.*)"$/, '$1');
  return JSON.stringify(path);
}

function applyCommand(
  root: TrieNode, operation: string, path: string[], lineIndex: number, junos: boolean, splitList = false
): boolean {
  const set = operation === 'set';
  if (!set && (!APPLIED_OPERATIONS.has(operation) || path.length === 0)) return false;
  const ancestors: TrieNode[] = [root];
  let node = root;
  for (let i = 0; i < path.length; i++) {
    let token = path[i];
    if (token === undefined) return false;
    // Preserve the spelling first configured, including its quotes. Match
    // operations against the same group or list member as the resolver.
    if (junos && (path[i - 1] === 'groups' || junosListMember(path, i)) && !node.children.has(token)) {
      const other = token.startsWith('"') && token.endsWith('"') ? token.slice(1, -1) : '"' + token + '"';
      if (node.children.has(other)) path[i] = token = other;
    }
    let child = node.children.get(token);
    if (!child) {
      if (!set) return false;
      child = newTrieNode(lineIndex);
      node.children.set(token, child);
    }
    if (splitList && i === path.length - 1) node.splitList = true;
    if (!set) ancestors.push(child);
    node = child;
  }
  if (set) {
    node.explicit = true;
    return true;
  }

  if (operation === 'deactivate') {
    node.inactive = true;
  } else if (operation === 'activate') {
    node.inactive = false;
  } else {
    // delete: remove the path, then the containers that only existed for it
    for (let i = path.length - 1; i >= 0; i--) {
      const parent = ancestors[i];
      const token = path[i];
      if (!parent || token === undefined) break;
      parent.children.delete(token);
      if (i === 0 || parent.children.size > 0 || parent.explicit) break;
    }
  }
  return true;
}

/**
 * Copy of the trie without deactivated nodes. A node whose children are all
 * deactivated stays, as the empty block the brace display shows around
 * `inactive:` statements.
 */
function activeTrie(node: TrieNode): TrieNode {
  const copy: TrieNode = { ...node, children: new Map() };
  for (const [token, child] of node.children) {
    if (!child.inactive) copy.children.set(token, activeTrie(child));
  }
  if (node.children.size > 0 && copy.children.size === 0) copy.emptied = true;
  return copy;
}

function ownRule(
  table: Readonly<Record<string, SetKeywordRule>>,
  key: string
): SetKeywordRule | undefined {
  return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
}

function allTerminal(node: TrieNode): boolean {
  for (const child of node.children.values()) {
    if (child.children.size > 0) return false;
  }
  return true;
}

function lastChild(node: TrieNode): TrieNode | undefined {
  let last: TrieNode | undefined;
  for (const child of node.children.values()) last = child;
  return last;
}

/**
 * When `node` holds exactly one path down to a single terminal token,
 * returns the tokens of that path.
 */
function singleChain(node: TrieNode): { tokens: string[]; last: TrieNode } | null {
  const tokens: string[] = [];
  let current = node;
  while (current.children.size === 1) {
    const first = current.children.entries().next();
    if (first.done) break;
    const [token, child] = first.value;
    tokens.push(token);
    current = child;
  }
  return current.children.size === 0 && tokens.length > 0 ? { tokens, last: current } : null;
}

/**
 * Collects the `args`-token labels below a tag keyword.
 */
function tagEntries(node: TrieNode, args: number): Array<{ tokens: string[]; node: TrieNode }> {
  const out: Array<{ tokens: string[]; node: TrieNode }> = [];
  const walk = (current: TrieNode, tokens: string[]): void => {
    if (tokens.length === args || current.children.size === 0) {
      out.push({ tokens, node: current });
      return;
    }
    for (const [token, child] of current.children) {
      walk(child, [...tokens, token]);
    }
  };
  for (const [token, child] of node.children) {
    walk(child, [token]);
  }
  return out;
}

/**
 * Statements rebuilt from set-format lines.
 */
export interface SetHierarchy {
  statements: SetFormatStatement[];
  /** Line indices of operation lines that could not be applied (see applyOperation). */
  unapplied: number[];
}

/**
 * Rebuilds the brace-display statements for set commands, applying the
 * `delete` / `deactivate` / `activate` lines among them in order.
 */
export function buildSetHierarchy(
  lines: readonly SetSourceLine[],
  vendor: VendorSchema
): SetHierarchy {
  return new SetHierarchyBuilder(vendor).build(lines);
}
