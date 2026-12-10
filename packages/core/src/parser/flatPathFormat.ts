// packages/core/src/parser/flatPathFormat.ts

/**
 * Full-path format support (Nokia SR OS MD-CLI `info full-context`).
 *
 * Each line names a whole path from the root, ending in a leaf:
 *
 *     /configure router "Base" interface "system" ipv4 primary address 10.0.0.1
 *     /configure router "Base" interface "to-P1" { }
 *     /configure port 1/1/c1/1 { ethernet lldp }
 *
 * Rules are written against the brace display (`router "Base" { interface
 * "system" { ... } }`), so the lines are rebuilt into it:
 *
 * 1. Every line is tokenized (quoted strings and `[ ... ]` lists are single
 *    tokens; `{` and `}` only mark the path before them as a block) and
 *    inserted into a prefix trie, so all lines sharing a path end up under
 *    one node, in order of first appearance.
 * 2. Each keyword in the trie is rendered from what follows it: a token with
 *    nothing below it is the keyword's value (`admin-state enable`); a list
 *    key (FlatPathHints.keyToken: `"Base"`, `1/1/c1`) with content below it
 *    is a list entry (`router "Base" { ... }`); any other token with content
 *    below it is a keyword inside the keyword's container (`ipv4 { primary
 *    { ... } }`).
 *
 * The data model would say which keywords take a list key; without it an
 * unquoted, non-numeric key (`dest-mac nearest-bridge`) becomes a container.
 * Every line is always placed somewhere in the tree.
 *
 * The trie is bounded: a line's first MAX_NESTING_DEPTH path tokens are
 * levels of it and the rest is one leaf (the nesting-limit fallback shows
 * those tokens as one statement anyway), and a trie that grows past
 * MAX_PATH_NODES is not rebuilt at all.
 */

import type { FlatPathHints } from './VendorSchema';
import type { SetFormatStatement, SetSourceLine } from './setFormat';
import { MAX_LINE_COUNT, MAX_NESTING_DEPTH } from '../constants';

/**
 * Most trie nodes a configuration may build. An `info full-context` export
 * adds one or two nodes per line (the leaf, below a path an earlier line
 * built); five per line at the line-count limit leaves room for that and
 * keeps hostile input (many long, unrelated paths) to a few hundred MB.
 */
export const MAX_PATH_NODES = 5 * MAX_LINE_COUNT;

interface PathNode {
  children: Map<string, PathNode>;
  /** Index of the first line that reached this node. */
  lineIndex: number;
  /** Shown as a block even when nothing is below it (`interface "i" { }`). */
  block?: boolean;
}

const newNode = (lineIndex: number): PathNode => ({ children: new Map(), lineIndex });

/**
 * Rebuilds full-path lines into the statements of the brace display.
 * `lines` hold the sanitized text (a leading `/` is dropped). Undefined when
 * the lines need more than `maxNodes` trie nodes.
 */
export function buildFlatPathHierarchy(
  lines: readonly SetSourceLine[],
  hints: FlatPathHints,
  maxNodes = MAX_PATH_NODES
): SetFormatStatement[] | undefined {
  const root = newNode(lines[0]?.lineIndex ?? 0);
  const trie = { nodes: 0, maxNodes };
  for (const line of lines) {
    if (!insert(root, tokenize(line.text.replace(/^\//, '')), line.lineIndex, trie)) return undefined;
  }
  return new FlatPathRenderer(hints).children(root, 0);
}

/**
 * Splits a line into tokens. Double-quoted strings (with `\` escapes) and
 * `[ ... ]` lists are single tokens, kept verbatim as the brace display
 * shows them (`["import-all"]`).
 */
function tokenize(text: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < text.length) {
    while (i < text.length && /\s/.test(text[i] ?? '')) i++;
    if (i >= text.length) break;
    let token = '';
    let quoted = false;
    let list = false;
    while (i < text.length) {
      const c = text[i] ?? '';
      if (quoted && c === '\\' && i + 1 < text.length) {
        token += c + (text[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (c === '"') quoted = !quoted;
      else if (!quoted && c === '[') list = true;
      else if (!quoted && c === ']') list = false;
      else if (!quoted && !list && /\s/.test(c)) break;
      token += c;
      i++;
    }
    tokens.push(token);
  }
  return tokens;
}

const isBrace = (token: string): boolean => token === '{' || token === '}';

/**
 * Adds one line's path; `{` ... `}` continue the path, `{ }` marks it a
 * block. Path tokens after the first MAX_NESTING_DEPTH are joined into one
 * leaf. False when the trie would grow past `trie.maxNodes`.
 */
function insert(
  root: PathNode,
  tokens: string[],
  lineIndex: number,
  trie: { nodes: number; maxNodes: number }
): boolean {
  let node = root;
  let depth = 0;
  let braceOpened = false;
  let sinceBrace = 0;
  for (let i = 0; i < tokens.length; i++) {
    let token = tokens[i] ?? '';
    if (token === '{') {
      braceOpened = true;
      sinceBrace = 0;
      continue;
    }
    if (token === '}') {
      if (braceOpened && sinceBrace === 0) node.block = true;
      braceOpened = false;
      continue;
    }
    if (depth === MAX_NESTING_DEPTH) {
      const rest = tokens.slice(i).filter((t) => !isBrace(t));
      if (rest.length > 1) {
        token = rest.join(' ');
        i = tokens.length;
      }
    }
    let child = node.children.get(token);
    if (!child) {
      if (++trie.nodes > trie.maxNodes) return false;
      child = newNode(lineIndex);
      node.children.set(token, child);
    }
    node = child;
    depth++;
    sinceBrace++;
  }
  return true;
}

class FlatPathRenderer {
  readonly #hints: FlatPathHints;

  constructor(hints: FlatPathHints) {
    this.#hints = hints;
  }

  children(node: PathNode, depth: number): SetFormatStatement[] {
    return [...node.children].flatMap(([keyword, child]) => this.#keyword(keyword, child, depth));
  }

  /** The statements a keyword and everything below it display as. */
  #keyword(keyword: string, node: PathNode, depth: number): SetFormatStatement[] {
    if (node.children.size === 0) return [statement(keyword, node.block === true, node, [])];
    if (depth >= MAX_NESTING_DEPTH - 1) return paths(keyword, node);

    const out: SetFormatStatement[] = [];
    // Tokens below the keyword that are keywords of its container
    const container = newNode(node.lineIndex);
    let containerAt = -1;
    for (const [token, below] of node.children) {
      if (below.children.size === 0 && below.block !== true) {
        out.push(statement(`${keyword} ${token}`, false, below, []));
      } else if (this.#isKey(keyword, token)) {
        out.push(...this.#entry(keyword, token, below, depth));
      } else {
        if (containerAt < 0) containerAt = out.length;
        container.children.set(token, below);
      }
    }
    if (containerAt >= 0) {
      out.splice(containerAt, 0, statement(keyword, true, node, this.children(container, depth + 1)));
    }
    return out;
  }

  /** A list entry: `router "Base" { ... }`, or a leaf with a value suffix. */
  #entry(keyword: string, key: string, node: PathNode, depth: number): SetFormatStatement[] {
    let label = `${keyword} ${key}`;
    let body = node;
    const second = this.#hints.compoundKeys?.[keyword];
    const secondNode = second ? body.children.get(second) : undefined;
    const secondKey = secondNode && body.children.size === 1 ? only(secondNode) : undefined;
    if (secondKey) {
      label = `${label} ${second} ${secondKey[0]}`;
      body = secondKey[1];
    }
    const suffix = only(body);
    if (
      suffix &&
      suffix[1].children.size === 0 &&
      body.block !== true &&
      this.#hints.valueSuffix?.test(suffix[0])
    ) {
      return [statement(`${label} ${suffix[0]}`, false, suffix[1], [])];
    }
    return [statement(label, true, node, this.children(body, depth + 1))];
  }

  #isKey(keyword: string, token: string): boolean {
    return this.#hints.keyToken.test(token) || (this.#hints.keyKeywords?.includes(keyword) ?? false);
  }
}

/** The single child of a node, if it has exactly one. */
function only(node: PathNode): [string, PathNode] | undefined {
  if (node.children.size !== 1) return undefined;
  return [...node.children][0];
}

/** One statement per path below `keyword` (the nesting-limit fallback). */
function paths(keyword: string, node: PathNode): SetFormatStatement[] {
  const out: SetFormatStatement[] = [];
  const walk = (current: PathNode, tokens: string[]): void => {
    for (const [token, child] of current.children) {
      const path = [...tokens, token];
      if (child.children.size === 0) out.push(statement(path.join(' '), false, child, []));
      else walk(child, path);
    }
  };
  walk(node, [keyword]);
  return out;
}

function statement(
  text: string,
  block: boolean,
  node: PathNode,
  children: SetFormatStatement[]
): SetFormatStatement {
  return { text, block, lineIndex: node.lineIndex, children };
}
