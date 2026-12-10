// Block-starter dispatch: each block starter is indexed by the literal text every line it matches
// starts with, so the parser tests a line only against the definitions that can match it.

import type { BlockStarterDef, VendorSchema } from './VendorSchema';

/** The longest literal prefix read from a pattern, and the most characters of a line looked at. */
const PREFIX_DEPTH = 10;
/** One atom of a pattern's source: an escape, a character class or one character. */
const ATOM = /\\[^]|\[(?:\\[^]|[^\\\]])*\]|[^]/g;
/**
 * A first group, plain or non-capturing, holding no group or class and not optional or repeated from
 * zero; its text is the first capture. A look-around or a named group gives text with no literal prefix.
 */
const FIRST_GROUP = /^\^\((?:\?:)?((?:[^\\()[\]]|\\[^])*)\)(?![?*{])/;
/**
 * The literal atoms a pattern's source starts with: printable ASCII that is not pattern syntax, or an
 * escaped syntax character, `/` or `-`, each not followed by a quantifier.
 */
const LITERAL = /^(?:(?:[ -#%-',\-/->@-Z_-z~]|\\[$()*+./?[\\\]^{|}-])(?![*+?{]))*/;

/**
 * Lower-cased literal prefixes, at most PREFIX_DEPTH characters each, one of which every line the
 * pattern matches starts with when compared without ASCII case: the literal start of the pattern, or of
 * each alternative of its first group. `['']` when that cannot be told: the pattern is not anchored at the
 * start, alternates at the top level, starts with an optional or repeated group, a group holding a group
 * or a class, a look-around, a class or a quantified character; or it has the `g` or `y` flag (whose
 * state a skipped test would change), the `m` flag (`^` after a line separator inside the line) or the
 * `v` flag. Under the `i` and `u` flags, where U+212A matches k and U+017F matches s, a prefix ends
 * before its first k or s. Only a plain RegExp is read: an object of a subclass, of another realm, or
 * with a property of its own beside `lastIndex` (an `exec`, `test` or `source` of its own) can match
 * other than its `source` says, so it gives `['']`.
 */
export function literalPrefixesOf(pattern: RegExp): string[] {
  if (Object.getPrototypeOf(pattern) !== RegExp.prototype || Reflect.ownKeys(pattern).length > 1) return [''];
  const { source, flags } = pattern;
  if (source[0] !== '^' || /[gymv]/.test(flags)) return [''];
  let depth = 0;
  for (const atom of source.match(ATOM) ?? []) {
    depth += atom === '(' ? 1 : atom === ')' ? -1 : 0;
    if (atom === '|' && depth === 0) return [''];
  }
  const fold = /i.*u/.test(flags); // `flags` lists its letters in order
  const group = FIRST_GROUP.exec(source)?.[1];
  const words = (group === undefined ? [source.slice(1)] : group.split('|')).map((text) => {
    const word = (LITERAL.exec(text)?.[0] ?? '').replace(/\\(.)/g, '$1').toLowerCase().slice(0, PREFIX_DEPTH);
    return fold ? word.replace(/[ks].*/, '') : word;
  });
  return words.includes('') ? [''] : words;
}

const indexes = new WeakMap<readonly BlockStarterDef[], BlockStarterIndex>();

/** The union of two ascending lists of indexes, ascending, each index once. */
const merge = (a: readonly number[], b: readonly number[]): number[] => {
  const out: number[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    const x = a[i] ?? Infinity;
    const y = b[j] ?? Infinity;
    out.push(x < y ? x : y);
    if (x <= y) i++;
    if (y <= x) j++;
  }
  return out;
};

/**
 * A node of the prefix tree: the characters (lower-case char codes) that continue a prefix, the
 * definitions whose prefix ends here, and the candidates of a line whose walk stops here.
 */
interface PrefixNode {
  readonly next: Map<number, PrefixNode>;
  readonly own: number[];
  /** `own` and every list above it (the shorter prefixes, and the definitions with none), ascending. */
  list: readonly number[];
}

const prefixNode = (): PrefixNode => ({ next: new Map(), own: [], list: [] });

/** Gives each node its candidates: its own definitions merged with those above; a node with none shares its parent's list. */
const fill = (node: PrefixNode, above: readonly number[]): void => {
  node.list = node.own.length ? merge(above, node.own) : above;
  for (const child of node.next.values()) fill(child, node.list);
};

/**
 * The block starters of a vendor, indexed by literal prefix (literalPrefixesOf) in a prefix tree.
 *
 * Size: each node holding a prefix keeps its list merged with every list above it, so an index holds up
 * to (prefix nodes) × (unindexable definitions + prefixes) indexes, built once per `blockStarters`
 * array; lines then add nothing. Shipped vendors stay near a few thousand nodes. Adversarial custom
 * schemas of about 2,000 definitions (many unindexable patterns beside one with thousands of
 * alternatives) measured 100 to 170 ms and about 85 MB to build.
 */
export class BlockStarterIndex {
  /** The tree root; its own definitions are those with no prefix (`['']`), candidates for every line. */
  readonly #root = prefixNode();
  /** The patterns indexed, to tell a changed array. */
  readonly #patterns: RegExp[];

  private constructor(blockStarters: readonly BlockStarterDef[]) {
    this.#patterns = blockStarters.map((def) => def.pattern);
    this.#patterns.forEach((pattern, i) => {
      // once per prefix: `^(?:a|A)` reads `a` twice
      for (const p of new Set(literalPrefixesOf(pattern))) {
        let node = this.#root;
        for (let k = 0; k < p.length; k++) {
          const c = p.charCodeAt(k);
          let child = node.next.get(c);
          if (!child) node.next.set(c, (child = prefixNode()));
          node = child;
        }
        node.own.push(i);
      }
    });
    fill(this.#root, []);
  }

  /**
   * The index of a vendor's block starters, kept per `blockStarters` array and built again when the
   * array, its length or the pattern object of one of its definitions is not the one indexed. The check
   * compares identities only, since the parser makes it on every parse(). Accepted limits: a change made
   * to an indexed RegExp object itself goes unnoticed until its definition gets another object, namely
   * `RegExp.prototype.compile()` called on it, a property of its own added to it (an `exec` or `test`),
   * and `Object.setPrototypeOf` on it.
   */
  static of(vendor: VendorSchema): BlockStarterIndex {
    const starters = vendor.blockStarters;
    const known = indexes.get(starters);
    if (known && known.#patterns.length === starters.length && starters.every((def, i) => def.pattern === known.#patterns[i])) {
      return known;
    }
    const index = new BlockStarterIndex(starters);
    indexes.set(starters, index);
    return index;
  }

  /**
   * Indexes into `blockStarters`, ascending, of the definitions that can match the line: every
   * definition whose pattern matches it is among them. The line's first PREFIX_DEPTH characters, each
   * ASCII capital lower-cased, walk the prefix tree; the list of the node where the walk stops holds
   * every prefix the line starts with. It costs at most PREFIX_DEPTH lookups, keeps no state per line
   * and returns a list built with the index, not a copy.
   */
  candidates(sanitizedLine: string): readonly number[] {
    let node = this.#root;
    for (let i = 0; i < PREFIX_DEPTH && i < sanitizedLine.length; i++) {
      const c = sanitizedLine.charCodeAt(i);
      const child = node.next.get(c >= 65 && c <= 90 ? c | 32 : c);
      if (!child) break;
      node = child;
    }
    return node.list;
  }
}
