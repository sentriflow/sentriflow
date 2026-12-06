// Block-starter dispatch: each block starter is indexed by the literal text every line it matches
// starts with, so the parser tests a line only against the definitions that can match it.

import type { BlockStarterDef, VendorSchema } from './VendorSchema';

/** The longest literal prefix read from a pattern, and the length of the line head looked up. */
const PREFIX_DEPTH = 10;
/** At most this many line heads are remembered per index; the memo is cleared when it is full. */
const MAX_HEADS = 50_000;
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

/** The first PREFIX_DEPTH characters of a line, each ASCII capital letter lower-cased on its own. */
const headOf = (line: string): string =>
  line.slice(0, PREFIX_DEPTH).replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) | 32));

const indexes = new WeakMap<readonly BlockStarterDef[], BlockStarterIndex>();

/**
 * What the index of a pattern depends on beside its identity: `compile()` changes its `source` and
 * `flags` in place, and a property of its own (literalPrefixesOf) can be added to it.
 */
const keyOf = (pattern: RegExp): string => `${Reflect.ownKeys(pattern).length}${pattern.flags}/${pattern.source}`;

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

/** The block starters of a vendor, indexed by literal prefix (literalPrefixesOf). */
export class BlockStarterIndex {
  /** Definition indexes by non-empty prefix, ascending; a definition is listed under each of its prefixes. */
  private readonly byPrefix = new Map<string, number[]>();
  /** The definitions with no prefix (`['']`), ascending: candidates for every line. */
  private readonly always: number[] = [];
  /** The first characters of the prefixes: a head that starts with none of them gets `always` at once. */
  private readonly firsts = new Set<string>();
  /** Candidates by line head (headOf); cleared when MAX_HEADS are held. */
  private readonly heads = new Map<string, readonly number[]>();
  /** The patterns indexed and their keys (keyOf), to tell a changed array: the index depends on nothing else. */
  private readonly patterns: RegExp[];
  private readonly keys: string[];

  private constructor(blockStarters: readonly BlockStarterDef[]) {
    this.patterns = blockStarters.map((def) => def.pattern);
    this.keys = this.patterns.map(keyOf);
    this.patterns.forEach((pattern, i) => {
      // once per prefix: `^(?:a|A)` reads `a` twice
      for (const p of new Set(literalPrefixesOf(pattern))) {
        if (p) this.firsts.add(p.charAt(0));
        const list = p ? this.byPrefix.get(p) : this.always;
        if (list) list.push(i);
        else this.byPrefix.set(p, [i]);
      }
    });
  }

  /**
   * The index of a vendor's block starters, kept per `blockStarters` array and built again when the
   * array, its length, the pattern of one of its definitions, or that pattern's `source` or `flags` is
   * not the one indexed.
   */
  static of(vendor: VendorSchema): BlockStarterIndex {
    const starters = vendor.blockStarters;
    const known = indexes.get(starters);
    if (
      known?.patterns.length === starters.length &&
      starters.every((def, i) => def.pattern === known.patterns[i] && keyOf(def.pattern) === known.keys[i])
    ) {
      return known;
    }
    const index = new BlockStarterIndex(starters);
    indexes.set(starters, index);
    return index;
  }

  /**
   * Indexes into `blockStarters`, ascending, of the definitions that can match the line: every
   * definition whose pattern matches it is among them. A head not seen before costs at most
   * PREFIX_DEPTH lookups; a list found is returned as it is, not copied, when no other is found, and
   * two lists are merged only when both hold an index.
   */
  candidates(sanitizedLine: string): readonly number[] {
    const head = headOf(sanitizedLine);
    if (!this.firsts.has(head.charAt(0))) return this.always;
    let found = this.heads.get(head);
    if (!found) {
      found = this.always;
      for (let n = 1; n <= head.length; n++) {
        const list = this.byPrefix.get(head.slice(0, n));
        // `always`, or a definition with two prefixes that start one another (`int`, `interface`)
        if (list) found = found.length ? merge(found, list) : list;
      }
      if (this.heads.size >= MAX_HEADS) this.heads.clear();
      this.heads.set(head, found);
    }
    return found;
  }
}
