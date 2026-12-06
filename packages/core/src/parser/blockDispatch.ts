// Block-starter dispatch: each block starter is indexed by the literal text every line it matches
// starts with, so the parser tests a line only against the definitions that can match it.

import type { BlockStarterDef, VendorSchema } from './VendorSchema';

/** The longest literal prefix read from a pattern, and the length of the line head looked up. */
const PREFIX_DEPTH = 10;
/** At most this many line heads are remembered per index. */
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
 * before its first k or s.
 */
export function literalPrefixesOf(pattern: RegExp): string[] {
  const { source, flags } = pattern;
  if (source[0] !== '^' || /[gymv]/.test(flags)) return [''];
  let depth = 0;
  for (const atom of source.match(ATOM) ?? []) {
    depth += atom === '(' ? 1 : atom === ')' ? -1 : 0;
    if (atom === '|' && depth === 0) return [''];
  }
  const fold = flags.includes('i') && flags.includes('u');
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

/** The block starters of a vendor, indexed by literal prefix (literalPrefixesOf). */
export class BlockStarterIndex {
  /** Definition indexes by prefix, ascending; a definition is listed under each of its prefixes. */
  private readonly byPrefix = new Map<string, number[]>();
  /** Candidates by line head (headOf), at most MAX_HEADS of them. */
  private readonly heads = new Map<string, readonly number[]>();
  /** The patterns indexed, to tell a changed array: the index depends on nothing else. */
  private readonly patterns: RegExp[];

  private constructor(blockStarters: readonly BlockStarterDef[]) {
    this.patterns = blockStarters.map((def) => def.pattern);
    this.patterns.forEach((pattern, i) => {
      for (const p of literalPrefixesOf(pattern)) {
        const list = this.byPrefix.get(p);
        if (list) list.push(i);
        else this.byPrefix.set(p, [i]);
      }
    });
  }

  /**
   * The index of a vendor's block starters, kept per `blockStarters` array and built again when the
   * array, its length or the pattern of one of its definitions is not the one indexed.
   */
  static of(vendor: VendorSchema): BlockStarterIndex {
    const starters = vendor.blockStarters;
    const known = indexes.get(starters);
    if (known?.patterns.length === starters.length && starters.every((def, i) => def.pattern === known.patterns[i])) {
      return known;
    }
    const index = new BlockStarterIndex(starters);
    indexes.set(starters, index);
    return index;
  }

  /**
   * Indexes into `blockStarters`, ascending, of the definitions that can match the line: every
   * definition whose pattern matches it is among them.
   */
  candidates(sanitizedLine: string): readonly number[] {
    const head = headOf(sanitizedLine);
    let found = this.heads.get(head);
    if (!found) {
      const merged: number[] = [];
      for (let n = 0; n <= head.length; n++) merged.push(...(this.byPrefix.get(head.slice(0, n)) ?? []));
      // a definition with two prefixes that start one another (`^(?:int|interface)`) is found twice
      found = [...new Set(merged)].sort((a, b) => a - b);
      if (this.heads.size < MAX_HEADS) this.heads.set(head, found);
    }
    return found;
  }
}
