// packages/core/src/suppressions/glob.ts
//
// Minimal, dependency-free glob matcher for suppression-file `file` patterns.
// Supports `**` (any number of path segments), `*` (within a segment) and `?`.
// A backslash makes the next `*`, `?`, `[`, `]`, `{`, `}` or `\` literal, so a
// name holding one of them can be matched exactly (`lab\?/**`). Any other
// backslash is a path separator, as in hand-written Windows paths. All other
// characters match literally. Paths use `/` separators. Matching takes time
// linear in the path length for any pattern; no regular expression is built
// from a pattern.

/** Characters a backslash makes literal in a pattern. */
const ESCAPABLE = '*?[]{}\\';

/**
 * Escapes a path (with `/` separators) for use as a literal `file` value:
 * `*`, `?`, `[`, `]`, `{`, `}` and `\` get a backslash in front. Convert
 * platform separators to `/` first; a backslash left in the path is then
 * part of a name.
 */
export function escapeSuppressionPath(path: string): string {
  return path.replace(/[*?[\]{}\\]/g, '\\$&');
}

/**
 * Normalises a path for matching: drops leading `./`, collapses `//`. The path
 * uses `/` separators; a backslash in it is part of a name.
 */
export function normalizeSuppressionPath(path: string): string {
  let p = path.replace(/\/{2,}/g, '/');
  while (p.startsWith('./')) p = p.slice(2);
  return p;
}

/**
 * Normalises a pattern: a backslash that escapes one of ESCAPABLE is kept with
 * its character; any other backslash becomes `/`. Then as for paths.
 */
function normalizePattern(pattern: string): string {
  let out = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] ?? '';
    const next = pattern[i + 1];
    if (c === '\\' && next !== undefined && ESCAPABLE.includes(next)) {
      out += c + next;
      i += 1;
    } else {
      out += c === '\\' ? '/' : c;
    }
  }
  return normalizeSuppressionPath(out);
}

/** Whether a normalised pattern has a wildcard outside escape pairs. */
function hasWildcard(pattern: string): boolean {
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '\\') i += 1;
    else if (c === '*' || c === '?') return true;
  }
  return false;
}

/** A normalised pattern without wildcards, as the literal path it names. */
function unescapeLiteral(pattern: string): string {
  return pattern.replace(/\\(.)/g, '$1');
}

/**
 * One step of a compiled pattern: a literal character, `?` (one character
 * other than `/`), `*` (any run without `/`), `**` (any run), or `**` before
 * a `/` (zero or more whole segments: nothing, or any run that ends in `/`).
 */
type GlobToken = { k: 'char'; c: string } | { k: 'one' } | { k: 'star' } | { k: 'any' } | { k: 'dirs' };

/** Compiles a normalised pattern (only escape pairs left) to tokens. */
function tokenize(pattern: string): GlobToken[] {
  const tokens: GlobToken[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] ?? '';
    if (c === '\\') {
      tokens.push({ k: 'char', c: pattern[i + 1] ?? '' });
      i += 1;
    } else if (c === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          tokens.push({ k: 'dirs' });
          i += 2;
        } else {
          tokens.push({ k: 'any' });
          i += 1;
        }
      } else {
        tokens.push({ k: 'star' });
      }
    } else if (c === '?') {
      tokens.push({ k: 'one' });
    } else {
      tokens.push({ k: 'char', c });
    }
  }
  return tokens;
}

// Token kinds of a compiled pattern, as numbers for the matching loop.
const CHAR = 0;
const ONE = 1;
const STAR = 2;
const ANY = 3;
const DIRS = 4;
const KIND: Record<GlobToken['k'], number> = { char: CHAR, one: ONE, star: STAR, any: ANY, dirs: DIRS };
const SLASH = 0x2f;

/**
 * A wildcard pattern compiled for matching: the literal characters before its
 * first wildcard and after its last, compared as strings, and the tokens in
 * between (which start and end with a wildcard) as kind and character-code
 * arrays.
 */
interface CompiledGlob {
  prefix: string;
  suffix: string;
  kinds: Uint8Array;
  /** UTF-16 code unit of each `char` token. */
  codes: Uint16Array;
  /** Fewest path characters the tokens need: one per literal and per `?`. */
  minLength: number;
}

/** Splits a pattern's tokens into its literal prefix, its literal suffix and the rest. */
function compile(tokens: readonly GlobToken[]): CompiledGlob {
  let first = 0;
  while (first < tokens.length && tokens[first]?.k === 'char') first++;
  let last = tokens.length;
  while (last > first && tokens[last - 1]?.k === 'char') last--;
  const text = (ts: readonly GlobToken[]): string => ts.map((t) => (t.k === 'char' ? t.c : '')).join('');
  const middle = tokens.slice(first, last);
  const kinds = new Uint8Array(middle.length);
  const codes = new Uint16Array(middle.length);
  let minLength = 0;
  middle.forEach((t, i) => {
    kinds[i] = KIND[t.k];
    if (t.k === 'char') codes[i] = t.c.charCodeAt(0);
    if (t.k === 'char' || t.k === 'one') minLength++;
  });
  return { prefix: text(tokens.slice(0, first)), suffix: text(tokens.slice(last)), kinds, codes, minLength };
}

// State sets reused by every call (matching never re-enters itself). Between
// calls every entry is 0.
let at = new Uint8Array(64);
let inDirs = new Uint8Array(64);
let nextAt = new Uint8Array(64);
let nextInDirs = new Uint8Array(64);

/**
 * Whether `path` from `start` to `end` matches the compiled tokens as a
 * whole. Every position in the pattern is followed at once (a set of active
 * token indexes per path character), so the time is O(path length x tokens)
 * for any pattern: no backtracking. Only the window of indexes that can be
 * active is visited. State `i` waits before token `i`; `inDirs[i]` is inside a
 * segment of the segments token `i`, which only a `/` closes. `*`, `**` and
 * `**` before a `/` can match nothing, so their state also waits before the
 * next token.
 */
function runGlob(glob: CompiledGlob, path: string, start: number, end: number): boolean {
  const { kinds, codes } = glob;
  const n = kinds.length;
  if (at.length < n + 1) {
    const size = Math.max(n + 1, at.length * 2);
    at = new Uint8Array(size);
    inDirs = new Uint8Array(size);
    nextAt = new Uint8Array(size);
    nextInDirs = new Uint8Array(size);
  }
  // every set entry of `at` and `inDirs` lies in [lo, hi]
  let lo = 0;
  let hi = 0;
  at[0] = 1;
  while (hi < n && (kinds[hi] ?? CHAR) >= STAR) at[++hi] = 1;
  for (let p = start; p < end; p++) {
    const c = path.charCodeAt(p);
    const slash = c === SLASH;
    let nlo = n + 1;
    let nhi = -1;
    const top = hi < n ? hi : n - 1;
    for (let i = lo; i <= top; i++) {
      let stay = false;
      let advance = false;
      let segment = false;
      if (inDirs[i] === 1) {
        if (slash) stay = true;
        else segment = true;
      }
      if (at[i] === 1) {
        switch (kinds[i]) {
          case CHAR:
            advance = codes[i] === c;
            break;
          case ONE:
            advance = !slash;
            break;
          case STAR:
            if (!slash) stay = true;
            break;
          case ANY:
            stay = true;
            break;
          case DIRS:
            if (slash) stay = true;
            else segment = true;
            break;
        }
      }
      if (segment) nextInDirs[i] = 1;
      if (stay) nextAt[i] = 1;
      if (segment || stay) {
        if (i < nlo) nlo = i;
        if (i > nhi) nhi = i;
      }
      if (advance) {
        nextAt[i + 1] = 1;
        if (i + 1 < nlo) nlo = i + 1;
        if (i + 1 > nhi) nhi = i + 1;
      }
    }
    for (let i = lo; i <= hi; i++) {
      at[i] = 0;
      inDirs[i] = 0;
    }
    const swapAt = at;
    at = nextAt;
    nextAt = swapAt;
    const swapDirs = inDirs;
    inDirs = nextInDirs;
    nextInDirs = swapDirs;
    // nothing is live, and every entry is 0 again
    if (nhi < 0) return false;
    for (let i = nlo; i <= nhi && i < n; i++) {
      if (at[i] === 1 && (kinds[i] ?? CHAR) >= STAR) {
        at[i + 1] = 1;
        if (i + 1 > nhi) nhi = i + 1;
      }
    }
    lo = nlo;
    hi = nhi;
  }
  const matched = at[n] === 1;
  // leave every entry 0 for the next call
  for (let i = lo; i <= hi; i++) {
    at[i] = 0;
    inDirs[i] = 0;
  }
  return matched;
}

/** Whether `path` matches a compiled wildcard pattern. */
function matchCompiled(glob: CompiledGlob, path: string): boolean {
  const { prefix, suffix } = glob;
  if (path.length < prefix.length + suffix.length + glob.minLength) return false;
  if (!path.startsWith(prefix) || !path.endsWith(suffix)) return false;
  return runGlob(glob, path, prefix.length, path.length - suffix.length);
}

/**
 * A pattern as it is matched: the literal path for a pattern without
 * wildcards (compared as a string), otherwise its compiled form.
 */
type Matcher = string | CompiledGlob;

/**
 * Matchers by raw pattern, least recently used first. When full, the least
 * recently used one is dropped, so a suppression file with more entries than
 * this still keeps its most used patterns compiled.
 */
const matcherCache = new Map<string, Matcher>();
const MATCHER_CACHE_LIMIT = 4096;

/** Patterns turned into matchers so far: the misses of the matcher cache. */
let matchersBuilt = 0;

/**
 * Test hook, not part of the package API: how many patterns have been turned
 * into matchers in this process. Tests count work with it, not time.
 */
export function matchersBuiltForTests(): number {
  return matchersBuilt;
}

function matcherOf(pattern: string): Matcher {
  const cached = matcherCache.get(pattern);
  if (cached !== undefined) {
    matcherCache.delete(pattern);
    matcherCache.set(pattern, cached);
    return cached;
  }
  matchersBuilt++;
  const normalized = normalizePattern(pattern);
  const matcher: Matcher = hasWildcard(normalized) ? compile(tokenize(normalized)) : unescapeLiteral(normalized);
  if (matcherCache.size >= MATCHER_CACHE_LIMIT) {
    const oldest = matcherCache.keys().next().value;
    if (oldest !== undefined) matcherCache.delete(oldest);
  }
  matcherCache.set(pattern, matcher);
  return matcher;
}

/** Characters that make a raw pattern need the matcher: wildcards and escapes. */
const PLAIN_NEEDS_MATCHER = /[*?\\]/;

/**
 * Tests whether a repo-relative path (`/` separators) matches a
 * suppression-file `file` value (plain path or glob, with `\` escapes).
 * Matching is case-sensitive.
 */
export function matchSuppressionGlob(pattern: string, path: string): boolean {
  const target = normalizeSuppressionPath(path);
  // A plain path (no wildcard, no backslash) is compared as it is, uncached:
  // most entries are, and a large suppression file must not churn the cache.
  if (!PLAIN_NEEDS_MATCHER.test(pattern)) return normalizeSuppressionPath(pattern) === target;
  const matcher = matcherOf(pattern);
  return typeof matcher === 'string' ? matcher === target : matchCompiled(matcher, target);
}
