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

/**
 * Whether `path` matches `tokens` as a whole. Every position in the pattern
 * is followed at once (a set of active token indexes per path character), so
 * the time is O(path length x tokens) for any pattern: no backtracking.
 * State `i` waits before token `i`; `inDirs[i]` is inside a segment of the
 * segments token `i`, which only a `/` closes.
 */
function runGlob(tokens: readonly GlobToken[], path: string): boolean {
  const n = tokens.length;
  let at = new Uint8Array(n + 1);
  let inDirs = new Uint8Array(n + 1);
  let nextAt = new Uint8Array(n + 1);
  let nextInDirs = new Uint8Array(n + 1);
  // `*`, `**` and `**/` can match nothing: their state also waits before the next token
  const close = (set: Uint8Array): void => {
    for (let i = 0; i < n; i++) {
      const k = tokens[i]?.k;
      if (set[i] && (k === 'star' || k === 'any' || k === 'dirs')) set[i + 1] = 1;
    }
  };
  at[0] = 1;
  close(at);
  for (let p = 0; p < path.length; p++) {
    const c = path[p];
    const slash = c === '/';
    nextAt.fill(0);
    nextInDirs.fill(0);
    let live = false;
    for (let i = 0; i < n; i++) {
      if (inDirs[i]) {
        if (slash) nextAt[i] = 1;
        else nextInDirs[i] = 1;
        live = true;
      }
      if (!at[i]) continue;
      const t = tokens[i];
      if (t === undefined) continue;
      switch (t.k) {
        case 'char':
          if (t.c === c) {
            nextAt[i + 1] = 1;
            live = true;
          }
          break;
        case 'one':
          if (!slash) {
            nextAt[i + 1] = 1;
            live = true;
          }
          break;
        case 'star':
          if (!slash) {
            nextAt[i] = 1;
            live = true;
          }
          break;
        case 'any':
          nextAt[i] = 1;
          live = true;
          break;
        case 'dirs':
          if (slash) nextAt[i] = 1;
          else nextInDirs[i] = 1;
          live = true;
          break;
      }
    }
    if (!live) return false;
    close(nextAt);
    [at, nextAt] = [nextAt, at];
    [inDirs, nextInDirs] = [nextInDirs, inDirs];
  }
  return at[n] === 1;
}

/**
 * A pattern as it is matched: the literal path for a pattern without
 * wildcards (compared as a string), otherwise its tokens.
 */
type Matcher = string | GlobToken[];

/**
 * Matchers by raw pattern, least recently used first. When full, the least
 * recently used one is dropped, so a suppression file with more entries than
 * this still keeps its most used patterns compiled.
 */
const matcherCache = new Map<string, Matcher>();
const MATCHER_CACHE_LIMIT = 4096;

function matcherOf(pattern: string): Matcher {
  const cached = matcherCache.get(pattern);
  if (cached !== undefined) {
    matcherCache.delete(pattern);
    matcherCache.set(pattern, cached);
    return cached;
  }
  const normalized = normalizePattern(pattern);
  const matcher: Matcher = hasWildcard(normalized) ? tokenize(normalized) : unescapeLiteral(normalized);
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
  return typeof matcher === 'string' ? matcher === target : runGlob(matcher, target);
}
