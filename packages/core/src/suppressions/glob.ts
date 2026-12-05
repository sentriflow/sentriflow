// packages/core/src/suppressions/glob.ts
//
// Minimal, dependency-free glob matcher for suppression-file `file` patterns.
// Supports `**` (any number of path segments), `*` (within a segment) and `?`.
// A backslash makes the next `*`, `?`, `[`, `]`, `{`, `}` or `\` literal, so a
// name holding one of them can be matched exactly (`lab\?/**`). Any other
// backslash is a path separator, as in hand-written Windows paths. All other
// characters match literally. Paths use `/` separators.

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

const escapeRegExp = (c: string): string => c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

const globCache = new Map<string, RegExp>();
const GLOB_CACHE_LIMIT = 500;

function globToRegExp(pattern: string): RegExp {
  const cached = globCache.get(pattern);
  if (cached) return cached;
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] ?? '';
    if (c === '\\') {
      // only escape pairs are left after normalizePattern
      re += escapeRegExp(pattern[i + 1] ?? '');
      i += 1;
    } else if (c === '*') {
      if (pattern[i + 1] === '*') {
        // `**/` matches zero or more whole segments; a trailing `**` matches the rest.
        if (pattern[i + 2] === '/') {
          re += '(?:[^/]*/)*';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else {
      re += escapeRegExp(c);
    }
  }
  const compiled = new RegExp(`^${re}$`);
  if (globCache.size >= GLOB_CACHE_LIMIT) globCache.clear();
  globCache.set(pattern, compiled);
  return compiled;
}

/**
 * Tests whether a repo-relative path (`/` separators) matches a
 * suppression-file `file` value (plain path or glob, with `\` escapes).
 * Matching is case-sensitive.
 */
export function matchSuppressionGlob(pattern: string, path: string): boolean {
  return globToRegExp(normalizePattern(pattern)).test(normalizeSuppressionPath(path));
}
