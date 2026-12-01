// packages/core/src/suppressions/glob.ts
//
// Minimal, dependency-free glob matcher for suppression-file `file` patterns.
// Supports `**` (any number of path segments), `*` (within a segment) and `?`.
// All other characters match literally. Paths use `/` separators.

/** Normalises a path for matching: `\` → `/`, drops leading `./`, collapses `//`. */
export function normalizeSuppressionPath(path: string): string {
  let p = path.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  while (p.startsWith('./')) p = p.slice(2);
  return p;
}

const globCache = new Map<string, RegExp>();
const GLOB_CACHE_LIMIT = 500;

function globToRegExp(pattern: string): RegExp {
  const cached = globCache.get(pattern);
  if (cached) return cached;
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] ?? '';
    if (c === '*') {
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
      re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    }
  }
  const compiled = new RegExp(`^${re}$`);
  if (globCache.size >= GLOB_CACHE_LIMIT) globCache.clear();
  globCache.set(pattern, compiled);
  return compiled;
}

/**
 * Tests whether a repo-relative path matches a suppression-file `file` value
 * (plain path or glob). Matching is case-sensitive.
 */
export function matchSuppressionGlob(pattern: string, path: string): boolean {
  const p = normalizeSuppressionPath(pattern);
  const target = normalizeSuppressionPath(path);
  if (!/[*?]/.test(p)) return p === target;
  return globToRegExp(p).test(target);
}
