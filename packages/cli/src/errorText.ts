// packages/cli/src/errorText.ts
//
// User-facing text for errors raised while loading packs and plugins: no
// absolute paths (they leak usernames and directory layout into CI logs) and
// no stack frames.

/**
 * An absolute path or file URL (POSIX or Windows) with at least one directory
 * that is not part of a relative path, a word or another URL; group 1 is its
 * last segment.
 */
const ABSOLUTE_PATH =
  /(?<![\w.~:\\/-])(?:file:\/\/)?(?:[A-Za-z]:)?(?:[\\/][\w.@+-]+)+[\\/]([\w.@+-]+)/g;

/** Replaces absolute paths and file URLs with their file names. */
export function redactPaths(text: string): string {
  return text.replace(ABSOLUTE_PATH, '$1');
}

/**
 * The message of `error` with absolute paths reduced to file names and stack
 * frames removed; `fallback` when nothing is left.
 */
export function describeLoadError(error: unknown, fallback: string): string {
  if (!(error instanceof Error)) return fallback;
  return (
    redactPaths(error.message)
      // Stack frames only: whole "    at fn (file:1:2)" lines, and inline "at ...:line:col"
      .split(/\r?\n/)
      .filter((line) => !/^\s+at\s/.test(line))
      .join('\n')
      .replace(/\s+at\s+(?:[^\s()]+\s+\()?[^\s()]*:\d+:\d+\)?/g, '')
      .trim() || fallback
  );
}
