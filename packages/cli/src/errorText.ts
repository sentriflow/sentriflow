// packages/cli/src/errorText.ts
//
// User-facing text for errors raised while loading packs and plugins: no
// absolute paths (they leak usernames and directory layout into CI logs) and
// no stack frames.

/** Characters that end an unquoted path segment. */
const NOT_SEGMENT = String.raw`\s\\/'"${'`'}()<>[\]{},;`;

/**
 * An unquoted absolute path or file URL (POSIX or Windows) with at least one
 * directory. It starts at the beginning of the text, after whitespace, a quote,
 * a bracket, `,`, `;`, `=` or `:` (not the `://` of a URL), so relative paths,
 * words and URLs are left alone; group 1 is its last segment.
 */
const ABSOLUTE_PATH = new RegExp(
  String.raw`(?<![^\s'"${'`'}()<>[\]{},;=:])(?<!:(?=//))(?:file://)?(?:[A-Za-z]:)?(?:[\\/][^${NOT_SEGMENT}]+)+[\\/]([^${NOT_SEGMENT}]+)`,
  'g'
);

/** A quoted absolute path or file URL, spaces included, up to the closing quote; group 2 is the path. */
const QUOTED_PATH = /(['"`])((?:file:\/\/)?(?:[A-Za-z]:)?[\\/](?![\\/]?\1)[^\r\n]*?)\1/g;

/** The last segment of `path` when it has a directory; `undefined` otherwise. */
function fileName(path: string): string | undefined {
  const segments = path.replace(/^(?:file:\/\/)?(?:[A-Za-z]:)?/, '').split(/[\\/]/).filter((s) => s !== '');
  return segments.length > 1 ? segments[segments.length - 1] : undefined;
}

/** Replaces absolute paths and file URLs with their file names. */
export function redactPaths(text: string): string {
  return text
    .replace(QUOTED_PATH, (match: string, quote: string, path: string) => {
      const name = fileName(path);
      return name === undefined ? match : `${quote}${name}${quote}`;
    })
    .replace(ABSOLUTE_PATH, '$1');
}

/** `path` reduced to its file name when it is one absolute path or file URL (spaces included). */
export function redactPath(path: string): string {
  if (!/^(?:file:\/\/)?(?:[A-Za-z]:)?[\\/]/.test(path)) return redactPaths(path);
  return fileName(path) ?? path;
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
