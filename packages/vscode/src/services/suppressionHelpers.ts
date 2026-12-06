/**
 * Suppression Helper Functions
 *
 * Pure utility functions for suppression management.
 * Extracted to allow unit testing without vscode dependency.
 */

import { realpathSync } from 'fs';
import * as nodePath from 'path';
import { escapeSuppressionPath, isUsableReason, matchSuppressionGlob } from '@sentriflow/core';
import type { SuppressionFileEntry } from '@sentriflow/core';
import { ruleIdOf } from './diagnosticCode';

// ============================================================================
// Shared suppression file helpers
// ============================================================================

/** The `path` functions the helpers use: Node's for this platform, or `path.win32`/`path.posix` in tests. */
export type PathApi = Pick<typeof nodePath, 'dirname' | 'isAbsolute' | 'relative' | 'resolve' | 'sep'>;

/**
 * A path with symbolic links resolved, as the CLI compares paths: the real
 * path when `realpath` finds one. A path that does not exist yet (a
 * suppression file before its first entry, a dangling link) is its nearest
 * existing folder's real path joined with the rest, so a workspace opened
 * through a linked folder still contains it; `path.resolve(p)` when no
 * folder of it resolves.
 */
export function canonicalPath(p: string, realpath: (p: string) => string = realpathSync.native): string {
  const resolved = nodePath.resolve(p);
  const rest: string[] = [];
  let at = resolved;
  for (;;) {
    try {
      const real = realpath(at);
      return rest.length === 0 ? real : nodePath.join(real, ...rest.reverse());
    } catch {
      const parent = nodePath.dirname(at);
      if (parent === at) return resolved;
      rest.push(nodePath.basename(at));
      at = parent;
    }
  }
}

/** A relative path from `relative()` that leaves its base (`..`, `../x`), not a name such as `..lab`. */
const LEAVES_BASE = /^\.\.(?:[\\/]|$)/;

/**
 * A relative path with the platform separator turned into `/`. A backslash on
 * POSIX is part of a name and stays.
 */
function slashed(rel: string, p: PathApi): string {
  return rel.split(p.sep).join('/');
}

/**
 * Path of `absFile` relative to the directory holding `suppressionFile`, with
 * `/` separators, or undefined when the file lies outside that directory.
 * This is the path a scan matches entries against; an entry's `file` value is
 * `suppressionFileValue`.
 */
export function relativeToSuppressionFile(
  suppressionFile: string,
  absFile: string,
  p: PathApi = nodePath
): string | undefined {
  const rel = p.relative(p.dirname(suppressionFile), absFile);
  if (rel === '' || LEAVES_BASE.test(rel) || p.isAbsolute(rel)) return undefined;
  return slashed(rel, p);
}

/**
 * The `file` value of an entry for one file: its path relative to the
 * suppression file's directory, separators turned into `/` first, then glob
 * characters in the names escaped, so the entry matches that file only.
 */
export function suppressionFileValue(
  suppressionFile: string,
  absFile: string,
  p: PathApi = nodePath
): string | undefined {
  const rel = relativeToSuppressionFile(suppressionFile, absFile, p);
  return rel === undefined ? undefined : escapeSuppressionPath(rel);
}

/** Two entries target the same finding(s). */
export function sameSuppressionEntry(
  a: SuppressionFileEntry,
  b: SuppressionFileEntry
): boolean {
  return (
    a.ruleId.toUpperCase() === b.ruleId.toUpperCase() &&
    a.file === b.file &&
    a.match === b.match &&
    a.line === b.line &&
    a.message === b.message
  );
}

/**
 * Why a suppression reason cannot be recorded, or undefined when it can: it
 * must not be blank and must hold a letter or digit (as the suppression file
 * requires).
 */
export function reasonProblem(reason: string): string | undefined {
  if (reason.trim() === '') return 'A reason is required';
  if (!isUsableReason(reason)) return 'A reason needs a letter or digit';
  return undefined;
}

/** Today's date as YYYY-MM-DD (UTC). */
export function isoDate(date: Date = new Date()): string {
  return date.toISOString().slice(0, 10);
}

/**
 * Suppression-file entry for one finding, as written by the editor's
 * "Suppress this occurrence" action. Records the 1-based line and its trimmed
 * text: the entry applies to the matching line nearest to `line`, so it
 * survives small shifts without also covering identical lines elsewhere.
 */
export function lineSuppressionEntry(
  ruleId: string,
  file: string,
  lineNumber: number,
  lineText: string,
  reason: string,
  now: Date = new Date()
): SuppressionFileEntry {
  const match = lineText.trim();
  return {
    ruleId,
    file,
    line: lineNumber + 1,
    ...(match && { match }),
    reason: reason.trim(),
    created: isoDate(now),
  };
}

/** Suppression-file entry for every finding of a rule in one file. */
export function fileSuppressionEntry(
  ruleId: string,
  file: string,
  reason: string,
  now: Date = new Date()
): SuppressionFileEntry {
  return { ruleId, file, reason: reason.trim(), created: isoDate(now) };
}

/** Rewrites `text` to use CRLF line endings when `like` does (keeps a committed file's endings). */
export function matchLineEndings(text: string, like: string | undefined): string {
  if (!like || !like.includes('\r\n')) return text;
  return text.replace(/\r?\n/g, '\r\n');
}

// ============================================================================
// Suppress from the Explorer: files, folders and workspace roots
// ============================================================================

/** The `ruleId` of an entry that suppresses every rule. */
export const ALL_RULES = '*';

/** A file or folder chosen in the Explorer. */
export interface SuppressTarget {
  readonly absPath: string;
  readonly isDirectory: boolean;
}

/** One `file` value to write, and the suppression file of the workspace folder that owns it. */
export interface SuppressWrite {
  readonly suppressionFile: string;
  /** The workspace folder that owns the path. */
  readonly root: string;
  /** The entry's `file` value: a relative path, `<folder>/**` or `**`. */
  readonly file: string;
}

/**
 * Path of `absPath` relative to `root` with `/` separators: '' for the root
 * itself, undefined outside it. `/w2` is not inside `/w`.
 */
function relativeInside(root: string, absPath: string, p: PathApi = nodePath): string | undefined {
  const rel = p.relative(p.resolve(root), p.resolve(absPath));
  if (rel === '') return '';
  if (p.isAbsolute(rel) || LEAVES_BASE.test(rel)) return undefined;
  return slashed(rel, p);
}

/**
 * The `file` value of an entry for a target under `root`: the relative path
 * of a file, `<folder>/**` for a folder, `**` for the root folder itself;
 * undefined outside the root. Separators become `/` first; then `*`, `?`,
 * `[`, `]`, `{`, `}` and `\` in the names are escaped, so the entry matches
 * exactly that path. The `/**` suffix stays a glob.
 */
export function suppressionPattern(
  root: string,
  target: SuppressTarget,
  p: PathApi = nodePath
): string | undefined {
  const rel = relativeInside(root, target.absPath, p);
  if (rel === undefined) return undefined;
  if (rel === '') return target.isDirectory ? '**' : undefined;
  const literal = escapeSuppressionPath(rel);
  return target.isDirectory ? `${literal}/**` : literal;
}

/**
 * Whether the local file system ignores the case of path names, as VS Code
 * assumes when it finds a file's workspace folder: on macOS and Windows, not
 * on Linux.
 */
export function pathCaseIgnored(platform: string = process.platform): boolean {
  return platform === 'darwin' || platform === 'win32';
}

/**
 * Whether `absPath` is `root` or lies under it, as written (no links are
 * resolved). With `ignoreCase`, both paths are compared in lower case, so
 * `/Users/Me/WS/r.cfg` lies under `/users/me/ws`.
 */
export function isInsideFolder(root: string, absPath: string, ignoreCase: boolean, p: PathApi = nodePath): boolean {
  const fold = (s: string): string => (ignoreCase ? p.resolve(s).toLowerCase() : s);
  return relativeInside(fold(root), fold(absPath), p) !== undefined;
}

/**
 * The workspace folder that owns a path: the innermost one that contains it
 * as written, as VS Code's `getWorkspaceFolder` finds it, ignoring case where
 * the file system does (`pathCaseIgnored`). A scan reads that folder's
 * suppression file, and suppressions are written to the same file, so both
 * pick the folder with this function. Real paths only decide the entry's
 * `file` value and whether the path really lies inside the folder.
 */
export function owningWorkspaceFolder(
  absPath: string,
  roots: readonly string[],
  ignoreCase: boolean = pathCaseIgnored(),
  p: PathApi = nodePath
): string | undefined {
  let owner: string | undefined;
  for (const root of roots) {
    if (!isInsideFolder(root, absPath, ignoreCase, p)) continue;
    if (owner === undefined || p.resolve(root).length > p.resolve(owner).length) owner = root;
  }
  return owner;
}

/** `canonicalPath`, computed once per path for one call. */
function memoCanonical(): (p: string) => string {
  const seen = new Map<string, string>();
  return (p) => {
    let real = seen.get(p);
    if (real === undefined) {
      real = canonicalPath(p);
      seen.set(p, real);
    }
    return real;
  };
}

/**
 * Where each target's entries go: the suppression file of the workspace
 * folder that owns it (`owningWorkspaceFolder`; `locate` gives a folder's
 * file), with the target's `file` value. The value is computed from real
 * paths (`canonicalPath`), so it names where a linked file or folder really
 * is, as a CLI scan matches it; a target whose real path leaves its folder is
 * refused. The same path twice is written once. `refused` lists the paths
 * outside every workspace folder, in input order, as given.
 */
export function planPathSuppressions(
  targets: readonly SuppressTarget[],
  roots: readonly string[],
  locate: (root: string) => string
): { writes: SuppressWrite[]; refused: string[] } {
  const writes: SuppressWrite[] = [];
  const refused: string[] = [];
  const seen = new Set<string>();
  const canonical = memoCanonical();
  for (const target of targets) {
    const root = owningWorkspaceFolder(target.absPath, roots);
    const file =
      root === undefined
        ? undefined
        : suppressionPattern(canonical(root), { absPath: canonical(target.absPath), isDirectory: target.isDirectory });
    if (root === undefined || file === undefined) {
      if (!refused.includes(target.absPath)) refused.push(target.absPath);
      continue;
    }
    const suppressionFile = locate(root);
    const key = `${suppressionFile}\u0000${file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    writes.push({ suppressionFile, root, file });
  }
  return { writes, refused };
}

/** Whether a file is a file target or lies under a folder target, comparing real paths. */
function isTargeted(absPath: string, targets: readonly SuppressTarget[], canonical: (p: string) => string): boolean {
  const real = canonical(absPath);
  return targets.some((t) => {
    const rel = relativeInside(canonical(t.absPath), real);
    return t.isDirectory ? rel !== undefined : rel === '';
  });
}

/**
 * The rules with findings in the targeted files, with how many: most
 * findings first, then by rule id.
 */
export function rulesWithFindings(
  diagnostics: ReadonlyArray<{ readonly absPath: string; readonly ruleIds: readonly string[] }>,
  targets: readonly SuppressTarget[]
): Array<{ ruleId: string; findings: number }> {
  const counts = new Map<string, number>();
  const canonical = memoCanonical();
  for (const { absPath, ruleIds } of diagnostics) {
    if (!isTargeted(absPath, targets, canonical)) continue;
    for (const id of ruleIds) counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  return [...counts]
    .map(([ruleId, findings]) => ({ ruleId, findings }))
    .sort((a, b) => b.findings - a.findings || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
}

/** The label of an entry in the Suppressions view: its rule id, or `All rules — <path>` for `*`. */
export function suppressionLabel(ruleId: string, displayPath: string): string {
  return ruleId.trim() === ALL_RULES ? `All rules \u2014 ${displayPath}` : ruleId;
}

/**
 * Whether a file's next scan applies one of the written entries: the file's
 * own workspace folder (`owningWorkspaceFolder`) is the one written to, and
 * its real path matches the entry's `file` glob, as core matches it.
 */
export function coveredByWrites(
  absPath: string,
  writes: readonly SuppressWrite[],
  roots: readonly string[]
): boolean {
  const root = owningWorkspaceFolder(absPath, roots);
  if (root === undefined) return false;
  const rel = relativeInside(canonicalPath(root), canonicalPath(absPath));
  if (rel === undefined || rel === '') return false;
  return writes.some((w) => w.root === root && matchSuppressionGlob(w.file, rel));
}

/**
 * The diagnostics left once `ruleIds` are suppressed: SentriFlow rule
 * findings of those rules (every rule for `*`) are dropped; notices and other
 * sources stay.
 */
export function withoutSuppressedFindings<D extends { readonly source?: string; readonly code?: unknown }>(
  diagnostics: readonly D[],
  ruleIds: readonly string[]
): D[] {
  const all = ruleIds.some((id) => id.trim() === ALL_RULES);
  const ids = new Set(ruleIds.map((id) => id.toUpperCase()));
  return diagnostics.filter((d) => {
    if (d.source !== 'SentriFlow') return true;
    const id = ruleIdOf(d.code);
    if (id === undefined) return true;
    return !(all || ids.has(id.toUpperCase()));
  });
}

/** The message after suppressing rules for Explorer paths. */
export function suppressPathsMessage(
  ruleIds: readonly string[],
  files: readonly string[],
  counts: { readonly added: number; readonly existing: number }
): string {
  const rules = ruleIds.some((id) => id.trim() === ALL_RULES)
    ? 'all rules'
    : `${ruleIds.length} rule${ruleIds.length === 1 ? '' : 's'}`;
  const paths = files.join(', ');
  if (counts.added === 0) return `SentriFlow: Already suppressed: ${rules} for ${paths}`;
  const already =
    counts.existing > 0
      ? ` (${counts.existing} ${counts.existing === 1 ? 'entry was' : 'entries were'} already there)`
      : '';
  return `SentriFlow: Suppressed ${rules} for ${paths}${already}`;
}
