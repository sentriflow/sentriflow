/**
 * Shared Suppression File Store
 *
 * Reads and writes `.sentriflow-suppressions.json`, the suppression file the
 * CLI honours in CI, and applies it together with inline
 * `sentriflow-disable*` comments using the same @sentriflow/core functions as
 * the CLI. Free of the vscode API (file access is injected) so it can be unit
 * tested.
 */

import { existsSync, lstatSync, readFileSync, statSync, writeFileSync } from 'fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'path';
import {
  applySuppressions,
  loadSuppressionFile,
  parseInlineDirectives,
  updateSuppressionFileText,
  SuppressionFileError,
  SUPPRESSION_FILE_NAME,
  escapeSuppressionPath,
} from '@sentriflow/core';
import type {
  ApplySuppressionsResult,
  ConfigNode,
  RuleResult,
  SuppressionFileEntry,
  VendorSchema,
} from '@sentriflow/core';
import {
  canonicalPath,
  matchLineEndings,
  relativeToSuppressionFile,
  sameSuppressionEntry,
} from './suppressionHelpers';

/** File access used by the store (node `fs` by default). */
export interface SuppressionFs {
  exists(path: string): boolean;
  /** Size in bytes. */
  size(path: string): number;
  read(path: string): string;
  write(path: string, text: string): void;
}

const nodeSuppressionFs: SuppressionFs = {
  exists: (p) => existsSync(p),
  size: (p) => statSync(p).size,
  read: (p) => readFileSync(p, 'utf-8'),
  write: (p, text) => {
    // Never write through a link: it could point outside the folder, or nowhere yet
    if (lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw new SuppressionFileError(`${p} is a symbolic link and is not written`);
    }
    writeFileSync(p, text, 'utf-8');
  },
};

/** Suppression files larger than this are not read (same cap as the CLI). */
const MAX_SUPPRESSION_FILE_SIZE = 5 * 1024 * 1024;

/** Parsed state of one suppression file. */
export interface SuppressionFileState {
  path: string;
  exists: boolean;
  /** Every entry in file order, expired ones included. */
  all: SuppressionFileEntry[];
  /** Entries that are not past their `expires` date. */
  active: SuppressionFileEntry[];
  /** Expiry warnings. */
  warnings: string[];
  /** Set when the file exists but is invalid; no entries are applied then. */
  error?: string;
}

export class SuppressionFileStore {
  private readonly cache = new Map<string, SuppressionFileState>();

  constructor(
    private readonly fs: SuppressionFs = nodeSuppressionFs,
    private readonly now: () => Date = () => new Date()
  ) {}

  /**
   * Suppression file for a workspace folder: `<folder>/.sentriflow-suppressions.json`
   * (created on first write). This is the file the CLI uses when run from
   * the folder; like the CLI (ADR 0008), parent directories are not searched.
   */
  locate(workspaceRoot: string): string {
    return join(resolve(workspaceRoot), SUPPRESSION_FILE_NAME);
  }

  /** Drops cached contents (all files, or one). */
  invalidate(path?: string): void {
    if (path === undefined) this.cache.clear();
    else this.cache.delete(path);
  }

  load(path: string): SuppressionFileState {
    const cached = this.cache.get(path);
    if (cached) return cached;
    const state = this.read(path);
    this.cache.set(path, state);
    return state;
  }

  private read(path: string): SuppressionFileState {
    const empty: SuppressionFileState = { path, exists: false, all: [], active: [], warnings: [] };
    if (!this.fs.exists(path)) return empty;
    try {
      const loaded = loadSuppressionFile(this.readText(path), { now: this.now() });
      return {
        path,
        exists: true,
        all: [...loaded.entries, ...loaded.expired],
        active: loaded.entries,
        warnings: loaded.warnings,
      };
    } catch (err) {
      return { ...empty, exists: true, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private readText(path: string): string {
    if (this.fs.size(path) > MAX_SUPPRESSION_FILE_SIZE) {
      throw new SuppressionFileError(
        `Suppression file exceeds ${MAX_SUPPRESSION_FILE_SIZE} bytes and is not read`
      );
    }
    return this.fs.read(path);
  }

  /**
   * Appends `entry` unless an equivalent one exists. An equivalent entry that
   * has expired no longer applies, so `entry` takes its place.
   * @returns false for a duplicate that still applies.
   * @throws SuppressionFileError when the existing file is invalid (never overwritten)
   */
  add(path: string, entry: SuppressionFileEntry): boolean {
    const state = this.load(path);
    const active = new Set(state.active);
    const expired = new Set(state.all.filter((e) => !active.has(e)).map(entryKey));
    let added = false;
    this.update(path, (entries) => {
      const at = entries.findIndex((e) => sameSuppressionEntry(e, entry));
      const existing = entries[at];
      if (existing !== undefined && !expired.has(entryKey(existing))) return entries;
      added = true;
      return existing === undefined ? [...entries, entry] : entries.map((e, i) => (i === at ? entry : e));
    });
    return added;
  }

  /** Removes matching entries; returns how many were removed. */
  remove(path: string, predicate: (entry: SuppressionFileEntry) => boolean): number {
    let removed = 0;
    if (!this.fs.exists(path)) return 0;
    this.update(path, (entries) => {
      const kept = entries.filter((e) => !predicate(e));
      removed = entries.length - kept.length;
      return removed > 0 ? kept : entries;
    });
    return removed;
  }

  private update(
    path: string,
    mutate: (entries: SuppressionFileEntry[]) => SuppressionFileEntry[]
  ): void {
    const original = this.fs.exists(path) ? this.readText(path) : undefined;
    let changed = false;
    const next = updateSuppressionFileText(original, (entries) => {
      const result = mutate(entries);
      changed = result !== entries;
      return result;
    });
    if (changed) this.fs.write(path, matchLineEndings(next, original));
    this.cache.delete(path);
  }

  /**
   * Applies inline directives (always) and the suppression file's active
   * entries (when the document lies under the file's directory), exactly as
   * the CLI does for the same file: both paths are compared after symbolic
   * links are resolved, so entries name and match real paths.
   */
  apply(
    results: RuleResult[],
    doc: {
      text: string;
      vendor?: VendorSchema;
      /** Parsed AST of `text`, when already available. */
      ast?: readonly ConfigNode[];
      absPath?: string;
      suppressionFile?: string;
    }
  ): ApplySuppressionsResult {
    const inline = doc.vendor
      ? parseInlineDirectives(doc.text, doc.vendor, { ast: doc.ast })
      : undefined;
    let file: SuppressionFileEntry[] | undefined;
    let filePath: string | undefined;
    if (doc.suppressionFile && doc.absPath) {
      filePath = relativeToSuppressionFile(canonicalPath(doc.suppressionFile), canonicalPath(doc.absPath));
      if (filePath !== undefined) file = this.load(doc.suppressionFile).active;
    }
    return applySuppressions(results, { inline, file, filePath, sourceText: doc.text });
  }
}

/** Identity of an entry's fields, to find the same entry in two parses of a file. */
function entryKey(e: SuppressionFileEntry): string {
  return JSON.stringify([e.ruleId, e.file, e.line, e.match, e.message, e.reason, e.expires, e.created, e.author]);
}

/**
 * Display path of a suppression-file entry relative to a workspace folder:
 * its `file` value as written (escapes included), prefixed with the folder
 * of the suppression file when that is below the workspace folder.
 */
export function entryDisplayPath(
  workspaceRoot: string,
  suppressionFile: string,
  entry: SuppressionFileEntry
): string {
  const dir = relative(resolve(workspaceRoot), dirname(suppressionFile));
  if (dir === '' || /^\.\.(?:[\\/]|$)/.test(dir) || isAbsolute(dir)) return entry.file;
  return `${escapeSuppressionPath(dir.split(sep).join('/'))}/${entry.file}`;
}
