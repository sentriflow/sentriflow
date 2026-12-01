/**
 * Shared Suppression File Store (gecko#41)
 *
 * Reads and writes `.sentriflow-suppressions.json`, the suppression file the
 * CLI honours in CI, and applies it together with inline
 * `sentriflow-disable*` comments using the same @sentriflow/core functions as
 * the CLI. Free of the vscode API (file access is injected) so it can be unit
 * tested.
 */

import { existsSync, readFileSync, statSync, writeFileSync } from 'fs';
import { dirname, isAbsolute, join, relative, resolve } from 'path';
import {
  applySuppressions,
  loadSuppressionFile,
  parseInlineDirectives,
  updateSuppressionFileText,
  SuppressionFileError,
  SUPPRESSION_FILE_NAME,
} from '@sentriflow/core';
import type {
  ApplySuppressionsResult,
  ConfigNode,
  RuleResult,
  SuppressionFileEntry,
  VendorSchema,
} from '@sentriflow/core';
import {
  legacyToFileEntry,
  matchLineEndings,
  relativeToSuppressionFile,
  sameSuppressionEntry,
} from './suppressionHelpers';
import type { LegacySuppression } from './suppressionHelpers';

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
  write: (p, text) => writeFileSync(p, text, 'utf-8'),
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
   * Appends `entry` unless an equivalent one exists.
   * @returns false for a duplicate.
   * @throws SuppressionFileError when the existing file is invalid (never overwritten)
   */
  add(path: string, entry: SuppressionFileEntry): boolean {
    let added = false;
    this.update(path, (entries) => {
      if (entries.some((e) => sameSuppressionEntry(e, entry))) return entries;
      added = true;
      return [...entries, entry];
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
   * the CLI does for the same file.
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
      filePath = relativeToSuppressionFile(doc.suppressionFile, doc.absPath);
      if (filePath !== undefined) file = this.load(doc.suppressionFile).active;
    }
    return applySuppressions(results, { inline, file, filePath, sourceText: doc.text });
  }
}

/** Where a legacy suppression goes when migrated. */
export interface MigrationTarget {
  /** Suppression file to write to. */
  suppressionFile: string;
  /** Absolute path of the suppressed file. */
  absPath: string;
}

export interface MigrationPlan {
  /** Suppression file → entries to add. */
  entries: Map<string, SuppressionFileEntry[]>;
  /** Legacy suppressions that will be represented in a suppression file. */
  migrated: LegacySuppression[];
  /** Legacy suppressions that cannot be migrated (no line text, or outside the file's directory). */
  skipped: LegacySuppression[];
}

/** Converts legacy workspaceState suppressions into suppression-file entries. */
export function planLegacyMigration(
  legacy: readonly LegacySuppression[],
  target: (s: LegacySuppression) => MigrationTarget | undefined,
  reason: string
): MigrationPlan {
  const plan: MigrationPlan = { entries: new Map(), migrated: [], skipped: [] };
  for (const s of legacy) {
    const t = target(s);
    const file = t ? relativeToSuppressionFile(t.suppressionFile, t.absPath) : undefined;
    const entry = t && file !== undefined ? legacyToFileEntry(s, file, reason) : null;
    if (!t || !entry) {
      plan.skipped.push(s);
      continue;
    }
    const list = plan.entries.get(t.suppressionFile) ?? [];
    if (!list.some((e) => sameSuppressionEntry(e, entry))) list.push(entry);
    plan.entries.set(t.suppressionFile, list);
    plan.migrated.push(s);
  }
  return plan;
}

/** Display path of a suppression-file entry relative to a workspace folder. */
export function entryDisplayPath(
  workspaceRoot: string,
  suppressionFile: string,
  entry: SuppressionFileEntry
): string {
  const abs = join(dirname(suppressionFile), entry.file);
  const rel = relative(resolve(workspaceRoot), abs);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return entry.file;
  return rel.replace(/\\/g, '/');
}
