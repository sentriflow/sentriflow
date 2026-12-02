/**
 * Suppression Manager Service
 *
 * Suppressions are shared with the CLI (gecko#41):
 * - inline `sentriflow-disable*` comments in the configuration, and
 * - `.sentriflow-suppressions.json` at the workspace folder root (the file
 *   the CLI uses when run from there), which new suppressions are written to
 *   with a required reason.
 *
 * Suppressions stored by earlier versions in VS Code workspaceState only
 * ("legacy") are still honoured until moved to the shared file with the
 * `sentriflow.migrateSuppressions` command.
 */

import * as vscode from 'vscode';
import { existsSync } from 'fs';
import { SUPPRESSION_FILE_NAME } from '@sentriflow/core';
import type {
  ApplySuppressionsResult,
  ConfigNode,
  RuleResult,
  SuppressionFileEntry,
  VendorSchema,
} from '@sentriflow/core';

// Import and re-export pure helper functions (for testability)
export {
  contentHash,
  truncateForPreview,
  MAX_PREVIEW_LENGTH,
} from './suppressionHelpers';
import {
  contentHash,
  fileSuppressionEntry,
  lineSuppressionEntry,
  relativeToSuppressionFile,
  sameSuppressionEntry,
} from './suppressionHelpers';
import type { LegacySuppression } from './suppressionHelpers';
import { ruleIdOf } from './diagnosticCode';
import { SuppressionFileStore, entryDisplayPath, planLegacyMigration } from './suppressionStore';

// ============================================================================
// Types
// ============================================================================

/** A suppression shown in the Suppressions view. */
export type Suppression =
  | {
      source: 'file';
      ruleId: string;
      /** Workspace-relative path (or pattern) the entry applies to */
      filePath: string;
      /** Absolute path of the suppression file holding the entry */
      suppressionFile: string;
      entry: SuppressionFileEntry;
      expired: boolean;
    }
  | {
      source: 'legacy';
      ruleId: string;
      /** Workspace-relative path */
      filePath: string;
      legacy: LegacySuppression;
    };

/** Legacy workspaceState store (read, and cleared by migration). */
export interface SuppressionStore {
  version: number;
  suppressions: LegacySuppression[];
}

/** Result of a suppression operation. */
export interface SuppressionResult {
  success: boolean;
  /** Suppression file written to */
  suppressionFile?: string;
  error?: string;
}

/** Result of migrating legacy suppressions to the shared file. */
export interface MigrationResult {
  migrated: number;
  skipped: number;
  /** Suppression files written */
  files: string[];
}

// ============================================================================
// Constants
// ============================================================================

/** workspaceState key of legacy (pre-shared-file) suppressions */
export const SUPPRESSION_STORAGE_KEY = 'sentriflow.suppressions';

/** Legacy schema version */
export const SUPPRESSION_SCHEMA_VERSION = 1;

/** workspaceState key: the one-time migration prompt was shown */
export const MIGRATION_OFFERED_KEY = 'sentriflow.suppressionsMigrationOffered';

// ============================================================================
// Helper Functions (vscode-dependent)
// ============================================================================

/**
 * Get relative path from workspace root.
 */
export function getRelativePath(uri: vscode.Uri): string {
  return vscode.workspace.asRelativePath(uri, false);
}

// ============================================================================
// Suppression Manager Class
// ============================================================================

export class SuppressionManager implements vscode.Disposable {
  private _context: vscode.ExtensionContext | undefined;
  private _legacy: LegacySuppression[] = [];
  private readonly _store = new SuppressionFileStore();
  private readonly _disposables: vscode.Disposable[] = [];
  private readonly _reportedErrors = new Set<string>();

  // Legacy indexes
  private _legacyFileRule: Set<string> = new Set();
  private _legacyHashRule: Set<string> = new Set();

  private _onDidChange = new vscode.EventEmitter<void>();
  readonly onDidChange = this._onDidChange.event;

  dispose(): void {
    for (const d of this._disposables) d.dispose();
    this._onDidChange.dispose();
  }

  // -------------------------------------------------------------------------
  // Initialization
  // -------------------------------------------------------------------------

  /**
   * Loads legacy suppressions and watches suppression files for changes
   * (edits, git checkouts), so diagnostics follow the committed file.
   */
  async initialize(context: vscode.ExtensionContext): Promise<void> {
    this._context = context;
    this._loadLegacy();

    const watcher = vscode.workspace.createFileSystemWatcher(`**/${SUPPRESSION_FILE_NAME}`);
    const onFileEvent = (): void => {
      // A created/deleted file can change which file a folder uses: drop all.
      this._store.invalidate();
      this._reportFileProblems();
      this._onDidChange.fire();
    };
    this._disposables.push(
      watcher,
      watcher.onDidChange(onFileEvent),
      watcher.onDidCreate(onFileEvent),
      watcher.onDidDelete(onFileEvent),
      vscode.workspace.onDidChangeWorkspaceFolders(() => {
        this._store.invalidate();
        this._onDidChange.fire();
      })
    );
    this._reportFileProblems();
  }

  // -------------------------------------------------------------------------
  // Suppression files
  // -------------------------------------------------------------------------

  /** Suppression file for a document, or undefined outside any workspace folder. */
  getSuppressionFileFor(uri: vscode.Uri): string | undefined {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    return folder ? this._store.locate(folder.uri.fsPath) : undefined;
  }

  /** Suppression file of every workspace folder (deduplicated). */
  private _suppressionFiles(): Array<{ root: string; path: string }> {
    const seen = new Set<string>();
    const out: Array<{ root: string; path: string }> = [];
    for (const folder of vscode.workspace.workspaceFolders ?? []) {
      const path = this._store.locate(folder.uri.fsPath);
      if (seen.has(path)) continue;
      seen.add(path);
      out.push({ root: folder.uri.fsPath, path });
    }
    return out;
  }

  /** Shows invalid suppression files once per distinct error. */
  private _reportFileProblems(): void {
    for (const { path } of this._suppressionFiles()) {
      const state = this._store.load(path);
      if (!state.error) continue;
      const key = `${path}\u0000${state.error}`;
      if (this._reportedErrors.has(key)) continue;
      this._reportedErrors.add(key);
      vscode.window.showWarningMessage(
        `SENTRIFLOW: ${path} is invalid and is ignored: ${state.error}`
      );
    }
  }

  // -------------------------------------------------------------------------
  // Applying suppressions
  // -------------------------------------------------------------------------

  /**
   * Splits rule results into kept and suppressed ones using inline
   * directives and the shared suppression file (same logic as the CLI).
   */
  applyToResults(
    uri: vscode.Uri,
    text: string,
    results: RuleResult[],
    vendor: VendorSchema | undefined,
    ast?: readonly ConfigNode[]
  ): ApplySuppressionsResult {
    return this._store.apply(results, {
      text,
      vendor,
      ast,
      absPath: uri.fsPath,
      suppressionFile: this.getSuppressionFileFor(uri),
    });
  }

  /**
   * Whether a diagnostic is covered by a legacy (workspaceState) suppression.
   * Shared-file and inline suppressions are applied by applyToResults.
   */
  isSuppressed(document: vscode.TextDocument, diagnostic: vscode.Diagnostic): boolean {
    if (this._legacy.length === 0) return false;
    const ruleId = ruleIdOf(diagnostic.code);
    if (!ruleId) return false;

    const filePath = getRelativePath(document.uri);
    if (this._legacyFileRule.has(`${filePath}:${ruleId}`)) return true;

    const lineNumber = diagnostic.range.start.line;
    if (lineNumber < 0 || lineNumber >= document.lineCount) return false;
    const hash = contentHash(document.lineAt(lineNumber).text);
    return this._legacyHashRule.has(`${filePath}:${hash}:${ruleId}`);
  }

  // -------------------------------------------------------------------------
  // Create
  // -------------------------------------------------------------------------

  /** Suppress one finding (matched by its line text) in the shared file. */
  async suppressLine(
    document: vscode.TextDocument,
    lineNumber: number,
    ruleId: string,
    reason: string
  ): Promise<SuppressionResult> {
    if (lineNumber < 0 || lineNumber >= document.lineCount) {
      return { success: false, error: 'Line number out of bounds' };
    }
    return this._add(document.uri, reason, (file) =>
      lineSuppressionEntry(ruleId, file, lineNumber, document.lineAt(lineNumber).text, reason)
    );
  }

  /** Suppress every finding of a rule in a file, in the shared file. */
  async suppressFile(
    document: vscode.TextDocument,
    ruleId: string,
    reason: string
  ): Promise<SuppressionResult> {
    return this._add(document.uri, reason, (file) => fileSuppressionEntry(ruleId, file, reason));
  }

  private _add(
    uri: vscode.Uri,
    reason: string,
    build: (file: string) => SuppressionFileEntry
  ): SuppressionResult {
    if (reason.trim() === '') {
      return { success: false, error: 'A reason is required' };
    }
    const suppressionFile = this.getSuppressionFileFor(uri);
    const file = suppressionFile
      ? relativeToSuppressionFile(suppressionFile, uri.fsPath)
      : undefined;
    if (!suppressionFile || file === undefined) {
      return {
        success: false,
        error: `Open the folder containing this file as a workspace to record suppressions in ${SUPPRESSION_FILE_NAME}`,
      };
    }
    const added = this._store.add(suppressionFile, build(file));
    if (!added) return { success: false, error: 'Suppression already exists' };
    this._onDidChange.fire();
    return { success: true, suppressionFile };
  }

  // -------------------------------------------------------------------------
  // Read
  // -------------------------------------------------------------------------

  /** All suppressions grouped by workspace-relative path. */
  getAllSuppressions(): Map<string, Suppression[]> {
    const byFile = new Map<string, Suppression[]>();
    const push = (s: Suppression): void => {
      const list = byFile.get(s.filePath) ?? [];
      list.push(s);
      byFile.set(s.filePath, list);
    };
    for (const { root, path } of this._suppressionFiles()) {
      const state = this._store.load(path);
      const active = new Set(state.active);
      for (const entry of state.all) {
        push({
          source: 'file',
          ruleId: entry.ruleId,
          filePath: entryDisplayPath(root, path, entry),
          suppressionFile: path,
          entry,
          expired: !active.has(entry),
        });
      }
    }
    for (const legacy of this._legacy) {
      push({ source: 'legacy', ruleId: legacy.ruleId, filePath: legacy.filePath, legacy });
    }
    return byFile;
  }

  getSuppressionCount(): number {
    let count = this._legacy.length;
    for (const { path } of this._suppressionFiles()) {
      count += this._store.load(path).all.length;
    }
    return count;
  }

  getLegacySuppressionCount(): number {
    return this._legacy.length;
  }

  // -------------------------------------------------------------------------
  // Delete
  // -------------------------------------------------------------------------

  async removeSuppression(suppression: Suppression): Promise<boolean> {
    let removed = 0;
    if (suppression.source === 'file') {
      removed = this._store.remove(suppression.suppressionFile, (e) =>
        sameSuppressionEntry(e, suppression.entry)
      );
    } else {
      const target = suppression.legacy;
      const before = this._legacy.length;
      this._legacy = this._legacy.filter(
        (s) =>
          !(
            s.type === target.type &&
            s.filePath === target.filePath &&
            s.ruleId === target.ruleId &&
            s.contentHash === target.contentHash
          )
      );
      removed = before - this._legacy.length;
      if (removed > 0) await this._saveLegacy();
    }
    if (removed > 0) this._onDidChange.fire();
    return removed > 0;
  }

  /** Removes every suppression listed under `filePath` in the Suppressions view. */
  async clearFileSuppressions(filePath: string): Promise<number> {
    let removed = 0;
    for (const { root, path } of this._suppressionFiles()) {
      removed += this._store.remove(path, (e) => entryDisplayPath(root, path, e) === filePath);
    }
    const before = this._legacy.length;
    this._legacy = this._legacy.filter((s) => s.filePath !== filePath);
    if (this._legacy.length !== before) {
      removed += before - this._legacy.length;
      await this._saveLegacy();
    }
    if (removed > 0) this._onDidChange.fire();
    return removed;
  }

  async clearAllSuppressions(): Promise<number> {
    let removed = 0;
    for (const { path } of this._suppressionFiles()) {
      removed += this._store.remove(path, () => true);
    }
    if (this._legacy.length > 0) {
      removed += this._legacy.length;
      this._legacy = [];
      await this._saveLegacy();
    }
    if (removed > 0) this._onDidChange.fire();
    return removed;
  }

  // -------------------------------------------------------------------------
  // Legacy migration
  // -------------------------------------------------------------------------

  /** Whether the one-time migration prompt should be shown. */
  shouldOfferMigration(): boolean {
    return (
      this._legacy.length > 0 &&
      !this._context?.workspaceState.get<boolean>(MIGRATION_OFFERED_KEY, false)
    );
  }

  async markMigrationOffered(): Promise<void> {
    await this._context?.workspaceState.update(MIGRATION_OFFERED_KEY, true);
  }

  /**
   * Moves legacy suppressions into the shared suppression file(s) with the
   * given reason. Migrated ones are removed from workspaceState; ones that
   * cannot be represented stay there (and keep applying).
   */
  async migrateLegacy(reason: string): Promise<MigrationResult> {
    const folders = vscode.workspace.workspaceFolders ?? [];
    const plan = planLegacyMigration(
      this._legacy,
      (s) => {
        // Legacy paths are relative to their workspace folder; pick the folder
        // that has the file, else the first one.
        const folder =
          folders.find((f) => existsSync(vscode.Uri.joinPath(f.uri, s.filePath).fsPath)) ??
          folders[0];
        if (!folder) return undefined;
        return {
          suppressionFile: this._store.locate(folder.uri.fsPath),
          absPath: vscode.Uri.joinPath(folder.uri, s.filePath).fsPath,
        };
      },
      reason
    );

    for (const [path, entries] of plan.entries) {
      for (const entry of entries) this._store.add(path, entry);
    }
    const migrated = new Set(plan.migrated);
    this._legacy = this._legacy.filter((s) => !migrated.has(s));
    await this._saveLegacy();
    await this.markMigrationOffered();
    this._onDidChange.fire();
    return {
      migrated: plan.migrated.length,
      skipped: plan.skipped.length,
      files: [...plan.entries.keys()],
    };
  }

  // -------------------------------------------------------------------------
  // Legacy persistence
  // -------------------------------------------------------------------------

  private _loadLegacy(): void {
    const stored = this._context?.workspaceState.get<SuppressionStore>(SUPPRESSION_STORAGE_KEY);
    this._legacy =
      stored && stored.version === SUPPRESSION_SCHEMA_VERSION ? [...(stored.suppressions ?? [])] : [];
    this._buildLegacyIndexes();
  }

  private async _saveLegacy(): Promise<void> {
    this._buildLegacyIndexes();
    if (!this._context) return;
    const store: SuppressionStore = {
      version: SUPPRESSION_SCHEMA_VERSION,
      suppressions: this._legacy,
    };
    await this._context.workspaceState.update(SUPPRESSION_STORAGE_KEY, store);
  }

  private _buildLegacyIndexes(): void {
    this._legacyFileRule.clear();
    this._legacyHashRule.clear();
    for (const s of this._legacy) {
      if (s.type === 'file') this._legacyFileRule.add(`${s.filePath}:${s.ruleId}`);
      if (s.type === 'line' && s.contentHash) {
        this._legacyHashRule.add(`${s.filePath}:${s.contentHash}:${s.ruleId}`);
      }
    }
  }
}
