/**
 * Suppression Manager Service
 *
 * Suppressions are shared with the CLI:
 * - inline `sentriflow-disable*` comments in the configuration, and
 * - `.sentriflow-suppressions.json` at the workspace folder root (the file
 *   the CLI uses when run from there), which new suppressions are written to
 *   with a required reason.
 */

import * as vscode from 'vscode';
import { SUPPRESSION_FILE_NAME } from '@sentriflow/core';
import type { ScanSuppressions, SuppressionFileEntry } from '@sentriflow/core';

import {
  ALL_RULES,
  canonicalPath,
  fileSuppressionEntry,
  lineSuppressionEntry,
  owningWorkspaceFolder,
  reasonProblem,
  suppressionFileValue,
  sameSuppressionEntry,
} from './suppressionHelpers';
import type { SuppressWrite } from './suppressionHelpers';
import { SuppressionFileStore, entryDisplayPath } from './suppressionStore';
import type { SuppressionFileState, SuppressionScanOptions } from './suppressionStore';

// ============================================================================
// Types
// ============================================================================

/** A suppression shown in the Suppressions view. */
export interface Suppression {
  source: 'file';
  ruleId: string;
  /** Workspace-relative path (or pattern) the entry applies to */
  filePath: string;
  /** Absolute path of the suppression file holding the entry */
  suppressionFile: string;
  entry: SuppressionFileEntry;
  expired: boolean;
}

/** Result of a suppression operation. */
export interface SuppressionResult {
  success: boolean;
  /** Suppression file written to */
  suppressionFile?: string;
  error?: string;
}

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
  private readonly _store = new SuppressionFileStore();
  private readonly _disposables: vscode.Disposable[] = [];
  private readonly _reportedErrors = new Set<string>();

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
   * Watches suppression files for changes (edits, git checkouts), so
   * diagnostics follow the committed file.
   */
  async initialize(): Promise<void> {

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

  /**
   * Suppression file for a document, or undefined outside any workspace
   * folder. The folder is chosen as Suppress... in the Explorer chooses it
   * (`owningWorkspaceFolder`), so both use the same file.
   */
  getSuppressionFileFor(uri: vscode.Uri): string | undefined {
    if (uri.scheme !== 'file') return undefined;
    const roots = (vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath);
    const root = owningWorkspaceFolder(uri.fsPath, roots);
    return root === undefined ? undefined : this._store.locate(root);
  }

  /** Suppression file of a workspace folder, given its path. */
  suppressionFileForRoot(root: string): string {
    return this._store.locate(root);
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
        `SentriFlow: ${path} is invalid and is ignored: ${state.error}`
      );
    }
  }

  // -------------------------------------------------------------------------
  // Applying suppressions
  // -------------------------------------------------------------------------

  /**
   * The suppressions a scan of a document applies: inline directives and the
   * shared suppression file's entries for it (same logic as the CLI). A fresh
   * read bypasses the diagnostics cache and throws on an invalid file.
   */
  scanOptions(uri: vscode.Uri, options?: SuppressionScanOptions): ScanSuppressions {
    return this._store.scanOptions({
      absPath: uri.fsPath,
      suppressionFile: this.getSuppressionFileFor(uri),
    }, options);
  }

  /** Read each applicable suppression file once during a bulk scan. */
  createScanOptionsSnapshot(): (uri: vscode.Uri) => ScanSuppressions {
    const snapshot = new Map<string, SuppressionFileState>();
    return (uri) => this.scanOptions(uri, { fresh: true, snapshot });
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
    const invalid = reasonProblem(reason);
    if (invalid) return { success: false, error: invalid };
    const suppressionFile = this.getSuppressionFileFor(uri);
    // real paths, as the CLI matches them
    const file = suppressionFile
      ? suppressionFileValue(canonicalPath(suppressionFile), canonicalPath(uri.fsPath))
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

  /**
   * Suppress rules for files and folders chosen in the Explorer: one
   * whole-file entry per path and rule (only the `*` entry when `*` is among
   * the rules). Paths already suppressed for a rule are counted as existing.
   * A suppression file that cannot be written (invalid, too large) is left
   * as it is, named in `error` and listed in `failed`; the other files are
   * still written.
   */
  suppressPaths(
    writes: readonly SuppressWrite[],
    ruleIds: readonly string[],
    reason: string
  ): SuppressionResult & { added: number; existing: number; failed: string[] } {
    const invalid = reasonProblem(reason);
    if (invalid) return { success: false, error: invalid, added: 0, existing: 0, failed: [] };
    const ids = ruleIds.some((id) => id.trim() === ALL_RULES)
      ? [ALL_RULES]
      : ruleIds.filter((id, i) => ruleIds.findIndex((o) => o.toUpperCase() === id.toUpperCase()) === i);
    if (ids.length === 0) {
      return { success: false, error: 'Choose at least one rule', added: 0, existing: 0, failed: [] };
    }
    let added = 0;
    let existing = 0;
    const errors: string[] = [];
    const failed: string[] = [];
    for (const write of writes) {
      if (failed.includes(write.suppressionFile)) continue;
      try {
        for (const id of ids) {
          if (this._store.add(write.suppressionFile, fileSuppressionEntry(id, write.file, reason))) added++;
          else existing++;
        }
      } catch (err) {
        failed.push(write.suppressionFile);
        errors.push(`${write.suppressionFile}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (added > 0) this._onDidChange.fire();
    return {
      success: errors.length === 0,
      ...(errors.length > 0 && { error: errors.join('; ') }),
      ...(writes[0] && { suppressionFile: writes[0].suppressionFile }),
      added,
      existing,
      failed,
    };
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
    return byFile;
  }

  getSuppressionCount(): number {
    let count = 0;
    for (const { path } of this._suppressionFiles()) {
      count += this._store.load(path).all.length;
    }
    return count;
  }

  // -------------------------------------------------------------------------
  // Delete
  // -------------------------------------------------------------------------

  async removeSuppression(suppression: Suppression): Promise<boolean> {
    const removed = this._store.remove(suppression.suppressionFile, (e) =>
      sameSuppressionEntry(e, suppression.entry)
    );
    if (removed > 0) this._onDidChange.fire();
    return removed > 0;
  }

  /** Removes every suppression listed under `filePath` in the Suppressions view. */
  async clearFileSuppressions(filePath: string): Promise<number> {
    let removed = 0;
    for (const { root, path } of this._suppressionFiles()) {
      removed += this._store.remove(path, (e) => entryDisplayPath(root, path, e) === filePath);
    }
    if (removed > 0) this._onDidChange.fire();
    return removed;
  }

  async clearAllSuppressions(): Promise<number> {
    let removed = 0;
    for (const { path } of this._suppressionFiles()) {
      removed += this._store.remove(path, () => true);
    }
    if (removed > 0) this._onDidChange.fire();
    return removed;
  }
}
