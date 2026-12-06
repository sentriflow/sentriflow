/**
 * Suppression Commands
 *
 * Commands for managing diagnostic suppressions.
 * Includes commands for suppressing occurrences, file-level suppressions,
 * and removing/clearing suppressions.
 */

import * as vscode from 'vscode';
import { getState } from '../state/context';
import { runScan } from '../services/scanner';
import { SUPPRESSION_FILE_NAME, matchSuppressionGlob } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { basename } from 'node:path';
import type { Suppression } from '../services/suppressionManager';
import { ruleIdOf } from '../services/diagnosticCode';
import { getRuleById } from '../services/ruleManager';
import { isUri } from '../services/recentEditor';
import {
  ALL_RULES,
  canonicalPath,
  coveredByWrites,
  planPathSuppressions,
  reasonProblem,
  relativeToSuppressionFile,
  rulesWithFindings,
  suppressPathsMessage,
  withoutSuppressedFindings,
} from '../services/suppressionHelpers';
import type { SuppressTarget } from '../services/suppressionHelpers';

// ============================================================================
// Logging Helpers
// ============================================================================

/**
 * Log a debug message to the output channel.
 */
function log(message: string): void {
  const state = getState();
  if (state.debugMode) {
    state.outputChannel.appendLine(`[DEBUG] ${message}`);
  }
}

/**
 * Suppressions are recorded in the suppression file of the workspace folder
 * holding the document. With no such folder (a single file opened), say so
 * before asking for a reason. Returns whether the suppression can be recorded.
 */
function checkSuppressionFolder(document: vscode.TextDocument): boolean {
  if (getState().suppressionManager.getSuppressionFileFor(document.uri) !== undefined) return true;
  vscode.window.showWarningMessage(folderNeededText(basename(document.uri.fsPath)));
  return false;
}

/** The message shown when a suppression has no workspace folder to go to. */
export function folderNeededText(fileName: string): string {
  return `SentriFlow: To suppress findings in ${fileName}, open the folder that holds it (File > Open Folder...). Suppressions are saved in ${SUPPRESSION_FILE_NAME} at the root of that folder.`;
}

/**
 * Asks for the (required) reason recorded with a suppression.
 * Returns undefined when the user cancels.
 */
async function promptReason(prompt: string): Promise<string | undefined> {
  const reason = await vscode.window.showInputBox({
    title: 'SentriFlow: Suppression reason',
    prompt,
    placeHolder: 'e.g. Lab router, no AAA server available',
    ignoreFocusOut: true,
    validateInput: (v) => reasonProblem(v),
  });
  return reason?.trim() || undefined;
}

// ============================================================================
// Suppress Commands (US1 & US2)
// ============================================================================

/**
 * Arguments passed to suppress commands via command links.
 */
interface SuppressCommandArgs {
  ruleId: string;
  filePath: string;
  lineNumber: number;
}

/**
 * Command: Suppress a specific diagnostic occurrence on a line.
 * Called from hover tooltip or code action.
 */
export async function cmdSuppressOccurrence(args: SuppressCommandArgs): Promise<void> {
  const state = getState();
  const editor = vscode.window.activeTextEditor;

  if (!editor) {
    vscode.window.showErrorMessage('SentriFlow: No active editor');
    return;
  }

  // Verify the active editor matches the expected file to prevent race conditions
  const currentFilePath = vscode.workspace.asRelativePath(editor.document.uri);
  if (currentFilePath !== args.filePath) {
    vscode.window.showErrorMessage('SentriFlow: File has changed, please try again');
    return;
  }

  if (!checkSuppressionFolder(editor.document)) return;

  const reason = await promptReason(
    `Why is ${args.ruleId} on line ${args.lineNumber + 1} accepted? Recorded in ${SUPPRESSION_FILE_NAME}.`
  );
  if (!reason) return;

  try {
    const result = await state.suppressionManager.suppressLine(
      editor.document,
      args.lineNumber,
      args.ruleId,
      reason
    );

    if (result.success) {
      log(`Suppressed ${args.ruleId} at line ${args.lineNumber + 1}`);
      // Close the hover popup so it refreshes with updated diagnostics
      vscode.commands.executeCommand('editor.action.hideHover');
      // Trigger rescan to update diagnostics immediately
      runScan(editor.document, true);
    } else {
      vscode.window.showWarningMessage(
        `SentriFlow: ${result.error || 'Failed to suppress occurrence'}`
      );
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to suppress - ${message}`);
    log(`Error suppressing occurrence: ${message}`);
  }
}

/**
 * Command: Suppress all occurrences of a rule in the current file.
 * Called from hover tooltip or code action.
 */
export async function cmdSuppressRuleInFile(args: { ruleId: string; filePath: string }): Promise<void> {
  const state = getState();
  const editor = vscode.window.activeTextEditor;

  if (!editor) {
    vscode.window.showErrorMessage('SentriFlow: No active editor');
    return;
  }

  // Verify the active editor matches the expected file to prevent race conditions
  const currentFilePath = vscode.workspace.asRelativePath(editor.document.uri);
  if (currentFilePath !== args.filePath) {
    vscode.window.showErrorMessage('SentriFlow: File has changed, please try again');
    return;
  }

  if (!checkSuppressionFolder(editor.document)) return;

  const reason = await promptReason(
    `Why is ${args.ruleId} accepted for this whole file? Recorded in ${SUPPRESSION_FILE_NAME}.`
  );
  if (!reason) return;

  try {
    const result = await state.suppressionManager.suppressFile(
      editor.document,
      args.ruleId,
      reason
    );

    if (result.success) {
      log(`Suppressed ${args.ruleId} in file ${editor.document.fileName}`);
      // Close the hover popup so it refreshes with updated diagnostics
      vscode.commands.executeCommand('editor.action.hideHover');
      // Trigger rescan to update diagnostics immediately
      runScan(editor.document, true);
    } else {
      vscode.window.showWarningMessage(
        `SentriFlow: ${result.error || 'Failed to suppress rule in file'}`
      );
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to suppress - ${message}`);
    log(`Error suppressing rule in file: ${message}`);
  }
}

// ============================================================================
// Suppress from the Explorer
// ============================================================================

/** The detail of the "All rules" item: what it hides, and the alternative. */
export const ALL_RULES_DETAIL =
  'Hides every SentriFlow finding for these paths, also from rules added later. If the files should not be checked at all, leave them out of your scans instead.';

interface RulePick extends vscode.QuickPickItem {
  ruleId?: string;
}

/** The rule ids of the SentriFlow findings in each file, from the diagnostics shown now. */
function currentFindings(): Array<{ absPath: string; ruleIds: string[] }> {
  const out: Array<{ absPath: string; ruleIds: string[] }> = [];
  getState().diagnosticCollection.forEach((uri, diagnostics) => {
    if (uri.scheme !== 'file') return;
    const ruleIds: string[] = [];
    for (const d of diagnostics) {
      if (d.source !== 'SentriFlow') continue;
      const id = ruleIdOf(d.code);
      if (id !== undefined) ruleIds.push(id);
    }
    if (ruleIds.length > 0) out.push({ absPath: uri.fsPath, ruleIds });
  });
  return out;
}

/**
 * The rules to offer: first the rules with findings under the targets (with
 * how many), then "All rules", then the other built-in rules.
 */
function rulePicks(targets: readonly SuppressTarget[]): RulePick[] {
  const found = rulesWithFindings(currentFindings(), targets);
  const listed = new Set(found.map((f) => f.ruleId.toUpperCase()));
  const items: RulePick[] = found.map((f) => {
    const description = getRuleById(f.ruleId)?.metadata.description;
    return {
      label: f.ruleId,
      description: `${f.findings} finding${f.findings === 1 ? '' : 's'}`,
      ...(description && { detail: description }),
      ruleId: f.ruleId,
    };
  });
  if (items.length > 0) items.push({ label: '', kind: vscode.QuickPickItemKind.Separator });
  items.push(
    { label: 'All rules', detail: ALL_RULES_DETAIL, ruleId: ALL_RULES },
    { label: 'Other built-in rules', kind: vscode.QuickPickItemKind.Separator }
  );
  for (const rule of allRules) {
    if (listed.has(rule.id.toUpperCase())) continue;
    items.push({
      label: rule.id,
      ...(rule.metadata.description && { description: rule.metadata.description }),
      ruleId: rule.id,
    });
  }
  return items;
}

/** Explorer targets from the command arguments: the selection, else the clicked item. */
function explorerUris(uri: unknown, selected: unknown): vscode.Uri[] {
  const list = Array.isArray(selected) && selected.length > 0 ? (selected as unknown[]) : [uri];
  return list.filter(isUri);
}

/**
 * Command: SentriFlow: Suppress... in the Explorer context menu, for config
 * files, folders and workspace roots, one or several. Asks for the rules and
 * a reason, then writes one whole-file entry per path and rule to the
 * suppression file of the workspace folder that owns each path.
 * @param uri - The right-clicked item
 * @param selected - All selected items (includes the clicked one)
 */
export async function cmdSuppressInExplorer(uri?: unknown, selected?: unknown): Promise<void> {
  const state = getState();
  const uris = explorerUris(uri, selected);
  if (uris.length === 0) {
    vscode.window.showWarningMessage('SentriFlow: Choose a file or folder in the Explorer to suppress findings for.');
    return;
  }

  const folders = vscode.workspace.workspaceFolders ?? [];
  if (folders.length === 0) {
    vscode.window.showWarningMessage(folderNeededText(uris.map((u) => basename(u.fsPath)).join(', ')));
    return;
  }

  const targets: SuppressTarget[] = [];
  const unreadable: string[] = [];
  for (const u of uris) {
    try {
      const stat = await vscode.workspace.fs.stat(u);
      targets.push({ absPath: u.fsPath, isDirectory: (stat.type & vscode.FileType.Directory) !== 0 });
    } catch (err) {
      unreadable.push(basename(u.fsPath));
      log(`Cannot read ${u.fsPath}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (unreadable.length > 0) {
    vscode.window.showWarningMessage(`SentriFlow: Not suppressed, cannot be read: ${unreadable.join(', ')}`);
  }

  const roots = folders.map((f) => f.uri.fsPath);
  const plan = planPathSuppressions(targets, roots, (root) =>
    state.suppressionManager.suppressionFileForRoot(root)
  );
  if (plan.refused.length > 0) {
    vscode.window.showWarningMessage(
      `SentriFlow: Not suppressed, outside every workspace folder: ${plan.refused.map((p) => basename(p)).join(', ')}`
    );
  }
  if (plan.writes.length === 0) return;

  const accepted = targets.filter((t) => !plan.refused.includes(t.absPath));
  const files = plan.writes.map((w) => w.file);
  const where = files.join(', ');
  const picked = await vscode.window.showQuickPick(rulePicks(accepted), {
    title: 'SentriFlow: Suppress Findings',
    placeHolder: `Rules to suppress for ${where}`,
    canPickMany: true,
    matchOnDescription: true,
    ignoreFocusOut: true,
  });
  const ruleIds = (picked ?? []).flatMap((p) => (p.ruleId === undefined ? [] : [p.ruleId]));
  if (ruleIds.length === 0) return;

  const all = ruleIds.includes(ALL_RULES);
  const reason = await promptReason(
    all
      ? `Why are all findings accepted for ${where}? Recorded in ${SUPPRESSION_FILE_NAME}.`
      : `Why ${ruleIds.length === 1 ? 'is' : 'are'} ${ruleIds.join(', ')} accepted for ${where}? Recorded in ${SUPPRESSION_FILE_NAME}.`
  );
  if (!reason) return;

  // With All rules among them, only the * entry is written, and the message says "all rules"
  const result = state.suppressionManager.suppressPaths(plan.writes, ruleIds, reason);
  const written = plan.writes.filter((w) => !result.failed.includes(w.suppressionFile));
  if (result.added > 0 || result.existing > 0) {
    const writtenFiles = written.map((w) => w.file);
    log(`Suppressed ${all ? ALL_RULES : ruleIds.join(', ')} for ${writtenFiles.join(', ')}`);
    vscode.window.showInformationMessage(suppressPathsMessage(ruleIds, writtenFiles, result));
  }
  if (!result.success) {
    vscode.window.showErrorMessage(`SentriFlow: Failed to suppress - ${result.error ?? 'unknown error'}`);
  }
  if (result.added === 0) return;

  // Files that are not open keep the diagnostics of their last (Explorer)
  // scan: drop the findings the new entries hide. Open documents are
  // rescanned through the suppression manager's change event.
  const updates: Array<[vscode.Uri, vscode.Diagnostic[]]> = [];
  state.diagnosticCollection.forEach((u, diagnostics) => {
    if (u.scheme !== 'file' || !coveredByWrites(u.fsPath, written, roots)) return;
    const kept = withoutSuppressedFindings(diagnostics, ruleIds);
    if (kept.length !== diagnostics.length) updates.push([u, kept]);
  });
  for (const [u, kept] of updates) state.diagnosticCollection.set(u, kept);
}

// ============================================================================
// Remove Commands (US3)
// ============================================================================

/**
 * Tree item interface for type checking.
 * Matches the SuppressionTreeItem class from SuppressionsTreeProvider.
 */
interface SuppressionTreeItem {
  suppression?: Suppression;
  filePath?: string;
}

/**
 * Command: Remove a specific suppression.
 * Called from TreeView inline action. Receives a SuppressionTreeItem.
 */
export async function cmdRemoveSuppression(item: SuppressionTreeItem): Promise<void> {
  const state = getState();

  // Extract suppression from tree item
  const suppression = item.suppression;
  if (!suppression) {
    vscode.window.showErrorMessage('SentriFlow: Invalid suppression item');
    return;
  }

  try {
    const removed = await state.suppressionManager.removeSuppression(suppression);

    if (removed) {
      log(`Removed suppression: ${suppression.ruleId} in ${suppression.filePath}`);

      // Scan again the files the entry applied to, open or not
      await rescanAfterRemoval([suppression]);
    } else {
      vscode.window.showWarningMessage('SentriFlow: Suppression not found');
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to remove suppression - ${message}`);
    log(`Error removing suppression: ${message}`);
  }
}

/**
 * Command: Clear all suppressions for a file.
 * Called from TreeView inline action on file node. Receives a SuppressionTreeItem.
 */
export async function cmdClearFileSuppressions(item: SuppressionTreeItem): Promise<void> {
  const state = getState();

  // Extract filePath from tree item
  const filePath = item.filePath;
  if (!filePath) {
    vscode.window.showErrorMessage('SentriFlow: Invalid file item');
    return;
  }

  try {
    const removed = state.suppressionManager.getAllSuppressions().get(filePath) ?? [];
    const count = await state.suppressionManager.clearFileSuppressions(filePath);

    if (count > 0) {
      log(`Cleared ${count} suppression(s) from ${filePath}`);
      vscode.window.showInformationMessage(
        `SentriFlow: Removed ${count} suppression${count !== 1 ? 's' : ''} from file`
      );

      // Scan again the files the entries applied to, open or not
      await rescanAfterRemoval(removed);
    } else {
      vscode.window.showInformationMessage('SentriFlow: No suppressions to clear in this file');
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to clear suppressions - ${message}`);
    log(`Error clearing file suppressions: ${message}`);
  }
}

/**
 * Command: Clear all suppressions in the workspace.
 * Called from TreeView title action.
 */
export async function cmdClearAllSuppressions(): Promise<void> {
  const state = getState();

  // Confirm before clearing all
  const totalCount = state.suppressionManager.getSuppressionCount();
  if (totalCount === 0) {
    vscode.window.showInformationMessage('SentriFlow: No suppressions to clear');
    return;
  }

  const confirm = await vscode.window.showWarningMessage(
    `SentriFlow: Clear all ${totalCount} suppression${totalCount !== 1 ? 's' : ''}?`,
    {
      modal: true,
      detail: `This removes every entry from the workspace's ${SUPPRESSION_FILE_NAME} (used by the CLI and CI). Inline sentriflow-disable comments are not changed.`,
    },
    'Clear All'
  );

  if (confirm !== 'Clear All') {
    return;
  }

  try {
    // The entries, before clearing: the files they applied to are scanned again
    const removed = [...state.suppressionManager.getAllSuppressions().values()].flat();

    const count = await state.suppressionManager.clearAllSuppressions();

    if (count > 0) {
      log(`Cleared all ${count} suppression(s)`);
      vscode.window.showInformationMessage(
        `SentriFlow: Removed all ${count} suppression${count !== 1 ? 's' : ''}`
      );

      await rescanAfterRemoval(removed);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to clear suppressions - ${message}`);
    log(`Error clearing all suppressions: ${message}`);
  }
}

/**
 * Command: Focus the Suppressions TreeView.
 */
export function cmdFocusSuppressionsView(): void {
  vscode.commands.executeCommand('sentriflowSuppressions.focus');
}

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * After suppressions were removed: scan again every file showing diagnostics
 * that one of them applied to, as a scan matches entries, so the findings it
 * hid come back at once. Files that are not open (scanned from the Explorer)
 * are read from disk. Like scans on edit, this shows nothing.
 */
async function rescanAfterRemoval(
  removed: ReadonlyArray<Pick<Suppression, 'suppressionFile' | 'entry'>>
): Promise<void> {
  if (removed.length === 0) return;
  const state = getState();
  const uris: vscode.Uri[] = [];
  state.diagnosticCollection.forEach((uri) => {
    if (uri.scheme !== 'file') return;
    const applied = removed.some((r) => {
      const rel = relativeToSuppressionFile(canonicalPath(r.suppressionFile), canonicalPath(uri.fsPath));
      return rel !== undefined && matchSuppressionGlob(r.entry.file, rel);
    });
    if (applied) uris.push(uri);
  });
  for (const uri of uris) {
    try {
      const open = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
      runScan(open ?? (await vscode.workspace.openTextDocument(uri)), true);
    } catch (err) {
      log(`Cannot rescan ${uri.fsPath}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}
