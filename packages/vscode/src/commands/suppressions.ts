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
import { SUPPRESSION_FILE_NAME } from '@sentriflow/core';
import { basename } from 'node:path';
import type { Suppression } from '../services/suppressionManager';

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
    validateInput: (v) => (v.trim() === '' ? 'A reason is required' : undefined),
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

      // Trigger rescan for the affected file
      await rescanFileByPath(suppression.filePath);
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
    const count = await state.suppressionManager.clearFileSuppressions(filePath);

    if (count > 0) {
      log(`Cleared ${count} suppression(s) from ${filePath}`);
      vscode.window.showInformationMessage(
        `SentriFlow: Removed ${count} suppression${count !== 1 ? 's' : ''} from file`
      );

      // Trigger rescan for the affected file
      await rescanFileByPath(filePath);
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
      detail: `This removes every entry from the workspace's ${SUPPRESSION_FILE_NAME} (used by the CLI and CI) and any suppressions stored only in this workspace. Inline sentriflow-disable comments are not changed.`,
    },
    'Clear All'
  );

  if (confirm !== 'Clear All') {
    return;
  }

  try {
    // Get all affected files before clearing
    const allSuppressions = state.suppressionManager.getAllSuppressions();
    const affectedFiles = Array.from(allSuppressions.keys());

    const count = await state.suppressionManager.clearAllSuppressions();

    if (count > 0) {
      log(`Cleared all ${count} suppression(s)`);
      vscode.window.showInformationMessage(
        `SentriFlow: Removed all ${count} suppression${count !== 1 ? 's' : ''}`
      );

      // Trigger rescan for all affected files
      for (const filePath of affectedFiles) {
        await rescanFileByPath(filePath);
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to clear suppressions - ${message}`);
    log(`Error clearing all suppressions: ${message}`);
  }
}

// ============================================================================
// Legacy migration
// ============================================================================

/**
 * Command: Move suppressions stored only in this VS Code workspace (older
 * versions) into the shared .sentriflow-suppressions.json, so the CLI and CI
 * honour them too.
 */
export async function cmdMigrateSuppressions(): Promise<void> {
  const state = getState();
  const count = state.suppressionManager.getLegacySuppressionCount();
  if (count === 0) {
    vscode.window.showInformationMessage('SentriFlow: No workspace suppressions to migrate');
    return;
  }

  // No pre-filled text: every migrated entry needs a real reason.
  const reason = await promptReason(
    `Why are the ${count} suppression${count !== 1 ? 's' : ''} being migrated accepted? Recorded with each entry in ${SUPPRESSION_FILE_NAME}.`
  );
  if (!reason) return;

  try {
    const result = await state.suppressionManager.migrateLegacy(reason);
    log(`Migrated ${result.migrated} suppression(s) to ${result.files.join(', ')}`);
    const skipped =
      result.skipped > 0
        ? ` ${result.skipped} could not be migrated (no line text recorded or outside the workspace) and stay in this workspace only.`
        : '';
    vscode.window.showInformationMessage(
      `SentriFlow: Moved ${result.migrated} suppression${result.migrated !== 1 ? 's' : ''} to ${SUPPRESSION_FILE_NAME}. Commit it so the CLI and CI use them.${skipped}`
    );
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === 'file') runScan(doc, false);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`SentriFlow: Failed to migrate suppressions - ${message}`);
    log(`Error migrating suppressions: ${message}`);
  }
}

/**
 * Offers the migration once per workspace when legacy suppressions exist.
 */
export async function offerSuppressionMigration(): Promise<void> {
  const state = getState();
  if (!state.suppressionManager.shouldOfferMigration()) return;
  await state.suppressionManager.markMigrationOffered();
  const count = state.suppressionManager.getLegacySuppressionCount();
  const choice = await vscode.window.showInformationMessage(
    `SentriFlow: ${count} suppression${count !== 1 ? 's are' : ' is'} stored only in this VS Code workspace. Move ${count !== 1 ? 'them' : 'it'} to ${SUPPRESSION_FILE_NAME} so the CLI and CI honour ${count !== 1 ? 'them' : 'it'} too?`,
    'Migrate',
    'Not now'
  );
  if (choice === 'Migrate') {
    await cmdMigrateSuppressions();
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
 * Find and rescan a file by its relative path.
 */
async function rescanFileByPath(filePath: string): Promise<void> {
  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders || workspaceFolders.length === 0) {
    return;
  }

  // Try to find and rescan the document
  for (const folder of workspaceFolders) {
    const uri = vscode.Uri.joinPath(folder.uri, filePath);

    // Check if document is open
    const openDoc = vscode.workspace.textDocuments.find(
      (doc) => doc.uri.toString() === uri.toString()
    );

    if (openDoc) {
      runScan(openDoc, true);
      return;
    }
  }

  // Document not open - clear diagnostics for the file
  // The diagnostics will be recalculated when the file is opened
  for (const folder of workspaceFolders) {
    const uri = vscode.Uri.joinPath(folder.uri, filePath);
    const state = getState();
    state.diagnosticCollection.delete(uri);
  }
}
