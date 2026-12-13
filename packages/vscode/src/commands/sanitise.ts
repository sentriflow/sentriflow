import * as vscode from 'vscode';
import { dirname, join } from 'node:path';
import { isValidVendor } from '@sentriflow/core';
import { documentForCommand } from '../services/recentEditor';
import {
  sanitizeEditorText,
  sanitizeFolderCopies,
  sanitizedCopyExtension,
  writeSanitizedCopy,
} from '../services/sanitisedCopies';
import { getState } from '../state/context';

const REVIEW = 'Replacement values may change credentials, addresses and identifying text. Review every copy before sharing. Use the copies only for review and sharing.';

async function confirmCopies(source: vscode.Uri, folder: boolean): Promise<boolean> {
  const choice = folder ? 'Create Copies' : 'Create Copy';
  const answer = await vscode.window.showWarningMessage(
    folder ? 'SentriFlow: Create sanitised copies from this folder?' : 'SentriFlow: Create a sanitised configuration copy?',
    {
      modal: true,
      detail: `${source.fsPath}\n\n` + (folder
        ? 'SentriFlow writes copies to a new folder with neutral filenames. The source folder stays intact. '
        : 'SentriFlow saves a separate file and leaves the source intact. ') + REVIEW,
    },
    choice
  );
  return answer === choice;
}

async function pickFolder(destination = false): Promise<vscode.Uri | undefined> {
  const selected = await vscode.window.showOpenDialog({
    title: destination ? 'SentriFlow: Choose a destination outside the source folder' : 'SentriFlow: Choose a folder of configurations',
    canSelectFiles: false,
    canSelectFolders: true,
    canSelectMany: false,
  });
  return selected?.[0];
}

export async function cmdSanitiseConfig(target?: vscode.Uri): Promise<void> {
  const active = documentForCommand(target);
  let source = target ?? active?.uri;
  if (!source) {
    const selected = await vscode.window.showOpenDialog({
      title: 'SentriFlow: Choose a configuration to sanitise',
      canSelectFiles: true,
      canSelectFolders: false,
      canSelectMany: false,
    });
    source = selected?.[0];
  }
  if (!source) return;
  if (source.scheme !== 'file' && !(source.scheme === 'untitled' && active)) {
    void vscode.window.showWarningMessage('SentriFlow: Choose a local configuration file to create a copy.');
    return;
  }
  if (!(await confirmCopies(source, false))) return;

  let result: ReturnType<typeof sanitizeEditorText>;
  try {
    const doc = active ?? await vscode.workspace.openTextDocument(source);
    const override = getState().documentVendorOverrides.get(source.toString());
    result = sanitizeEditorText(doc.getText(), override && isValidVendor(override) ? override : undefined);
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not sanitise the configuration. Choose a nonempty local text configuration within the size limit.');
    return;
  }

  const name = `sanitised-config${sanitizedCopyExtension(source.fsPath)}`;
  const destination = await vscode.window.showSaveDialog({
    title: 'SentriFlow: Save a separate sanitised copy',
    saveLabel: 'Save Copy',
    defaultUri: source.scheme === 'file' ? vscode.Uri.file(join(dirname(source.fsPath), name)) : undefined,
  });
  if (!destination) return;
  if (destination.scheme !== 'file') {
    void vscode.window.showWarningMessage('SentriFlow: Choose a local destination for the sanitised copy.');
    return;
  }
  try {
    await writeSanitizedCopy(destination.fsPath, result.text);
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not create the copy. Choose a new filename in a writable folder.');
    return;
  }
  if (result.report.notices.length) {
    void vscode.window.showWarningMessage('SentriFlow: Copy saved. Sanitisation reported a limitation. Check the entire copy before sharing.');
  } else {
    void vscode.window.showInformationMessage('SentriFlow: Sanitised copy saved. Review it before sharing.');
  }
  try {
    await vscode.window.showTextDocument(destination);
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: The copy was saved. Open it from the Explorer to review it.');
  }
}

async function reviewFolderCopies(result: Awaited<ReturnType<typeof sanitizeFolderCopies>>): Promise<void> {
  const items = result.entries.map((entry) => 'output' in entry
    ? {
        label: entry.source,
        description: entry.output,
        detail: entry.needsReview
          ? 'Open the copy. Sanitisation reported a limitation.'
          : 'Open the copy for review.',
        output: entry.output,
      }
    : { label: entry.source, description: 'Skipped', detail: entry.reason, output: undefined });
  const selected = await vscode.window.showQuickPick(items, {
    title: 'SentriFlow: Sanitise Folder Results',
    placeHolder: 'Filter by source, copy name or reason',
    matchOnDescription: true,
    matchOnDetail: true,
  });
  if (result.directory && selected?.output) {
    try {
      await vscode.window.showTextDocument(vscode.Uri.file(join(result.directory, selected.output)));
    } catch {
      void vscode.window.showWarningMessage('SentriFlow: Could not open this copy. Check the output folder.');
    }
  }
}

export async function cmdSanitiseFolder(target?: vscode.Uri): Promise<void> {
  const source = target ?? await pickFolder();
  if (!source) return;
  if (source.scheme !== 'file') {
    void vscode.window.showWarningMessage('SentriFlow: Choose a local folder of configurations.');
    return;
  }
  if (!(await confirmCopies(source, true))) return;
  const parent = await pickFolder(true);
  if (!parent) return;
  if (parent.scheme !== 'file') {
    void vscode.window.showWarningMessage('SentriFlow: Choose a local destination for the sanitised copies.');
    return;
  }

  let result: Awaited<ReturnType<typeof sanitizeFolderCopies>>;
  try {
    result = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: 'SentriFlow: Creating sanitised copies', cancellable: true },
      (_progress, token) => sanitizeFolderCopies(source.fsPath, parent.fsPath, () => token.isCancellationRequested)
    );
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not create sanitised copies. Choose a writable destination outside the source folder.');
    return;
  }

  const summary = `${result.cancelled ? 'Sanitisation cancelled. ' : ''}${result.written} copies saved, ${result.skipped} entries skipped.`;
  const review = result.needsReview ? ` Sanitisation reported a limitation on ${result.needsReview} copies.` : '';
  const message = `SentriFlow: ${summary}${review}${result.written ? ' Review every copy before sharing.' : ''}`;
  const actions = result.directory ? ['Review Copies', 'Show Folder'] : result.entries.length ? ['View Details'] : [];
  const action = result.cancelled || result.skipped || result.needsReview || !result.written
    ? await vscode.window.showWarningMessage(message, ...actions)
    : await vscode.window.showInformationMessage(message, ...actions);
  if (action === 'Review Copies' || action === 'View Details') {
    await reviewFolderCopies(result);
  } else if (action === 'Show Folder' && result.directory) {
    await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(result.directory));
  }
}
