/**
 * Recent editor
 *
 * The editor a scan, vendor or language command acts on. The active text
 * editor when there is one; otherwise (a walkthrough, settings or other
 * non-text tab is active) the text editor that was active last, if its file
 * still has a tab, or the first visible one.
 */

import * as vscode from 'vscode';

let recent: vscode.TextEditor | undefined;

/** Output panels are text editors too, but never a target for these commands. */
function isTarget(editor: vscode.TextEditor | undefined): editor is vscode.TextEditor {
  return editor !== undefined && editor.document.uri.scheme !== 'output';
}

/**
 * Whether a document is shown in an editor tab. VS Code keeps a document open
 * for a while after its tab is closed, so `isClosed` alone is not enough.
 */
function hasTab(document: vscode.TextDocument): boolean {
  const uri = document.uri.toString();
  return vscode.window.tabGroups.all.some((group) =>
    group.tabs.some((tab) => tab.input instanceof vscode.TabInputText && tab.input.uri.toString() === uri)
  );
}

/** Record the active editor; called on activation and on every active editor change. */
export function rememberEditor(editor: vscode.TextEditor | undefined): void {
  if (isTarget(editor)) recent = editor;
}

/** Forget the recorded editor (tests start from a fresh window). */
export function forgetEditor(): void {
  recent = undefined;
}

/** The editor for a scan, vendor or language command, or undefined if none. */
export function editorForCommand(): vscode.TextEditor | undefined {
  const active = vscode.window.activeTextEditor;
  if (isTarget(active)) return active;
  if (recent && !recent.document.isClosed && hasTab(recent.document)) return recent;
  return vscode.window.visibleTextEditors.find(isTarget);
}

/** Whether a command argument is a URI (a notification or quick fix names the file it is about). */
export function isUri(value: unknown): value is vscode.Uri {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as { scheme?: unknown; fsPath?: unknown; toString?: unknown };
  return typeof v.scheme === 'string' && typeof v.fsPath === 'string' && typeof v.toString === 'function';
}

/**
 * The document a vendor command acts on: the open document named by `target`
 * when it is a URI (undefined once that document is closed, never another
 * file), otherwise the document of `editorForCommand()`.
 */
export function documentForCommand(target?: unknown): vscode.TextDocument | undefined {
  if (isUri(target)) {
    const uri = target.toString();
    return vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri && !d.isClosed);
  }
  return editorForCommand()?.document;
}
