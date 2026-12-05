/**
 * Recent editor
 *
 * The editor a scan, vendor or language command acts on. The active text
 * editor when there is one; otherwise (a walkthrough, settings or other
 * non-text tab is active) the text editor that was active last, if its file
 * is still open, or the first visible one.
 */

import * as vscode from 'vscode';

let recent: vscode.TextEditor | undefined;

/** Output panels are text editors too, but never a target for these commands. */
function isTarget(editor: vscode.TextEditor | undefined): editor is vscode.TextEditor {
  return editor !== undefined && editor.document.uri.scheme !== 'output';
}

/** Record the active editor; called on every active editor change. */
export function rememberEditor(editor: vscode.TextEditor | undefined): void {
  if (isTarget(editor)) recent = editor;
}

/** The editor for a scan, vendor or language command, or undefined if none. */
export function editorForCommand(): vscode.TextEditor | undefined {
  const active = vscode.window.activeTextEditor;
  if (isTarget(active)) return active;
  if (recent && !recent.document.isClosed) return recent;
  return vscode.window.visibleTextEditors.find(isTarget);
}
