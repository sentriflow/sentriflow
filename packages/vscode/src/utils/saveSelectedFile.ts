import { constants, statSync } from 'node:fs';
import { access, lstat, realpath } from 'node:fs/promises';
import { basename, dirname, relative } from 'node:path';
import * as vscode from 'vscode';
import { REPOSITORY_LAYOUT_FILE } from '@sentriflow/core';
import { isLocalFilePath, isLocalReportFile, ReportWriteError, writeReport } from './writeReport';

interface Inputs {
  scope: readonly vscode.Uri[];
  sources?: ReadonlyMap<string, {uri: vscode.Uri}>;
  discovered?: ReadonlyMap<string, unknown>;
}

// The writer's validation hook is synchronous. Only check filesystem identity
// for plausible aliases, including a not-yet-created file under a linked folder.
export function sameSelectedPath(left: string, right: string): boolean {
  if (!relative(left, right)) return true;
  if (!isLocalFilePath(left) || !isLocalFilePath(right) || basename(left).toLowerCase() !== basename(right).toLowerCase()) return false;
  const stat = (path: string) => statSync(path, {bigint:true, throwIfNoEntry:false});
  let a = stat(left);
  let b = stat(right);
  if (!a && !b && !relative(basename(left), basename(right))) {
    a = stat(dirname(left));
    b = stat(dirname(right));
  }
  return !!a && !!b && a.dev === b.dev && a.ino === b.ino;
}

export function hasUnsavedEdits(path: string): boolean {
  return vscode.workspace.textDocuments.some(doc => doc.isDirty && isLocalReportFile(doc.uri) && sameSelectedPath(path, doc.uri.fsPath));
}

/** Only for the exact URI returned by showSaveDialog, which handles overwrite
 * confirmation. Snapshot the target before slow capture checks or rendering.
 * Derived filenames must use writeReport's exclusive-create default instead. */
export async function saveSelectedFile(
  target: vscode.Uri,
  render: (replacing: boolean) => string | Uint8Array | Promise<string | Uint8Array>,
  validate: () => void,
  inputs: Inputs,
): Promise<void> {
  const path = target.fsPath;
  const check = () => {
    validate();
    if (hasUnsavedEdits(path)) throw new ReportWriteError('dirty');
  };
  if (!isLocalReportFile(target)) throw new ReportWriteError('unsafe');
  check();
  const name = basename(path).toLowerCase();
  if (name === REPOSITORY_LAYOUT_FILE || inputs.discovered?.has(target.toString())) throw new ReportWriteError('input');
  const original = await lstat(path, {bigint: true}).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return undefined;
  });
  if (original) {
    if (!original.isFile() || original.nlink !== 1n || !(original.mode & 0o222n)) throw new ReportWriteError('unsafe');
    await access(path, constants.W_OK);
    // A scan selection can reach the same file through a different parent symlink.
    const candidates = [...inputs.scope, ...Array.from(inputs.sources?.values() ?? [], source => source.uri)]
      .filter(uri => basename(uri.fsPath).toLowerCase() === name);
    if (candidates.length) {
      const resolved = await realpath(path);
      for (const uri of candidates) {
        if (!relative(uri.fsPath, path) || !relative(await realpath(uri.fsPath), resolved)) throw new ReportWriteError('input');
      }
    }
  }
  check();
  await writeReport(path, await render(!!original), check, original);
}
