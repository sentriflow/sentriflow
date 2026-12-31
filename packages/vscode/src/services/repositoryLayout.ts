import { randomUUID } from 'node:crypto';
import { rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import * as vscode from 'vscode';
import {
  MAX_REPOSITORY_LAYOUT_BYTES as maxBytes, ConsistencyPolicyError, parseRepositoryLayoutJson, REPOSITORY_LAYOUT_FILE, type RepositoryLayout,
} from '@sentriflow/core';
import { readLocalFile } from '../consistency/readLocalFile';
import { isLocalFilePath, isLocalReportFile, writeReport } from '../utils/writeReport';

export interface SavedLayout {
  root: string;
  layout: RepositoryLayout;
  text: string;
}

const invalid = 'Expected a regular UTF-8 JSON file up to 256 KiB.';
const changed = 'The repository layout has changed. Reopen the layout editor and review the latest version.';

export function layoutRelative(root: string, file: string): string | undefined {
  const path = relative(root, file);
  if (!path || path === '..' || path.startsWith('..' + sep) || isAbsolute(path)) return;
  return path.split(sep).join('/');
}

export function localLayoutsAllowed() {
  return vscode.workspace.isTrusted === true && typeof vscode.env.remoteName !== 'string';
}

/** Never search for settings above the open workspace. Outside it, only read the selected folder. */
export function containingWorkspace(folder: string): string | undefined {
  return vscode.workspace.workspaceFolders?.map(({uri}) => uri).filter(isLocalReportFile)
    .map(uri => uri.fsPath).filter(root => root === folder || layoutRelative(root, folder))
    .sort((a, b) => b.length - a.length)[0];
}

export async function readLayout(root: string): Promise<SavedLayout | undefined> {
  const file = join(root, REPOSITORY_LAYOUT_FILE);
  try {
    const bytes = await readLocalFile(file, maxBytes, () => {}, invalid);
    const text = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes);
    return {root, layout:parseRepositoryLayoutJson(text), text};
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    const reason = error instanceof ConsistencyPolicyError ? error.message : invalid;
    throw new ConsistencyPolicyError('Check ' + file + '. ' + reason);
  }
}

/** Resolve once per selected folder, never once per discovered file. */
export function layoutResolver() {
  const cache = new Map<string, Promise<SavedLayout | undefined>>();
  return async (uri: vscode.Uri, directory: boolean) => {
    if (!localLayoutsAllowed() || !isLocalReportFile(uri)) return;
    let dir = directory ? uri.fsPath : dirname(uri.fsPath);
    const workspace = containingWorkspace(dir);
    if (!workspace && !directory) return;
    for (;;) {
      let loaded = cache.get(dir);
      if (!loaded) cache.set(dir, loaded = readLayout(dir));
      const saved = await loaded;
      if (saved || !workspace || workspace === dir || dir === dirname(dir)) return saved;
      dir = dirname(dir);
    }
  };
}

/** New files are exclusive. Replace an existing layout atomically after checking the original and open edits. */
export async function writeLayout(root: string, original: SavedLayout | undefined, layout: RepositoryLayout, validate: () => void) {
  const file = join(root, REPOSITORY_LAYOUT_FILE);
  const text = JSON.stringify(layout, null, 2) + '\n';
  if (Buffer.byteLength(text) > maxBytes) throw new ConsistencyPolicyError('The layout exceeds 256 KiB.');
  const check = () => {
    validate();
    if (!localLayoutsAllowed() || !isLocalFilePath(root)) throw new ConsistencyPolicyError('Open a trusted local workspace.');
    if (vscode.workspace.textDocuments.some(doc => doc.isDirty && doc.uri.fsPath === file)) {
      throw new ConsistencyPolicyError('Save or revert the open layout file first.');
    }
  };
  check();
  if (!original) return writeReport(file, text, check);
  const temp = file + '.' + randomUUID() + '.tmp';
  await writeReport(temp, text, check);
  try {
    if (original.root !== root || (await readLayout(root))?.text !== original.text) throw new ConsistencyPolicyError(changed);
    check();
    await rename(temp, file);
  } catch (error) {
    await unlink(temp).catch(() => {});
    throw error;
  }
}
