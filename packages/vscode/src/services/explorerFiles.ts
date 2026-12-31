import * as vscode from 'vscode';
import { ConsistencyPolicyError, matchLayoutExclusion, REPOSITORY_LAYOUT_FILE } from '@sentriflow/core';
import { layoutRelative, layoutResolver, type SavedLayout } from './repositoryLayout';
import {realpath} from 'node:fs/promises';
import * as path from 'node:path';
import { isConfigFile } from '../utils/helpers';
import { FOLDER_SCAN_EXCLUDE } from '../ui/scanCoverage';
import type { ScanCoverageEntry } from '../ui/scanCoverage';

export function explorerSelection(uri?: vscode.Uri, selectedUris?: readonly vscode.Uri[]): vscode.Uri[] {
  const selection = selectedUris?.length ? selectedUris : uri ? [uri] : [];
  return [...new Map(selection.map((target) => [target.toString(), target])).values()];
}

/**
 * Scan files selected directly and discover known config files in selected folders.
 * A selection can include both a folder and files already found under it.
 */
export async function collectFilesToScan(
  uris: readonly vscode.Uri[],
  token: vscode.CancellationToken,
  folderPattern?: string
) {
  const files = new Map<string, vscode.Uri>();
  const excluded = new Map<string, vscode.Uri>();
  const folderPaths = new Map<string, string>();
  const entries: ScanCoverageEntry[] = [];
  const ignored = new Map<string, ScanCoverageEntry>();
  const resolve = layoutResolver();
  let layout: SavedLayout | undefined;
  let layoutRoot: string | undefined;
  const roots = new Map<string,Promise<string>>();
  async function ignore(file: vscode.Uri, saved?: SavedLayout) {
    if (path.posix.basename(file.path) === REPOSITORY_LAYOUT_FILE) return true;
    if (!saved) return false;
    const relative = layoutRelative(saved.root, file.fsPath);
    let rule = relative && matchLayoutExclusion(saved.layout, relative);
    if (!rule) {
      // A symlinked parent can make an archived file appear active. Test both
      // paths, including when the selected repository itself is an alias.
      if (!roots.has(saved.root)) roots.set(saved.root, realpath(saved.root));
      const [root, target] = await Promise.all([roots.get(saved.root)!, realpath(file.fsPath).catch(() => undefined)]);
      if (target) {
        const canonical = layoutRelative(root, target);
        if (!canonical || path.basename(target) === REPOSITORY_LAYOUT_FILE) rule = 'Outside the capture tree';
        else if (canonical !== relative) rule = matchLayoutExclusion(saved.layout, canonical);
      }
    }
    if (!rule) return false;
    ignored.set(file.toString(), {uri:file, status:'Skipped', detail:'Repository layout · ' + rule});
    return true;
  }

  for (const uri of uris) {
    if (token.isCancellationRequested) break;

    try {
      const stat = await vscode.workspace.fs.stat(uri);
      const directory = !!(stat.type & vscode.FileType.Directory);
      const saved = await resolve(uri, directory);
      if (uris.length === 1 && directory) {
        layout = saved;
        layoutRoot = saved?.root ?? uri.fsPath;
      }
      if ((stat.type & vscode.FileType.File) !== 0) {
        if (!await ignore(uri, saved)) files.set(uri.toString(), uri);
      } else if ((stat.type & vscode.FileType.Directory) !== 0) {
        const pattern = new vscode.RelativePattern(uri, folderPattern ?? '**/*');
        const foundFiles = await vscode.workspace.findFiles(pattern, FOLDER_SCAN_EXCLUDE, undefined, token);

        for (const file of foundFiles) {
          const key = file.toString();
          if (path.posix.basename(file.path) === REPOSITORY_LAYOUT_FILE) continue;
          if (folderPattern || isConfigFile(file.path)) {
            if (saved && await ignore(file, saved)) continue;
            files.set(key, file);
            if (!folderPaths.has(key)) folderPaths.set(key, path.posix.relative(uri.path, file.path));
          } else {
            excluded.set(key, file);
          }
        }
      } else {
        const detail = 'Could not determine the file type.';
        entries.push({
          uri, status: 'Discovery failed', detail,
          logLine: `SentriFlow could not scan ${uri.fsPath}: could not determine the file type`,
        });
      }
    } catch (e) {
      if (e instanceof ConsistencyPolicyError) throw e;
      const detail = e instanceof Error ? e.message : String(e);
      entries.push({
        uri, status: 'Discovery failed', detail,
        logLine: `SentriFlow could not access ${uri.fsPath}: ${detail}`,
      });
    }
  }

  const failures = entries.length;
  // An overlapping second selection must not reintroduce an excluded capture.
  for (const [key, entry] of ignored) {
    files.delete(key);
    excluded.delete(key);
    entries.push(entry);
  }
  for (const [key, uri] of excluded) {
    if (files.has(key)) continue;
    entries.push({
      uri,
      status: 'Skipped',
      detail: 'Not a recognized configuration filename. Select directly in the Explorer or use Scan Matching Files to scan it.',
    });
  }
  return { files: [...files.values()], entries, failures, folderPaths, layoutRoot, layout, layoutExcluded:ignored.size };
}
