import * as vscode from 'vscode';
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
): Promise<{ files: vscode.Uri[]; entries: ScanCoverageEntry[]; failures: number; folderPaths: Map<string, string> }> {
  const files = new Map<string, vscode.Uri>();
  const excluded = new Map<string, vscode.Uri>();
  const folderPaths = new Map<string, string>();
  const entries: ScanCoverageEntry[] = [];

  for (const uri of uris) {
    if (token.isCancellationRequested) break;

    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if ((stat.type & vscode.FileType.File) !== 0) {
        files.set(uri.toString(), uri);
      } else if ((stat.type & vscode.FileType.Directory) !== 0) {
        const pattern = new vscode.RelativePattern(uri, folderPattern ?? '**/*');
        const foundFiles = await vscode.workspace.findFiles(pattern, FOLDER_SCAN_EXCLUDE, undefined, token);

        for (const file of foundFiles) {
          const key = file.toString();
          if (folderPattern || isConfigFile(file.path)) {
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
      const detail = e instanceof Error ? e.message : String(e);
      entries.push({
        uri, status: 'Discovery failed', detail,
        logLine: `SentriFlow could not access ${uri.fsPath}: ${detail}`,
      });
    }
  }

  const failures = entries.length;
  for (const [key, uri] of excluded) {
    if (files.has(key)) continue;
    entries.push({
      uri,
      status: 'Skipped',
      detail: 'Not a recognized configuration filename. Select directly in the Explorer or use Scan Matching Files to scan it.',
    });
  }
  return { files: [...files.values()], entries, failures, folderPaths };
}
