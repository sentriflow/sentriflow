import * as vscode from 'vscode';

export const FOLDER_SCAN_EXCLUDE = '**/node_modules/**';

export interface ScanCoverageEntry {
  uri: vscode.Uri;
  status: 'Analyzed' | 'Partial' | 'Skipped' | 'Not reached' | 'Discovery failed';
  detail: string;
  selectVendor?: boolean;
  logLine?: string;
}

interface CoverageItem extends vscode.QuickPickItem {
  run?: () => Promise<void>;
}

function fileAction(entry: ScanCoverageEntry): (() => Promise<void>) | undefined {
  if (entry.status === 'Discovery failed') return undefined;

  return async () => {
    try {
      if (entry.selectVendor) {
        await vscode.window.showTextDocument(entry.uri);
        await vscode.commands.executeCommand('sentriflow.selectVendor', entry.uri);
      } else {
        await vscode.commands.executeCommand('vscode.open', entry.uri);
      }
    } catch {
      vscode.window.showWarningMessage(`SentriFlow: Could not open ${entry.uri.fsPath}. Check access and retry the scan.`);
    }
  };
}

export async function showScanCoverage(
  scope: readonly vscode.Uri[],
  folderPattern: string | undefined,
  entries: readonly ScanCoverageEntry[],
  retry: (target?: vscode.Uri) => Promise<void>,
  generateReport?: () => Promise<void>,
): Promise<void> {
  const discovery = folderPattern ? `matching ${folderPattern}` : 'with recognized configuration filenames';
  const items: CoverageItem[] = [{
    label: 'Retry Scan',
    detail: `Scans selected files and discovers files ${discovery} in selected folders, excluding node_modules.`,
    run: retry,
  }];

  if (generateReport) {
    items.push({
      label: 'Generate Report',
      detail: 'Export this security scan or start a combined review of saved configurations.',
      run: generateReport,
    });
  }
  for (const target of scope) {
    items.push({
      label: vscode.workspace.asRelativePath(target),
      description: 'Selected',
      detail: 'Retry this path',
      run: () => retry(target),
    });
  }
  for (const entry of entries) {
    const action = entry.selectVendor ? 'Open, select vendor and scan' : 'Open file';
    const run = fileAction(entry);
    items.push({
      label: vscode.workspace.asRelativePath(entry.uri),
      description: entry.status,
      detail: run ? `${entry.detail} · ${action}` : entry.detail,
      run,
    });
  }

  const selected = await vscode.window.showQuickPick(items, {
    title: 'SentriFlow: Scan Coverage',
    placeHolder: 'Filter paths or outcomes. Select a file to act on it.',
    matchOnDescription: true,
    matchOnDetail: true,
  });
  await selected?.run?.();
}
