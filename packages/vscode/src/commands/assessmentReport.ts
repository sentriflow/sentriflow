import { basename, dirname, extname, join } from 'node:path';
import * as vscode from 'vscode';
import { saveSelectedFile } from '../utils/saveSelectedFile';
import { isLocalReportFile, ReportWriteError } from '../utils/writeReport';
import { maskSecretText, RuleEngine, scan } from '@sentriflow/core';
import type { ScanResult, ScanSuppressions } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { isFailedEvaluation } from '../../../reports/src/evaluation';
import { renderHtml } from '../../../reports/src/html';
import { buildAssessment, ReportInputError } from '../../../reports/src/model';
import type { Audience, ReportInput } from '../../../reports/src/model';
import { renderXlsx } from '../../../reports/src/xlsx';
import { ruleSource } from '../services/ruleManager';
import { hasPartialScan, resolveExplicitVendor, unsupportedDetection, unsupportedFormatWarning } from '../services/vendorDetection';
import { getState } from '../state/context';
import { MAX_FILE_SIZE } from '../utils/helpers';

declare const __CORE_VERSION__: string;

const audiences: (vscode.QuickPickItem & { audience: Audience })[] = [
  { label: 'Internal', audience: 'internal', description: 'Device names, findings and remediation' },
  { label: 'Executive', audience: 'executive', description: 'Aggregate findings and remediation priorities' },
  { label: 'Anonymised', audience: 'anonymised', description: 'Device and finding details with generic identifiers' },
];

const formats = [
  { label: 'HTML', extension: 'html', render: renderHtml },
  { label: 'Excel', extension: 'xlsx', render: renderXlsx },
];

const builtinRules = new Set(allRules);

class ReportError extends Error {}

export function canSaveAssessmentReport(scope: readonly vscode.Uri[] = []): boolean {
  return vscode.workspace.isTrusted === true && typeof vscode.env.remoteName !== 'string' && scope.every(isLocalReportFile);
}

async function exportReport(
  capture: () => ReportInput,
  checkSource?: () => void,
  defaultDirectory?: string,
  scope: readonly vscode.Uri[] = [],
): Promise<void> {
  const validate = (): void => {
    if (!canSaveAssessmentReport()) throw new ReportError('Assessment reports require a trusted local workspace.');
    checkSource?.();
  };

  let destination: vscode.Uri;
  try {
    validate();
    const audience = await vscode.window.showQuickPick(audiences, { title: 'SentriFlow: Choose report audience' });
    if (!audience) return;
    validate();
    const format = await vscode.window.showQuickPick(formats, { title: 'SentriFlow: Choose report format' });
    if (!format) return;
    validate();
    const picked = await vscode.window.showSaveDialog({
      title: 'SentriFlow: Save Assessment Report',
      saveLabel: 'Save Report',
      filters: { [format.label]: [format.extension] },
      defaultUri: defaultDirectory === undefined
        ? undefined
        : vscode.Uri.file(join(defaultDirectory, `sentriflow-assessment.${format.extension}`)),
    });
    if (!picked) return;
    validate();
    if (!isLocalReportFile(picked)) {
      throw new ReportError('Choose a local destination for the assessment report.');
    }
    if (extname(picked.fsPath).toLowerCase() !== `.${format.extension}`) {
      throw new ReportError(`Use the .${format.extension} extension for this report.`);
    }
    destination = picked;
    await saveSelectedFile(destination, () => {
      const report = buildAssessment({ ...capture(), audience: audience.audience });
      return format.render(report);
    }, validate, {scope});
  } catch (error) {
    // The model's messages name what it rejected without repeating the values.
    const message = error instanceof ReportError ? error.message
      : error instanceof ReportWriteError ? error.message
      : error instanceof ReportInputError ? `Cannot build the assessment report. ${error.message}`
        : 'Could not save the assessment report. Choose a new filename in a writable folder.';
    void vscode.window.showWarningMessage(`SentriFlow: ${message}`);
    return;
  }

  const action = await vscode.window.showInformationMessage('SentriFlow: Assessment report saved.', 'Open Report');
  if (action === 'Open Report' && canSaveAssessmentReport()) {
    try {
      if (await vscode.env.openExternal(destination)) return;
    } catch {
      // The report is still available at the saved location.
    }
    void vscode.window.showWarningMessage('SentriFlow: Open the saved assessment report from your file manager.');
  }
}

/** Export a completed scan snapshot without reading the active editor. */
export async function saveAssessmentReport(input: ReportInput, scope?: readonly vscode.Uri[]): Promise<void> {
  const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri));
  await exportReport(() => input, undefined, folder?.uri.fsPath, scope);
}

// Explorer scans available for export, least recently used first. Notifications and
// the Coverage view hold only a key, so dismissing them is not needed to free a scan.
const RETAINED_SCANS = 3;
const retainedScans = new Map<number, ReportInput>();
let lastScanKey = 0;

/** Keep a completed scan for export and return its key. Keys are never reused. */
export function retainScanReport(input: ReportInput): number {
  const key = ++lastScanKey;
  retainedScans.set(key, input);
  for (const oldest of retainedScans.keys()) {
    if (retainedScans.size <= RETAINED_SCANS) break;
    retainedScans.delete(oldest);
  }
  return key;
}

/** Forget every retained scan when the extension is deactivated. */
export function clearRetainedScanReports(): void {
  retainedScans.clear();
}

/** Export a retained scan. A scan that is no longer retained is never rescanned or replaced. */
export async function saveRetainedAssessmentReport(key: number, reviewScope?: readonly vscode.Uri[]): Promise<void> {
  const scan = retainedScans.get(key);
  if (!scan) {
    void vscode.window.showWarningMessage('SentriFlow: This scan is no longer available for export. Run the scan again.');
    return;
  }
  if (!canSaveAssessmentReport()) {
    void vscode.window.showWarningMessage('SentriFlow: Assessment reports require a trusted local workspace.');
    return;
  }
  retainedScans.delete(key);
  retainedScans.set(key, scan);
  if (!reviewScope?.length) return saveAssessmentReport(scan);
  // Bulk diagnostics may include unsaved text. Only an explicit new review can
  // compare peers, so never combine a retained scan with a later comparison.
  const choice = await vscode.window.showQuickPick([
    { label: 'Security assessment', action: 'export',
      detail: 'Export this completed scan, including any edits present at scan time.' },
    { label: 'Review security and consistency…', action: 'review',
      detail: 'Run both checks on saved files in this selection. Export a combined report from the review.' },
  ], { title: 'SentriFlow: Generate report', placeHolder: 'Choose the source for this report' });
  if (!choice || !canSaveAssessmentReport()) return;
  if (retainedScans.get(key) !== scan) {
    void vscode.window.showWarningMessage('SentriFlow: This scan is no longer available for export. Run the scan again.');
    return;
  }
  if (choice.action === 'review') {
    await vscode.commands.executeCommand('sentriflow.checkConsistency', undefined, [...reviewScope]);
  } else if (choice.action === 'export') {
    await saveAssessmentReport(scan, reviewScope);
  }
}

function scanDocumentForReport(document: vscode.TextDocument): ReportInput {
  const text = document.getText();
  if (text.length > MAX_FILE_SIZE) {
    throw new ReportError('The configuration exceeds the editor scan size limit.');
  }
  if (!text.trim()) {
    throw new ReportError('The configuration contains no statements to assess.');
  }

  const state = getState();
  const setting = vscode.workspace.getConfiguration('sentriflow', document.uri).get<string>('defaultVendor', 'auto');
  const override = state.documentVendorOverrides.get(document.uri.toString());
  const vendor = resolveExplicitVendor(override, setting)?.option ?? 'auto';
  const rules = ruleSource();
  let failed = false;
  const onFailure = (): void => { failed = true; };
  const engine = new RuleEngine({
    enableTimeoutProtection: true,
    executionOptions: { onTimeout: onFailure, onRuleDisabled: onFailure, onError: onFailure },
  });
  let suppressions: ScanSuppressions;
  try {
    suppressions = state.suppressionManager.scanOptions(document.uri, { fresh: true });
  } catch {
    throw new ReportError('Could not read valid workspace suppressions. Check the suppression file and try again.');
  }
  let result: ScanResult;
  try {
    result = scan(text, { vendor, rules, engine, suppressions });
  } catch {
    throw new ReportError('Could not scan the active configuration. Check the configuration and try again.');
  }
  if (unsupportedFormatWarning(result.warnings) || unsupportedDetection(result.detection.reason)) {
    throw new ReportError('The configuration format is unsupported.');
  }
  const parsedVendor = result.document?.vendor;
  if (!parsedVendor) {
    throw new ReportError('The configuration vendor could not be detected. Use Select Vendor and try again.');
  }
  if (hasPartialScan(result.warnings) || failed
      || result.results.some(isFailedEvaluation)
      || result.suppressed.some(({ result }) => isFailedEvaluation(result))) {
    throw new ReportError('An assessment report requires a complete scan. Check the configuration and scan warnings, then try again.');
  }
  if (!result.document?.firstStatement()) {
    throw new ReportError('The configuration contains no statements to assess.');
  }
  const activeRules = rules.forVendor(parsedVendor.id);
  if (activeRules.length === 0) {
    throw new ReportError('Enable at least one rule for this vendor before generating an assessment report.');
  }

  const metadata = new Map(activeRules.map((rule) => [rule.id, rule.metadata]));
  return {
    generatedAt: new Date().toISOString(),
    version: typeof __CORE_VERSION__ === 'undefined' ? 'unknown' : __CORE_VERSION__,
    ruleCount: activeRules.length,
    trustedRuleIds: new Set(activeRules.filter((rule) => builtinRules.has(rule)).map((rule) => rule.id)),
    guidance: (id) => {
      const rule = metadata.get(id);
      if (!rule) return undefined;
      const title = rule.description && maskSecretText(rule.description);
      const remediation = rule.remediation && maskSecretText(rule.remediation);
      return { title, remediation };
    },
    files: [{
      name: basename(document.uri.fsPath),
      path: vscode.workspace.getWorkspaceFolder(document.uri)
        ? vscode.workspace.asRelativePath(document.uri, false)
        : undefined,
      vendor: parsedVendor.id,
      state: 'scanned',
      results: result.results,
      suppressed: result.suppressed.length,
    }],
  };
}

/** Scan the active editor's current text after the user has picked a destination. */
export async function cmdGenerateAssessmentReport(): Promise<void> {
  const document = vscode.window.activeTextEditor?.document;
  if (!document || !isLocalReportFile(document.uri) || document.isClosed) {
    void vscode.window.showWarningMessage('SentriFlow: Open a saved local configuration to generate an assessment report.');
    return;
  }
  const version = document.version;
  const checkSource = (): void => {
    if (vscode.window.activeTextEditor?.document !== document || document.isClosed || document.version !== version) {
      throw new ReportError('The active configuration changed. Run Generate Assessment Report again.');
    }
  };
  await exportReport(() => scanDocumentForReport(document), checkSource, dirname(document.uri.fsPath), [document.uri]);
}
