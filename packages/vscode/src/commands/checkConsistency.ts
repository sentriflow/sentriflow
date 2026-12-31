import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { realpath } from 'node:fs/promises';
import * as vscode from 'vscode';
import {
  analyzeConsistency, ConsistencyPolicyError, layoutMembersFromMatches, mapLayoutPath, type PeerMember, type RepositoryLayout,
  detectVendorWithConfidence,
  extractConsistency,
  formatConsistency,
  isConsistencyVendor,
  scan,
  scanDocument,
} from '@sentriflow/core';
import type { ConfigDocument, ConsistencyDevice, ConsistencyReport, ScanSuppressions } from '@sentriflow/core';
import type { InputFile, ReportInput } from '../../../reports/src/model';
import { evaluateBulkFile } from '../services/bulkEvaluation';
import { layoutRelative } from '../services/repositoryLayout';
import { collectFilesToScan, explorerSelection } from '../services/explorerFiles';
import { hasPartialScan, resolveExplicitVendor, unsupportedDetection, unsupportedFormatWarning } from '../services/vendorDetection';
import { getState } from '../state/context';
import { MAX_FILE_SIZE } from '../utils/helpers';
import { isLocalReportFile } from '../utils/writeReport';
import { canSaveAssessmentReport } from './assessmentReport';
import { BulkAssessment, captureBulkEvidence, type BulkFileEvidence } from './bulkAssessment';

export interface SourceRevision {
  uri: vscode.Uri;
  fingerprint: string;
  hostname?: string;
}

export interface ConsistencySnapshot {
  scope: vscode.Uri[];
  /** File set when the selection was last scanned, including excluded captures. */
  discovered?: ReadonlyMap<string, string | undefined>;
  report: ConsistencyReport;
  devices?: readonly ConsistencyDevice[];
  sources: ReadonlyMap<string, SourceRevision>;
  skipped: number;
  generatedAt: string;
  layoutRoot?: string;
  layoutExcluded?: number;
  layout?: { config: RepositoryLayout; members: PeerMember[]; unresolved: number };
  security?: { input: ReportInput; deviceIds: readonly string[] };
}

const noRules = { forVendor: () => [] };

type SecurityFile = Omit<InputFile, 'name' | 'path'> & { evidence?: BulkFileEvidence };

function assessSecurity(
  document: ConfigDocument,
  vendor: string,
  suppressions: ScanSuppressions,
  categoryFilter: string | undefined,
): SecurityFile {
  const evaluation = evaluateBulkFile(
    (options) => scanDocument(document, options),
    suppressions,
    categoryFilter,
  );
  const partial = hasPartialScan(evaluation.warnings) || evaluation.evaluationIncomplete;
  if (!document.firstStatement()) return { vendor, state: 'partial', results: [] };

  const lineCount = document.lines().length;
  const evidence = captureBulkEvidence(evaluation, (line) => Number.isInteger(line) && line >= 0 && line < lineCount);
  return {
    vendor,
    state: partial ? 'partial' : 'scanned',
    results: evidence.results,
    suppressed: evaluation.suppressedFindings,
    evidence,
  };
}

export function fingerprint(text: string): string {
  return createHash('sha256').update(text.replace(/\r\n/g, '\n')).digest('hex');
}

export function sourceLabel(uri: vscode.Uri): string {
  // File names are untrusted, including in an otherwise plain text report.
  // eslint-disable-next-line no-control-regex
  return vscode.workspace.asRelativePath(uri, true).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '_');
}

export function captureStamp(stat: vscode.FileStat) {
  return [stat.type, stat.size, stat.mtime, stat.ctime].join('/');
}

async function readDevice(
  uri: vscode.Uri,
  deviceId: string,
  localPaths: Set<string>,
  discovered: Map<string, string | undefined>,
  assess?: (document: ConfigDocument, vendor: string, uri: vscode.Uri) => SecurityFile,
): Promise<{ device: ConsistencyDevice; source?: SourceRevision; security?: SecurityFile }> {
  const identity = { deviceId };
  function exclude(reason: string, state: InputFile['state'], vendor?: string) {
    return {
      device: { ...identity, vendor, excluded: reason },
      security: assess ? { vendor, state, results: [] } : undefined,
    };
  }
  const stat = await vscode.workspace.fs.stat(uri);
  discovered.set(uri.toString(), captureStamp(stat));
  if ((stat.type & vscode.FileType.File) === 0 || (stat.type & vscode.FileType.SymbolicLink) !== 0) {
    return exclude('Only regular configuration files can be compared.', 'unsupported');
  }
  if (uri.scheme === 'file' && !uri.authority) {
    const canonical = await realpath(uri.fsPath);
    if (localPaths.has(canonical)) {
      return exclude('Another selected path reaches this capture.', 'unsupported');
    }
    localPaths.add(canonical);
  }
  if (stat.size > MAX_FILE_SIZE * 4) {
    return exclude('Capture exceeds the editor scan limit.', 'tooLarge');
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(await vscode.workspace.fs.readFile(uri));
  } catch {
    return exclude('Could not read the capture as UTF-8 text.', 'error');
  }
  if (text.includes('\0') || !text.trim()) {
    return exclude('Capture is empty or is not a text configuration.', text.includes('\0') ? 'unsupported' : 'noStatements');
  }
  if (text.length > MAX_FILE_SIZE) {
    return exclude('Capture exceeds the editor scan limit.', 'tooLarge');
  }

  const setting = vscode.workspace.getConfiguration('sentriflow', uri).get<string>('defaultVendor', 'auto');
  const explicit = resolveExplicitVendor(getState().documentVendorOverrides.get(uri.toString()), setting);
  const detection = detectVendorWithConfidence(text);
  const vendor = explicit?.option ?? detection?.vendor;
  const uncertain = !explicit && detection.confidence === 'low';
  const uncertainReason = 'Vendor uncertain. Choose the correct vendor and retry.';
  if (!vendor || (uncertain && !assess)) {
    return exclude(uncertainReason,
      detection && unsupportedDetection(detection.reason) ? 'unsupported' : 'undetected', vendor?.id);
  }

  const { document, warnings } = scan(text, { vendor, rules: noRules, suppressions: false });
  if (unsupportedFormatWarning(warnings)) {
    return exclude('Unsupported capture format.', 'unsupported', vendor.id);
  }
  const partial = hasPartialScan(warnings);
  if (!document || (!partial && !document.firstStatement())) {
    return exclude('Capture contains no parsed configuration statements.', 'noStatements', vendor.id);
  }
  const security = assess?.(document, vendor.id, uri);
  // Explorer evaluates rules when detection supplies a vendor. Peer analysis
  // requires a more confident identification before comparing settings.
  if (uncertain || partial) {
    return {
      device: {
        ...identity,
        vendor: vendor.id,
        excluded: uncertain ? uncertainReason : 'Parser reported an incomplete capture. Check a complete export.',
      },
      security,
    };
  }
  if (!isConsistencyVendor(vendor.id)) {
    return { ...exclude('Platform is not supported for consistency checks.', 'unsupported', vendor.id), security };
  }
  try {
    const profile = extractConsistency(document, vendor.id);
    return {
      device: {
        ...identity, vendor: vendor.id, profile,
        ...(explicit && detection.vendor && detection.confidence !== 'low' && detection.vendor.id !== vendor.id
          ? { conflictingVendor: detection.vendor.id } : {}),
      },
      source: profile ? { uri, fingerprint: fingerprint(text), hostname: profile.hostname } : undefined,
      security,
    };
  } catch {
    return { device: { ...identity, excluded: 'Could not read or parse the capture.' }, security };
  }
}

export async function openSource(source: SourceRevision, line?: number, viewColumn?: vscode.ViewColumn): Promise<void> {
  try {
    const document = await vscode.workspace.openTextDocument(source.uri);
    if (fingerprint(document.getText()) !== source.fingerprint) {
      void vscode.window.showWarningMessage('SentriFlow: The editor text differs from the analyzed capture. Save or revert your edits and run the check again.');
      return;
    }
    const selection = line === undefined ? undefined : document.lineAt(line - 1).range;
    await vscode.window.showTextDocument(document, viewColumn ? { selection, viewColumn } : { selection });
  } catch {
    void vscode.window.showWarningMessage('SentriFlow: Could not open the configuration for this result.');
  }
}

// Windows and Linux require separate file and folder pickers.
export async function pickConsistencyScope(policyName?: string): Promise<vscode.Uri[] | undefined> {
  const kind = await vscode.window.showQuickPick([
    { target: 'folder', label: 'Choose a folder…', detail: 'Find saved configurations in this folder and its subfolders.' },
    { target: 'files', label: 'Select files…', detail: 'Compare only the configuration files you select.' },
  ], {
    title: policyName ? `SentriFlow: Choose configurations for ${policyName}` : 'SentriFlow: Check configuration consistency',
    placeHolder: 'Choose devices that should share settings',
  });
  if (!kind) return;
  const folder = kind.target === 'folder';
  const picked = await vscode.window.showOpenDialog({
    title: folder ? 'SentriFlow: Choose a configuration folder' : 'SentriFlow: Select configuration files',
    canSelectFolders: folder, canSelectFiles: !folder, canSelectMany: !folder,
    openLabel: policyName ? 'Select' : 'Check consistency',
  });
  return picked?.length ? explorerSelection(undefined, picked) : undefined;
}

/** Compare the saved Explorer captures within their respective platforms. */
export async function cmdCheckConsistency(uri?: vscode.Uri, selectedUris?: vscode.Uri[]): Promise<ConsistencySnapshot | undefined> {
  const scope = explorerSelection(uri, selectedUris);
  if (!scope.length) {
    void vscode.window.showWarningMessage('SentriFlow: Select peer configuration files or folders in the Explorer.');
    return;
  }

  const result = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: 'SentriFlow: Checking configuration consistency', cancellable: true },
    async (progress, token) => {
      const generatedAt = new Date().toISOString();
      progress.report({ message: 'Discovering configuration files…' });
      const { files, entries, failures, folderPaths, layoutRoot, layout: saved, layoutExcluded } = await collectFilesToScan(scope, token);
      if (token.isCancellationRequested) return;

      // Use the selected capture folder as the inventory root, independent of
      // workspace display labels. For multi-selection use the common parent.
      let root = posix.dirname(scope[0]!.path);
      for (const item of scope.slice(1)) {
        while (root !== '/' && root !== '.' && !item.path.startsWith(root + '/')) root = posix.dirname(root);
      }
      const sameAuthority = scope.every(item => item.scheme === scope[0]!.scheme && item.authority === scope[0]!.authority);
      const relativePath = (file: vscode.Uri) => sameAuthority
        ? (scope.length === 1 ? folderPaths.get(file.toString()) : undefined) ?? posix.relative(root, file.path)
        : undefined;

      const assessment = canSaveAssessmentReport(scope) && files.every(isLocalReportFile)
        ? new BulkAssessment()
        : undefined;
      const { categoryFilter, suppressionManager } = getState();
      const snapshotSuppressions = assessment ? suppressionManager.createScanOptionsSnapshot() : undefined;
      let suppressionFailed = false;
      const assess = snapshotSuppressions ? (document: ConfigDocument, vendor: string, target: vscode.Uri): SecurityFile => {
        let suppressions: ScanSuppressions;
        try {
          suppressions = snapshotSuppressions(target);
        } catch {
          suppressionFailed = true;
          return { vendor, state: 'error', results: [] };
        }
        try {
          return assessSecurity(document, vendor, suppressions, categoryFilter);
        } catch {
          return { vendor, state: 'error', results: [] };
        }
      } : undefined;
      const discovered = new Map<string, string | undefined>(files.map(file => [file.toString(), undefined]));
      const devices: ConsistencyDevice[] = [];
      const sources = new Map<string, SourceRevision>();
      const labels = new Set<string>();
      const localPaths = new Set<string>();
      function deviceLabel(target: vscode.Uri): string {
        const base = sourceLabel(target);
        let label = base;
        for (let suffix = 2; labels.has(label); suffix++) label = `${base} (${suffix})`;
        labels.add(label);
        return label;
      }
      function addSecurityFile(target: vscode.Uri, security: SecurityFile = { state: 'error', results: [] }): void {
        if (!assessment) return;
        const { evidence, ...details } = security;
        assessment.addFile(target, details, folderPaths.get(target.toString()), evidence);
      }

      for (const entry of entries) {
        if (entry.status !== 'Discovery failed') continue;
        devices.push({ deviceId: deviceLabel(entry.uri), excluded: 'Could not discover configuration files at this path.' });
        addSecurityFile(entry.uri);
      }

      for (const [index, file] of files.entries()) {
        if (token.isCancellationRequested) return;
        const deviceId = deviceLabel(file);
        progress.report({ message: `${index + 1}/${files.length}: ${deviceId}`, increment: 100 / files.length });
        let security: SecurityFile | undefined;
        try {
          const { device, source, security: captured } = await readDevice(file, deviceId, localPaths, discovered, assess);
          devices.push({ ...device, path: relativePath(file) });
          if (source) sources.set(deviceId, source);
          security = captured;
        } catch {
          devices.push({ deviceId, path: relativePath(file), excluded: 'Could not read or parse the capture.' });
        }
        addSecurityFile(file, security);
      }
      if (token.isCancellationRequested) return;
      // A subfolder review uses folder-relative policy identities but extracts attributes from the repository root.
      let layout: ConsistencySnapshot['layout'];
      if (saved) {
        const identities = new Map(files.flatMap(file => {
          const full = layoutRelative(saved.root, file.fsPath);
          const path = relativePath(file);
          return full && path ? [[full, path] as const] : [];
        }));
        const mapped = [...identities.keys()].sort().map(path => mapLayoutPath(saved.layout, path));
        const members = layoutMembersFromMatches(mapped).map(member => ({...member, path: identities.get(member.path)!}));
        const unresolved = mapped.filter(row => row.status !== 'mapped').length;
        layout = {config:saved.layout, members, unresolved};
      }
      return {
        devices, layout, layoutRoot, layoutExcluded,
        discovered,
        report: analyzeConsistency(devices),
        sources,
        skipped: entries.filter((entry) => entry.status === 'Skipped').length - layoutExcluded,
        generatedAt,
        security: assessment && !suppressionFailed && canSaveAssessmentReport() ? {
          input: Object.freeze({ ...assessment.finish(failures, Boolean(categoryFilter), layoutExcluded), generatedAt }),
          deviceIds: Object.freeze(devices.map(({ deviceId }) => deviceId)),
        } : undefined,
      };
    },
  ).then(value => value, (error: unknown) => {
    if (!(error instanceof ConsistencyPolicyError)) throw error;
    void vscode.window.showErrorMessage(`SentriFlow: Check stopped. ${error.message}`);
    return null;
  });

  if (result === null) return;
  if (!result) {
    void vscode.window.showInformationMessage('SentriFlow: Configuration consistency check cancelled.');
    return;
  }

  return { ...result, scope };
}

/** Emit the effective comparison only after group membership and policy modes have been resolved. */
export function printConsistency({ report, skipped, layoutExcluded }: ConsistencySnapshot): void {
  const { outputChannel } = getState();
  outputChannel.appendLine(`\n${formatConsistency(report)}`);
  if (layoutExcluded) outputChannel.appendLine('Excluded by repository layout: ' + layoutExcluded);
  if (skipped) {
    const count = skipped === 1 ? '1 file' : `${skipped} files`;
    outputChannel.appendLine(`Skipped ${count} with unrecognized configuration names during folder discovery. Select a capture directly to include it.`);
  }
  outputChannel.appendLine('Use captures from similar devices with comparable roles. Review intentional exceptions before changing a configuration.');
}
