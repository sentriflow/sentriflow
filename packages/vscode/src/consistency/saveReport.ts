import { extname } from 'node:path';
import * as vscode from 'vscode';
import { isLocalReportFile, ReportWriteError, writeReport } from '../utils/writeReport';
import { consistencyVendors, isConsistencyVendor, type ConsistencyPolicy, type ConsistencyVendor, type PeerPolicy } from '@sentriflow/core';
import { buildFleetReport } from '../../../reports/src/fleet';
import { ExcelLimitError } from '../../../reports/src/xlsx-ooxml';
import { renderFleetHtml } from '../../../reports/src/fleet-html';
import { buildAssessment, type Audience } from '../../../reports/src/model';
import { renderHtml } from '../../../reports/src/html';
import { renderFleetXlsx, renderXlsx } from '../../../reports/src/xlsx';
import { policyFilesAvailable, scopeLabel } from './policyImport';
import type { ConsistencySnapshot } from '../commands/checkConsistency';

const audiences: (vscode.QuickPickItem & { audience: Audience })[] = [
  { audience: 'executive', label: 'Executive', description: 'Summary counts and review priorities',
    detail: 'Omits individual captures and setting values.' },
  { audience: 'anonymised', label: 'Anonymised', description: 'Device-level evidence with aliases',
    detail: 'Masks capture names and values. Counts and relationships remain visible.' },
  { audience: 'internal', label: 'Internal', description: 'File paths, device names, values and source lines',
    detail: 'Includes sensitive evidence. Share only with authorised reviewers.' },
];

const formats = [
  { label: 'HTML', description: 'Standalone report for a browser', extension: 'html' },
  { label: 'Excel', description: 'Workbook for sorting and filtering', extension: 'xlsx' },
];

class ExportError extends Error {}

type ReportScope = 'complete' | 'security' | 'consistency';
type ScopeOption = vscode.QuickPickItem & { scope: ReportScope };
type ExpectationsByVendor = Partial<Record<ConsistencyVendor, ConsistencyPolicy['expected']>>;

export function securityCoverage({ security }: ConsistencySnapshot): string {
  if (!security) return 'Security results unavailable';
  const files = security.input.files;
  const scanned = files.filter(file => file.state === 'scanned').length;
  return (security.input.categoryFiltered ? 'Category filter active' : 'Configured rules') + ' · ' + scanned + ' of ' + files.length + (files.length === 1 ? ' file fully scanned' : ' files fully scanned');
}

function scopeOptions(snapshot: ConsistencySnapshot, expectedByVendor: ExpectationsByVendor, peerPolicy?: PeerPolicy): ScopeOption[] {
  const { groups } = snapshot.report;
  const eligible = groups.reduce((total, group) => total + group.devices, 0);
  const platforms = Object.keys(peerPolicy?.platforms ?? expectedByVendor).filter(isConsistencyVendor);
  const count = peerPolicy?.version === 3
    ? peerPolicy.rules.reduce((total, rule) => total + Object.keys(rule.expected).length, 0)
    : platforms.reduce((total, vendor) => {
    const platform = peerPolicy?.platforms[vendor];
    if (!platform) return total + Object.keys(expectedByVendor[vendor] ?? {}).length;
    return total + Object.keys(platform.expected).length
      + Object.values(platform.groups).reduce((settings, expected) => settings + Object.keys(expected).length, 0);
  }, 0);
  const peers = eligible + ' eligible ' + (eligible === 1 ? 'device' : 'devices');
  const coverage = peerPolicy?.version === 3 ? peers + ' · Five-level hierarchy' : peers + ' in ' + groups.length + (groups.length === 1 ? ' peer group' : ' peer groups');
  const policy = count ? count + (peerPolicy
    ? (count === 1 ? ' policy setting declaration' : ' policy setting declarations')
    : (count === 1 ? ' expected setting' : ' expected settings')) +
    ' · ' + platforms.map(vendor => consistencyVendors[vendor]).join(', ') : 'No policy expectations';
  const consistency: ScopeOption = {
    scope: 'consistency', label: 'Configuration consistency', description: coverage,
    detail: (peerPolicy?.version === 3 ? 'Device requirements and coverage · ' : 'Peer differences and evidence gaps · ') + policy + '.',
  };
  if (!snapshot.security) return [consistency];
  const security: ScopeOption = {
    scope: 'security', label: 'Security assessment', description: securityCoverage(snapshot),
    detail: 'Security findings, priority actions and scan coverage only.',
  };
  const complete: ScopeOption = {
    scope: 'complete', label: 'Complete assessment', description: 'Security and consistency',
    detail: 'Same saved files · ' + coverage + ' · ' + policy + '.',
  };
  // Where no capture qualifies for comparison, lead with the security evidence.
  return eligible ? [complete, security, consistency] : [security, complete, consistency];
}

function renderReport(
  snapshot: ConsistencySnapshot, expectedByVendor: ExpectationsByVendor,
  scope: ReportScope, audience: Audience, excel: boolean, peerPolicy?: PeerPolicy,
): string | Uint8Array {
  const { report, sources, skipped, generatedAt, security } = snapshot;
  const hostnames = new Map<string, string>();
  if (scope !== 'security' && audience === 'internal') {
    for (const [deviceId, { hostname }] of sources) {
      if (hostname) hostnames.set(deviceId, hostname);
    }
  }
  const fleetInput = { report, expectedByVendor, peerPolicy, audience, skipped, hostnames, generatedAt,
    layoutExcluded:snapshot.layoutExcluded,
    layoutGroupBy: peerPolicy?.version === 2 && peerPolicy.grouping.members === snapshot.layout?.members
      ? snapshot.layout?.config.groupBy : undefined };
  if (scope === 'consistency') {
    const fleet = buildFleetReport(fleetInput);
    return excel ? renderFleetXlsx(fleet) : renderFleetHtml(fleet);
  }
  if (!security || security.input.files.length !== security.deviceIds.length) {
    throw new ExportError('Security results unavailable. Refresh captures in a trusted local workspace.');
  }

  // Assessment aliases are shuffled per export. Use the captured file identity to
  // join the two sections, even for duplicate hostnames and excluded captures.
  const byFile = new Map(security.input.files.map((file, i) => [file, security.deviceIds[i]!]));
  const deviceAliases = new Map<string, string>();
  const assessment = buildAssessment({ ...security.input, generatedAt, audience }, {
    onDeviceAlias: (file, alias) => deviceAliases.set(byFile.get(file)!, alias),
  });
  // BulkAssessment also gives out-of-workspace files safe, distinct paths.
  // Carry those labels across sections even if two captures have the same hostname.
  const paths = new Map<string, string>();
  if (scope === 'complete' && audience === 'internal') {
    for (const [file, id] of byFile) {
      if (file.path) paths.set(id, file.path);
    }
  }
  const fleet = scope === 'complete' ? buildFleetReport({ ...fleetInput, deviceAliases, paths }) : undefined;
  return excel ? renderXlsx(assessment, fleet) : renderHtml(assessment, fleet);
}

export async function saveConsistencyReport(
  snapshot: ConsistencySnapshot,
  expectedByVendor: ExpectationsByVendor,
  isCurrent: () => boolean,
  peerPolicy?: PeerPolicy,
): Promise<void> {
  const validate = (): void => {
    if (!policyFilesAvailable(snapshot.scope)) {
      throw new ExportError('Report export requires a trusted local workspace.');
    }
    if (!isCurrent()) throw new ExportError('The consistency review changed. Select Export report again.');
  };

  try {
    validate();
    const options = scopeOptions(snapshot, expectedByVendor, peerPolicy);
    const scope = await vscode.window.showQuickPick(options, {
      title: 'SentriFlow: Choose report scope',
      placeHolder: snapshot.security
        ? `${scopeLabel(snapshot.scope)} · Saved files from ${new Date(snapshot.generatedAt).toLocaleString()}`
        : 'Security results unavailable. Check trust and suppressions, then choose Refresh captures.',
    });
    if (!scope) return;
    validate();
    const audience = await vscode.window.showQuickPick(audiences, {
      title: 'SentriFlow: Choose report audience',
      placeHolder: `${scope.label} · Who will read this report?`,
    });
    if (!audience) return;
    validate();
    const format = await vscode.window.showQuickPick(formats, {
      title: 'SentriFlow: Choose report format',
      placeHolder: `${scope.label} · ${audience.label} · Choose a format to save locally`,
    });
    if (!format) return;
    validate();
    const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri));
    const destination = await vscode.window.showSaveDialog({
      title: 'SentriFlow: Save report',
      saveLabel: 'Save Report',
      filters: { [format.label]: [format.extension] },
      defaultUri: folder && vscode.Uri.joinPath(folder.uri, `sentriflow-${scope.scope}-${audience.audience}.${format.extension}`),
    });
    if (!destination) return;
    validate();
    const path = destination.fsPath;
    if (!isLocalReportFile(destination)) {
      throw new ExportError('Choose a local file for the report.');
    }
    if (extname(path).toLowerCase() !== `.${format.extension}`) {
      throw new ExportError(`Use the .${format.extension} extension for this report.`);
    }
    const content = renderReport(snapshot, expectedByVendor, scope.scope, audience.audience, format.extension === 'xlsx', peerPolicy);
    await writeReport(path, content, validate);
    void vscode.window.showInformationMessage(`SentriFlow: ${scope.label} saved as ${format.label} (${audience.label}).`);
  } catch (error) {
    const message = error instanceof ExportError ? error.message
      : error instanceof ReportWriteError ? (error.reason === 'exists'
        ? 'That file already exists. Choose a new filename for the report.'
        : 'Could not remove the incomplete report. Check the selected destination.')
      : error instanceof ExcelLimitError ? error.message + ' Choose HTML for the complete report.'
      : 'Could not save the report. Choose a new filename in a writable folder.';
    void vscode.window.showWarningMessage(`SentriFlow: ${message}`);
  }
}
