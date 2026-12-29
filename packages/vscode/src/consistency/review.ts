import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import {
  compareConsistencyCheck, consistencyDimensions, consistencyLabels, consistencyVendors, ConsistencyPolicyError,
  isConsistencyVendor, parseConsistencyPolicy, sameConsistencyValues, type ConsistencyPolicy, type ConsistencyVendor,
} from '@sentriflow/core';
import { cmdCheckConsistency, openSource, pickConsistencyScope, type ConsistencySnapshot } from '../commands/checkConsistency';
import { explorerSelection } from '../services/explorerFiles';
import { isLocalReportFile, ReportWriteError, writeReport } from '../utils/writeReport';
import { PolicyBindings, policyFilesAvailable, policyInfo, requirePolicyFiles, scopeLabel, type AttachedPolicy } from './policyImport';
import { consistencyHtml } from './report';
import { saveConsistencyReport, securityCoverage } from './saveReport';
import { reviewTree, type ReviewItem } from './tree';

type Expected = ConsistencyPolicy['expected'];
type ExpectationsByVendor = Partial<Record<ConsistencyVendor, Expected>>;
type ExportMode = 'selected' | 'merged';
const supportedVendors = Object.keys(consistencyVendors).filter(isConsistencyVendor);

function groupFor(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor | undefined) {
  return snapshot.report.groups.find(group => group.vendor === vendor);
}

async function savePolicy(
  snapshot: ConsistencySnapshot, vendor: ConsistencyVendor, expected: Expected, mode: ExportMode, isCurrent: () => boolean,
): Promise<void> {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!isCurrent()) throw new ConsistencyPolicyError('The policy preview changed. Preview the policy again.');
  };
  // The webview can select an observed variant. It never supplies JSON, a path or a policy value.
  const merged: Expected = { ...expected };
  if (mode === 'merged') {
    for (const check of groupFor(snapshot, vendor)?.checks ?? []) {
      if (check.majority) merged[check.dimension] ??= check.majority.values;
    }
  }
  if (!Object.keys(merged).length) {
    void vscode.window.showWarningMessage('SentriFlow: Choose at least one expected setting before exporting.');
    return;
  }
  try {
    validate();
    const policy = parseConsistencyPolicy(JSON.stringify({ version: 1, vendor, expected: merged }));
    const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri))?.uri;
    const target = await vscode.window.showSaveDialog({
      title: `SentriFlow: Save ${consistencyVendors[vendor]} consistency policy`,
      filters: { 'JSON policy': ['json'] },
      defaultUri: folder && vscode.Uri.joinPath(folder, `sentriflow-${vendor}-policy.json`),
    });
    if (!target) return;
    validate();
    if (!isLocalReportFile(target) || !target.fsPath.toLowerCase().endsWith('.json')) {
      void vscode.window.showWarningMessage('SentriFlow: Choose a local JSON file for your policy.');
      return;
    }
    await writeReport(target.fsPath, JSON.stringify(policy, null, 2) + '\n', validate);
    void vscode.window.showInformationMessage('SentriFlow: Policy saved. Pass the file to the CLI with --consistency-policy.');
  } catch (error) {
    const reason = error instanceof ConsistencyPolicyError ? error.message
      : error instanceof ReportWriteError ? (error.reason === 'exists'
        ? 'That file already exists. Choose a new filename for the policy.'
        : 'Could not remove the incomplete policy. Check the selected destination.')
      : 'Could not save the policy. Check the selected destination.';
    void vscode.window.showErrorMessage(`SentriFlow: ${reason}`);
  }
}

/** One in-memory review per window, shared by the report tab and the native tree. */
export function registerConsistency(context: vscode.ExtensionContext, prefix = 'sentriflow'): void {
  let snapshot: ConsistencySnapshot | undefined;
  let panel: vscode.WebviewPanel | undefined;
  const bindings = new PolicyBindings(context.workspaceState);
  let policy: AttachedPolicy | undefined;
  let activeVendor: ConsistencyVendor | undefined;
  let expectedByVendor: ExpectationsByVendor = {};
  let revision = 0;
  let scopeChanged = false;
  let resumeWindowPolicy = true;
  let preview = false;
  let busy = false;
  let exportingReport = false;
  let expectationsRevision = 0;
  const changed = new vscode.EventEmitter<void>();

  function expectations(vendor: ConsistencyVendor | undefined): Expected {
    return (vendor && expectedByVendor[vendor]) || {};
  }

  function hasEdits(): boolean {
    return supportedVendors.some(vendor => {
      const expected = expectations(vendor);
      return policy?.vendor === vendor ? policyInfo(policy, expected).modified : Object.keys(expected).length > 0;
    });
  }

  function attach(next: AttachedPolicy | undefined, keepOtherPlatformEdits = false): void {
    if (policy) {
      const vendor = policy.vendor;
      const expected = expectations(vendor);
      delete expectedByVendor[vendor];
      if (keepOtherPlatformEdits && vendor !== next?.vendor) {
        const manual = { ...expected };
        for (const key of policyInfo(policy, expected).dimensions) delete manual[key];
        if (Object.keys(manual).length) expectedByVendor[vendor] = manual;
      }
    }
    policy = next;
    // Choices replace arrays instead of mutating the imported policy or window default.
    if (next) expectedByVendor[next.vendor] = { ...next.expected };
  }

  function retainedVendors(current: ConsistencySnapshot): ConsistencyVendor[] {
    return supportedVendors.filter(vendor =>
      !groupFor(current, vendor) && (policy?.vendor === vendor || Object.keys(expectations(vendor)).length > 0));
  }

  function update(): void {
    if (!snapshot || !panel) return;
    const { report, skipped } = snapshot;
    const local = policyFilesAvailable(snapshot.scope);
    const expected = expectations(activeVendor);
    const policyMatches = Object.fromEntries((groupFor(snapshot, activeVendor)?.checks ?? []).map(check =>
      [check.dimension, compareConsistencyCheck(check, expected[check.dimension])]));
    void panel.webview.postMessage({
      type: 'report', report, skipped, labels: consistencyLabels, expected, policyMatches, revision, expectationsRevision, scopeChanged, preview,
      activeVendor, vendors: consistencyVendors, retainedVendors: retainedVendors(snapshot),
      dimensions: activeVendor ? consistencyDimensions(activeVendor) : [],
      generatedAt: snapshot.generatedAt, securityCoverage: securityCoverage(snapshot),
      scopeLabel: scopeLabel(snapshot.scope), policy: policy && policyInfo(policy, expectations(policy.vendor)),
      policyFilesAvailable: local,
      canDetachPolicy: !!policy && (policy.mode !== 'selection' || local),
    });
    preview = false;
  }

  async function open(action: Record<string, unknown>): Promise<void> {
    if (!snapshot || action?.revision !== revision || typeof action.deviceId !== 'string') return;
    const { deviceId, line } = action;
    const source = snapshot.sources.get(deviceId);
    if (!source) return;
    if (line === undefined) return openSource(source);
    if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1) return;
    const matches = (row: { deviceId: string; lines: number[] }) => row.deviceId === deviceId && row.lines.includes(line);
    if (snapshot.report.groups.some(group => group.checks.some(check =>
      check.vtyIssues?.some(matches) || check.unassessed.some(matches) ||
      check.variants.some(variant => variant.devices.some(matches))))) {
      await openSource(source, line);
    }
  }

  async function present(next: ConsistencySnapshot, newScope: boolean, preferred?: ConsistencyVendor): Promise<void> {
    const retained = retainedVendors(next);
    const available = (vendor: ConsistencyVendor | undefined): vendor is ConsistencyVendor =>
      !!vendor && (!!groupFor(next, vendor) || retained.includes(vendor));
    const first = next.report.groups[0]?.vendor;
    const previous = newScope ? undefined : activeVendor;
    activeVendor = available(preferred) ? preferred : available(previous) ? previous :
      available(policy?.vendor) ? policy.vendor : isConsistencyVendor(first) ? first : retained[0];
    scopeChanged = newScope;
    snapshot = next;
    revision++;
    changed.fire();
    await vscode.commands.executeCommand('setContext', prefix + '.hasConsistency', true);
    await vscode.commands.executeCommand('setContext', prefix + '.hasPolicy', !!policy);
    show();
  }

  async function changePolicy(action: 'import' | 'detach'): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      if (action === 'detach') {
        if (!snapshot || !policy || !await bindings.detach(policy, snapshot.scope)) return;
        attach(undefined);
        resumeWindowPolicy = false;
        return await present(snapshot, false);
      }
      if (snapshot && !snapshot.report.groups.length) {
        void vscode.window.showWarningMessage(
          'SentriFlow: No eligible configurations. Check a different selection before importing a policy.');
        return;
      }
      function requireGroup(current: ConsistencySnapshot, vendor: ConsistencyVendor): void {
        if (!groupFor(current, vendor)) {
          throw new ConsistencyPolicyError(`No eligible ${consistencyVendors[vendor]} configurations in this selection.`);
        }
      }
      const request = await bindings.prepareImport(snapshot?.scope, {
        validateVendor: vendor => { if (snapshot) requireGroup(snapshot, vendor); },
        describeReplacement: vendor => [
          policy && policy.vendor !== vendor ? `This removes the attached policy for ${consistencyVendors[policy.vendor]}.` : '',
          Object.keys(expectations(vendor)).length
            ? `This replaces current expectations for ${consistencyVendors[vendor]}, including unsaved edits.`
            : '',
        ].filter(Boolean).join(' '),
      });
      if (!request) return;
      const next = snapshot ?? await cmdCheckConsistency(undefined, request.scope);
      if (!next) return;
      requireGroup(next, request.policy.vendor);
      await bindings.apply(request);
      attach(request.policy, true);
      await present(next, !snapshot, request.policy.vendor);
    } catch (error) {
      const reason = error instanceof ConsistencyPolicyError ? error.message : 'Check the file, its UTF-8 encoding and permissions.';
      void vscode.window.showErrorMessage(`SentriFlow: Could not ${action} policy. ${reason}`);
    } finally { busy = false; }
  }

  async function exportReview(scanRevision: unknown, policyRevision: unknown): Promise<void> {
    if (!snapshot || exportingReport) return;
    const reportPanel = panel;
    exportingReport = true;
    try {
      await saveConsistencyReport(snapshot, { ...expectedByVendor }, () => !busy && panel === reportPanel &&
        scanRevision === revision && policyRevision === expectationsRevision);
    } finally { exportingReport = false; }
  }

  async function receive(sourcePanel: vscode.WebviewPanel, data: unknown): Promise<void> {
    if (panel !== sourcePanel || !snapshot || !data || typeof data !== 'object') return;
    const message = data as Record<string, unknown>;
    if (message.type === 'ready') return update();
    if (message.type === 'exportReport') {
      if (panel) await exportReview(message.revision, message.expectationsRevision);
      return;
    }
    if (message.revision !== revision) return;
    if (message.type === 'open') return open(message);
    if (busy) return;
    if (message.type === 'refresh') return refresh();
    if (message.type === 'import' || message.type === 'detach') return changePolicy(message.type);
    if (message.expectationsRevision !== expectationsRevision) return;
    if (message.type === 'selectPlatform') {
      const vendor = typeof message.vendor === 'string' ? message.vendor : undefined;
      if (!isConsistencyVendor(vendor) || vendor === activeVendor ||
          (!groupFor(snapshot, vendor) && !retainedVendors(snapshot).includes(vendor))) return;
      activeVendor = vendor;
      expectationsRevision++;
      update();
      return;
    }
    if (!activeVendor) return;
    const expected = expectations(activeVendor);
    if (message.type === 'export') {
      if (message.mode !== 'selected' && message.mode !== 'merged') return;
      busy = true;
      try {
        await savePolicy(snapshot, activeVendor, expected, message.mode, () => panel === sourcePanel &&
          message.revision === revision && message.expectationsRevision === expectationsRevision);
      }
      finally { busy = false; }
      return;
    }
    const dimension = consistencyDimensions(activeVendor).find(key => key === message.dimension);
    if (!dimension) return;
    if (message.type === 'remove') {
      if (!Object.hasOwn(expected, dimension)) return;
      delete expected[dimension];
      if (!Object.keys(expected).length) {
        delete expectedByVendor[activeVendor];
        if (!groupFor(snapshot, activeVendor)) {
          const first = snapshot.report.groups[0]?.vendor;
          activeVendor = isConsistencyVendor(first) ? first : retainedVendors(snapshot)[0];
        }
      }
    } else if (message.type === 'choose' && typeof message.variant === 'number' && Number.isSafeInteger(message.variant)) {
      const check = groupFor(snapshot, activeVendor)?.checks.find(item => item.dimension === dimension);
      const variant = check?.variants[message.variant];
      if (!variant) return;
      const previous = expected[dimension];
      if (previous && sameConsistencyValues(previous, variant.values)) return;
      expected[dimension] = [...variant.values];
      expectedByVendor[activeVendor] = expected;
    } else return;
    expectationsRevision++;
    update();
  }

  function show(exportPreview = false): void {
    if (!snapshot) return;
    if (exportPreview && !policyFilesAvailable(snapshot.scope)) {
      void vscode.window.showWarningMessage('SentriFlow: Policy files require a trusted local workspace and local configurations.');
      return;
    }
    preview = exportPreview;
    if (panel) {
      panel.reveal();
      update();
      return;
    }
    const current = vscode.window.createWebviewPanel(prefix + '.consistencyReport',
      'SentriFlow: Configuration Consistency', vscode.ViewColumn.Active,
      { enableScripts: true, localResourceRoots: [], retainContextWhenHidden: true });
    panel = current;
    const listener = current.webview.onDidReceiveMessage(data => receive(current, data));
    current.onDidDispose(() => { listener.dispose(); if (panel === current) panel = undefined; });
    current.webview.html = consistencyHtml(randomBytes(18).toString('hex'));
  }

  async function run(uri?: vscode.Uri, selection?: vscode.Uri[]): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      const scope = uri || selection?.length ? explorerSelection(uri, selection) : await pickConsistencyScope();
      if (!scope?.length) return;
      const selected = new Set(scope.map(file => file.toString()));
      const different = !snapshot || selected.size !== snapshot.scope.length ||
        snapshot.scope.some(file => !selected.has(file.toString()));
      if (different && hasEdits()) {
        const choice = await vscode.window.showWarningMessage(
          'SentriFlow: Starting a review of a different selection will clear your current policy choices.',
          { modal: true }, 'Start new review');
        if (choice !== 'Start new review') return;
      }
      const next = await cmdCheckConsistency(undefined, scope);
      if (!next) return;
      // Refresh keeps local edits and one-off imports. A fresh review never
      // inherits decisions from another selection, even if the paths overlap.
      if (different) {
        const saved = await bindings.resolve(next.scope);
        resumeWindowPolicy = true;
        expectedByVendor = {};
        attach(saved && groupFor(next, saved.vendor) ? saved : undefined);
        if (saved?.mode === 'selection' && !policy) {
          void vscode.window.showWarningMessage(
            `SentriFlow: The linked policy requires ${consistencyVendors[saved.vendor]} configurations. No matching captures were found.`);
        }
      } else if (policy?.mode !== 'review' && (bindings.hasLink(next.scope) || (!policy && resumeWindowPolicy)) &&
          (!policy || !policyInfo(policy, expectations(policy.vendor)).modified)) {
        const saved = await bindings.resolve(next.scope);
        if (!saved) {
          attach(undefined);
        } else if (policy?.vendor === saved.vendor ||
            (groupFor(next, saved.vendor) && !Object.keys(expectations(saved.vendor)).length)) {
          attach(saved);
        }
      }
      await present(next, different);
    } finally { busy = false; }
  }

  async function refresh(): Promise<void> {
    if (snapshot) await run(undefined, snapshot.scope);
  }

  context.subscriptions.push(
    changed,
    { dispose: () => panel?.dispose() },
    vscode.window.registerTreeDataProvider<ReviewItem>(prefix + '.consistency', {
      onDidChangeTreeData: changed.event,
      getTreeItem: item => item,
      getChildren: item => item ? item.children?.() : snapshot ? reviewTree(snapshot.report, prefix, revision) : [],
    }),
    vscode.commands.registerCommand(prefix + '.checkConsistency', run),
    vscode.commands.registerCommand(prefix + '.showConsistency', () => show()),
    vscode.commands.registerCommand(prefix + '.refreshConsistency', refresh),
    vscode.commands.registerCommand(prefix + '.importConsistencyPolicy', () => changePolicy('import')),
    vscode.commands.registerCommand(prefix + '.detachConsistencyPolicy', () => changePolicy('detach')),
    vscode.commands.registerCommand(prefix + '.exportReport', () => exportReview(revision, expectationsRevision)),
    vscode.commands.registerCommand(prefix + '.exportConsistencyPolicy', () => show(true)),
    vscode.commands.registerCommand(prefix + '.openConsistencySource', open),
  );
}
