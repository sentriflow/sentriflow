import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import {
  compareConsistencyCheck, consistencyLabels, ConsistencyPolicyError, parseConsistencyPolicy, sameConsistencyValues,
  type ConsistencyPolicy,
} from '@sentriflow/core';
import { cmdCheckConsistency, openSource, pickConsistencyScope, type ConsistencySnapshot } from '../commands/checkConsistency';
import { explorerSelection } from '../services/explorerFiles';
import { isLocalReportFile, ReportWriteError, writeReport } from '../utils/writeReport';
import { PolicyBindings, policyFilesAvailable, policyInfo, requirePolicyFiles, scopeLabel, type AttachedPolicy } from './policyImport';
import { consistencyHtml } from './report';
import { saveConsistencyReport, securityCoverage } from './saveReport';
import { reviewTree, type ReviewItem } from './tree';

type Expected = ConsistencyPolicy['expected'];
type ExportMode = 'selected' | 'merged';

async function savePolicy(
  snapshot: ConsistencySnapshot, expected: Expected, mode: ExportMode, isCurrent: () => boolean,
): Promise<void> {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!isCurrent()) throw new ConsistencyPolicyError('The policy preview changed. Preview the policy again.');
  };
  // The webview can select an observed variant. It never supplies JSON, a path or a policy value.
  const merged: Expected = { ...expected };
  if (mode === 'merged') {
    for (const check of snapshot.report.groups[0]?.checks ?? []) {
      if (check.majority) merged[check.dimension] ??= check.majority.values;
    }
  }
  if (!Object.keys(merged).length) {
    void vscode.window.showWarningMessage('SentriFlow: Choose at least one expected setting before exporting.');
    return;
  }
  try {
    validate();
    const policy = parseConsistencyPolicy(JSON.stringify({ version: 1, vendor: 'cisco-ios', expected: merged }));
    const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri))?.uri;
    const target = await vscode.window.showSaveDialog({
      title: 'SentriFlow: Save consistency policy',
      filters: { 'JSON policy': ['json'] },
      defaultUri: folder && vscode.Uri.joinPath(folder, 'sentriflow-policy.json'),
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
  let expected: Expected = {};
  let revision = 0;
  let scopeChanged = false;
  let preview = false;
  let busy = false;
  let exportingReport = false;
  let expectationsRevision = 0;
  const changed = new vscode.EventEmitter<void>();

  function hasEdits(): boolean {
    return policy ? policyInfo(policy, expected).modified : Object.keys(expected).length > 0;
  }

  function attach(next: AttachedPolicy | undefined): void {
    policy = next;
    // Choices replace arrays instead of mutating the imported policy or window default.
    expected = { ...next?.expected };
  }

  function update(): void {
    if (!snapshot || !panel) return;
    const { report, skipped } = snapshot;
    const local = policyFilesAvailable(snapshot.scope);
    const policyMatches = Object.fromEntries((report.groups[0]?.checks ?? []).map(check =>
      [check.dimension, compareConsistencyCheck(check, expected[check.dimension])]));
    void panel.webview.postMessage({
      type: 'report', report, skipped, labels: consistencyLabels, expected, policyMatches, revision, expectationsRevision, scopeChanged, preview,
      generatedAt: snapshot.generatedAt, securityCoverage: securityCoverage(snapshot),
      scopeLabel: scopeLabel(snapshot.scope), policy: policy && policyInfo(policy, expected),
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

  async function present(next: ConsistencySnapshot, newScope: boolean): Promise<void> {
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
        return await present(snapshot, false);
      }
      if (snapshot && !snapshot.report.groups.length) {
        void vscode.window.showWarningMessage(
          'SentriFlow: No eligible IOS configurations. Check a different selection before importing a policy.');
        return;
      }
      const request = await bindings.prepareImport(snapshot?.scope, !!policy || hasEdits());
      if (!request) return;
      const next = snapshot ?? await cmdCheckConsistency(undefined, request.scope);
      if (!next) return;
      if (!next.report.groups.length) {
        void vscode.window.showWarningMessage(
          'SentriFlow: No eligible IOS configurations found. The policy was not applied or saved.');
        return;
      }
      await bindings.apply(request);
      attach(request.policy);
      await present(next, !snapshot);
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
      await saveConsistencyReport(snapshot, { ...expected }, () => !busy && panel === reportPanel &&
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
    if (message.type === 'export') {
      if (message.expectationsRevision !== expectationsRevision) return;
      if (message.mode !== 'selected' && message.mode !== 'merged') return;
      busy = true;
      try {
        await savePolicy(snapshot, expected, message.mode, () => panel === sourcePanel &&
          message.revision === revision && message.expectationsRevision === expectationsRevision);
      }
      finally { busy = false; }
      return;
    }
    const check = snapshot.report.groups[0]?.checks.find(item => item.dimension === message.dimension);
    if (!check) return;
    if (message.type === 'remove') {
      if (expected[check.dimension] === undefined) return;
      delete expected[check.dimension];
    } else if (message.type === 'choose' && typeof message.variant === 'number' && Number.isSafeInteger(message.variant)) {
      const variant = check.variants[message.variant];
      if (!variant) return;
      const previous = expected[check.dimension];
      if (previous && sameConsistencyValues(previous, variant.values)) return;
      expected[check.dimension] = [...variant.values];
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
      if (different || (policy?.mode !== 'review' && !hasEdits() && bindings.hasLink(next.scope))) {
        attach(await bindings.resolve(next.scope));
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
