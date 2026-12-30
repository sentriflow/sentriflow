import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import {
  MAX_CONFIG_SIZE, displayConsistencyValue, implicitAccessSetting, isNoticeDimension, noticeModes,
  type PeerPolicy, compareConsistencyCheck, consistencyDimensions, consistencyLabels, consistencyVendors, ConsistencyPolicyError,
  isConsistencyVendor, getPolicyImpactEvidence, sameConsistencyValues, type ConsistencyPolicy, type ConsistencyDimension, type ConsistencyVendor,
} from '@sentriflow/core';
import { cmdCheckConsistency, printConsistency, openSource, pickConsistencyScope, type ConsistencySnapshot } from '../commands/checkConsistency';
import { explorerSelection } from '../services/explorerFiles';
import { isLocalReportFile, ReportWriteError, writeReport } from '../utils/writeReport';
import { PolicyBindings, policyFilesAvailable, policyInfo, requirePolicyFiles, scopeLabel, pickPeerInventory, type PolicyAttachment, type AttachedPolicy } from './policyImport';
import { PeerReview, type Defaults } from './peerReview';
import { previewPolicy, type ExportDraft } from './policyPreview';
import { NoticeViewer } from './noticeViewer';
import { consistencyHtml } from './report';
import { saveConsistencyReport, securityCoverage } from './saveReport';
import { reviewTree, type ReviewItem } from './tree';

type Expected = ConsistencyPolicy['expected'];

const supportedVendors = Object.keys(consistencyVendors).filter(isConsistencyVendor);

function groupFor(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor | undefined, selected?: string) {
  return snapshot.report.groups.find(group => group.vendor === vendor && (selected === undefined || group.group === selected));
}

async function savePolicy(
  snapshot: ConsistencySnapshot, policy: PeerPolicy | ConsistencyPolicy, isCurrent: () => boolean,
): Promise<void> {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!isCurrent()) throw new ConsistencyPolicyError('The policy preview changed. Preview the policy again.');
  };
  try {
    validate();
    let json = JSON.stringify(policy, null, 2) + '\n';
    if (Buffer.byteLength(json) > MAX_CONFIG_SIZE) json = JSON.stringify(policy);
    if (Buffer.byteLength(json) > MAX_CONFIG_SIZE) {
      throw new ConsistencyPolicyError('The policy exceeds 10 MiB. Reduce the membership list or export fewer settings.');
    }
    const label = policy.version === 1 ? consistencyVendors[policy.vendor] : 'peer group';
    const filename = policy.version === 1 ? policy.vendor : 'peers';
    const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri))?.uri;
    const target = await vscode.window.showSaveDialog({
      title: `SentriFlow: Save ${label} consistency policy`,
      filters: { 'JSON policy': ['json'] },
      defaultUri: folder && vscode.Uri.joinPath(folder, `sentriflow-${filename}-policy.json`),
    });
    if (!target) return;
    validate();
    if (!isLocalReportFile(target) || !target.fsPath.toLowerCase().endsWith('.json')) {
      void vscode.window.showWarningMessage('SentriFlow: Choose a local JSON file for your policy.');
      return;
    }
    await writeReport(target.fsPath, json, validate);
    void vscode.window.showInformationMessage(policy.version === 2
      ? 'SentriFlow: Peer policy saved. Run the CLI from the same capture root with -D <folder> -R --consistency-policy <file>.'
      : 'SentriFlow: Policy saved. Pass the file to the CLI with --consistency-policy.');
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
  let expectedByVendor: Defaults = {};
  let peers = new PeerReview();
  let exportDraft: ExportDraft | undefined;
  const viewer = new NoticeViewer(prefix.toLowerCase() + '-notice');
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

  function activeExpectations(): Expected {
    const defaults = expectations(activeVendor);
    return peers.enabled ? { ...defaults, ...peers.current(activeVendor) } : defaults;
  }

  function resetReview(next?: PolicyAttachment): void {
    peers = new PeerReview();
    expectedByVendor = {};
    policy = undefined;
    if (next && 'document' in next) expectedByVendor = peers.import(next);
    else attach(next);
  }

  function hasEdits(): boolean {
    if (peers.enabled) return peers.modified(expectedByVendor);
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
      !groupFor(current, vendor) && (policy?.vendor === vendor || Object.keys(expectations(vendor)).length > 0 ||
        !!peers.document(expectedByVendor).platforms[vendor]));
  }

  function regroup(): void {
    if (!snapshot?.devices) return;
    snapshot = { ...snapshot, report: peers.analyze(snapshot.devices, expectedByVendor) };
  }

  function clearDrafts(): void {
    exportDraft = undefined;
    peers.cancel();
  }

  function update(focusDimension?: ConsistencyDimension, revealOnly = false): void {
    if (!snapshot || !panel) return;
    const { report, skipped } = snapshot;
    const local = policyFilesAvailable(snapshot.scope);
    const expected = activeExpectations();
    const groupPicker = peers.picker(report);
    const platformExpected = expectations(activeVendor);
    const groupExpected = peers.current(activeVendor);
    const checks = groupFor(snapshot, activeVendor, peers.active)?.checks ?? [];
    const suggested = checks.filter(check => check.majority && !implicitAccessSetting(check)).map(check => check.dimension);
    const noticeLabels: Record<string, string> = {};
    for (const dimension of activeVendor ? consistencyDimensions(activeVendor) : []) {
      if (!isNoticeDimension(dimension)) continue;
      const check = checks.find(item => item.dimension === dimension);
      for (const value of [...(expected[dimension] ?? []), ...(check?.frequencies.map(item => item.value) ?? [])]) {
        noticeLabels[value] = displayConsistencyValue(dimension, value);
      }
    }
    const policyMatches = Object.fromEntries(checks.map(check =>
      [check.dimension, compareConsistencyCheck(check, expected[check.dimension])]));
    if (!revealOnly || !local) clearDrafts();
    void panel.webview.postMessage({
      type: 'report', report, skipped, focusDimension, labels: consistencyLabels, expected, policyMatches, revision, expectationsRevision, scopeChanged, preview,
      activeVendor, vendors: consistencyVendors, retainedVendors: retainedVendors(snapshot),
      grouping: { by: peers.grouping.by }, activeGroup: peers.active, groupPicker, peerMode: peers.enabled,
      missingGroups: groupPicker.filter(item => !item.count), scopeMode: peers.enabled ? peers.scope : 'platform',
      platformExpected, groupExpected, overridden: Object.keys(groupExpected),
      inherited: Object.keys(platformExpected).filter(key => !Object.hasOwn(groupExpected, key)),
      peerFile: peers.file && { name: peers.file.name, modified: peers.modified(expectedByVendor),
        scope: peers.file.mode === 'selection' ? 'This exact selection' : 'This report only' },
      dimensions: activeVendor ? consistencyDimensions(activeVendor) : [],
      generatedAt: snapshot.generatedAt, securityCoverage: securityCoverage(snapshot),
      scopeLabel: scopeLabel(snapshot.scope), policy: policy && policyInfo(policy, expectations(policy.vendor)),
      policyFilesAvailable: local, canViewNotices: local, noticeLabels, suggested,
      canDetachPolicy: !!(policy ?? peers.file) && ((policy ?? peers.file)?.mode !== 'selection' || local),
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
    snapshot = next;
    regroup();
    next = snapshot;
    printConsistency(next);
    const retained = retainedVendors(next);
    const available = (vendor: ConsistencyVendor | undefined): vendor is ConsistencyVendor =>
      !!vendor && (!!groupFor(next, vendor) || retained.includes(vendor));
    const first = next.report.groups[0]?.vendor;
    const previous = newScope ? undefined : activeVendor;
    activeVendor = available(preferred) ? preferred : available(previous) ? previous :
      available(policy?.vendor) ? policy.vendor : isConsistencyVendor(first) ? first : retained[0];
    scopeChanged = newScope;
    peers.select(next.report, activeVendor, previous === activeVendor && !newScope);
    revision++;
    clearDrafts();
    changed.fire();
    await vscode.commands.executeCommand('setContext', prefix + '.hasConsistency', true);
    await vscode.commands.executeCommand('setContext', prefix + '.hasPolicy', !!(policy ?? peers.file));
    show();
  }

  async function changePolicy(action: 'import' | 'detach'): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      if (action === 'detach') {
        const attached = peers.file ?? policy;
        if (!snapshot || !attached || !await bindings.detach(attached, snapshot.scope)) return;
        if (peers.file) resetReview();
        else attach(undefined);
        resumeWindowPolicy = false;
        return await present(snapshot, false);
      }
      if (snapshot && !snapshot.report.groups.length && !peers.enabled) {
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
        replacingPeers: peers.enabled,
        validateVendor: vendor => { if (snapshot && !peers.enabled) requireGroup(snapshot, vendor); },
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
      const attached = request.policy;
      if ('document' in attached) {
        const proposed = new PeerReview();
        const defaults = proposed.import(attached);
        const projected = proposed.analyze(next.devices ?? [], defaults);
        if (!projected.groups.length) throw new ConsistencyPolicyError('No captures matched the policy grouping. Check the inventory paths or names.');
        const count = projected.groups.reduce((total, group) => total + group.devices, 0);
        const summary = projected.groups.slice(0, 8).map(group =>
          group.group + ' · ' + (isConsistencyVendor(group.vendor) ? consistencyVendors[group.vendor] : group.vendor) +
          ' · ' + group.devices).join('\n');
        const choice = await vscode.window.showInformationMessage(
          'SentriFlow: Confirm peer membership',
          { modal: true, detail: [count + ' eligible · ' + projected.groups.length + (projected.groups.length === 1 ? ' group · ' : ' groups · ') +
            projected.excluded.length + ' excluded', summary, projected.groups.length > 8 ? 'Additional groups appear in the report.' : '']
            .filter(Boolean).join('\n\n') }, 'Apply groups');
        if (choice !== 'Apply groups') return;
      } else {
        if (!peers.enabled) requireGroup(next, attached.vendor);
        else if (!next.devices?.some(d => d.vendor === attached.vendor && d.profile && !d.excluded)) {
          throw new ConsistencyPolicyError('No captures for the selected policy platform.');
        }
      }
      await bindings.apply(request);
      if ('document' in attached || peers.enabled) resetReview(attached);
      else attach(attached, true);
      await present(next, !snapshot, 'document' in attached ? undefined : attached.vendor);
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
        scanRevision === revision && policyRevision === expectationsRevision,
        peers.enabled ? peers.document(expectedByVendor) : undefined);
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
    if (message.type === 'cancelGroups') {
      peers.cancel();
      return;
    }
    const current = () => panel === sourcePanel && message.revision === revision && message.expectationsRevision === expectationsRevision;
    if (message.type === 'previewGroups' || message.type === 'loadInventory') {
      if (!Number.isSafeInteger(message.requestId)) return;
      const reply = (data: object) => current() && void sourcePanel.webview.postMessage({
        type: 'groupPreview', requestId: message.requestId, revision, expectationsRevision, ...data,
      });
      busy = true;
      try {
        requirePolicyFiles(snapshot.scope);
        const inventory = message.type === 'loadInventory' ? await pickPeerInventory(snapshot.scope) : undefined;
        if (!current()) return;
        reply(peers.preview(snapshot.devices ?? [], message, inventory));
      } catch (error) {
        // A partial hostname glob can be invalid while typing. Do not broaden the inventory on retry.
        peers.invalidatePreview();
        reply({ by: message.by, canApply: false, hasInventory: peers.hasInventory, rows: [],
          warning: error instanceof ConsistencyPolicyError ? error.message : 'Could not read the selected JSON inventory.' });
      } finally { busy = false; }
      return;
    }
    if (message.type === 'applyGroups') {
      const grouping = peers.pending(message.requestId);
      if (!grouping || !policyFilesAvailable(snapshot.scope)) return;
      busy = true;
      try {
        if (peers.changes(grouping) && peers.hasOverrides) {
          const choice = await vscode.window.showWarningMessage(
            'SentriFlow: Changing groups clears the current group overrides. Platform defaults are kept.',
            { modal: true }, 'Change groups');
          if (choice !== 'Change groups' || !current()) return;
        }
        if (!policyFilesAvailable(snapshot.scope)) return;
        peers.apply(grouping);
        expectationsRevision++;
        await present(snapshot, false);
      } finally { peers.cancel(); busy = false; }
      return;
    }
    if (message.type === 'selectPlatform') {
      const vendor = typeof message.vendor === 'string' ? message.vendor : undefined;
      if (!isConsistencyVendor(vendor) || vendor === activeVendor ||
          (!groupFor(snapshot, vendor) && !retainedVendors(snapshot).includes(vendor))) return;
      activeVendor = vendor;
      peers.select(snapshot.report, vendor);
      expectationsRevision++;
      update();
      return;
    }
    if (message.type === 'selectGroup') {
      if (!peers.enabled || typeof message.group !== 'string' ||
          !peers.picker(snapshot.report).some(item => item.vendor === activeVendor && item.group === message.group)) return;
      peers.active = message.group;
      peers.scope = 'group';
      expectationsRevision++;
      update();
      return;
    }
    if (message.type === 'expectationScope') {
      if (!peers.enabled || (message.scopeMode !== 'platform' && message.scopeMode !== 'group')) return;
      peers.scope = message.scopeMode;
      expectationsRevision++;
      update();
      return;
    }
    if (message.type === 'cancelExport') {
      exportDraft = undefined;
      return;
    }
    if (message.type === 'impactEvidence' || message.type === 'editImpact') {
      if (!exportDraft || message.requestId !== exportDraft.requestId || !policyFilesAvailable(snapshot.scope) ||
          typeof message.row !== 'number' || !Number.isSafeInteger(message.row)) return;
      const row = exportDraft.preview.impact.rows[message.row];
      if (!row || !isConsistencyVendor(row.vendor)) return;
      if (message.type === 'editImpact') {
        activeVendor = row.vendor;
        peers.active = row.group;
        peers.scope = row.source === 'platform' ? 'platform' : 'group';
        expectationsRevision++;
        update(row.dimension);
        return;
      }
      const bucket = message.bucket;
      if (bucket !== 'matched' && bucket !== 'mismatched' && bucket !== 'unassessed') return;
      const { report, sources } = snapshot;
      const evidence = getPolicyImpactEvidence(report, exportDraft.result, row, bucket)
        .map(item => ({ ...item, canOpen: !!item.deviceId && sources.has(item.deviceId) }));
      void sourcePanel.webview.postMessage({
        type: 'impactEvidence', requestId: message.requestId, revision, expectationsRevision, row: message.row, bucket, evidence,
      });
      return;
    }
    if (message.type === 'previewPeerExport' || message.type === 'export') {
      if (message.mode !== 'selected' && message.mode !== 'merged') return;
      busy = true;
      try {
        requirePolicyFiles(snapshot.scope);
        if (message.type === 'previewPeerExport') {
          exportDraft = undefined;
          if (typeof message.requestId !== 'number' || !Number.isSafeInteger(message.requestId)) return;
          const original = peers.enabled ? peers.document(expectedByVendor)
            : activeVendor && { version: 1 as const, vendor: activeVendor, expected: expectations(activeVendor) };
          if (!original) return;
          const { report, sources } = snapshot;
          const proposal = previewPolicy(report, original, message.mode);
          exportDraft = { requestId: message.requestId, ...proposal };
          const { impact } = proposal.preview;
          const gaps = impact.gaps.map(gap => ({ ...gap, canOpen: !!gap.deviceId && sources.has(gap.deviceId) }));
          void sourcePanel.webview.postMessage({
            type: 'peerExport', requestId: message.requestId, revision, expectationsRevision,
            ...proposal.preview, impact: { ...impact, gaps },
          });
        } else {
          if (!exportDraft || message.requestId !== exportDraft.requestId || message.mode !== exportDraft.preview.mode) return;
          if (exportDraft.preview.weakCount && message.acknowledgeWeak !== true) {
            void vscode.window.showWarningMessage('SentriFlow: Review and acknowledge weak majorities before saving.');
            return;
          }
          const draft = exportDraft;
          exportDraft = undefined;
          await savePolicy(snapshot, draft.document, current);
        }
      } catch (error) {
        const reason = error instanceof ConsistencyPolicyError ? error.message : 'Could not prepare a policy preview.';
        if (message.type === 'previewPeerExport') {
          void sourcePanel.webview.postMessage({ type: 'peerExport', mode: message.mode, revision, expectationsRevision,
            requestId: message.requestId, error: reason });
        } else void vscode.window.showErrorMessage(`SentriFlow: ${reason}`);
      } finally { busy = false; }
      return;
    }
    if (!activeVendor) return;
    const dimension = consistencyDimensions(activeVendor).find(key => key === message.dimension);
    if (!dimension) return;
    const check = groupFor(snapshot, activeVendor, peers.active)?.checks.find(item => item.dimension === dimension);
    if (message.type === 'viewNotice' || message.type === 'compareNotice') {
      if (!check || !isNoticeDimension(dimension) || typeof message.variant !== 'number') return;
      const base = message.type === 'compareNotice' ? message.base : undefined;
      if (message.type === 'compareNotice' && typeof base !== 'number') return;
      return viewer.show(snapshot, activeVendor, check, message.variant, typeof base === 'number' ? base : undefined, current);
    }
    if (message.type === 'setNoticeMode') {
      const mode = noticeModes.find(item => item === message.mode);
      if (!mode || !isNoticeDimension(dimension) || activeExpectations()[dimension] || !check) return;
      peers.noticeModes(activeVendor, peers.active)[dimension] = mode;
    } else {
      if (peers.enabled && message.scopeMode !== peers.scope) return;
      const scoped = peers.enabled && peers.scope === 'group';
      const target = scoped ? peers.current(activeVendor) : expectations(activeVendor);
      let values: string[] | undefined;
      if (message.type === 'choose' && typeof message.variant === 'number' && Number.isSafeInteger(message.variant)) {
        const variant = check?.variants[message.variant];
        if (!variant) return;
        const previous = target[dimension];
        if (previous && sameConsistencyValues(previous, variant.values)) return;
        values = [...variant.values];
      } else if (message.type !== 'remove' || !Object.hasOwn(target, dimension)) return;
      if (scoped) peers.set(activeVendor, dimension, values);
      else {
        const next = { ...target };
        if (values) next[dimension] = values;
        else delete next[dimension];
        if (Object.keys(next).length) expectedByVendor[activeVendor] = next;
        else delete expectedByVendor[activeVendor];
      }
      if (!groupFor(snapshot, activeVendor) && !retainedVendors(snapshot).includes(activeVendor)) {
        const first = snapshot.report.groups[0]?.vendor;
        activeVendor = isConsistencyVendor(first) ? first : retainedVendors(snapshot)[0];
      }
      peers.select(snapshot.report, activeVendor, true);
    }
    if (isNoticeDimension(dimension)) {
      regroup();
      changed.fire();
    }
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
      update(undefined, true);
      return;
    }
    const current = vscode.window.createWebviewPanel(prefix + '.consistencyReport',
      'SentriFlow: Configuration Consistency', vscode.ViewColumn.Active,
      { enableScripts: true, localResourceRoots: [], retainContextWhenHidden: true });
    panel = current;
    const listener = current.webview.onDidReceiveMessage(data => receive(current, data));
    current.onDidDispose(() => { listener.dispose(); if (panel === current) { panel = undefined; clearDrafts(); } });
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
        if (saved && !('document' in saved) && !groupFor(next, saved.vendor)) {
          resetReview();
          if (saved.mode === 'selection') void vscode.window.showWarningMessage(
            `SentriFlow: The linked policy requires ${consistencyVendors[saved.vendor]} configurations. No matching captures were found.`);
        } else resetReview(saved);
      } else if (peers.enabled) {
        if (peers.file?.mode === 'selection' && !peers.modified(expectedByVendor)) {
          const saved = await bindings.resolve(next.scope);
          resetReview(saved && 'document' in saved ? saved : undefined);
        }
      } else if (policy?.mode !== 'review' && (bindings.hasLink(next.scope) || (!policy && resumeWindowPolicy)) &&
          (!policy || !policyInfo(policy, expectations(policy.vendor)).modified)) {
        const saved = await bindings.resolve(next.scope);
        if (!saved) attach(undefined);
        else if ('document' in saved) resetReview(saved);
        else if (policy?.vendor === saved.vendor ||
            (groupFor(next, saved.vendor) && !Object.keys(expectations(saved.vendor)).length)) attach(saved);
      }
      await present(next, different);
    } finally { busy = false; }
  }

  async function refresh(): Promise<void> {
    if (snapshot) await run(undefined, snapshot.scope);
  }

  context.subscriptions.push(
    changed, viewer,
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
