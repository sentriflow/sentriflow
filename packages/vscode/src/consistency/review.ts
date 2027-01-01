import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import {
  assertValidPolicy, validatePolicy, displayConsistencyValue, hierarchyLayerResolver, hierarchySelector,
  implicitAccessSetting, isNoticeDimension, noticeModes,
  compareConsistencyCheck, consistencyDimensions, consistencyLabels, consistencyVendors, ConsistencyPolicyError,
  isConsistencyVendor, getPolicyImpactEvidence, sameConsistencyValues, type ConsistencyPolicy, type ConsistencyDimension, type ConsistencyVendor, type HierarchyScope,
} from '@sentriflow/core';
import { cmdCheckConsistency, printConsistency, openSource, pickConsistencyScope, type ConsistencySnapshot } from '../commands/checkConsistency';
import { explorerSelection } from '../services/explorerFiles';
import { settingAtCapture, validateCaptures } from './editorContext';
import { changedGroups, fleetReview } from './fleetReview';
import { configureHierarchy } from './hierarchySetup';
import { policyChanges } from './editorModel';
import { settingsFor, type CommitMode, type EditorPolicy, type PolicyPersistence } from './editorTypes';
import { PolicyEditor, type EditorReview } from './policyEditor';
import { savePolicy, type SavedPolicy } from './policySave';
import { PolicyBindings, policyFilesAvailable, policyInfo, requirePolicyFiles, scopeLabel, pickPeerInventory, type PolicyAttachment, type AttachedPolicy } from './policyImport';
import { LayoutEditor } from './layoutEditor';
import { layoutRelative } from '../services/repositoryLayout';
import { PeerReview, type Defaults } from './peerReview';
import { proposalScopes } from './policyProposal';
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
  // Keep verified writes in memory only. Retry cannot supply a path or bytes.
  let editorRetry: {review: EditorReview; draft: EditorPolicy; output: SavedPolicy} | undefined;
  let reportRetry: {review: EditorReview; output: SavedPolicy; message: string} | undefined;
  // The policy projection has one row per path. Keep the previous advisory
  // grouping separate so neither view can change the other's evaluation.
  let comparison: {peers: PeerReview; defaults: Defaults} | undefined;
  let fleet: ReturnType<typeof fleetReview> | undefined;
  let undo: ReturnType<typeof checkpoint> | undefined;
  let changedDevices: string[] = [];
  let appliedTarget: {
    vendor: ConsistencyVendor; group: string; dimension: ConsistencyDimension;
    hierarchyScope: HierarchyScope;
    selector: ReturnType<typeof hierarchySelector>;
  } | undefined;
  let showFleet = false;
  let restoreView = false;
  const changed = new vscode.EventEmitter<void>();
  const layoutEditor = new LayoutEditor(prefix, {
    current: () => snapshot,
    async beforeSave(root) {
      const affected = snapshot?.scope.some(uri => uri.fsPath === root || layoutRelative(root, uri.fsPath));
      const previous = [revision, expectationsRevision];
      const check = () => {
        if (affected && (busy || exportingReport || editor.hasDraftChanges || revision !== previous[0] || expectationsRevision !== previous[1])) {
          throw new ConsistencyPolicyError('Finish the current review action or resolve policy drafts before saving the layout.');
        }
      };
      check();
      if (affected && peers.origin === 'layout' && peers.hasOverrides && !peers.file) {
        const choice = await vscode.window.showWarningMessage(
          'SentriFlow: If membership changes, saving this layout clears group overrides in this review.',
          {modal:true, detail:'Platform defaults are kept. Cancel and export your policy first to keep a copy.'}, 'Save and refresh');
        if (choice !== 'Save and refresh') throw new ConsistencyPolicyError('Layout unchanged. Export your policy before trying again.');
      }
      return check;
    },
    async saved(root) {
      if (snapshot && snapshot.scope.some(uri => uri.fsPath === root || layoutRelative(root, uri.fsPath))) {
        await run(undefined, snapshot.scope, true, true);
      }
    },
  });

  function expectations(vendor: ConsistencyVendor | undefined): Expected {
    return (vendor && expectedByVendor[vendor]) || {};
  }

  function activeExpectations(): Expected {
    const defaults = expectations(activeVendor);
    return peers.enabled ? { ...defaults, ...peers.current(activeVendor) } : defaults;
  }

  async function confirmTemplateMerge() {
    const count = peers.templateConflicts(expectedByVendor);
    if (!count) return true;
    const choice = await vscode.window.showWarningMessage('SentriFlow: Merge policies with different notice templates?',
      {modal:true, detail:count + ' shared fingerprint(s) have different names or wording across platform policies. The merged policy keeps those fingerprints and drops the conflicting names and wording. Cancel to save each platform separately.'}, 'Keep fingerprints');
    return choice === 'Keep fingerprints';
  }

  function persistence(vendor = activeVendor): PolicyPersistence | undefined {
    if (!snapshot || !policyFilesAvailable(snapshot.scope)) return;
    const file = peers.enabled ? peers.file : policy?.vendor === vendor ? policy : undefined;
    const canSave = peers.enabled || !!Object.keys(expectations(vendor)).length;
    const unsaved = bindings.wasReplaced(file) || (peers.enabled ? peers.modified(expectedByVendor) : file && !('document' in file)
      ? attachmentInfo(file).modified : canSave);
    const status = bindings.describe(snapshot.scope, file);
    const prior = reportRetry?.review;
    const retry = prior && prior.current() && (prior.original.version !== 1 || prior.original.vendor === vendor);
    return {...status, unsaved, canSave, canRemember:!unsaved && status.canRemember,
      ...(retry && {retry:true, message:reportRetry?.message})};
  }

  function editorReview(vendor = activeVendor, allowFallback = true): EditorReview {
    const scan = snapshot;
    if (allowFallback && scan && vendor && !groupFor(scan, vendor)) {
      const first = scan.report.groups[0]?.vendor;
      vendor = isConsistencyVendor(first) ? first : undefined;
    }
    if (!scan || !vendor) throw new ConsistencyPolicyError('Choose a selection with at least one supported capture first.');
    requirePolicyFiles(scan.scope);
    const reviewRevision = revision;
    const file = peers.enabled ? peers.file ?? policy : policy?.vendor === vendor ? policy : undefined;
    const document = (): EditorPolicy => peers.enabled ? peers.document(expectedByVendor)
      : peers.platform(vendor, expectations(vendor));
    const original = document();
    const expectedRevision = expectationsRevision;
    return {
      snapshot: scan, original, file, persistence:persistence(vendor),
      // Selecting another group in the report only moves its focus. Actual edits invalidate the draft.
      current: () => revision === reviewRevision && snapshot === scan &&
        (expectedRevision === expectationsRevision || !policyChanges(original, document()).length),
    };
  }

  async function verifyPolicyInputs(scan: ConsistencySnapshot, file: PolicyAttachment | undefined, current: () => boolean) {
    requirePolicyFiles(scan.scope);
    await validateCaptures(scan, current);
    if (file) await bindings.validateAttachment(file, scan.scope, true);
    if (!current()) throw new ConsistencyPolicyError('The review changed. Reload the policy editor.');
  }

  async function remember(current: () => boolean, file: PolicyAttachment) {
    if (!snapshot || busy || !current() || file !== (peers.file ?? policy)) return;
    const scan = snapshot;
    const vendor = 'document' in file ? activeVendor : file.vendor;
    if (!persistence(vendor)?.canRemember) return;
    busy = true;
    try {
      const remembered = await bindings.remember(scan.scope, file, current, () => verifyPolicyInputs(scan, file, current));
      if (!remembered) return;
      if ('document' in remembered) peers.file = remembered;
      else policy = remembered;
      expectationsRevision++;
      update();
    } finally { busy = false; }
  }

  async function saveForReview(review: EditorReview, draft: EditorPolicy, mode: Exclude<CommitMode, 'apply'>,
    current: () => boolean, fromReport = false) {
    if (draft.version === 1 && !Object.keys(draft.expected).length) {
      throw new ConsistencyPolicyError('Stage a requirement before saving a platform policy.');
    }
    const scan = review.snapshot;
    const source = peers.file ?? policy ?? review.file;
    let output: SavedPolicy | undefined;
    if (mode === 'retryApply') {
      if (fromReport && reportRetry?.review === review) output = reportRetry.output;
      if (!fromReport && editorRetry?.review === review && editorRetry.draft === draft) output = editorRetry.output;
      if (!output) throw new ConsistencyPolicyError('The draft or review changed. Review the current changes before saving.');
    } else {
      try {
        output = await savePolicy(scan, draft, current, () => verifyPolicyInputs(scan, review.file, current),
          bindings, source, mode === 'saveCopy', () => !fromReport || !editor.hasDraftChanges);
      } catch (error) {
        const message = error instanceof ConsistencyPolicyError ? error.message : 'Could not save the policy.';
        void vscode.window.showErrorMessage(`SentriFlow: ${message}`);
        return {status:'error', message} as const;
      }
      if (!output) return 'cancelled' as const;
      if (mode === 'saveCopy') return {status:'copy', message:`Copy saved to ${output.path} · Review unchanged`} as const;
    }
    try {
      // The old digest was verified before replacing a source. The new digest
      // must still match after slow capture validation and on every retry.
      await verifyPolicyInputs(scan, output.replaced ? undefined : review.file, current);
      await bindings.validateAttachment(output.attached, scan.scope);
      if (!current()) throw new ConsistencyPolicyError('The review changed.');
    } catch (error) {
      const reason = error instanceof ConsistencyPolicyError ? error.message : 'Check the saved file and captures.';
      const message = `Saved to ${output.path} · Review unchanged. ${reason}`;
      if (fromReport) reportRetry = {review, output, message};
      else {
        editorRetry = {review, draft, output};
        // Refresh attachment status without replacing the reviewed rules or
        // the editor snapshot that owns the pending retry.
        review.persistence = persistence(draft.version === 1 ? draft.vendor : activeVendor);
        update();
      }
      if (!current()) void vscode.window.showWarningMessage(`SentriFlow: ${message}`);
      return {status:'retry', message} as const;
    }
    return output;
  }

  async function saveApplied(retry: boolean, current: () => boolean) {
    const status = persistence();
    if (!snapshot || !status?.unsaved || !status.canSave || (retry && !status.retry)) return;
    busy = true;
    try {
      // A retained platform can have no current devices. Never substitute the
      // first available platform for the requirements shown by the report.
      const review = retry ? reportRetry?.review : editorReview(activeVendor, false);
      if (!review || !review.current()) return;
      assertValidPolicy(review.original);
      const result = await saveForReview(review, review.original, retry ? 'retryApply' : 'saveApply', current, true);
      if (result === 'cancelled') return;
      if ('status' in result) {
        if (result.status === 'retry' && current()) {
          update();
          editor.syncPersistence();
        }
        return;
      }
      // No re-evaluation or new scan. The editor can retain newer changes
      // against this same applied snapshot, even while a control has focus.
      const {attached} = result;
      if ('document' in attached) {
        expectedByVendor = peers.import(attached);
        policy = undefined;
      } else {
        policy = attached;
        peers.setTemplates(attached.vendor, attached.noticeTemplates);
      }
      undo = undefined;
      reportRetry = editorRetry = undefined;
      expectationsRevision++;
      update();
      editor.syncPersistence(true);
      await vscode.commands.executeCommand('setContext', prefix + '.hasPolicy', true);
    } catch (error) {
      const reason = error instanceof ConsistencyPolicyError ? error.message : 'Check the saved file and refresh the review.';
      void vscode.window.showErrorMessage(`SentriFlow: ${reason}`);
    } finally { busy = false; }
  }

  const editor = new PolicyEditor(prefix, {
    viewer,
    review: editorReview,
    createHierarchy: async current => {
      if (!snapshot || busy || !current() || peers.hierarchical) return;
      busy = true;
      try {
        const scan = snapshot;
        if (!await confirmTemplateMerge() || !current()) return;
        const previous = peers.document(expectedByVendor);
        const created = await configureHierarchy(scan, previous, current);
        if (!created || !current()) return;
        const file = peers.file ?? policy;
        await verifyPolicyInputs(scan, file, current);
        if (!current()) return;
        const {baseline, initial, unmapped} = created;
        const member = initial.members.find(entry => entry.vendor === activeVendor) ?? initial.members[0]!;
        const trial = new PeerReview();
        const defaults = trial.replaceExpectations(baseline);
        const originalRevision = revision;
        return {
          review: {
            snapshot: {...scan, report: trial.analyze(scan.devices ?? [], defaults)},
            original: unmapped ? previous : baseline, file, pendingHierarchy: initial, persistence:persistence(),
            previousReport: unmapped ? scan.report : undefined,
            current: () => snapshot === scan && revision === originalRevision &&
              !policyChanges(previous, peers.document(expectedByVendor)).length,
          },
          location: {vendor:member.vendor, group:member.path, hierarchyScope:'global' as const},
        };
      } finally { busy = false; }
    },
    importPolicy: async () => {
      const before = revision;
      await changePolicy('import', false);
      if (before === revision || !snapshot) return;
      const group = groupFor(snapshot, activeVendor, peers.active) ?? groupFor(snapshot, activeVendor) ?? snapshot.report.groups[0];
      return group && isConsistencyVendor(group.vendor) ? {vendor:group.vendor, group:group.group,
        hierarchyScope: peers.hierarchical ? 'global' as const : undefined} : undefined;
    },
    remember,
    commit: async (review, draft, target, mode, current) => {
      if (busy || !current()) throw new ConsistencyPolicyError('Wait for the current review to finish, then reload the policy editor.');
      assertValidPolicy(draft);
      const scan = review.snapshot;
      busy = true;
      try {
        let attached: PolicyAttachment | undefined;
        if (mode === 'apply') await verifyPolicyInputs(scan, review.file, current);
        else {
          const result = await saveForReview(review, draft, mode, current);
          if (result === 'cancelled' || 'status' in result) return result;
          attached = result.attached;
        }
        reportRetry = editorRetry = undefined;
        // Undo applies only to in-memory edits. Saving never changes a link.
        undo = !attached && snapshot ? checkpoint(snapshot) : undefined;
        changedDevices = draft.version === 3 && review.original.version !== 1 ? changedGroups(review.original, draft, scan.devices) : [];
        scopeChanged = false;
        if (draft.version === 3 && !peers.hierarchical) {
          comparison = {peers, defaults:{...expectedByVendor}};
          peers = new PeerReview();
          policy = undefined;
          resumeWindowPolicy = false;
          revision++;
        }
        if (draft.version !== 1) {
          if (attached && 'document' in attached) {
            policy = undefined;
            expectedByVendor = peers.import(attached);
          } else expectedByVendor = peers.replaceExpectations(draft);
        } else if (attached && !('document' in attached)) {
          // Only this platform was included in the editor's v1 preview.
          policy = attached;
          expectedByVendor[attached.vendor] = { ...attached.expected };
        } else if (Object.keys(draft.expected).length) expectedByVendor[draft.vendor] = draft.expected;
        else delete expectedByVendor[draft.vendor];
        if (draft.version === 1) peers.setTemplates(draft.vendor, attached && !('document' in attached) ? attached.noticeTemplates : draft.noticeTemplates);
        activeVendor = target.vendor;
        peers.active = target.group;
        peers.scope = target.scope;
        const member = draft.version === 3 && draft.members.find(entry => entry.path === target.group && entry.vendor === target.vendor);
        const hierarchyScope = target.hierarchyScope ?? 'device';
        appliedTarget = member ? {...target, hierarchyScope, selector:hierarchySelector(member, hierarchyScope)} : undefined;
        expectationsRevision++;
        clearDrafts();
        regroup();
        changed.fire();
        showFleet = peers.hierarchical;
        if (panel) {
          panel.reveal(panel.viewColumn, true);
          update(target.dimension);
        } else show(false, vscode.ViewColumn.Beside);
        await vscode.commands.executeCommand('setContext', prefix + '.hasPolicy', !!(policy ?? peers.file));
        return 'applied';
      } finally { busy = false; }
    },
  });

  async function editConsistencyPolicy(item?: ReviewItem) {
    if (busy) return;
    try {
      requirePolicyFiles(snapshot?.scope);
      const selected = item?.policySetting;
      if (selected && selected.revision !== revision) throw new ConsistencyPolicyError('Choose a setting in the current review.');
      const active = selected ? undefined : vscode.window.activeTextEditor;
      const document = active?.document;
      const line = active && active.selection.active.line + 1;
      const locationForFile = () => snapshot && document && settingAtCapture(snapshot, document.uri, line, document.getText());
      let location = selected ?? locationForFile();
      if (!snapshot || (!selected && document && !location)) {
        const choice = await vscode.window.showQuickPick([
          ...(snapshot && activeVendor ? [{label: 'Edit the current review', option: 'current', detail: scopeLabel(snapshot.scope)}] : []),
          {label:'Choose configurations…', option:'scan', detail:'Use saved captures from a folder or file selection.'},
          ...(!snapshot ? [{label:'Open an existing policy…', option:'open', detail:'Select a policy and its saved captures.'}] : []),
        ], {title:'SentriFlow: Edit consistency policy', placeHolder: snapshot ? 'The open file is outside the review. Choose the intended scope.' : 'Choose a policy or captures'});
        if (!choice) return;
        const previous = revision;
        if (choice.option === 'open') await changePolicy('import', false);
        else if (choice.option === 'scan') await run(undefined, undefined, false);
        if (choice.option !== 'current' && revision === previous) return;
        location = locationForFile();
        if (choice.option === 'open' && policy && location?.vendor !== policy.vendor) location = undefined;
      }
      if (!snapshot || !activeVendor) throw new ConsistencyPolicyError('No eligible captures. Check a supported configuration and try again.');
      if (!location && document && !snapshot.sources.size) throw new ConsistencyPolicyError('Select a configuration from the current review.');
      const fallback = groupFor(snapshot, activeVendor, peers.active) ?? groupFor(snapshot, activeVendor) ?? snapshot.report.groups[0];
      if (!fallback || !isConsistencyVendor(fallback.vendor)) throw new ConsistencyPolicyError('Select a group with eligible captures first.');
      if (!location?.dimension) {
        const scan = snapshot;
        const chosen = await vscode.window.showQuickPick(settingsFor(location?.vendor ?? fallback.vendor).map(dimension => ({dimension, label: consistencyLabels[dimension]})), {
          title: 'SentriFlow: Which setting do you want to edit?',
          placeHolder: location ? 'Choose a setting supported by this platform.' : `Selected configurations · ${scopeLabel(snapshot.scope)}`,
        });
        if (!chosen || scan !== snapshot || busy) return;
        location = {...(location ?? {vendor: fallback.vendor, group: fallback.group, scope: peers.scope}), dimension: chosen.dimension};
      }
      await editor.show(location, active?.viewColumn);
    } catch (error) {
      const reason = error instanceof ConsistencyPolicyError ? error.message : 'Could not open the policy editor.';
      void vscode.window.showWarningMessage(`SentriFlow: ${reason}`);
    }
  }

  function checkpoint(scan: ConsistencySnapshot) {
    return {scan, peers: peers.copy(expectedByVendor), defaults: {...expectedByVendor}, policy,
      activeVendor, resumeWindowPolicy, comparison, appliedTarget};
  }

  async function undoApply() {
    const prior = undo;
    if (!prior || !snapshot || !policyFilesAvailable(snapshot.scope)) return;
    busy = true;
    try {
      const current = () => prior === undo && !!snapshot && policyFilesAvailable(snapshot.scope);
      const retry = reportRetry?.review.current();
      const replace = retry ? await prepareReviewChange() : undefined;
      if (retry && !replace) return;
      await verifyPolicyInputs(snapshot, prior.peers.file ?? prior.policy, current);
      if (!current() || (replace && !replace.commit())) return;
      if (editor.hasDraftChanges) {
        void vscode.window.showWarningMessage('SentriFlow: Undo or discard pending edits in the policy editor before undoing Apply.');
        return;
      }
      reportRetry = editorRetry = undefined;
      undo = undefined;
      changedDevices = [];
      snapshot = prior.scan;
      peers = prior.peers;
      expectedByVendor = prior.defaults;
      policy = prior.policy;
      resumeWindowPolicy = prior.resumeWindowPolicy;
      activeVendor = prior.activeVendor;
      comparison = prior.comparison;
      appliedTarget = prior.appliedTarget;
      revision++;
      expectationsRevision++;
      clearDrafts();
      regroup();
      showFleet = false;
      restoreView = true;
      scopeChanged = false;
      changed.fire();
      editor.restoreReview({vendor:activeVendor, group:peers.active, scope:peers.scope});
      update();
      await vscode.commands.executeCommand('setContext', prefix + '.hasPolicy', !!(policy ?? peers.file));
    } catch (error) {
      const reason = error instanceof ConsistencyPolicyError ? error.message : 'Refresh the report and try again.';
      void vscode.window.showWarningMessage(`SentriFlow: Could not undo Apply. ${reason}`);
    } finally { busy = false; }
  }

  function resetReview(next?: PolicyAttachment): void {
    appliedTarget = undefined;
    if (next && 'document' in next && next.document.version === 3) {
      if (!peers.hierarchical) comparison = {peers, defaults:{...expectedByVendor}};
    } else comparison = undefined;
    peers = new PeerReview();
    expectedByVendor = {};
    policy = undefined;
    if (next && 'document' in next) expectedByVendor = peers.import(next);
    else attach(next);
  }

  function attachmentInfo(file: AttachedPolicy) {
    const current = peers.platform(file.vendor, expectations(file.vendor));
    return policyInfo(file, current.expected, current.noticeTemplates ?? []);
  }

  function hasEdits(): boolean {
    if (bindings.wasReplaced(peers.file ?? policy)) return true;
    if (peers.enabled) return peers.modified(expectedByVendor);
    return supportedVendors.some(vendor => {
      const expected = expectations(vendor);
      return policy?.vendor === vendor ? attachmentInfo(policy).modified : Object.keys(expected).length > 0;
    });
  }

  function attach(next: AttachedPolicy | undefined, keepOtherPlatformEdits = false): void {
    if (policy) {
      const vendor = policy.vendor;
      const expected = expectations(vendor);
      if (keepOtherPlatformEdits && vendor !== next?.vendor) {
        const manual = { ...expected };
        for (const key of attachmentInfo(policy).dimensions) delete manual[key];
        if (Object.keys(manual).length) expectedByVendor[vendor] = manual;
        else delete expectedByVendor[vendor];
      } else delete expectedByVendor[vendor];
    }
    policy = next;
    // Choices replace arrays instead of mutating the imported policy or window default.
    if (next) {
      expectedByVendor[next.vendor] = { ...next.expected };
      peers.setTemplates(next.vendor, next.noticeTemplates);
    }
    peers.pruneTemplates(expectedByVendor);
  }

  function retainedVendors(current: ConsistencySnapshot): ConsistencyVendor[] {
    return supportedVendors.filter(vendor =>
      !groupFor(current, vendor) && (policy?.vendor === vendor || Object.keys(expectations(vendor)).length > 0 ||
        !!peers.document(expectedByVendor).platforms[vendor]));
  }

  function regroup(): void {
    fleet = undefined;
    if (!snapshot?.devices) return;
    const devices = snapshot.devices;
    peers.pruneTemplates(expectedByVendor);
    snapshot = { ...snapshot, report: peers.analyze(devices, expectedByVendor) };
    if (peers.hierarchical) {
      comparison ??= {peers:new PeerReview(), defaults:{}};
      fleet = fleetReview(snapshot, peers.document(expectedByVendor), comparison.peers.analyze(devices, comparison.defaults));
    }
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
    const templates = activeVendor && local ? (peers.enabled ? peers.document(expectedByVendor)
      : peers.platform(activeVendor, platformExpected)).noticeTemplates ?? [] : [];
    const noticeNames = Object.fromEntries(templates.map(entry => [entry.fingerprint, entry.name]));
    const noticeTextAvailable = templates.filter(entry => entry.text).map(entry => entry.fingerprint);
    const policyMatches = Object.fromEntries(checks.map(check =>
      [check.dimension, compareConsistencyCheck(check, expected[check.dimension])]));
    if (!revealOnly || !local) clearDrafts();
    void panel.webview.postMessage({
      hasSources: snapshot.sources.size > 0,
      canRestoreLayout: !!snapshot.layout?.config.groupBy.length && peers.origin === 'manual' && !peers.file && !policy && !peers.hierarchical,
      canConfigureLayout: local && !!snapshot.layoutRoot,
      layoutExcluded: snapshot.layoutExcluded, layoutUnresolved: snapshot.layout?.unresolved,
      layoutFields: snapshot.layout?.config.groupBy,
      layoutActive: (peers.hierarchical ? comparison?.peers : peers)?.origin === 'layout',
      type: 'report', report, skipped, persistence:persistence(), focusDimension, labels: consistencyLabels, expected, policyMatches, revision, expectationsRevision, scopeChanged, preview,
      activeVendor, vendors: consistencyVendors, retainedVendors: retainedVendors(snapshot),
      hierarchy: peers.hierarchyContext(activeVendor), appliedTarget, ...fleet,
      canUndoApply: !!undo && local, showFleet, restoreView, changedDevices,
      grouping: { by: peers.grouping.by }, activeGroup: peers.active, groupPicker, peerMode: peers.enabled,
      missingGroups: groupPicker.filter(item => !item.count), scopeMode: peers.enabled ? peers.scope : 'platform',
      platformExpected, groupExpected, overridden: Object.keys(groupExpected),
      inherited: Object.keys(platformExpected).filter(key => !Object.hasOwn(groupExpected, key)),
      peerFile: peers.file && { name: peers.file.name, modified: peers.modified(expectedByVendor),
        scope: peers.file.mode === 'selection' ? 'This exact selection' : 'This report only' },
      dimensions: activeVendor ? consistencyDimensions(activeVendor) : [],
      generatedAt: snapshot.generatedAt, securityCoverage: securityCoverage(snapshot),
      scopeLabel: scopeLabel(snapshot.scope), policy: policy && attachmentInfo(policy),
      policyFilesAvailable: local, canViewNotices: local, noticeNames, noticeTextAvailable, suggested,
      canDetachPolicy: peers.hierarchical && !peers.file || !!(policy ?? peers.file) && ((policy ?? peers.file)?.mode !== 'selection' || local),
    });
    preview = false;
    showFleet = false;
    restoreView = false;
  }

  async function open(action: Record<string, unknown>): Promise<void> {
    if (!snapshot || action?.revision !== revision || typeof action.deviceId !== 'string') return;
    const { deviceId, line } = action;
    const source = snapshot.sources.get(deviceId);
    if (!source) return;
    if (line === undefined) return openSource(source);
    if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1) return;
    const matches = (row: { deviceId: string; lines: number[] }) => row.deviceId === deviceId && row.lines.includes(line);
    const reports = [snapshot.report, fleet?.comparison];
    if (reports.some(report => report?.groups.some(group => group.checks.some(check =>
      check.vtyIssues?.some(matches) || check.unassessed.some(matches) ||
      check.variants.some(variant => variant.devices.some(matches)))))) {
      await openSource(source, line);
    }
  }

  async function present(next: ConsistencySnapshot, newScope: boolean, preferred?: ConsistencyVendor, reveal = true): Promise<void> {
    snapshot = next;
    reportRetry = editorRetry = undefined;
    undo = undefined;
    changedDevices = [];
    if (newScope) comparison = undefined;
    if (peers.hierarchical) comparison ??= {peers:new PeerReview(), defaults:{}};
    const advisory = peers.hierarchical ? comparison?.peers : policy ? undefined : peers;
    if (advisory && advisory.origin !== 'manual' && !advisory.file) {
      const mapped = next.layout?.config.groupBy.length ? next.layout : undefined;
      if (mapped) advisory.apply({by:'inventory', members:mapped.members}, 'layout');
      else if (advisory.origin === 'layout') advisory.apply({by:'platform'}, 'default');
    }
    showFleet = peers.hierarchical;
    regroup();
    next = snapshot;
    printConsistency(fleet ? {...next, report:fleet.comparison} : next);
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
    editor.invalidate();
    if (reveal) show();
    else update();
  }

  function prepareReviewChange(editorImport = false) {
    return editor.prepareReviewChange({reportRetry:reportRetry?.review.current(), editorImport});
  }

  async function changePolicy(action: 'import' | 'detach', reveal = true): Promise<void> {
    if (busy) return;
    busy = true;
    try {
      const replace = await prepareReviewChange(!reveal);
      if (!replace) return;
      if (action === 'detach') {
        const attached = peers.file ?? policy;
        if (snapshot && peers.hierarchical && !attached) {
          const choice = await vscode.window.showWarningMessage(
            'SentriFlow: Leave this hierarchy and discard unsaved review choices?', {modal:true}, 'Leave hierarchy');
          if (choice !== 'Leave hierarchy' || !replace.commit()) return;
          resetReview();
          return await present(snapshot, false);
        }
        if (!snapshot || !attached || !await bindings.detach(attached, snapshot.scope, replace.current) || !replace.commit()) return;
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
        const hierarchy = attached.document.version === 3 ? attached.document : undefined;
        const summary = hierarchy ? hierarchy.members.slice(0, 8).map(member =>
          [member.site, member.role, member.path].join(' → ')).join('\n') : projected.groups.slice(0, 8).map(group =>
          group.group + ' · ' + (isConsistencyVendor(group.vendor) ? consistencyVendors[group.vendor] : group.vendor) +
          ' · ' + group.devices).join('\n');
        const choice = await vscode.window.showInformationMessage(
          hierarchy ? 'SentriFlow: Confirm hierarchy membership' : 'SentriFlow: Confirm peer membership',
          { modal: true, detail: [count + ' eligible · ' + (hierarchy ? hierarchy.members.length + ' listed devices · '
            : projected.groups.length + (projected.groups.length === 1 ? ' group · ' : ' groups · ')) +
            projected.excluded.length + ' excluded', summary, projected.groups.length > 8 ? 'See all assignments in the report.' : '']
            .filter(Boolean).join('\n\n') }, hierarchy ? 'Apply hierarchy' : 'Apply groups');
        if (choice !== (hierarchy ? 'Apply hierarchy' : 'Apply groups')) return;
      } else {
        if (!peers.enabled) requireGroup(next, attached.vendor);
        else if (!next.devices?.some(d => d.vendor === attached.vendor && d.profile && !d.excluded)) {
          throw new ConsistencyPolicyError('No captures for the selected policy platform.');
        }
      }
      await bindings.apply(request, replace.current);
      if (!replace.commit()) return;
      if ('document' in attached || peers.enabled) resetReview(attached);
      else attach(attached, true);
      await present(next, !snapshot, 'document' in attached ? undefined : attached.vendor, reveal);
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
    if (message.type === 'ready') {
      showFleet = peers.hierarchical;
      return update();
    }
    if (message.type === 'exportReport') {
      if (panel) await exportReview(message.revision, message.expectationsRevision);
      return;
    }
    if (message.revision !== revision) return;
    if (message.type === 'open') return open(message);
    if (busy) return;
    if (message.type === 'refresh') return refresh();
    if (message.type === 'configureLayout' && snapshot.layoutRoot && policyFilesAvailable(snapshot.scope)) {
      return layoutEditor.show(vscode.Uri.file(snapshot.layoutRoot));
    }
    if (message.type === 'import' || message.type === 'detach') return changePolicy(message.type);
    if (message.expectationsRevision !== expectationsRevision) return;
    const current = () => panel === sourcePanel && message.revision === revision && message.expectationsRevision === expectationsRevision;
    if (message.type === 'saveApplied' || message.type === 'retryApplied') return saveApplied(message.type === 'retryApplied', current);
    if (message.type === 'remember') {
      const file = peers.file ?? policy;
      if (!file || !persistence()?.canRemember) return;
      try {
        await remember(current, file);
        editor.syncPersistence();
      } catch (error) {
        const reason = error instanceof ConsistencyPolicyError ? error.message : 'Could not remember this policy.';
        void vscode.window.showErrorMessage(`SentriFlow: ${reason}`);
      }
      return;
    }
    if (message.type === 'restoreLayout' && policyFilesAvailable(snapshot.scope) && snapshot.layout?.config.groupBy.length &&
        !peers.file && !policy && !peers.hierarchical) {
      busy = true;
      try {
        if (peers.hasOverrides && await vscode.window.showWarningMessage(
          'SentriFlow: Restoring repository groups clears manual group overrides. Platform defaults are kept.',
          {modal:true}, 'Restore grouping') !== 'Restore grouping') return;
        const replace = await prepareReviewChange();
        if (!current() || !policyFilesAvailable(snapshot.scope) || !replace?.commit()) return;
        peers.apply({by:'inventory', members:snapshot.layout.members}, 'layout');
        expectationsRevision++;
        await present(snapshot, false);
      } finally { busy = false; }
      return;
    }
    if (message.type === 'undoApply') return undoApply();
    if (message.type === 'inspectDevice' || message.type === 'inspectPolicy') {
      const {vendor, group} = message;
      if (!peers.hierarchical || typeof vendor !== 'string' || !isConsistencyVendor(vendor) ||
          typeof group !== 'string' || !peers.picker(snapshot.report).some(item => item.vendor === vendor && item.group === group)) return;
      if (message.type === 'inspectPolicy') {
        if (policyFilesAvailable(snapshot.scope)) await editor.show({vendor, group, hierarchyScope:'device', inspect:true,
          dimension:settingsFor(vendor).find(key => key === message.dimension)}, sourcePanel.viewColumn);
        return;
      }
      activeVendor = vendor;
      peers.active = group;
      peers.scope = 'group';
      expectationsRevision++;
      update(settingsFor(vendor).find(key => key === message.dimension) ?? settingsFor(vendor)[0]);
      return;
    }
    if (message.type === 'editPolicy' && message.dimension === undefined) {
      if (!activeVendor || !policyFilesAvailable(snapshot.scope)) return;
      await editor.show({vendor:activeVendor, group:peers.active, scope:peers.scope,
        hierarchyScope:peers.hierarchical ? 'global' : undefined}, sourcePanel.viewColumn, {resume:true});
      return;
    }
    if (message.type === 'editor' || message.type === 'editPolicy') {
      const dimension = activeVendor && settingsFor(activeVendor).find(key => key === message.dimension);
      if (dimension && activeVendor && policyFilesAvailable(snapshot.scope)) {
        await editor.show({vendor: activeVendor, group: peers.active, dimension, scope: peers.scope,
          hierarchyScope: peers.hierarchical ? 'device' : undefined}, sourcePanel.viewColumn);
      }
      return;
    }
    // Per-device evaluation groups are derived from v3 rules. A legacy edit
    // must never mutate that projection or silently flatten the hierarchy.
    if (peers.hierarchical && (['previewGroups', 'loadInventory', 'applyGroups', 'expectationScope', 'choose', 'remove', 'setNoticeMode'].includes(String(message.type)) ||
        message.mode === 'merged')) return;
    if (message.type === 'cancelGroups') {
      peers.cancel();
      return;
    }
    if (message.type === 'editRequirement' || message.type === 'proposeVariant') {
      const {vendor, group, variant} = message;
      if (!fleet?.peerPolicy || !policyFilesAvailable(snapshot.scope) ||
          typeof vendor !== 'string' || !isConsistencyVendor(vendor) || typeof group !== 'string') return;
      const dimension = settingsFor(vendor).find(key => key === message.dimension);
      const document = peers.document(expectedByVendor);
      if (!dimension || document.version !== 3) return;
      if (message.type === 'editRequirement') {
        const member = document.members.find(entry => entry.path === group && entry.vendor === vendor);
        if (!member) return;
        const rule = hierarchyLayerResolver(document)(member).find(layer => layer.scope === message.hierarchyScope &&
          (layer.expected[dimension] || layer.blocked?.[dimension]));
        if (rule) await editor.show({vendor,group,dimension,hierarchyScope:rule.scope}, sourcePanel.viewColumn);
        return;
      }
      if (typeof variant !== 'number' || !Number.isSafeInteger(variant)) return;
      const peer = fleet.peerPolicy.peers.find(entry => entry.vendor === vendor && entry.group === group);
      const observed = fleet.comparison.groups.find(entry => entry.vendor === vendor && entry.group === group)
        ?.checks.find(check => check.dimension === dimension)?.variants[variant];
      if (!peer?.paths.length || !observed) return;
      if (editor.hasDraftChanges) {
        void vscode.window.showWarningMessage('SentriFlow: Finish or discard the current draft before using a peer variant.');
        return;
      }
      const choices = proposalScopes(document, vendor, dimension, peer.paths, observed.values);
      if (!choices.length) {
        void vscode.window.showWarningMessage('SentriFlow: No editable scope for this setting. Review enforcement in Effective policy.');
        return;
      }
      const {values} = observed;
      const summary = values.length ? values.slice(0,3).map(value => displayConsistencyValue(dimension,value)).join(', ')
        + (values.length > 3 ? ' and ' + (values.length - 3) + ' more' : '') : 'Require absence';
      busy = true;
      try {
        const choice = await vscode.window.showQuickPick(choices, {
          title: `SentriFlow: Stage ${consistencyLabels[dimension]} · ${summary}`,
          placeHolder:'Choose a scope to review in the editor. Existing overrides and enforcement stay in place.',
        });
        if (choice && current() && policyFilesAvailable(snapshot.scope)) {
          await editor.show(choice.target, sourcePanel.viewColumn, {proposal:values});
        }
      } finally { busy = false; }
      return;
    }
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
        reply(peers.preview(snapshot.devices ?? [], message, inventory, snapshot.layout?.config.patterns.length ? snapshot.layout.members : undefined));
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
        if ((grouping.by !== 'platform' || grouping.members) && (!await confirmTemplateMerge() || !current())) return;
        if (peers.changes(grouping) && peers.hasOverrides) {
          const choice = await vscode.window.showWarningMessage(
            'SentriFlow: Changing groups clears the current group overrides. Platform defaults are kept.',
            { modal: true }, 'Change groups');
          if (choice !== 'Change groups' || !current()) return;
        }
        const replace = await prepareReviewChange();
        if (!current() || !policyFilesAvailable(snapshot.scope) || !replace?.commit()) return;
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
        if (peers.hierarchical) {
          await editor.show({ vendor: row.vendor, group: row.group, dimension: row.dimension, hierarchyScope: 'device' }, sourcePanel.viewColumn);
          return;
        }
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
            : activeVendor && peers.platform(activeVendor, expectations(activeVendor));
          if (!original) return;
          const { report, sources } = snapshot;
          const proposal = previewPolicy(report, original, message.mode);
          assertValidPolicy(proposal.document);
          const diagnostics = validatePolicy(proposal.document, report);
          exportDraft = { requestId: message.requestId, ...proposal };
          const { impact } = proposal.preview;
          const gaps = impact.gaps.map(gap => ({ ...gap, canOpen: !!gap.deviceId && sources.has(gap.deviceId) }));
          void sourcePanel.webview.postMessage({
            type: 'peerExport', requestId: message.requestId, revision, expectationsRevision,
            ...proposal.preview, diagnostics, impact: { ...impact, gaps },
          });
        } else {
          if (!exportDraft || message.requestId !== exportDraft.requestId || message.mode !== exportDraft.preview.mode) return;
          if (exportDraft.preview.weakCount && message.acknowledgeWeak !== true) {
            void vscode.window.showWarningMessage('SentriFlow: Review and acknowledge weak majorities before saving.');
            return;
          }
          const draft = exportDraft;
          exportDraft = undefined;
          const scan = snapshot;
          const file = peers.file ?? policy;
          const output = await savePolicy(scan, draft.document, current, () => verifyPolicyInputs(scan, file, current), bindings, file, true);
          if (output) void vscode.window.showInformationMessage(draft.document.version !== 1
            ? 'SentriFlow: Policy saved. Run the CLI from the same capture root with -D <folder> -R --consistency-policy <file>.'
            : 'SentriFlow: Policy saved. Pass the file to the CLI with --consistency-policy.');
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
    if (message.type === 'viewNotice' || message.type === 'compareNotice' || message.type === 'previewNotice') {
      let selection = activeVendor && groupFor(snapshot, activeVendor, peers.active);
      if (message.comparison !== undefined) {
        const requested = message.comparison;
        if (!requested || typeof requested !== 'object' || !('vendor' in requested) || !('group' in requested)) return;
        selection = fleet?.comparison.groups.find(item => item.vendor === requested.vendor && item.group === requested.group);
      }
      const check = selection?.checks.find(item => item.dimension === message.dimension);
      if (!selection || !isConsistencyVendor(selection.vendor) || !check || !isNoticeDimension(check.dimension) || typeof message.variant !== 'number') return;
      const base = message.type === 'compareNotice' ? message.base : undefined;
      if (message.type === 'compareNotice' && typeof base !== 'number') return;
      return viewer.show(snapshot, selection.vendor, check, message.variant, typeof base === 'number' ? base : undefined, current,
        message.type === 'previewNotice');
    }
    if (!activeVendor) return;
    const dimension = consistencyDimensions(activeVendor).find(key => key === message.dimension);
    if (!dimension) return;
    const check = groupFor(snapshot, activeVendor, peers.active)?.checks.find(item => item.dimension === dimension);
    if (message.type === 'viewExpectedNotice' || message.type === 'compareExpectedNotice') {
      if (!isNoticeDimension(dimension) || message.comparison !== undefined) return;
      const key = activeExpectations()[dimension]?.[0];
      if (!key) return;
      const document = peers.enabled ? peers.document(expectedByVendor) : peers.platform(activeVendor, expectations(activeVendor));
      const template = document.noticeTemplates?.find(item => item.fingerprint === key);
      const match = check?.variants.findIndex(item => item.values[0] === key) ?? -1;
      const reference = check && match >= 0 ? {vendor:activeVendor,check,index:match} : undefined;
      if (message.type === 'viewExpectedNotice') return viewer.showExpected(snapshot, dimension, key, template, current, undefined, reference);
      if (check && typeof message.variant === 'number') {
        return viewer.showExpected(snapshot, dimension, key, template, current, {vendor:activeVendor, check, index:message.variant}, reference);
      }
      return;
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
    undo = undefined;
    changedDevices = [];
    if (isNoticeDimension(dimension)) {
      regroup();
      changed.fire();
    }
    expectationsRevision++;
    editor.invalidate();
    update();
  }

  function show(exportPreview = false, column = vscode.ViewColumn.Active): void {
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
      'SentriFlow: Configuration Consistency', column,
      { enableScripts: true, localResourceRoots: [], retainContextWhenHidden: true });
    panel = current;
    const listener = current.webview.onDidReceiveMessage(data => receive(current, data));
    current.onDidDispose(() => { listener.dispose(); if (panel === current) { panel = undefined; clearDrafts(); } });
    current.webview.html = consistencyHtml(randomBytes(18).toString('hex'));
  }

  async function run(uri?: vscode.Uri, selection?: vscode.Uri[], reveal = true, confirmedLayout = false): Promise<void> {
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
      const replace = await prepareReviewChange();
      if (!replace) return;
      const next = await cmdCheckConsistency(undefined, scope);
      if (!next) return;
      if (!different && !policy && !peers.file && !peers.hierarchical) {
        const mapped = next.layout?.config.groupBy.length ? next.layout : undefined;
        if (mapped && peers.origin === 'default' && !await confirmTemplateMerge()) return;
        const membershipChanged = peers.changes(mapped ? {by:'inventory', members:mapped.members} : {by:'platform'});
        if (peers.origin === 'layout' && membershipChanged && peers.hasOverrides && !confirmedLayout) {
          const choice = await vscode.window.showWarningMessage(
            'SentriFlow: Repository membership changed. Applying the new grouping clears group overrides. Platform defaults are kept.',
            {modal:true, detail:'Cancel to keep viewing the previous report. Its membership is out of date.'}, 'Apply new grouping');
          if (choice !== 'Apply new grouping') return;
        }
      }
      // Refresh keeps local edits and one-off imports. A fresh review never
      // inherits decisions from another selection, even if the paths overlap.
      const resolveSaved = different || (peers.enabled
        ? peers.file?.mode === 'selection' && !bindings.wasReplaced(peers.file) && !peers.modified(expectedByVendor)
        : policy?.mode !== 'review' && (bindings.hasLink(next.scope) || (!policy && resumeWindowPolicy)) &&
          (!policy || (!bindings.wasReplaced(policy) && !attachmentInfo(policy).modified)));
      const saved = resolveSaved ? await bindings.resolve(next.scope) : undefined;
      if (!replace.commit()) return;
      if (different) {
        resumeWindowPolicy = true;
        if (saved && !('document' in saved) && !groupFor(next, saved.vendor)) {
          resetReview();
          if (saved.mode === 'selection') void vscode.window.showWarningMessage(
            `SentriFlow: The linked policy requires ${consistencyVendors[saved.vendor]} configurations. No matching captures were found.`);
        } else resetReview(saved);
      } else if (resolveSaved && peers.enabled) {
        const previousTarget = appliedTarget;
        const samePolicy = saved && 'document' in saved && saved.document.version === 3 && peers.hierarchical;
        resetReview(saved && 'document' in saved ? saved : undefined);
        if (samePolicy) appliedTarget = previousTarget;
      } else if (resolveSaved) {
        if (!saved) attach(undefined);
        else if ('document' in saved) resetReview(saved);
        else if (policy?.vendor === saved.vendor ||
            (groupFor(next, saved.vendor) && !Object.keys(expectations(saved.vendor)).length)) attach(saved);
      }
      await present(next, different, undefined, reveal);
    } finally { busy = false; }
  }

  async function refresh(): Promise<void> {
    if (snapshot) await run(undefined, snapshot.scope);
  }

  context.subscriptions.push(
    changed, viewer, editor, layoutEditor,
    { dispose: () => panel?.dispose() },
    vscode.window.registerTreeDataProvider<ReviewItem>(prefix + '.consistency', {
      onDidChangeTreeData: changed.event,
      getTreeItem: item => item,
      getChildren: item => item ? item.children?.() : snapshot ? reviewTree(snapshot.report, prefix, revision, peers.hierarchical) : [],
    }),
    vscode.commands.registerCommand(prefix + '.configureLayout', (folder?: vscode.Uri) => layoutEditor.show(folder)),
    vscode.commands.registerCommand(prefix + '.excludeFolder', (folder?: vscode.Uri) => layoutEditor.show(folder, true)),
    vscode.commands.registerCommand(prefix + '.checkConsistency', run),
    vscode.commands.registerCommand(prefix + '.editConsistencyPolicy', editConsistencyPolicy),
    vscode.commands.registerCommand(prefix + '.showConsistency', () => show()),
    vscode.commands.registerCommand(prefix + '.refreshConsistency', refresh),
    vscode.commands.registerCommand(prefix + '.importConsistencyPolicy', () => changePolicy('import')),
    vscode.commands.registerCommand(prefix + '.detachConsistencyPolicy', () => changePolicy('detach')),
    vscode.commands.registerCommand(prefix + '.exportReport', () => exportReview(revision, expectationsRevision)),
    vscode.commands.registerCommand(prefix + '.exportConsistencyPolicy', () => show(true)),
    vscode.commands.registerCommand(prefix + '.openConsistencySource', open),
  );
}
