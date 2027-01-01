import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import {
  compileHierarchy, consistencyLabels, ConsistencyPolicyError, displayConsistencyValue, isNoticeDimension,
  normaliseNotice, noticeModeFor, noticeTemplate, type ConsistencyVendor,
} from '@sentriflow/core';
import { openSource, type ConsistencySnapshot } from '../commands/checkConsistency';
import { editorGroups, editorTarget, reloadHierarchyTarget, type EditorLocation } from './editorContext';
import { editorImpact, editorReport, editPolicy, policyChanges, reviewChanges } from './editorModel';
import { editHierarchyState, inheritBelow } from './editorHierarchy';
import { deviceInspector } from './editorInspector';
import { noticeSelection, visibleNotice } from './editorNotices';
import { findNoticeSample, readNoticeSample, type NoticeViewer } from './noticeViewer';
import { retainTemplates, templateSummaries } from './policyTemplates';
import { editorHtml } from './editorView';
import { editableSettings, type CommitMode, type EditorInput, type PolicyPersistence, type EditorMessage, type EditorPolicy, type EditorState, type EditorTarget } from './editorTypes';
import { policyFilesAvailable, scopeLabel, type PolicyAttachment } from './policyImport';

export interface EditorReview {
  snapshot: ConsistencySnapshot;
  original: EditorPolicy;
  file?: PolicyAttachment;
  persistence?: PolicyPersistence;
  /** A newly assigned inventory is provisional until explicitly applied. */
  pendingHierarchy?: EditorPolicy;
  previousReport?: ConsistencySnapshot['report'];
  current(): boolean;
}

interface EditorHost {
  viewer: NoticeViewer;
  review(vendor?: ConsistencyVendor): EditorReview;
  createHierarchy?(current: () => boolean): Promise<{review: EditorReview; location: EditorLocation} | undefined>;
  importPolicy(): Promise<EditorLocation | undefined>;
  remember(current: () => boolean, file: PolicyAttachment): Promise<void>;
  commit(review: EditorReview, draft: EditorPolicy, target: EditorTarget, mode: CommitMode,
    current: () => boolean): Promise<'applied' | 'cancelled' | {status:'copy' | 'retry' | 'error'; message:string}>;
}

function valuesFor(policy: EditorPolicy, target: EditorTarget) {
  const { vendor, group, dimension } = target;
  const platform = policy.version === 1 ? policy.expected : policy.platforms[vendor]?.expected;
  return {
    platform: platform?.[dimension],
    override: policy.version === 2 ? policy.platforms[vendor]?.groups[group]?.[dimension] : undefined,
  };
}

const stale = 'The review changed. Reload the editor to work with the current review.';
const retryDetail = 'Continuing ends Retry apply. The saved file stays on disk and can be imported later.';
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const explain = (error: unknown) => error instanceof ConsistencyPolicyError ? error.message : 'Could not update the policy. Check the current review and try again.';

class Draft {
  value: EditorPolicy;
  target: EditorTarget;
  focusDevice?: string;
  dirty = false;
  // Unsubmitted input stays in this trusted review only. Never persist it in workspace state.
  recovery?: EditorInput;
  retryMessage?: string;
  explicitTarget = false;
  waitingFor?: EditorState['waitingFor'];
  siteGroup?: string;
  history: { value: EditorPolicy; target: EditorTarget }[] = [];

  private lastImpact?: { document: EditorPolicy; target: EditorTarget; result: ReturnType<typeof editorImpact> };

  constructor(public review: EditorReview, location: EditorLocation, previous?: Draft) {
    this.explicitTarget = !!(location.deviceId || location.hierarchyScope && location.hierarchyScope !== 'global');
    this.value = review.pendingHierarchy ?? review.original;
    this.target = editorTarget(review.snapshot, this.value, location);
    this.focusDevice = location.deviceId;
    // Reusing a validated representative is not a new user selection. Keep
    // the pause across Apply, a metadata update or a same-target reload.
    if (previous && location === previous.target && this.value.version === 3) {
      this.explicitTarget = previous.explicitTarget;
      this.waitingFor = previous.waitingFor;
      const prior = previous.value.version === 3 && previous.value.members.find(item => item.path === previous.siteGroup);
      if (prior && this.value.members.some(item => item.path === prior.path && item.site === prior.site && item.vendor === prior.vendor)) {
        this.siteGroup = previous.siteGroup;
      }
    }
  }

  get modified() {
    return this.dirty || !!this.review.pendingHierarchy || policyChanges(this.review.original, this.value).length > 0;
  }

  get unfinished() {
    return this.modified || !!this.retryMessage;
  }

  replace(next: EditorPolicy) {
    if (policyChanges(this.value, next).length) {
      this.history.push({ value: this.value, target: this.target });
      if (this.history.length > 30) this.history.shift();
      this.value = next;
      this.retryMessage = undefined;
    }
    this.dirty = false;
    this.recovery = undefined;
  }

  impact(next: EditorPolicy) {
    const {snapshot, original} = this.review;
    const {dimension} = this.target;
    if (this.lastImpact?.document === next && this.lastImpact.target === this.target) return this.lastImpact.result;
    const result = editorImpact(snapshot.report, original, next, dimension, this.target, snapshot.devices, this.review.previousReport);
    for (const row of result.rows) row.hostname = snapshot.sources.get(row.deviceId)?.hostname;
    this.lastImpact = { document: next, target:this.target, result };
    return result;
  }

  canOpen(deviceId: string, line: number) {
    const authorized = (impact: ReturnType<typeof editorImpact>) => impact.rows.some(row =>
      row.deviceId === deviceId && (row.lines.includes(line) || row.settingLines.includes(line) ||
        row.prior.lines.includes(line) || row.prior.settingLines.includes(line) ||
        row.vtyIssues?.some(issue => issue.lines.includes(line))));
    return (this.lastImpact?.target === this.target && authorized(this.lastImpact.result)) || authorized(this.impact(this.value));
  }

  check() {
    const { snapshot } = this.review;
    const { vendor, group, dimension } = this.target;
    const report = editorReport(snapshot.report, this.value, snapshot.devices);
    return report.groups.find(g => g.vendor === vendor && g.group === group)?.checks.find(c => c.dimension === dimension);
  }

  state(revision: number): EditorState {
    const {snapshot, original, file} = this.review;
    const {vendor, group, scope} = this.target;
    const groups = editorGroups(snapshot.report.groups, this.value, snapshot);
    const hierarchy = this.value.version === 3 ? editHierarchyState(this.value, this.target) : undefined;
    const check = this.check();
    const affected = hierarchy?.affected ?? groups.reduce((count, item) => {
      if (item.vendor !== vendor) return count;
      if (scope === 'group' ? item.group !== group : valuesFor(this.value, {...this.target, group:item.group}).override) return count;
      return count + item.count;
    }, 0);
    return {
      type: 'state', revision, waitingFor:this.waitingFor, siteGroup:this.siteGroup,
      retryMessage:this.retryMessage, explicitTarget: this.explicitTarget, persistence: this.review.persistence, selection: scopeLabel(snapshot.scope), file: this.review.pendingHierarchy ? undefined : file?.name, pendingHierarchy: !!this.review.pendingHierarchy,
      version: this.value.version, grouping: this.value.version !== 1 ? this.value.grouping.by : undefined,
      target: this.target, groups, ...(this.value.version === 3 && {hierarchy, inspector:deviceInspector(this.value, this.target)}), focusDevice: this.focusDevice, ...valuesFor(this.value, this.target),
      templates:templateSummaries(this.value), notice:noticeSelection(snapshot, this.value, this.target)?.notice,
      affected, unassessed: check?.unassessed.length ?? 0,
      variants: check?.variants.map(({values,devices}, i) => ({ values, count: devices.length, majority: i === 0 && !!check.majority })) ?? [],
      impact: this.impact(this.value), changes: reviewChanges(original, this.value),
      canUndo: this.history.length > 0, canSave: this.value.version !== 1 || !!Object.keys(this.value.expected).length,
    };
  }
}

/** The host owns the policy document. The view may request edits, never submit a replacement or a destination path. */
export class PolicyEditor implements vscode.Disposable {
  private panel?: vscode.WebviewPanel;
  private draft?: Draft;
  private revision = 0;
  private pending = false;
  private captureColumn?: vscode.ViewColumn;
  private inspect = false;
  private proposalStaged = false;

  constructor(private readonly prefix: string, private readonly host: EditorHost) {}

  dispose() {
    this.panel?.dispose();
    this.draft = undefined;
  }

  invalidate() {
    if (this.draft && !this.draft.review.current()) this.post({type:'stale', message:stale});
  }

  /** Undo may change policy version. Never leave the previous impact beside the restored report. */
  restoreReview(fallback: EditorLocation) {
    const current = this.draft;
    if (!current || this.hasDraftChanges) return this.invalidate();
    try {
      const review = this.host.review(fallback.vendor);
      const restored = review.original.version === 3
        ? reloadHierarchyTarget(review.snapshot, review.original, current.target, current.value) : undefined;
      this.draft = new Draft(review, restored?.location ?? fallback, current);
      if (restored?.moved) this.draft.explicitTarget = false;
      this.render({inventoryRefresh:true, targetUnavailable:restored?.moved});
      this.post({type:'restored'});
    } catch {
      this.invalidate();
    }
  }

  private post(data: object) {
    void this.panel?.webview.postMessage(data);
  }

  /** Report actions may change the attachment without changing the reviewed rules.
   * Do not remount the form or bump its revision while the user is typing. */
  syncPersistence(attachmentSaved = false) {
    const draft = this.draft;
    if (!draft) return;
    const updated = this.host.review(draft.target.vendor);
    const provisional = !!draft.review.pendingHierarchy;
    if (!provisional && updated.snapshot !== draft.review.snapshot) return this.invalidate();
    if (!provisional && policyChanges(draft.review.original, updated.original).length) {
      if (draft.modified) return this.invalidate();
      this.draft = new Draft(updated, draft.target, draft);
      this.render();
      return;
    }
    if (attachmentSaved) draft.retryMessage = undefined;
    // Remember changes only the binding. Keep the identity of the reviewed
    // snapshot so a verified write is still available to Retry apply.
    if (provisional || (draft.retryMessage && draft.review.current())) {
      draft.review.file = updated.file;
      draft.review.persistence = updated.persistence;
    } else draft.review = updated;
    this.post({type:'persistence', retryMessage:draft.retryMessage, persistence:updated.persistence, file:provisional ? undefined : updated.file?.name});
  }

  private render(flags: Pick<EditorState, 'inventoryRefresh' | 'targetUnavailable'> = {}) {
    if (!this.draft || !this.panel) return;
    this.post({...this.draft.state(++this.revision), ...flags, ...(this.inspect && {inspect:true}),
      ...(this.proposalStaged && {proposalStaged:true})});
    this.proposalStaged = false;
    this.inspect = false;
  }

  /** Confirm before scanning, but release the draft only once a replacement
   * review is ready. A slow scan cannot consume consent for newer edits. */
  async prepareReviewChange({reportRetry = false, editorImport = false} = {}) {
    // An import from this panel already confirmed its own draft and keeps
    // the form locked until the import succeeds or is cancelled.
    const panel = this.panel;
    const unfinished = () => !editorImport && this.draft?.review.current() && this.draft.unfinished ? this.draft : undefined;
    const draft = unfinished();
    const revision = this.revision;
    const input = draft?.recovery;
    if (draft || reportRetry) {
      const resume = this.panel ? 'Return to draft' : 'Reopen draft';
      const discard = draft ? 'Discard draft and continue' : 'End retry and continue';
      const choice = await vscode.window.showWarningMessage(
        draft ? 'SentriFlow: The policy editor has unfinished changes.' : 'SentriFlow: A saved policy is waiting for Retry apply.',
        {modal:true, detail:draft
          ? 'Continuing discards unfinished edits and ends any pending retry. Saved files stay unchanged.'
          : retryDetail},
        ...(draft ? [resume, discard] : [discard]));
      if (choice === resume && draft && draft === unfinished()) await this.show(draft.target, undefined, {resume:true});
      if (choice !== discard) return;
    }
    const current = () => {
      if (editorImport) return panel === this.panel;
      const active = unfinished();
      return !active || (active === draft && this.revision === revision && active.recovery === input && !this.pending);
    };
    const commit = () => {
      if (!current()) {
        void vscode.window.showWarningMessage('SentriFlow: The draft changed. Your edits and current review were kept.');
        return false;
      }
      if (draft && draft === unfinished()) this.dispose();
      return true;
    };
    return {current, commit};
  }

  private async confirmReset() {
    return !this.draft?.unfinished || await vscode.window.showWarningMessage(
      'SentriFlow: Discard draft changes in the policy editor?',
      {modal:true, ...(this.draft.retryMessage && {detail:retryDetail})}, 'Discard draft') === 'Discard draft';
  }

  get hasDraftChanges() {
    return this.pending || !!this.draft?.unfinished;
  }

  async show(location: EditorLocation, column?: vscode.ViewColumn,
    {resume, proposal}: {resume?: boolean; proposal?: readonly string[]} = {}) {
    if (this.pending) return;
    this.pending = true;
    try {
      const current = this.draft;
      if (proposal && current?.unfinished) {
        this.panel?.reveal();
        throw new ConsistencyPolicyError('Finish or discard the current draft before using a peer variant.');
      }
      // Re-entering via the report must not replace a provisional inventory
      // with a peer group name, or discard a device the user has cleared.
      if (current?.review.current() && (current.review.pendingHierarchy || resume || (!this.panel && current.recovery))) {
        if (this.panel) {
          this.panel.reveal();
          return;
        }
        location = current.target;
      }
      const review = this.host.review(location.vendor);
      const target = current?.review.current() && current.review.pendingHierarchy
        ? current.target : editorTarget(review.snapshot, review.original, location);
      const keep = current && current.review.current() && (current.value.version !== 1 || current.value.vendor === target.vendor);
      if (proposal) {
        const draft = new Draft(review,location);
        draft.replace(editPolicy(draft.value, target, {
          mode:proposal.length ? 'exact' : 'absent', text:proposal.join('\n'),
        }));
        this.draft = draft;
        this.proposalStaged = draft.modified;
        if (!draft.modified) void vscode.window.showInformationMessage('SentriFlow: This requirement is already set at the selected scope.');
      } else if (keep && current) {
        if (current.dirty && (this.panel || !current.recovery)) {
          this.panel?.reveal();
          return this.post({type:'error', message:'Stage or discard the current input before switching settings.'});
        }
        if (location !== current.target && !current.recovery) {
          current.waitingFor = current.siteGroup = undefined;
          current.explicitTarget = !!(location.deviceId || location.hierarchyScope && location.hierarchyScope !== 'global');
        }
        current.target = target;
        current.focusDevice = location.deviceId;
      } else {
        if (!await this.confirmReset() || !review.current()) return;
        this.draft = new Draft(review, location);
      }
      this.inspect = !!location.inspect;
      if (column && column !== this.panel?.viewColumn) this.captureColumn = column;
      if (this.panel) {
        this.panel.reveal(this.panel.viewColumn === column ? vscode.ViewColumn.Beside : undefined);
        this.render();
        return;
      }
      const panel = vscode.window.createWebviewPanel(this.prefix + '.policyEditor', 'SentriFlow: Consistency Policy',
        vscode.ViewColumn.Beside, {enableScripts:true, localResourceRoots:[], retainContextWhenHidden:true});
      this.panel = panel;
      const listener = panel.webview.onDidReceiveMessage(data => this.receive(panel,data));
      panel.onDidDispose(() => {
        listener.dispose();
        if (this.panel === panel) {
          this.panel = undefined;
          if (this.draft && !this.draft.recovery) this.draft.dirty = false;
          this.revision++;
        }
      });
      panel.webview.html = editorHtml(randomBytes(18).toString('hex'));
    } catch (error) {
      void vscode.window.showWarningMessage(`SentriFlow: ${explain(error)}`);
    } finally { this.pending = false; }
  }

  private async noticeAction(draft: Draft, message: Extract<EditorMessage,{type:'noticeAction'}>, current: () => boolean) {
    const {action, fingerprint, index, base, requestId, dimension = draft.target.dimension} = message;
    if (!isNoticeDimension(dimension)) return;
    const {snapshot} = draft.review;
    const {vendor} = draft.target;
    const here = dimension === draft.target.dimension;
    const selection = here ? noticeSelection(snapshot, draft.value, draft.target) : undefined;
    const check = selection?.check;
    const valid = (id?:number): id is number => id !== undefined && Number.isSafeInteger(id) && !!check?.variants[id]?.values[0];
    if (action === 'sample' || action === 'compareSamples' || action === 'preview') {
      if (!check || !valid(index) || (action === 'compareSamples' && !valid(base))) return;
      return this.host.viewer.show(snapshot, vendor, check, index, action === 'compareSamples' ? base : undefined, current, action === 'preview');
    }
    if (typeof fingerprint !== 'string' || !noticeModeFor(fingerprint)) return;
    const template = draft.value.noticeTemplates?.find(entry => entry.fingerprint === fingerprint);
    const listed = selection?.notice.variants.find(item => item.fingerprint === fingerprint);
    const reference = listed && check ? {vendor, check, index:listed.index} : undefined;
    if (!visibleNotice(draft.value, draft.target, dimension, fingerprint) && fingerprint !== selection?.notice.expected &&
        !(here && (listed || template))) return;
    if (action === 'edit' && here && Number.isSafeInteger(requestId)) {
      const sample = template?.text ? template : reference
        ? await readNoticeSample(snapshot, vendor, reference.check, reference.index)
        : await findNoticeSample(snapshot, dimension, fingerprint);
      if (!current()) return;
      if (!sample?.text) throw new ConsistencyPolicyError('No saved text or verified local sample matches this fingerprint. Enter the wording or refresh matching captures.');
      this.post({type:'noticeEdit', revision:this.revision, requestId, fingerprint, dimension, text:sample.text,
        hostname:sample.hostname, noticeMode:noticeModeFor(fingerprint), templateName:template?.name, storeText:!!template?.text});
    } else if (action === 'view') {
      await this.host.viewer.showExpected(snapshot, dimension, fingerprint, template, current, undefined, reference);
    } else if (action === 'compare' && check && valid(index)) {
      await this.host.viewer.showExpected(snapshot, dimension, fingerprint, template, current, {vendor, check, index}, reference);
    }
  }

  private async receive(panel: vscode.WebviewPanel, raw: unknown) {
    const draft = this.draft;
    if (panel !== this.panel || !draft || !record(raw) || this.pending) return;
    const {snapshot} = draft.review;
    if (!policyFilesAvailable(snapshot.scope)) return this.post({type:'stale',message:'Policy editing requires a trusted local workspace.'});
    if (raw.type !== 'ready' && raw.revision !== this.revision) return;
    const message = raw as unknown as EditorMessage;
    const current = () => panel === this.panel && this.draft === draft && draft.review.current() && policyFilesAvailable(snapshot.scope);
    try {
      if (message.type === 'import' || message.type === 'reload') {
        this.pending = true;
        if (!await this.confirmReset()) return this.post({type:'info',message:'Draft retained.'});
        const location = message.type === 'import' ? await this.host.importPolicy() : {};
        if (!location || panel !== this.panel) return this.post({type:'info',message:'Draft retained.'});
        const review = this.host.review(location.vendor);
        const restored = message.type === 'reload' && (draft.value.version === 3 || review.original.version === 3)
          ? reloadHierarchyTarget(review.snapshot, review.original, draft.target, draft.value) : undefined;
        this.draft = new Draft(review, restored?.location ?? location, draft);
        if (restored?.moved) this.draft.explicitTarget = false;
        this.render({inventoryRefresh:message.type === 'reload', targetUnavailable:restored?.moved});
        if (restored?.moved) this.post({type:'info',message:review.original.version === 3
          ? 'The previous hierarchy target is unavailable. Choose a target in the refreshed review.'
          : 'The previous hierarchy is unavailable. Showing the refreshed review.'});
        return;
      }
      if (!current()) return this.post({type:'stale',message:stale});
      if (message.type === 'hierarchy') {
        this.pending = true;
        if (!await this.confirmReset() || !current()) return this.post({type:'info',message:'Draft retained.'});
        const hierarchy = await this.host.createHierarchy?.(current);
        if (!hierarchy || panel !== this.panel || !current()) return this.post({type:'info',message:'Draft retained.'});
        this.draft = new Draft(hierarchy.review, hierarchy.location);
        return this.render();
      }
      if (message.type === 'ready') {
        this.render();
        if (draft.recovery) this.post({type:'recover', revision:this.revision, input:draft.recovery});
        return;
      }
      if (message.type === 'picker' && draft.value.version === 3) {
        // This session hint cannot change the validated editing target.
        const scope = message.waitingFor;
        if (scope !== undefined && !['site','role','device','vendor','global'].includes(scope)) return;
        const siteGroup = message.siteGroup;
        draft.siteGroup = siteGroup && draft.value.members.some(member => member.path === siteGroup) ? siteGroup : undefined;
        draft.waitingFor = scope;
        draft.explicitTarget = scope ? !!draft.siteGroup : draft.target.hierarchyScope !== 'global';
        return;
      }
      if (message.type === 'dirty') {
        draft.dirty = message.dirty === true;
        const value = message.input;
        draft.recovery = draft.dirty && record(value) && typeof value.text === 'string'
          && ['exact','absent','clear'].includes(value.mode) ? value : undefined;
        return;
      }
      if (message.type === 'preview' || message.type === 'stage') {
        if (!Number.isSafeInteger(message.requestId) || !record(message.input)) return;
        const {mode, text, noticeMode, hostname, noticeText, enforced, templateName, storeText} = message.input;
        if (typeof text !== 'string' || (mode !== 'exact' && mode !== 'absent' && mode !== 'clear')) return;
        const next = editPolicy(draft.value, draft.target, {mode,text,noticeMode,hostname,noticeText,enforced,templateName,storeText});
        if (message.type === 'preview') {
          const values = valuesFor(next, draft.target);
          const hierarchy = next.version === 3 ? editHierarchyState(next, draft.target) : undefined;
          // Only echo a comparison preview for text the author just supplied.
          const template = noticeText === true && mode === 'exact' && isNoticeDimension(draft.target.dimension)
            ? noticeTemplate(normaliseNotice(text)!, noticeMode ?? 'exact', hostname?.trim()) : undefined;
          return this.post({type:'preview', templates:templateSummaries(next), notice:noticeSelection(snapshot, next, draft.target)?.notice, noticeTemplate:template, revision:this.revision, requestId:message.requestId, impact:draft.impact(next), ...(next.version === 3 && {hierarchy, inspector:deviceInspector(next, draft.target)}),
            values: draft.target.scope === 'group' ? values.override ?? values.platform : values.platform});
        }
        draft.replace(next);
      } else if (message.type === 'target') {
        if (draft.dirty) return this.post({type:'error',message:'Stage the current edit first.'});
        const target = message.target;
        if (!record(target) || typeof target.vendor !== 'string' || typeof target.group !== 'string' ||
          !editableSettings.includes(target.dimension) || !['platform','group'].includes(target.scope)) return;
        const next = editorTarget(snapshot, draft.value, target);
        if (draft.target.vendor !== next.vendor || draft.target.group !== next.group) draft.focusDevice = undefined;
        draft.target = next;
        draft.waitingFor = draft.siteGroup = undefined;
        draft.explicitTarget = !!next.hierarchyScope && next.hierarchyScope !== 'global';
      } else if (message.type === 'precedence') {
        if (draft.value.version !== 3 || !['site-wins', 'role-wins'].includes(message.value)) {
          throw new ConsistencyPolicyError('Choose a supported hierarchy order.');
        }
        if (draft.dirty) throw new ConsistencyPolicyError('Stage the current edit first.');
        const original = draft.review.original;
        const explicit = message.value === 'site-wins' || (original.version === 3 && original.precedence !== undefined);
        draft.replace(compileHierarchy({version:3, members:draft.value.members, rules:draft.value.rules,
          ...(draft.value.noticeTemplates && {noticeTemplates:draft.value.noticeTemplates}),
          ...(explicit && {precedence:message.value})}));
      } else if (message.type === 'inheritBelow') {
        if (draft.value.version !== 3) return this.post({type:'error',message:'Open a hierarchy policy first.'});
        if (draft.dirty) return this.post({type:'error',message:'Stage the current edit first.'});
        this.pending = true;
        const plan = inheritBelow(draft.value, draft.target);
        const {dimension} = draft.target;
        const {removed, devices, values} = plan;
        const value = values.length ? values.slice(0, 3).map(item => displayConsistencyValue(dimension, item)).join(', ')
          + (values.length > 3 ? ' and ' + (values.length - 3) + ' more' : '') : 'Require absence';
        const detail = [
          plan.label + '\n' + consistencyLabels[dimension] + ' · ' + value,
          `Remove ${removed} narrower override${removed === 1 ? '' : 's'} for this setting. ${devices} inventory device${devices === 1 ? '' : 's'} will inherit the requirement above.`,
          'Other settings and scopes outside this selection stay unchanged. Review the draft or use Undo before applying.',
        ].join('\n\n');
        const action = 'Stage inheritance';
        const approved = await vscode.window.showWarningMessage('SentriFlow: Remove narrower overrides?', {modal:true, detail}, action);
        if (!current()) return this.post({type:'stale',message:stale});
        if (approved !== action) return this.post({type:'info',message:'Draft retained.'});
        draft.replace(plan.next);
      } else if (message.type === 'undo') {
        const previous = draft.history.pop();
        if (previous) {
          draft.retryMessage = undefined;
          draft.value = previous.value;
          draft.target = previous.target;
          draft.focusDevice = undefined;
        }
      } else if (message.type === 'new') {
        this.pending = true;
        const approved = await vscode.window.showWarningMessage(
          'SentriFlow: Start a blank policy draft?', {modal:true, detail:'This clears every requirement in the draft, including other settings. The current grouping stays. Files and the review are unchanged until you save or apply.'}, 'New draft');
        if (approved !== 'New draft' || !current()) return this.post({type:'info',message:'Draft retained.'});
        const policy = draft.value;
        draft.replace(policy.version === 3 ? compileHierarchy({version: 3, members: policy.members, rules: [],
          ...(policy.precedence && {precedence:policy.precedence})})
          : retainTemplates(policy.version === 1 ? {...policy, expected: {}} : {...policy, platforms: {}}));
      } else if (message.type === 'noticeAction') {
        const revision = this.revision;
        await this.noticeAction(draft, message, () => current() && revision === this.revision);
        return;
      } else if (message.type === 'open') {
        if (typeof message.deviceId !== 'string') return;
        const source = snapshot.sources.get(message.deviceId);
        if (!source) return;
        const line = message.line;
        if (line !== undefined && (!Number.isSafeInteger(line) || line < 1 ||
          !draft.canOpen(message.deviceId, line))) return;
        const column = this.captureColumn ?? vscode.ViewColumn.One;
        await openSource(source, line, column === panel.viewColumn ? vscode.ViewColumn.Beside : column);
        return;
      } else if (message.type === 'remember') {
        if (draft.modified || !draft.review.file || !draft.review.persistence?.canRemember) {
          return this.post({type:'error',message:'Save and apply your changes before remembering a file.'});
        }
        this.pending = true;
        await this.host.remember(current, draft.review.file);
        if (panel === this.panel) {
          this.syncPersistence();
          this.post({type:'info',message:this.draft?.review.persistence?.remembered
            ? 'Remembered for this selection.' : 'The saved policy is still in use for this review.'});
        }
        return;
      } else if (message.type === 'apply' || message.type === 'saveApply' ||
        message.type === 'saveCopy' || message.type === 'retryApply') {
        if (draft.dirty) return this.post({type:'error',message:'Stage the current edit first.'});
        this.pending = true;
        // Inspecting another setting does not change the last staged requirement.
        const applied = draft.value.version === 3 ? draft.history.at(-1)?.target ?? draft.target : draft.target;
        const outcome = await this.host.commit(draft.review,draft.value,applied,message.type,current);
        if (typeof outcome === 'object' && outcome.status === 'retry') {
          draft.retryMessage = outcome.message;
          if (panel === this.panel) this.post({type:'persistence', persistence:draft.review.persistence,
            file:draft.review.pendingHierarchy ? undefined : draft.review.file?.name, retryMessage:draft.retryMessage});
        }
        if (panel !== this.panel) return;
        if (outcome === 'cancelled') return this.post({type:'info',message:'Cancelled. Your draft and review are unchanged.'});
        if (outcome !== 'applied') {
          return this.post({type:outcome.status === 'copy' ? 'info' : 'error',
            retry:outcome.status === 'retry', copy:outcome.status === 'copy', message:outcome.message});
        }
        this.draft = new Draft(this.host.review(draft.target.vendor), draft.target, draft);
      } else return;
      draft.dirty = false;
      draft.recovery = undefined;
      this.render();
      if (message.type === 'apply' || message.type === 'saveApply' || message.type === 'retryApply') {
        const status = this.draft?.review.persistence;
        this.post({type:'applied', saved:message.type !== 'apply', matchesFile:!!status?.file && !status.unsaved});
      }
    } catch (error) {
      this.post(message.type === 'preview'
        ? {type:'preview',revision:this.revision,requestId:message.requestId,error:explain(error)}
        : {type:'error',message:explain(error)});
    } finally {
      // A concurrent evidence jump must never release the save lock.
      if (message.type !== 'open' && message.type !== 'noticeAction') this.pending = false;
    }
  }
}
