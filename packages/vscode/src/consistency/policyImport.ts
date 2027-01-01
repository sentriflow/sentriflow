import { createHash } from 'node:crypto';
import { readLocalFile } from './readLocalFile';
import { basename, isAbsolute, relative, sep } from 'node:path';
import * as vscode from 'vscode';
import {
  assertValidPolicy, hierarchyOrder, displayConsistencyValue, consistencyLabels, consistencyVendors, ConsistencyPolicyError, MAX_CONFIG_SIZE, parsePolicyDocument, parsePeerInventory, parsePeerInventoryJsonText, sameConsistencyValues, type PeerPolicy, type PeerMember,
  type ConsistencyDimension, type ConsistencyPolicy, type ConsistencyVendor,
} from '@sentriflow/core';
import { pickConsistencyScope, sourceLabel } from '../commands/checkConsistency';
import { canSaveAssessmentReport } from '../commands/assessmentReport';
import { hasUnsavedEdits, sameSelectedPath } from '../utils/saveSelectedFile';
import { isLocalFilePath, isLocalReportFile } from '../utils/writeReport';

type Mode = 'review' | 'selection' | 'window';
type Expected = ConsistencyPolicy['expected'];
type PolicyLink = { path: string; digest: string };
export type AttachedPeerPolicy = { name: string; mode: Exclude<Mode, 'window'>; document: PeerPolicy };
export type PolicyAttachment = AttachedPolicy | AttachedPeerPolicy;
type PolicyImport = { scope: vscode.Uri[]; policy: PolicyAttachment; link: PolicyLink; savedCopy?: boolean };
export type AttachedPolicy = { name: string; mode: Mode; vendor: ConsistencyVendor; expected: Expected; noticeTemplates?: ConsistencyPolicy['noticeTemplates'] };
type ImportOptions = {
  validateVendor?: (vendor: ConsistencyVendor) => void;
  replacingPeers?: boolean;
  describeReplacement?: (vendor: ConsistencyVendor) => string | undefined;
};

const modes: (vscode.QuickPickItem & { mode: Mode })[] = [
  { mode: 'review', label: 'This report only', description: 'Default',
    detail: 'Keep on refresh. Stop when switching selections or reloading VS Code.' },
  { mode: 'selection', label: 'Remember for this exact selection',
    detail: 'Reuse this file for the same files or folders, even after reloading VS Code.' },
  { mode: 'window', label: 'All reviews in this window',
    detail: 'Use for this platform until reload. Saved links take precedence on later scans.' },
];

const dimensions = Object.keys(consistencyLabels) as ConsistencyDimension[];
const localPolicyError = 'Policy files require a trusted local workspace and local configurations.';

export function scopeLabel(scope: readonly vscode.Uri[]): string {
  const names = scope.slice(0, 2).map(sourceLabel).join(', ');
  return scope.length > 2 ? names + ' and ' + (scope.length - 2) + ' more' : names;
}

// One key per exact Explorer selection. A folder and an explicit list of its files
// are distinct, as are siblings, subsets and URIs from different remote authorities.
function linkKey(scope: readonly vscode.Uri[]): string {
  const ids = [...new Set(scope.map(uri => uri.toString()))].sort();
  return 'consistency.policy.v1.' + createHash('sha256').update(JSON.stringify(ids)).digest('hex');
}

function cleanPath(path: string): string {
  // eslint-disable-next-line no-control-regex
  return path.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '_');
}

// Webviews get workspace-relative paths or a distinguishing suffix. Keep
// absolute host paths in the extension and native confirmation dialogs.
export function displayPolicyPath(path: string, other?: string): string {
  const root = vscode.workspace.workspaceFolders?.find(({uri}) => isLocalReportFile(uri))?.uri.fsPath;
  const local = root && relative(root, path);
  if (local && !isAbsolute(local) && !local.startsWith('..' + sep)) return cleanPath(local);
  const parts = path.split(sep);
  const alternate = other?.split(sep);
  let count = 2;
  while (alternate && path !== other && count < parts.length &&
    parts.slice(-count).join(sep) === alternate.slice(-count).join(sep)) count++;
  return '…' + sep + cleanPath(parts.slice(-count).filter(Boolean).join(sep));
}

export const policyFilesAvailable = canSaveAssessmentReport;

export function requirePolicyFiles(scope?: readonly vscode.Uri[]): void {
  if (!policyFilesAvailable(scope)) {
    throw new ConsistencyPolicyError(localPolicyError);
  }
}

async function readJsonFile(
  path: unknown, validate: () => void, pinned?: string,
): Promise<{ link: PolicyLink; text: string }> {
  validate();
  if (!isLocalFilePath(path) || !path.toLowerCase().endsWith('.json')) {
    throw new ConsistencyPolicyError('Choose a local JSON policy file.');
  }
  const bytes = await readLocalFile(path, MAX_CONFIG_SIZE, validate, 'Choose a regular JSON file of at most 10 MiB.');
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (pinned !== undefined && pinned !== digest) throw new ConsistencyPolicyError('Policy file changed.');
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return { link: { path, digest }, text };
}

const dirtyPolicy = 'The policy has unsaved changes. Save or revert it and import it again.';

function readPolicyFile(path: unknown, validate: () => void, pinned?: string) {
  return readJsonFile(path, () => {
    validate();
    if (isLocalFilePath(path) && hasUnsavedEdits(path)) throw new ConsistencyPolicyError(dirtyPolicy);
  }, pinned);
}

async function load(path: unknown, validate: () => void, pinned?: string, savedCopy = false) {
  const read = savedCopy ? readJsonFile : readPolicyFile;
  const { link, text } = await read(path, validate, pinned);
  const policy = parsePolicyDocument(text);
  assertValidPolicy(policy);
  return { link, policy };
}

// A template can still have blank site and role labels. Check the envelope
// without requiring a completed inventory, and never replace a policy with it.
export async function checkTemplateDestination(path: string, validate: () => void) {
  const {text} = await readJsonFile(path, validate);
  const document = parsePeerInventoryJsonText(text);
  if (!document || typeof document !== 'object' || Object.keys(document).length !== 1 ||
      !('devices' in document) || !Array.isArray(document.devices)) {
    throw new ConsistencyPolicyError('Choose a new filename or an existing inventory. A template cannot replace a policy or other JSON file.');
  }
}

/** Inventories only supply membership. No path in the document is ever opened. */
export async function pickPeerInventory(scope: vscode.Uri[]): Promise<PeerMember[] | undefined> {
  const check = () => requirePolicyFiles(scope);
  check();
  const [file] = await vscode.window.showOpenDialog({
    title: 'SentriFlow: Load peer inventory', canSelectFiles: true, canSelectFolders: false, canSelectMany: false,
    filters: { 'JSON inventory': ['json'] },
  }) ?? [];
  if (!file) return;
  check();
  if (!isLocalReportFile(file)) throw new ConsistencyPolicyError('Choose a local JSON inventory.');
  const { text } = await readJsonFile(file.fsPath, check);
  return parsePeerInventory(parsePeerInventoryJsonText(text));
}

function describePeers(document: PeerPolicy): string {
  if (document.version === 3) {
    const sites = new Set(document.members.map(member => member.site)).size;
    const vendors = new Set(document.members.map(member => member.vendor)).size;
    return [
      hierarchyOrder(document).map(key => key[0]!.toUpperCase() + key.slice(1)).join(' → '),
      'Devices ' + document.members.length + ' · Platforms ' + vendors + ' · Sites ' + sites + ' · Rules ' + document.rules.length,
      'Membership uses capture paths relative to the scan root. Later settings win unless enforced earlier.',
      'Enforced requirements ' + document.rules.reduce((total, rule) => total + (rule.enforced?.length ?? 0), 0),
    ].join('\n');
  }
  const entries = Object.entries(document.platforms);
  const members = document.grouping.members?.length;
  const grouping = 'Group by ' + document.grouping.by + (members ? ' · ' + members + (members === 1 ? ' inventory entry' : ' inventory entries') : '');
  const counts = entries.map(([id, platform]) => {
    const defaults = Object.keys(platform.expected).length;
    const groups = Object.keys(platform.groups).length;
    return consistencyVendors[id as ConsistencyVendor] + ' · ' + defaults + (defaults === 1 ? ' default' : ' defaults') +
      ' · ' + groups + (groups === 1 ? ' group with overrides' : ' groups with overrides');
  });
  return [grouping, ...counts, !entries.length ? 'Grouping only, without required settings.' : ''].filter(Boolean).join('\n');
}

export function policyInfo(policy: AttachedPolicy, expected: Expected, templates: ConsistencyPolicy['noticeTemplates'] = policy.noticeTemplates) {
  const matches = (key: ConsistencyDimension) => {
    const original = policy.expected[key];
    const current = expected[key];
    return original && current ? sameConsistencyValues(original, current) : original === current;
  };
  return {
    name: policy.name,
    vendor: policy.vendor,
    scope: modes.find(item => item.mode === policy.mode)!.label,
    modified: !dimensions.every(matches) || JSON.stringify(templates ?? []) !== JSON.stringify(policy.noticeTemplates ?? []),
    dimensions: dimensions.filter(key => policy.expected[key] !== undefined && matches(key)),
  };
}

function describe(expected: Expected): string {
  return dimensions.filter(key => expected[key] !== undefined).map(key => {
    const values = expected[key]!;
    const list = values.slice(0, 5).map(value => displayConsistencyValue(key, value)).join(', ') || 'require no explicit declaration';
    const rest = values.length > 5 ? ' and ' + (values.length - 5) + ' more' : '';
    return consistencyLabels[key] + ' — ' + list + rest;
  }).join('\n');
}

/** The window fallback is ephemeral. Only the explicit selection mode stores a local file reference. */
export class PolicyBindings {
  private fallback?: AttachedPolicy;
  private readonly origins = new WeakMap<PolicyAttachment, PolicyLink>();
  // A verified replacement can be on disk even if applying it failed. Never
  // authorize the new bytes as a remembered policy or a window default.
  private readonly replacements = new WeakMap<PolicyAttachment, string>();
  // Different selections may pin different revisions of the same file.
  private readonly outdatedLinks = new Set<string>();

  private linkId(link: PolicyLink) {
    return JSON.stringify([link.path, link.digest]);
  }

  wasReplaced(attached?: PolicyAttachment) {
    return !!attached && this.replacements.has(attached);
  }

  isSource(attached: PolicyAttachment | undefined, file: vscode.Uri): boolean {
    const link = attached && this.origins.get(attached);
    return !!link && sameSelectedPath(link.path, file.fsPath);
  }

  async validateAttachment(attached: PolicyAttachment, scope: readonly vscode.Uri[], reviewSource = false): Promise<void> {
    const link = this.origins.get(attached);
    if (!link) return;
    const replacement = reviewSource && this.replacements.get(attached);
    await readPolicyFile(link.path, () => requirePolicyFiles(scope), replacement || link.digest);
  }

  describe(scope: readonly vscode.Uri[], attached?: PolicyAttachment) {
    const origin = attached && this.origins.get(attached);
    const link = this.storage.get<PolicyLink>(linkKey(scope));
    const next = link ?? (this.fallback && this.origins.get(this.fallback));
    const nextPath = isLocalFilePath(next?.path) ? next.path : undefined;
    const file = origin && displayPolicyPath(origin.path, nextPath);
    const nextScan = nextPath && displayPolicyPath(nextPath, origin?.path);
    let same = false;
    let dirty = false;
    let sourceDirty = false;
    try {
      dirty = !!nextPath && hasUnsavedEdits(nextPath);
      same = !!origin && !!nextPath && sameSelectedPath(origin.path, nextPath);
      sourceDirty = same ? dirty : !!origin && hasUnsavedEdits(origin.path);
    } catch {
      return {file, nextScan, remembered:false, canRemember:false, approvalNeeded:true, message:'Could not check the next scan file.'};
    }
    const replaced = this.wasReplaced(attached);
    const changed = !!next && (dirty || this.outdatedLinks.has(this.linkId(next)) || (same && origin?.digest !== next.digest));
    const remembered = !replaced && !changed && same && !!link && origin?.digest === link.digest;
    const message = [
      replaced && 'The source file was replaced. This review still uses the previous policy.',
      sourceDirty && !same && 'The policy tab has unsaved changes. Save or revert them and refresh before remembering this file.',
      dirty && 'The linked policy has unsaved edits. Save or revert them before the next scan.',
      !dirty && changed && (link ? 'The remembered file needs approval again before the next scan.'
        : 'The window default needs approval again before the next scan.'),
    ].filter(Boolean).join(' ');
    const canRemember = !!origin && !remembered && !sourceDirty && !replaced;
    return {file, nextScan, remembered, canRemember, ...(changed && {approvalNeeded:true}), ...(message && {message})};
  }

  /** The native picker confirms replacement. Separately approve the effect on
   * imported files and pinned selection links, including linked parent paths. */
  async approveDestination(scope: readonly vscode.Uri[], attached: PolicyAttachment | undefined,
    target: vscode.Uri, copy: boolean, validate: () => void): Promise<PolicyLink[] | undefined> {
    const selected = linkKey(scope);
    const keys = this.storage.keys().filter(key => key.startsWith('consistency.policy.v1.'));
    const links = keys.flatMap(key => {
      const link = this.storage.get<PolicyLink>(key);
      return link && isLocalFilePath(link.path) && sameSelectedPath(link.path, target.fsPath) ? [{key, link}] : [];
    });
    const windowDefault = this.isSource(this.fallback, target);
    if (!links.length && !windowDefault && !this.isSource(attached, target)) return [];
    if (copy) throw new ConsistencyPolicyError('Choose a separate file. A copy cannot replace an attached or remembered policy.');
    for (const {link} of links) {
      if (typeof link.digest !== 'string') throw new ConsistencyPolicyError('Missing file fingerprint. Choose a new policy file.');
      await readJsonFile(link.path, validate, link.digest);
    }
    if (windowDefault && this.fallback) await this.validateAttachment(this.fallback, scope);
    if (attached && this.isSource(attached, target)) await this.validateAttachment(attached, scope);
    validate();
    const detail = [
      cleanPath(target.fsPath),
      links.some(item => item.key === selected) && 'This selection remembers this file. Approve the new contents again before the next scan.',
      links.some(item => item.key !== selected) && 'Other selections remember this file and may need approval again.',
      windowDefault && 'Import this file again before using the new contents as the window default.',
      'Saved links will not be updated. Undo in the review cannot undo this write.',
    ].filter(Boolean).join('\n\n');
    if (await vscode.window.showWarningMessage('SentriFlow: Replace an attached or remembered policy?',
      {modal:true, detail}, 'Replace policy') !== 'Replace policy') return;
    const approved = links.map(item => item.link);
    const fallback = windowDefault && this.fallback && this.origins.get(this.fallback);
    if (fallback) approved.push(fallback);
    return approved;
  }

  /** Pin the exact serialized bytes, including the chosen notice privacy level.
   * Verification grants no permission to remember the file. */
  async verifySaved(scope: readonly vscode.Uri[], file: vscode.Uri, json: string,
    approved: PolicyLink[], replaced?: PolicyAttachment): Promise<PolicyAttachment> {
    const digest = createHash('sha256').update(json).digest('hex');
    const {link, policy} = await load(file.fsPath, () => requirePolicyFiles(scope), digest);
    const name = cleanPath(basename(link.path));
    const attached: PolicyAttachment = policy.version !== 1 ? {name, mode:'review', document:policy}
      : {name, mode:'review', vendor:policy.vendor, expected:policy.expected, noticeTemplates:policy.noticeTemplates};
    this.origins.set(attached, link);
    for (const previous of approved) {
      if (previous.digest !== digest) this.outdatedLinks.add(this.linkId(previous));
    }
    if (replaced && this.origins.get(replaced)?.digest !== digest) this.replacements.set(replaced, digest);
    return attached;
  }

  async remember(scope: readonly vscode.Uri[], attached: PolicyAttachment, current: () => boolean,
    verify: () => Promise<void>): Promise<PolicyAttachment | undefined> {
    requirePolicyFiles(scope);
    const link = this.origins.get(attached);
    if (!link || this.wasReplaced(attached) || !current()) throw new ConsistencyPolicyError('Choose a saved policy in the current review.');
    const previous = this.storage.get<PolicyLink>(linkKey(scope));
    const detail = [
      cleanPath(link.path), 'Selected configurations — ' + scopeLabel(scope),
      isLocalFilePath(previous?.path) && 'Replaces the link to ' + cleanPath(previous.path) + '.',
      'Store only this path and its fingerprint in the workspace. Future scans of this exact selection will use this file.',
    ].filter(Boolean).join('\n\n');
    const action = 'Remember for this exact selection';
    if (await vscode.window.showInformationMessage('SentriFlow: Remember this policy?', {modal:true, detail}, action) !== action) return;
    await verify();
    const latest = this.storage.get<PolicyLink>(linkKey(scope));
    if (!current() || previous?.path !== latest?.path || previous?.digest !== latest?.digest) {
      throw new ConsistencyPolicyError('The selection or its remembered file changed. Check the link and try again.');
    }
    await this.saveLink(scope, link, current);
    const remembered: PolicyAttachment = {...attached, mode:'selection'};
    this.outdatedLinks.delete(this.linkId(link));
    this.origins.set(remembered, link);
    return remembered;
  }

  constructor(private readonly storage: vscode.Memento) {}

  private async saveLink(scope: readonly vscode.Uri[], link: PolicyLink | undefined, current?: () => boolean): Promise<void> {
    requirePolicyFiles(scope);
    const key = linkKey(scope);
    const previous = this.storage.get<PolicyLink>(key);
    await this.storage.update(key, link);
    try {
      // An auto-save can finish during the asynchronous workspace update.
      if (link) await readPolicyFile(link.path, () => requirePolicyFiles(scope), link.digest);
      requirePolicyFiles(scope);
      if (current && !current()) throw new ConsistencyPolicyError('Policy editor changed. The previous link was restored.');
    } catch (error) {
      await this.storage.update(key, previous);
      throw error;
    }
  }

  /** Obtain explicit approval without attaching or persisting anything before a successful scan. */
  async prepareImport(current: vscode.Uri[] | undefined, options: ImportOptions = {}): Promise<PolicyImport | undefined> {
    requirePolicyFiles(current);
    const [file] = await vscode.window.showOpenDialog({
      title: 'SentriFlow: Import consistency policy',
      canSelectFiles: true, canSelectFolders: false, canSelectMany: false,
      filters: { 'JSON policy': ['json'] },
    }) ?? [];
    if (!file) return;
    requirePolicyFiles(current);
    if (!isLocalReportFile(file)) throw new ConsistencyPolicyError('Choose a local JSON policy file.');
    const savedCopy = hasUnsavedEdits(file.fsPath);
    if (savedCopy) {
      const answer = await vscode.window.showWarningMessage(
        'SentriFlow: This policy has unsaved changes.',
        { modal: true, detail: cleanPath(basename(file.fsPath)) +
          '\n\nUse the saved file for this report only. To include your edits, cancel, save the file and import it again.' },
        'Use saved copy');
      if (answer !== 'Use saved copy') return;
    }
    const { link, policy } = await load(file.fsPath, () => requirePolicyFiles(current), undefined, savedCopy);
    if (policy.version === 1) options.validateVendor?.(policy.vendor);
    const name = cleanPath(basename(link.path));
    const scope = current ?? await pickConsistencyScope(name);
    if (!scope?.length) return;
    requirePolicyFiles(scope);
    const choice = savedCopy ? modes[0] : await vscode.window.showQuickPick(current && policy.version === 1 ? modes : modes.filter(item => item.mode !== 'window'), {
      title: 'SentriFlow: How long should this policy apply?',
      placeHolder: `Selected configurations · ${scopeLabel(scope)}`,
      ignoreFocusOut: true,
    });
    if (!choice) return;
    requirePolicyFiles(scope);
    const mode = choice.mode;
    if (mode === 'window' && policy.version !== 1) return;
    const detail = [
      name + ' · ' + (policy.version === 3 ? 'Hierarchy policy' : policy.version !== 1 ? 'Peer policy' : consistencyVendors[policy.vendor]) + ' · ' + choice.label,
      'Selected configurations — ' + scopeLabel(scope), policy.version !== 1 ? describePeers(policy) : describe(policy.expected),
      policy.noticeTemplates?.some(entry => entry.text) ? 'This policy includes approved notice text. Saving it again will ask whether to include that text.' : '',
      choice.detail,
      savedCopy && 'This report uses the saved copy. Unsaved editor changes are excluded.',
      mode === 'selection' ? 'Store the file path and fingerprint in this workspace, replacing any link for this selection.' : '',
      mode === 'window' ? 'This replaces any current window default and can apply to other folders with this platform.' : '',
      current && (policy.version !== 1 || options.replacingPeers)
        ? 'This replaces current grouping and all expectations for this review, including unsaved changes.'
        : policy.version === 1 && options.describeReplacement?.(policy.vendor),
      !current && mode === 'review' && this.hasLink(scope) ? 'The saved link for this selection will remain unchanged.' : '',
    ].filter(Boolean).join('\n\n');
    const action = current ? 'Apply policy' : 'Apply and scan';
    const ok = await vscode.window.showInformationMessage(
      'SentriFlow: Apply this consistency policy?', { modal: true, detail }, action);
    if (ok !== action) return;
    requirePolicyFiles(scope);
    return { scope, link, savedCopy, policy: policy.version !== 1
      ? { name, mode: mode === 'selection' ? 'selection' : 'review', document: policy }
      : { name, mode, vendor: policy.vendor, expected: policy.expected, ...(policy.noticeTemplates && {noticeTemplates:policy.noticeTemplates}) } };
  }

  async apply({ scope, link, policy, savedCopy }: PolicyImport, current?: () => boolean): Promise<void> {
    // A long-running scan or an approval prompt can outlive the file that was reviewed.
    await load(link.path, () => requirePolicyFiles(scope), link.digest, savedCopy && policy.mode === 'review');
    requirePolicyFiles(scope);
    if (current && !current()) throw new ConsistencyPolicyError('Policy editor changed. No file was attached.');
    if (policy.mode === 'selection') await this.saveLink(scope, link, current);
    if (policy.mode === 'window') this.fallback = policy;
    if (!savedCopy) this.outdatedLinks.delete(this.linkId(link));
    this.origins.set(policy, link);
  }

  hasLink(scope: readonly vscode.Uri[]): boolean {
    return policyFilesAvailable(scope) && !!this.storage.get<PolicyLink>(linkKey(scope));
  }

  async resolve(scope: readonly vscode.Uri[]): Promise<PolicyAttachment | undefined> {
    if (!policyFilesAvailable(scope)) return;
    const key = linkKey(scope);
    const link = this.storage.get<PolicyLink>(key);
    if (!link) {
      if (!this.fallback) return;
      const origin = this.origins.get(this.fallback);
      try {
        await this.validateAttachment(this.fallback, scope);
        if (origin) this.outdatedLinks.delete(this.linkId(origin));
        return this.fallback;
      } catch {
        if (!policyFilesAvailable(scope)) return;
        if (origin) this.outdatedLinks.add(this.linkId(origin));
        void vscode.window.showWarningMessage(
          'SentriFlow: The window policy changed or is unavailable. Import it again to approve the file.');
        return;
      }
    }
    try {
      if (typeof link.digest !== 'string' || !/^[0-9a-f]{64}$/.test(link.digest)) {
        throw new ConsistencyPolicyError('Missing file fingerprint.');
      }
      const { policy } = await load(link.path, () => requirePolicyFiles(scope), link.digest);
      if (!policyFilesAvailable(scope)) return;
      const name = cleanPath(basename(link.path));
      const attached: PolicyAttachment = policy.version !== 1 ? { name, mode: 'selection', document: policy }
        : { name, mode: 'selection', vendor: policy.vendor, expected: policy.expected, ...(policy.noticeTemplates && {noticeTemplates:policy.noticeTemplates}) };
      this.outdatedLinks.delete(this.linkId(link));
      this.origins.set(attached, link);
      return attached;
    } catch {
      if (!policyFilesAvailable(scope)) return;
      this.outdatedLinks.add(this.linkId(link));
      // Never broaden a failed selection binding to a window-wide default.
      const answer = await vscode.window.showWarningMessage(
        'SentriFlow: The linked policy changed or is unavailable. No policy was applied. Import it again to approve the file.',
        { modal: true }, 'Forget link');
      if (answer === 'Forget link' && policyFilesAvailable(scope)) {
        try { await this.saveLink(scope, undefined); }
        catch { void vscode.window.showErrorMessage('SentriFlow: Could not forget this policy link.'); }
      }
      return;
    }
  }

  async detach(policy: PolicyAttachment, scope: readonly vscode.Uri[], current?: () => boolean): Promise<boolean> {
    if (policy.mode === 'selection') requirePolicyFiles(scope);
    const detail = policy.mode === 'window' ? 'Remove the default for all reviews in this window.'
      : policy.mode === 'selection' ? 'Forget the saved link for this exact selection.' : 'Stop using this policy in this report.';
    const choice = await vscode.window.showWarningMessage(
      'SentriFlow: Detach the policy and clear current expectations?',
      { modal: true, detail: ('document' in policy ? 'Peer policy and groups' : consistencyVendors[policy.vendor]) + ' · ' + detail }, 'Detach policy');
    if (choice !== 'Detach policy') return false;
    if (current && !current()) throw new ConsistencyPolicyError('The draft changed. Your edits and current review were kept.');
    try {
      if (policy.mode === 'selection') await this.saveLink(scope, undefined, current);
      if (policy.mode === 'window') this.fallback = undefined;
      return true;
    } catch (error) {
      if (error instanceof ConsistencyPolicyError) throw error;
      void vscode.window.showErrorMessage('SentriFlow: Could not detach this policy. Your current choices are unchanged.');
      return false;
    }
  }
}
