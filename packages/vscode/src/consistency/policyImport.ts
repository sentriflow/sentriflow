import { createHash } from 'node:crypto';
import { readLocalFile } from './readLocalFile';
import { basename } from 'node:path';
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
type PolicyImport = { scope: vscode.Uri[]; policy: PolicyAttachment; link: PolicyLink };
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

function displayName(path: string): string {
  // eslint-disable-next-line no-control-regex
  return basename(path).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '_');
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

async function load(path: unknown, validate: () => void, pinned?: string) {
  const { link, text } = await readJsonFile(path, validate, pinned);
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

  isSource(attached: PolicyAttachment | undefined, file: vscode.Uri): boolean {
    const link = attached && this.origins.get(attached);
    return !!link && sameSelectedPath(link.path, file.fsPath);
  }

  async validateAttachment(attached: PolicyAttachment, scope: readonly vscode.Uri[]): Promise<void> {
    const link = this.origins.get(attached);
    if (!link) return;
    if (hasUnsavedEdits(link.path)) {
      throw new ConsistencyPolicyError('The policy has unsaved changes. Save or revert it and import it again.');
    }
    await readJsonFile(link.path, () => requirePolicyFiles(scope), link.digest);
  }

  async attachSaved(scope: vscode.Uri[], file: vscode.Uri, json: string, remember: boolean, current: () => boolean): Promise<PolicyAttachment> {
    if (hasUnsavedEdits(file.fsPath)) {
      throw new ConsistencyPolicyError('The saved policy has unsaved changes. Save or revert it and import it again.');
    }
    const mode = remember ? 'selection' : 'review';
    const name = displayName(file.fsPath);
    const document = parsePolicyDocument(json);
    const policy: PolicyAttachment = document.version !== 1 ? { name, mode, document }
      : { name, mode, vendor: document.vendor, expected: document.expected, ...(document.noticeTemplates && {noticeTemplates:document.noticeTemplates}) };
    const link = { path: file.fsPath, digest: createHash('sha256').update(json).digest('hex') };
    await this.apply({ scope, link, policy }, current);
    return policy;
  }

  constructor(private readonly storage: vscode.Memento) {}

  private async saveLink(scope: readonly vscode.Uri[], link: PolicyLink | undefined, current?: () => boolean): Promise<void> {
    requirePolicyFiles(scope);
    const key = linkKey(scope);
    const previous = this.storage.get<PolicyLink>(key);
    await this.storage.update(key, link);
    if (!policyFilesAvailable(scope) || (current && !current())) {
      await this.storage.update(key, previous);
      throw new ConsistencyPolicyError(policyFilesAvailable(scope) ? 'Policy editor changed. The previous link was restored.' : localPolicyError);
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
    const { link, policy } = await load(file.fsPath, () => requirePolicyFiles(current));
    if (policy.version === 1) options.validateVendor?.(policy.vendor);
    const name = displayName(link.path);
    const scope = current ?? await pickConsistencyScope(name);
    if (!scope?.length) return;
    requirePolicyFiles(scope);
    const choice = await vscode.window.showQuickPick(current && policy.version === 1 ? modes : modes.filter(item => item.mode !== 'window'), {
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
    return { scope, link, policy: policy.version !== 1
      ? { name, mode: mode === 'selection' ? 'selection' : 'review', document: policy }
      : { name, mode, vendor: policy.vendor, expected: policy.expected, ...(policy.noticeTemplates && {noticeTemplates:policy.noticeTemplates}) } };
  }

  async apply({ scope, link, policy }: PolicyImport, current?: () => boolean): Promise<void> {
    // A long-running scan or an approval prompt can outlive the file that was reviewed.
    await load(link.path, () => requirePolicyFiles(scope), link.digest);
    requirePolicyFiles(scope);
    if (current && !current()) throw new ConsistencyPolicyError('Policy editor changed. No file was attached.');
    if (policy.mode === 'selection') await this.saveLink(scope, link, current);
    if (policy.mode === 'window') this.fallback = policy;
    this.origins.set(policy, link);
  }

  hasLink(scope: readonly vscode.Uri[]): boolean {
    return policyFilesAvailable(scope) && !!this.storage.get<PolicyLink>(linkKey(scope));
  }

  async resolve(scope: readonly vscode.Uri[]): Promise<PolicyAttachment | undefined> {
    if (!policyFilesAvailable(scope)) return;
    const key = linkKey(scope);
    const link = this.storage.get<PolicyLink>(key);
    if (!link) return this.fallback;
    try {
      if (typeof link.digest !== 'string' || !/^[0-9a-f]{64}$/.test(link.digest)) {
        throw new ConsistencyPolicyError('Missing file fingerprint.');
      }
      const { policy } = await load(link.path, () => requirePolicyFiles(scope), link.digest);
      if (!policyFilesAvailable(scope)) return;
      const name = displayName(link.path);
      const attached: PolicyAttachment = policy.version !== 1 ? { name, mode: 'selection', document: policy }
        : { name, mode: 'selection', vendor: policy.vendor, expected: policy.expected, ...(policy.noticeTemplates && {noticeTemplates:policy.noticeTemplates}) };
      this.origins.set(attached, link);
      return attached;
    } catch {
      if (!policyFilesAvailable(scope)) return;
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

  async detach(policy: PolicyAttachment, scope: readonly vscode.Uri[]): Promise<boolean> {
    if (policy.mode === 'selection') requirePolicyFiles(scope);
    const detail = policy.mode === 'window' ? 'Remove the default for all reviews in this window.'
      : policy.mode === 'selection' ? 'Forget the saved link for this exact selection.' : 'Stop using this policy in this report.';
    const choice = await vscode.window.showWarningMessage(
      'SentriFlow: Detach the policy and clear current expectations?',
      { modal: true, detail: ('document' in policy ? 'Peer policy and groups' : consistencyVendors[policy.vendor]) + ' · ' + detail }, 'Detach policy');
    if (choice !== 'Detach policy') return false;
    try {
      if (policy.mode === 'selection') await this.saveLink(scope, undefined);
      if (policy.mode === 'window') this.fallback = undefined;
      return true;
    } catch (error) {
      if (error instanceof ConsistencyPolicyError) throw error;
      void vscode.window.showErrorMessage('SentriFlow: Could not detach this policy. Your current choices are unchanged.');
      return false;
    }
  }
}
