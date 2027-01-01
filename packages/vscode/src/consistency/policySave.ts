import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import * as vscode from 'vscode';
import { MAX_CONFIG_SIZE, serializePolicyDocument, ConsistencyPolicyError, consistencyVendors, type ConsistencyPolicy, type PeerPolicy } from '@sentriflow/core';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { saveSelectedFile } from '../utils/saveSelectedFile';
import { isLocalReportFile, ReportWriteError } from '../utils/writeReport';
import { displayPolicyPath, requirePolicyFiles, type PolicyAttachment, type PolicyBindings } from './policyImport';

export type SavedPolicy = { attached: PolicyAttachment; path: string; replaced: boolean };
class SaveCancelled extends Error {}

export async function savePolicy(
  snapshot: ConsistencySnapshot, policy: PeerPolicy | ConsistencyPolicy, isCurrent: () => boolean,
  verify: () => Promise<void>, bindings: PolicyBindings, source: PolicyAttachment | undefined,
  copy: boolean, canRedact: () => boolean = () => true,
): Promise<SavedPolicy | undefined> {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!isCurrent()) throw new ConsistencyPolicyError('The policy preview changed. Preview the policy again.');
  };
  try {
    validate();
    const original = policy;
    const textCount = policy.noticeTemplates?.filter(entry => entry.text).length;
    if (textCount) {
      const choice = await vscode.window.showWarningMessage(
        'SentriFlow: Include approved notice text in the saved policy?', {modal:true,
          detail: (textCount === 1 ? 'One notice includes' : textCount + ' notices include') +
            ' readable wording. Anyone with the JSON file can read that text and any sample hostnames. Choose Fingerprints only to keep names and checks without the wording.'},
        'Fingerprints only', 'Include approved text');
      if (!choice) return;
      validate();
      if (choice === 'Fingerprints only') policy = {...policy, noticeTemplates:policy.noticeTemplates?.map(({fingerprint,name}) => ({fingerprint,name}))};
      else if (choice !== 'Include approved text') return;
    }
    let json = serializePolicyDocument(policy, 2) + '\n';
    if (Buffer.byteLength(json) > MAX_CONFIG_SIZE) json = serializePolicyDocument(policy);
    if (Buffer.byteLength(json) > MAX_CONFIG_SIZE) {
      throw new ConsistencyPolicyError('The policy exceeds 10 MiB. Reduce the membership list or export fewer settings.');
    }
    const label = policy.version === 1 ? consistencyVendors[policy.vendor] : policy.version === 3 ? 'hierarchy' : 'peer group';
    const filename = policy.version === 1 ? policy.vendor : policy.version === 3 ? 'hierarchy' : 'peers';
    const folder = vscode.workspace.workspaceFolders?.find(({ uri }) => isLocalReportFile(uri))?.uri;
    let defaultUri = folder && vscode.Uri.joinPath(folder, `sentriflow-${filename}-policy.json`);
    if (folder && defaultUri && existsSync(defaultUri.fsPath)) {
      defaultUri = vscode.Uri.joinPath(folder, `sentriflow-${filename}-policy-${randomUUID().slice(0,8)}.json`);
    }
    const target = await vscode.window.showSaveDialog({
      title: `SentriFlow: Save ${label} consistency policy`,
      filters: { 'JSON policy': ['json'] },
      defaultUri,
    });
    if (!target) return;
    validate();
    if (!isLocalReportFile(target) || !target.fsPath.toLowerCase().endsWith('.json')) {
      throw new ConsistencyPolicyError('Choose a local JSON file for your policy.');
    }
    const replaced = bindings.isSource(source, target);
    let approved: Awaited<ReturnType<PolicyBindings['approveDestination']>>;
    await saveSelectedFile(target, async () => {
      approved = await bindings.approveDestination(snapshot.scope, source, target, copy, validate);
      if (!approved) throw new SaveCancelled();
      validate();
      await verify();
      if (original !== policy && !canRedact()) {
        throw new ConsistencyPolicyError('Finish newer draft edits before removing approved wording from this review.');
      }
      return json;
    }, validate, snapshot);
    const path = displayPolicyPath(target.fsPath);
    try {
      const attached = await bindings.verifySaved(snapshot.scope, target, json, approved ?? [], replaced ? source : undefined);
      return {attached, path, replaced};
    } catch {
      throw new ConsistencyPolicyError(`Could not verify the file after writing ${path}. Check its contents. Review unchanged.`);
    }
  } catch (error) {
    if (error instanceof SaveCancelled) return;
    if (error instanceof ConsistencyPolicyError) throw error;
    throw new ConsistencyPolicyError(error instanceof ReportWriteError ? error.message
      : 'Could not save the policy. Check the selected destination.');
  }
}
