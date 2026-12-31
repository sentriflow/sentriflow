import * as vscode from 'vscode';
import { MAX_CONFIG_SIZE, serializePolicyDocument, ConsistencyPolicyError, consistencyVendors, type ConsistencyPolicy, type PeerPolicy } from '@sentriflow/core';
import type { ConsistencySnapshot } from '../commands/checkConsistency';
import { saveSelectedFile } from '../utils/saveSelectedFile';
import { isLocalReportFile, ReportWriteError } from '../utils/writeReport';
import { requirePolicyFiles } from './policyImport';

export async function savePolicy(
  snapshot: ConsistencySnapshot, policy: PeerPolicy | ConsistencyPolicy, isCurrent: () => boolean,
  verify: () => Promise<void>,
): Promise<{file: vscode.Uri; json: string} | undefined> {
  const validate = () => {
    requirePolicyFiles(snapshot.scope);
    if (!isCurrent()) throw new ConsistencyPolicyError('The policy preview changed. Preview the policy again.');
  };
  try {
    validate();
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
    await saveSelectedFile(target, async () => {
      await verify();
      return json;
    }, validate, snapshot);
    return { file: target, json };
  } catch (error) {
    const reason = error instanceof ConsistencyPolicyError ? error.message
      : error instanceof ReportWriteError ? error.message
      : 'Could not save the policy. Check the selected destination.';
    void vscode.window.showErrorMessage(`SentriFlow: ${reason}`);
  }
  return undefined;
}
