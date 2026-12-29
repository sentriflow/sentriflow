import { randomUUID } from 'node:crypto';
import * as vscode from 'vscode';
import {
  consistencyLabels, displayConsistencyValue, extractConsistency, getVendor, isNoticeDimension, scan,
  type ConsistencyCheck, type ConsistencyVendor,
} from '@sentriflow/core';
import { fingerprint, type ConsistencySnapshot } from '../commands/checkConsistency';
import { isLocalReportFile } from '../utils/writeReport';
import { policyFilesAvailable } from './policyImport';

/** Re-read one representative on demand, bound to both its scan revision and its notice key. */
async function readNotice(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor, check: ConsistencyCheck,
  index: number): Promise<string | undefined> {
  const variant = check.variants[index];
  const deviceId = variant?.devices[0]?.deviceId;
  const source = deviceId && snapshot.sources.get(deviceId);
  if (!source || !variant?.values.length || !isLocalReportFile(source.uri) || !isNoticeDimension(check.dimension)) return;
  const text = (await vscode.workspace.openTextDocument(source.uri)).getText();
  if (fingerprint(text) !== source.fingerprint) return;
  const { document } = scan(text, { vendor: getVendor(vendor), rules: { forVendor: () => [] }, suppressions: false });
  if (!document) return;
  let body: string | undefined;
  const profile = extractConsistency(document, vendor, (dimension, _, value) => {
    if (dimension === check.dimension) body = value;
  });
  if (profile?.[check.dimension]?.noticeKeys?.[check.noticeMode ?? 'exact'] === variant.values[0]) return body;
  return undefined;
}

/** Text lives only in local read-only editors. Messages carry variant indices, never text or paths. */
export class NoticeViewer {
  private readonly bodies = new Map<string, string>();
  private provider?: vscode.Disposable;

  constructor(private readonly scheme: string) {}

  private uri(label: string, text: string): vscode.Uri {
    if (!this.provider) {
      this.provider = vscode.Disposable.from(
        vscode.workspace.registerTextDocumentContentProvider(this.scheme, {
          provideTextDocumentContent: uri => this.bodies.get(uri.toString()) ?? '',
        }),
        vscode.workspace.onDidCloseTextDocument(doc => this.bodies.delete(doc.uri.toString())),
      );
    }
    const uri = vscode.Uri.from({ scheme: this.scheme, path: '/' + randomUUID() + '/' + label + '.txt' });
    this.bodies.set(uri.toString(), text);
    return uri;
  }

  async show(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor, check: ConsistencyCheck,
    index: number, base: number | undefined, current: () => boolean): Promise<void> {
    const valid = (id: number) => Number.isSafeInteger(id) && !!check.variants[id]?.values.length;
    if (!check.noticeMode || !valid(index) || (base !== undefined && (!valid(base) || base === index)) ||
        !policyFilesAvailable(snapshot.scope)) return;
    const opened: vscode.Uri[] = [];
    try {
      const right = await readNotice(snapshot, vendor, check, index);
      const left = base === undefined ? undefined : await readNotice(snapshot, vendor, check, base);
      if (!current() || !policyFilesAvailable(snapshot.scope)) return;
      if (!right || (base !== undefined && !left)) {
        void vscode.window.showWarningMessage('SentriFlow: Banner source changed or unavailable. Save the capture and refresh the review.');
        return;
      }
      const name = consistencyLabels[check.dimension];
      const label = (id: number) => displayConsistencyValue(check.dimension, check.variants[id]!.values[0]!).split(' · ')[0]!;
      const target = this.uri(name + ' · ' + label(index) + ' sample', right);
      opened.push(target);
      if (left && base !== undefined) {
        const reference = this.uri(name + ' · ' + label(base) + ' sample', left);
        opened.push(reference);
        await vscode.commands.executeCommand('vscode.diff', reference, target, name + ' samples · ' + label(base) + ' ↔ ' + label(index));
      } else {
        await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(target), { preview: true });
      }
    } catch {
      for (const uri of opened) this.bodies.delete(uri.toString());
      void vscode.window.showWarningMessage('SentriFlow: Could not open the local banner text.');
    }
  }

  dispose(): void {
    this.provider?.dispose();
    this.bodies.clear();
  }
}
