import { randomUUID } from 'node:crypto';
import * as vscode from 'vscode';
import {
  consistencyLabels, extractConsistency, getVendor, isConsistencyVendor, isNoticeDimension, noticeModeFor,
  noticeTemplate, parseNoticeTemplate, scan, type ConsistencyCheck, type ConsistencyVendor,
  type NoticeDimension, type NoticeMode, type NoticeTemplate,
} from '@sentriflow/core';
import { fingerprint, type ConsistencySnapshot } from '../commands/checkConsistency';
import { MAX_FILE_SIZE } from '../utils/helpers';
import { isLocalReportFile } from '../utils/writeReport';
import { policyFilesAvailable } from './policyImport';
import { readLocalFile } from './readLocalFile';

type Sample = { text: string; hostname?: string };
type Observation = { vendor: ConsistencyVendor; check: ConsistencyCheck; index: number };
type View = { label: string; text: string };

function variantKey(check: ConsistencyCheck, index: number) {
  if (!Number.isSafeInteger(index) || !isNoticeDimension(check.dimension)) return;
  const values = check.variants[index]?.values;
  if (values?.length !== 1 || !check.noticeMode || noticeModeFor(values[0]!) !== check.noticeMode) return;
  return values[0];
}

/** A saved capture and any open editor must still agree with the scan. Never read paths sent by the webview. */
async function sampleFromSource(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor, deviceId: string,
  dimension: NoticeDimension, key: string): Promise<Sample | undefined> {
  const source = snapshot.sources.get(deviceId);
  const mode = noticeModeFor(key);
  if (!mode || !source || !isLocalReportFile(source.uri) || !policyFilesAvailable(snapshot.scope)) return;
  try {
    const data = await readLocalFile(source.uri.fsPath, MAX_FILE_SIZE * 4, () => {
      if (!policyFilesAvailable(snapshot.scope)) throw new Error('Local access unavailable');
    }, 'Capture unavailable');
    const text = new TextDecoder('utf-8', {fatal: true}).decode(data);
    if (fingerprint(text) !== source.fingerprint) return;
    const editor = await vscode.workspace.openTextDocument(source.uri);
    if (!policyFilesAvailable(snapshot.scope) || fingerprint(editor.getText()) !== source.fingerprint) return;
    const { document } = scan(text, { vendor: getVendor(vendor), rules: { forVendor: () => [] }, suppressions: false });
    if (!document) return;
    let body: string | undefined;
    const profile = extractConsistency(document, vendor, (observed, _, value) => {
      if (observed === dimension) body = value;
    });
    if (body && profile?.[dimension]?.noticeKeys?.[mode] === key) return { text: body, hostname: profile.hostname };
    return undefined;
  } catch {
    // No paths or capture contents in notifications, even on a parser or file error.
    return;
  }
}

/** Resolve the same representative as the report, regardless of any device filter. */
export async function readNoticeSample(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor,
  check: ConsistencyCheck, index: number): Promise<Sample | undefined> {
  const key = variantKey(check, index);
  if (!key || !isNoticeDimension(check.dimension)) return;
  const deviceId = check.variants[index]?.devices[0]?.deviceId;
  if (!deviceId) return;
  // The policy editor can aggregate matching observations across multiple platforms.
  const source = snapshot.devices?.find(device => device.deviceId === deviceId);
  if (snapshot.devices && (!source || source.excluded || !isConsistencyVendor(source.vendor))) return;
  const platform = isConsistencyVendor(source?.vendor) ? source.vendor : vendor;
  return sampleFromSource(snapshot, platform, deviceId, check.dimension, key);
}

/** Fingerprint-only policies can use a matching local example, even from another peer group. */
export async function findNoticeSample(snapshot: ConsistencySnapshot, dimension: NoticeDimension,
  key: string): Promise<Sample | undefined> {
  const mode = noticeModeFor(key);
  if (!mode || !isNoticeDimension(dimension) || !policyFilesAvailable(snapshot.scope)) return;
  const excluded = new Set(snapshot.report.excluded.map(item => item.deviceId));
  for (const device of snapshot.devices ?? []) {
    if (device.excluded || excluded.has(device.deviceId) || !isConsistencyVendor(device.vendor) ||
        device.profile?.[dimension]?.noticeKeys?.[mode] !== key) continue;
    const sample = await sampleFromSource(snapshot, device.vendor, device.deviceId, dimension, key);
    if (sample) return sample;
  }
  return undefined;
}

function comparedText(sample: Sample, mode: NoticeMode): string {
  return noticeTemplate(sample.text, mode, sample.hostname);
}

function staleSample() {
  void vscode.window.showWarningMessage('SentriFlow: Banner source changed or unavailable. Save or revert edits and refresh captures.');
}

/** Only explicitly requested, read-only local editors contain text. Never put names, paths or content in their URIs. */
export class NoticeViewer {
  private readonly bodies = new Map<string, string>();
  private provider?: vscode.Disposable;

  constructor(private readonly scheme: string) {}

  private uri(view: View): vscode.Uri {
    if (!this.provider) {
      this.provider = vscode.Disposable.from(
        vscode.workspace.registerTextDocumentContentProvider(this.scheme, {
          provideTextDocumentContent: uri => this.bodies.get(uri.toString()) ?? '',
        }),
        vscode.workspace.onDidCloseTextDocument(doc => this.bodies.delete(doc.uri.toString())),
      );
    }
    const uri = vscode.Uri.from({ scheme: this.scheme, path: '/' + randomUUID() + '/' + view.label + '.txt' });
    this.bodies.set(uri.toString(), view.text);
    return uri;
  }

  private async open(allowed: () => boolean, right: View, left?: View): Promise<void> {
    if (!allowed()) return;
    const opened: vscode.Uri[] = [];
    try {
      const target = this.uri(right);
      opened.push(target);
      if (left) {
        const reference = this.uri(left);
        opened.push(reference);
        await vscode.commands.executeCommand('vscode.diff', reference, target, left.label + ' ↔ ' + right.label);
      } else {
        const document = await vscode.workspace.openTextDocument(target);
        if (!allowed()) {
          this.bodies.delete(target.toString());
          return;
        }
        await vscode.window.showTextDocument(document, { preview: true });
      }
    } catch {
      for (const uri of opened) this.bodies.delete(uri.toString());
      void vscode.window.showWarningMessage('SentriFlow: Could not open the local banner text.');
    }
  }

  async show(snapshot: ConsistencySnapshot, vendor: ConsistencyVendor, check: ConsistencyCheck,
    index: number, base: number | undefined, current: () => boolean, preview = false): Promise<void> {
    const allowed = () => current() && policyFilesAvailable(snapshot.scope);
    const mode = check.noticeMode;
    if (!mode || !variantKey(check, index) || !allowed() ||
        (base !== undefined && (preview || base === index || !variantKey(check, base)))) return;
    const sample = await readNoticeSample(snapshot, vendor, check, index);
    if (!allowed()) return;
    if (!sample) return staleSample();
    const name = consistencyLabels[check.dimension];
    const label = (id: number) => name + ' · Variant ' + (id + 1);
    const view = { label: label(index), text: sample.text };
    if (preview) {
      return this.open(allowed, { label: 'Compared text', text: comparedText(sample, mode) }, view);
    }
    if (base === undefined) return this.open(allowed, view);
    const reference = await readNoticeSample(snapshot, vendor, check, base);
    if (!allowed()) return;
    if (!reference) return staleSample();
    return this.open(allowed,
      { label: label(index), text: comparedText(sample, mode) },
      { label: label(base), text: comparedText(reference, mode) });
  }

  async showExpected(snapshot: ConsistencySnapshot, dimension: NoticeDimension, key: string,
    template: NoticeTemplate | undefined, current: () => boolean, observed?: Observation,
    reference?: Observation): Promise<void> {
    const allowed = () => current() && policyFilesAvailable(snapshot.scope);
    const mode = noticeModeFor(key);
    if (!mode || !isNoticeDimension(dimension) || !allowed() || (observed &&
        (observed.check.dimension !== dimension || observed.check.noticeMode !== mode ||
          !variantKey(observed.check, observed.index)))) return;
    let expected: Sample | undefined;
    if (template?.text !== undefined) {
      try {
        const approved = parseNoticeTemplate(template);
        if (approved.fingerprint !== key || !approved.text) return;
        expected = { text: approved.text, hostname: approved.hostname };
      } catch {
        void vscode.window.showWarningMessage('SentriFlow: The saved notice could not be verified. Review the policy and import it again.');
        return;
      }
    } else if (reference) {
      // Ignored fields in a matching sample may differ between sites. Preserve the chosen representative.
      if (reference.check.dimension !== dimension || variantKey(reference.check, reference.index) !== key) return;
      expected = await readNoticeSample(snapshot, reference.vendor, reference.check, reference.index);
      if (allowed() && !expected) return staleSample();
    } else {
      expected = await findNoticeSample(snapshot, dimension, key);
    }
    if (!allowed()) return;
    if (!expected) {
      void vscode.window.showInformationMessage('SentriFlow: This policy stores only a fingerprint. No current capture matches it. Include a matching capture or save approved text in the policy editor.');
      return;
    }
    const name = consistencyLabels[dimension];
    const label = name + (template?.text !== undefined ? ' · Approved text' : ' · Expected sample');
    if (!observed) return this.open(allowed, { label, text: expected.text });
    const sample = await readNoticeSample(snapshot, observed.vendor, observed.check, observed.index);
    if (!allowed()) return;
    if (!sample) return staleSample();
    return this.open(allowed,
      { label: name + ' · Observed variant ' + (observed.index + 1), text: comparedText(sample, mode) },
      { label, text: comparedText(expected, mode) });
  }

  dispose(): void {
    this.provider?.dispose();
    this.bodies.clear();
  }
}
