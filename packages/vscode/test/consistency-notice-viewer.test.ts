import { afterEach, beforeEach, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TextDocumentContentProvider, Uri } from 'vscode';
import {
  analyzeConsistency, consistencyDimensions, extractConsistency, getVendor, isNoticeDimension, noticeKeysFor, scan,
  type ConsistencyVendor, type NoticeMode,
} from '@sentriflow/core';
import type { ConsistencySnapshot } from '../src/commands/checkConsistency';
import { executed, executedArgs, fake, messages, resetFake } from './fake-vscode';

const { fingerprint } = await import('../src/commands/checkConsistency');
const { findNoticeSample, NoticeViewer, readNoticeSample } = await import('../src/consistency/noticeViewer');

const restore: (() => void)[] = [];
function patch(object: object, key: string, value: unknown) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  Object.defineProperty(object, key, { value, configurable: true });
  restore.push(() => descriptor ? Object.defineProperty(object, key, descriptor) : Reflect.deleteProperty(object, key));
}

let root: string;
let viewer: InstanceType<typeof NoticeViewer>;
let provider: TextDocumentContentProvider;
let close: (document: {uri: Uri}) => void;
const shown: Uri[] = [];
const edits = new Map<string, string>();
const uri = (path: string, scheme = 'file') => ({path, scheme, fsPath: path, toString: () => scheme + ':' + path}) as Uri;
const body = (view: Uri) => provider.provideTextDocumentContent(view, null!);
const current = () => true;

beforeEach(() => {
  resetFake();
  root = mkdtempSync(join(tmpdir(), 'sf-notice-'));
  shown.length = 0;
  edits.clear();
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.env, 'remoteName', undefined);
  patch(fake.Uri, 'from', ({path, scheme}: Uri) => uri(path, scheme));
  patch(fake.workspace, 'registerTextDocumentContentProvider', (_: string, content: TextDocumentContentProvider) => {
    provider = content;
    return { dispose() {} };
  });
  patch(fake.workspace, 'onDidCloseTextDocument', (listener: typeof close) => {
    close = listener;
    return { dispose() {} };
  });
  patch(fake.workspace, 'openTextDocument', async (file: Uri) => ({
    uri: file, getText: () => edits.get(file.path) ?? readFileSync(file.path, 'utf8'),
  }));
  patch(fake.window, 'showTextDocument', async (document: {uri: Uri}) => shown.push(document.uri));
  viewer = new NoticeViewer('test-notice');
});
afterEach(() => {
  viewer.dispose();
  for (const undo of restore.splice(0).reverse()) undo();
  rmSync(root, { recursive: true, force: true });
});

function selection(vendor: ConsistencyVendor, captures: string[], mode: NoticeMode = 'exact') {
  const sources = new Map();
  const devices = captures.map((text, i) => {
    const deviceId = 'unit-' + i + '.cfg';
    const file = uri(join(root, deviceId));
    writeFileSync(file.path, text);
    sources.set(deviceId, {uri: file, fingerprint: fingerprint(text)});
    const {document} = scan(text, {vendor: getVendor(vendor), rules: {forVendor: () => []}});
    return {vendor, deviceId, profile: extractConsistency(document!, vendor)!};
  });
  const report = analyzeConsistency(devices, {[vendor]: {loginBanner: mode}});
  const snapshot: ConsistencySnapshot = {scope: [uri(root)], sources, devices, report, skipped: 0, generatedAt: ''};
  const checks = report.groups[0]!.checks;
  return {snapshot, checks, login: checks.find(item => item.dimension === 'loginBanner')!};
}

const samples: [ConsistencyVendor, string][] = [
  ['cisco-ios', 'hostname sw\nbanner login #Private text#\nbanner motd #Private text#\nbanner exec #Private text#'],
  ['cisco-nxos', 'hostname nx\nbanner motd #Private text#'],
  ['arista-eos', 'hostname leaf\nbanner login\nPrivate text\nEOF\nbanner motd\nPrivate text\nEOF'],
  ['juniper-junos', 'set system host-name jn\nset system login message "Private text"\nset system login announcement "Private text"'],
  ['fortinet-fortigate', ['pre','post'].map(when => 'config system replacemsg admin "' + when +
    '_admin-disclaimer-text"\nset buffer "Private text"\nend').join('\n')],
  ['mikrotik-routeros', '/system identity set name=rt\n/system note set note="Private text" show-at-login=yes'],
];

test.each(samples)('all supported %s notice dimensions resolve locally without entering the report', async (vendor, text) => {
  const { snapshot, checks } = selection(vendor, [text]);
  const key = noticeKeysFor('Private text').exact;
  for (const dimension of consistencyDimensions(vendor).filter(isNoticeDimension)) {
    const check = checks.find(item => item.dimension === dimension)!;
    // The editor can aggregate samples under a different active vendor.
    expect((await readNoticeSample(snapshot, 'cisco-ios', check, 0))?.text).toBe('Private text');
    expect((await findNoticeSample(snapshot, dimension, key))?.text).toBe('Private text');
    await viewer.show(snapshot, vendor, check, 0, undefined, current);
    const view = shown.at(-1)!;
    expect(body(view)).toBe('Private text');
    close({uri: view});
    expect(body(view)).toBe('');
  }
  expect(shown).toHaveLength(consistencyDimensions(vendor).filter(isNoticeDimension).length);
  expect(JSON.stringify([shown, snapshot.report, messages])).not.toMatch(/Private text|unit-0\.cfg\.txt/);
});

const vendor = 'cisco-ios';
const mode = 'hostname+fields';
const capture = (host: string, text = 'Private') =>
  'hostname ' + host + '\nbanner login ^C\n' + text + ' ' + host + '\nSite: West\n^C';
const template = {
  text: 'Approved sample\nSite: East', hostname: 'sample', name: 'Legal review',
  fingerprint: noticeKeysFor('Approved sample\nSite: East', 'sample')[mode],
};

test('preview shows substitutions and local comparisons apply the policy mode on both sides', async () => {
  const { snapshot, login: check } = selection(vendor, [capture('sw1'), capture('sw2', 'Other')], mode);
  const index = check.variants.findIndex(variant => variant.devices[0]?.deviceId === 'unit-0.cfg');
  await viewer.show(snapshot, vendor, check, index, undefined, current, true);
  await viewer.show(snapshot, vendor, check, index, 1 - index, current);
  await viewer.showExpected(snapshot, 'loginBanner', template.fingerprint, template, current, {vendor, check, index});
  const compared = (name: string) => name + ' {{hostname}}\nSite: {{field}}';
  expect(executed).toEqual(Array(3).fill('vscode.diff'));
  expect(executedArgs.map(args => args.slice(0,2).map(value => body(value as Uri)))).toEqual([
    ['Private sw1\nSite: West', compared('Private')],
    [compared('Other'), compared('Private')],
    [compared('Approved'), compared('Private')],
  ]);
  expect(JSON.stringify([executedArgs, messages])).not.toMatch(/Private|Other|sw1|West|Legal review|unit-0/);
  await viewer.showExpected(snapshot, 'loginBanner', template.fingerprint, template, current);
  expect(body(shown[0]!)).toBe(template.text);
  viewer.dispose();
  expect(body(shown[0]!)).toBe('');
});

test('fingerprint-only expected lookup skips stale samples and excludes nonmembers', async () => {
  const { snapshot, login } = selection(vendor, [capture('sw1'), capture('sw2')], mode);
  const key = login.variants[0]!.values[0]!;
  edits.set(join(root, 'unit-0.cfg'), 'Changed');
  expect(await readNoticeSample(snapshot, vendor, login, 0)).toBeUndefined();
  await viewer.showExpected(snapshot, 'loginBanner', key, undefined, current);
  expect(body(shown[0]!)).toBe('Private sw2\nSite: West');
  snapshot.report.excluded.push({deviceId:'unit-1.cfg', reason:'outside policy'});
  await viewer.showExpected(snapshot, 'loginBanner', key, {name:'Old wording', fingerprint:key}, current);
  expect(messages.at(-1)?.text).toContain('only a fingerprint');
  edits.clear();
  writeFileSync(join(root, 'unit-0.cfg'), capture('sw1') + '\n!');
  expect(await findNoticeSample(snapshot, 'loginBanner', key)).toBeUndefined();
  expect(shown).toHaveLength(1);
});

test('refuses stale requests, invalid keys, absent settings, mismatched approved text and lost trust', async () => {
  const { snapshot, login: check } = selection(vendor, [capture('sw1'), 'hostname sw2'], mode);
  const key = check.variants.find(entry => entry.values.length)!.values[0]!;
  expect(await findNoticeSample(snapshot, 'loginBanner', key.slice(0, -1))).toBeUndefined();
  expect(await findNoticeSample(snapshot, 'execBanner', key)).toBeUndefined();
  await viewer.showExpected(snapshot, 'loginBanner', template.fingerprint, {...template, text:'Forged'}, current);
  await viewer.showExpected(snapshot, 'loginBanner', template.fingerprint, template, () => false);
  await viewer.show(snapshot, vendor, check, check.variants.findIndex(item => !item.values.length), undefined, current);
  await viewer.show(snapshot, vendor, check, -1, undefined, current);
  patch(fake.workspace, 'isTrusted', false);
  expect(await findNoticeSample(snapshot, 'loginBanner', key)).toBeUndefined();
  await viewer.showExpected(snapshot, 'loginBanner', template.fingerprint, template, current);
  expect(shown).toEqual([]);
  expect(executed).toEqual([]);
  expect(JSON.stringify(messages)).not.toMatch(/Forged|Private|Approved sample/);
});

test('keeps the chosen site sample even when another site has the same normalized fingerprint', async () => {
  const { snapshot, login } = selection(vendor, [capture('sw1'), capture('sw2')], mode);
  const key = login.variants[0]!.values[0]!;
  const check = structuredClone(login);
  check.variants[0]!.devices.shift();
  const reference = {vendor, check, index:0} as const;
  await viewer.showExpected(snapshot, 'loginBanner', key, undefined, current, undefined, reference);
  expect(body(shown[0]!)).toBe('Private sw2\nSite: West');
  edits.set(join(root, 'unit-1.cfg'), 'Changed');
  await viewer.showExpected(snapshot, 'loginBanner', key, undefined, current, undefined, reference);
  expect(shown).toHaveLength(1);
  expect(messages.at(-1)?.text).toContain('refresh captures');
});
