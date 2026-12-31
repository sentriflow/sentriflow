import { consistencyDimensions, RuleEngine } from '@sentriflow/core';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ExtensionContext, MessageOptions, OpenDialogOptions, SaveDialogOptions, TreeDataProvider, Uri } from 'vscode';
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { fake, messages, notification, quickPick, resetFake, type PickItem } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';

import type { ConsistencyDimension, ConsistencyReport, ConsistencyVendor } from '@sentriflow/core';
import type { ReviewItem } from '../src/consistency/tree';

const { registerConsistency } = await import('../src/consistency/review');

async function savePreview(action: ReturnType<typeof setup>['action'], mode: 'selected' | 'merged') {
  await action('previewPeerExport', { requestId: 95, mode });
  await action('export', { requestId: 95, mode, acknowledgeWeak: true });
}

interface ReportMessage {
  generatedAt: string;
  securityCoverage: string;
  report: ConsistencyReport;
  skipped: number;
  revision: number;
  expectationsRevision: number;
  scopeChanged: boolean;
  scopeLabel: string;
  preview: boolean;
  activeVendor?: ConsistencyVendor;
  retainedVendors: ConsistencyVendor[];
  expected: Partial<Record<ConsistencyDimension, string[]>>;
  policyMatches?: Partial<Record<ConsistencyDimension, { matches: number; mismatches: number; variantMatches: boolean[] }>>;
  policy?: { name: string; vendor: ConsistencyVendor; scope: string; modified: boolean; dimensions: string[] };
}
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');

const restore: (() => void)[] = [];
function patch(target: object, key: string, value: unknown): void {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { value, configurable: true, writable: true });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

const ios = (host: string | undefined, server: string) => [
  'version 15.2',
  ...(host ? [`hostname ${host}`] : []),
  'service timestamps debug datetime msec',
  'ip domain-name example.test',
  'interface GigabitEthernet0/1',
  ' switchport mode access',
  '!',
  'line vty 0 4',
  ' transport input ssh',
  '!',
  `ntp server ${server}`,
  'end',
].join('\n');

const eos = (host: string, server: string) => [
  `! device: ${host} (DCS-7050SX3-48YC8, EOS-4.28.2F)`,
  `hostname ${host}`,
  `ntp server ${server}`,
  '!',
].join('\n');

function uri(path: string): Uri {
  return {
    scheme: 'file',
    authority: '',
    query: '',
    fragment: '',
    path,
    fsPath: path,
    toString: () => `file:${path}`,
    toJSON: () => ({ scheme: 'file', path }),
    with: () => uri(path),
  };
}

// Policy export verifies the files on disk against the snapshots read through the VS Code API.
class CaptureFiles extends Map<string, string> {
  override set(path: string, text: string): this {
    writeFileSync(path, text);
    return super.set(path, text);
  }
}

const output: string[] = [];
const reached: string[] = [];
const shown: number[] = [];
let previous: ExtensionState | undefined;

function setup({ cancelOnRead = false, failOnRead = false, editSource = false, aliasedFolder = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'sf-consistency-'));
  restore.push(() => rmSync(root, { recursive: true, force: true }));
  const folder = uri(join(root, 'peers'));
  mkdirSync(folder.path);
  const sibling = uri(join(root, 'other-peers'));
  mkdirSync(sibling.path);
  const alpha = uri(join(folder.path, 'alpha.cfg'));
  const beta = uri(join(folder.path, 'beta.cfg'));
  const gamma = uri(join(folder.path, 'gamma.cfg'));
  const empty = uri(join(folder.path, 'empty.cfg'));
  const missed = uri(join(folder.path, 'readme.md'));
  const siblingAlpha = uri(join(sibling.path, 'alpha.cfg'));
  const aliasFolder = join(root, 'alias');
  const alias = uri(join(aliasFolder, 'alpha.cfg'));
  const captures = new CaptureFiles([
    [alpha.path, ios('alpha', '192.0.2.10')],
    [beta.path, ios('beta', '192.0.2.10')],
    [gamma.path, ios('gamma', '192.0.2.20')],
    [empty.path, ''],
    [siblingAlpha.path, ios('alpha', '192.0.2.10')],
  ]);
  const additional: Uri[] = [];
  function addCapture(name: string, text: string): Uri {
    const file = uri(join(folder.path, name));
    captures.set(file.path, text);
    additional.push(file);
    return file;
  }
  if (aliasedFolder) symlinkSync(folder.path, aliasFolder, 'junction');
  const token = { isCancellationRequested: false };
  patch(fake.Uri, 'file', uri);
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.workspace, 'workspaceFolders', [{ uri: uri(root), name: 'workspace', index: 0 }]);
  patch(fake.env, 'remoteName', undefined);
  patch(fake.workspace, 'asRelativePath', (file: typeof folder) => file.path.slice(root.length + 1).replaceAll('\\', '/'));
  patch(fake.workspace, 'fs', {
    stat: async (file: typeof folder) => ({
      type: file.path === folder.path || file.path === sibling.path ? fake.FileType.Directory : fake.FileType.File,
      size: captures.get(file.path)?.length ?? 0,
    }),
    readFile: async (file: typeof alpha) => {
      reached.push(file.path);
      if (cancelOnRead) token.isCancellationRequested = true;
      if (failOnRead) throw new Error('Capture read failed');
      return new TextEncoder().encode(captures.get(file.path));
    },
  });
  patch(fake.workspace, 'findFiles', async ({ base }: { base: Uri }) =>
    base.path === sibling.path ? [siblingAlpha] : [alpha, beta, gamma, empty, missed, ...additional]);
  patch(fake.window, 'withProgress', async (_: unknown, run: (progress: unknown, token: unknown) => unknown) =>
    await run({ report() {} }, token));
  patch(fake.workspace, 'openTextDocument', async (file: typeof alpha) => ({
    getText: () => (editSource ? '\n' : '') + captures.get(file.path),
    lineAt: (line: number) => ({ range: { start: { line } } }),
  }));
  patch(fake.window, 'showTextDocument', async (_: unknown, options: { selection: { start: { line: number } } }) => {
    shown.push(options.selection.start.line);
  });
  const commands = new Map<string, (...args: unknown[]) => Promise<void>>();
  const updates: ReportMessage[] = [];
  const disposable = { dispose() {} };
  let provider: TreeDataProvider<ReviewItem>;
  let receive: (data: unknown) => Promise<void>;
  let closePanel: () => void;
  let panels = 0;
  const save = { target: uri(join(root, 'policy.json')), calls: 0, options: undefined as SaveDialogOptions | undefined };
  const open = { selection: undefined as Uri[] | undefined, queue: [] as (Uri[] | undefined)[], calls: [] as OpenDialogOptions[] };
  const prompts: { text: string; options: MessageOptions; action: string }[] = [];
  for (const method of ['showInformationMessage', 'showWarningMessage'] as const) {
    const original = fake.window[method];
    patch(fake.window, method, (text: string, ...args: unknown[]) => {
      const [options, action] = args as [MessageOptions | undefined, string | undefined];
      if (options?.modal && action) prompts.push({ text, options, action });
      return original(text, ...args);
    });
  }
  patch(fake.commands, 'registerCommand', (id: string, handler: (...args: unknown[]) => Promise<void>) => {
    commands.set(id, handler);
    return disposable;
  });
  patch(fake.window, 'registerTreeDataProvider', (_id: string, tree: TreeDataProvider<ReviewItem>) => {
    provider = tree;
    return disposable;
  });
  patch(fake.window, 'createWebviewPanel', () => {
    panels++;
    let onDispose: () => void;
    closePanel = () => onDispose();
    return {
      dispose: closePanel,
      reveal() {},
      onDidDispose(callback: () => void) { onDispose = callback; },
      webview: {
        postMessage(message: ReportMessage) { updates.push(structuredClone(message)); },
        onDidReceiveMessage(handler: typeof receive) { receive = handler; return disposable; },
      },
    };
  });
  patch(fake.window, 'showSaveDialog', async (options: SaveDialogOptions) => {
    save.calls++;
    save.options = options;
    return save.target;
  });
  patch(fake.window, 'showOpenDialog', async (options: OpenDialogOptions) => {
    open.calls.push(options);
    return open.queue.length ? open.queue.shift() : open.selection;
  });
  const workspaceData = new Map<string, unknown>();
  const workspaceState = {
    keys: () => [...workspaceData.keys()],
    get: (key: string, fallback?: unknown) => structuredClone(workspaceData.get(key) ?? fallback),
    update: async (key: string, value: unknown) => {
      if (value === undefined) workspaceData.delete(key);
      else workspaceData.set(key, structuredClone(value));
    },
  };
  let subscriptions: { dispose(): void }[] = [];
  const activate = () => {
    subscriptions.forEach(item => item.dispose());
    subscriptions = [];
    panels = 0;
    updates.length = 0;
    registerConsistency({ subscriptions, workspaceState } as unknown as ExtensionContext);
  };
  activate();
  restore.push(() => subscriptions.forEach(item => item.dispose()));

  const report = () => updates.at(-1)!;
  const command = (name: string, ...args: unknown[]) => commands.get('sentriflow.' + name)!(...args);
  const action = (type: string, fields: Record<string, unknown> = {}) => receive({
    type, revision: report()?.revision, expectationsRevision: report()?.expectationsRevision, ...fields,
  });
  const scan = async (file = folder, selection?: Uri[]) => {
    await command('checkConsistency', file, selection);
    if (panels && !updates.length) await receive({ type: 'ready' });
    return report();
  };
  const policyFile = (expected: ReportMessage['expected'], name = 'imported.json', vendor: ConsistencyVendor = 'cisco-ios') => {
    const file = uri(join(root, name));
    writeFileSync(file.path, JSON.stringify({ version: 1, vendor, expected }));
    return file;
  };
  const acceptImport = (mode: 'review' | 'selection' | 'window' = 'review') => {
    quickPick.answer = items => items.find(item => item.mode === mode);
    notification.answer = (_text, actions) => actions.find(action => action === 'Apply policy');
  };
  const picks: PickItem[][] = [];
  const pickTarget = (target: 'folder' | 'files', mode?: 'review' | 'selection') => {
    quickPick.answer = items => {
      picks.push([...items]);
      return items.find(item => item.target === target || (mode !== undefined && item.mode === mode));
    };
  };
  const startImport = (file: Uri, selection: Uri[] | undefined, target: 'folder' | 'files', mode: 'review' | 'selection' = 'review') => {
    open.queue.push([file], selection);
    pickTarget(target, mode);
    notification.answer = (_text, actions) => actions.find(value => value === 'Apply and scan');
  };
  return { root, folder, sibling, alpha, beta, gamma, empty, alias, captures, addCapture, token, save, open, prompts, policyFile,
    picks, pickTarget, startImport,
    acceptImport, workspaceData, activate, command, action, scan, report, updates,
    roots: async () => await provider.getChildren(),
    panels: () => panels,
    closePanel: () => closePanel(),
  };
}

beforeEach(() => {
  resetFake();
  output.length = 0;
  reached.length = 0;
  shown.length = 0;
  previous = isStateInitialized() ? getState() : undefined;
  if (previous) disposeState();
  initState({
    engine: new RuleEngine({ enableTimeoutProtection: true }),
    defaultPack: { name: 'sf-default' },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    suppressionManager: new SuppressionManager(),
    documentVendorOverrides: new Map(),
    outputChannel: { appendLine: (line: string) => output.push(line), show() {} },
    diagnosticCollection: { set() { throw new Error('Unexpected diagnostic change'); } },
  } as unknown as ExtensionState);
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  getState().suppressionManager.dispose();
  disposeState();
  if (previous) initState(previous);
});

describe('repository layout integration', () => {
  const config = {version:1, patterns:['{site}/{vendor}/{role}/{device}.*'], groupBy:['site','role'], exclude:['**/history/**']};
  it('excludes before reading, retains security coverage and reuses the exact peer inventory for export', async () => {
    const {folder, scan, addCapture, action, save, alpha} = setup();
    const root = 'Sydney/Cisco/access';
    mkdirSync(join(folder.path, root, 'history', 'sw1'), {recursive:true});
    const archive = addCapture(root + '/history/sw1/sw1-20260401.cfg', ios('old', '203.0.113.1'));
    for (let i = 1; i <= 3; i++) addCapture(root + '/sw' + i + '.cfg', ios('s' + i, '192.0.2.10'));
    writeFileSync(join(folder.path, '.sentriflow-layout.json'), JSON.stringify(config));
    const result = await scan();
    expect(result).toMatchObject({layoutActive:true, layoutFields:['site','role'], layoutExcluded:1, skipped:1, layoutUnresolved:4});
    expect(result.report.groups).toHaveLength(1);
    expect(result.report.groups[0]).toMatchObject({group:'Sydney · access', devices:3});
    expect(reached).not.toContain(archive.path);
    expect(reached).toContain(alpha.path);
    expect(output.join('\n')).toContain('Excluded by repository layout: 1');
    await savePreview(action, 'selected');
    const exported = JSON.parse(readFileSync(save.target.path, 'utf8'));
    expect(exported.grouping.by).toBe('inventory');
    expect(exported.grouping.members).toContainEqual({path:root + '/sw1.cfg', peerGroup:'Sydney · access', site:'Sydney',role:'access'});
    expect(JSON.stringify(exported)).not.toContain('sw1-20260401');
  });
  it('refreshes modified group fields and returns to platform grouping when disabled', async () => {
    const {folder, scan, report, command} = setup();
    const path = join(folder.path, '.sentriflow-layout.json');
    writeFileSync(path, JSON.stringify({...config, patterns:['{unit}.cfg'],groupBy:['unit']}));
    expect((await scan()).report.groups).toHaveLength(3);
    writeFileSync(path, JSON.stringify({version:1,exclude:['gamma.cfg']}));
    await command('refreshConsistency');
    expect(report()).toMatchObject({layoutActive:false, layoutExcluded:1});
    expect(report().report.groups[0]?.devices).toBe(2);
  });
  it('previews layout decisions via the report, saves to the fixed root and reruns discovery', async () => {
    const {folder, scan, report, action, command} = setup();
    await scan();
    await action('configureLayout');
    await action('ready');
    expect(report()).toMatchObject({type:'init',root:folder.path});
    const layout = {version:1,exclude:['gamma.cfg']};
    await action('preview',{layout,requestId:1});
    expect(report()).toMatchObject({type:'preview', requestId:1});
    await action('save',{layout,requestId:2});
    expect(JSON.parse(readFileSync(join(folder.path,'.sentriflow-layout.json'),'utf8')).exclude).toEqual(['gamma.cfg']);
    expect(report()).toMatchObject({layoutExcluded:1});
    await command('excludeFolder', folder);
    await action('ready');
    expect(report()).toMatchObject({stagedExclude:'peers/**'});
    await action('cancel');
  });
  it('uses mapped sites with no default group and keeps platform scans independent', async () => {
    const {folder,scan,action,report,addCapture} = setup();
    mkdirSync(join(folder.path,'Sydney'));
    addCapture('Sydney/edge.cfg', ios('wrong-site-01','192.0.2.1'));
    writeFileSync(join(folder.path,'.sentriflow-layout.json'),JSON.stringify({version:1,patterns:['{site}/{device}.*']}));
    expect((await scan()).report.groups[0]?.devices).toBe(4);
    await action('previewGroups', {by:'site', requestId:11});
    expect(report()).toMatchObject({canApply:true, layoutInventory:true});
    await action('applyGroups', {requestId:11});
    expect(report().report.groups.map(item => item.group)).toEqual(['Sydney']);
  });
  it('skips aliased historical files in discovery before any capture read', async () => {
    const {folder, scan, addCapture} = setup();
    mkdirSync(join(folder.path, 'history'));
    const file = addCapture('history/old.cfg', ios('old', '203.0.113.99'));
    symlinkSync(join(folder.path,'history'), join(folder.path,'alias'), 'junction');
    const alias = uri(join(folder.path,'alias/old.cfg'));
    patch(fake.workspace,'findFiles', async () => [file, alias]);
    writeFileSync(join(folder.path, '.sentriflow-layout.json'), JSON.stringify(config));
    expect(await scan()).toMatchObject({layoutExcluded:2});
    expect(reached).toEqual([]);
  });
  it('retains layout tracking after no-op previews and protects overrides before saving over the layout', async () => {
    const {folder, scan, action, report, command, alpha, beta, gamma, prompts} = setup();
    const path = join(folder.path,'.sentriflow-layout.json');
    const previous = JSON.stringify({...config, patterns:['{unit}.cfg'],groupBy:['unit']});
    writeFileSync(path, previous);
    patch(fake.workspace,'findFiles', async () => [gamma,beta,alpha]);
    await scan();
    await action('previewGroups', {by:'inventory', requestId:3});
    await action('applyGroups', {requestId:3});
    await action('choose', {dimension:'ntp', variant:0, scopeMode:'group'});
    patch(fake.workspace,'findFiles', async () => [beta,alpha,gamma]);
    await command('refreshConsistency');
    expect(report()).toMatchObject({layoutActive:true,overridden:['ntp']});
    expect(prompts.length).toBe(0);
    await action('configureLayout');
    await action('ready');
    await action('save', {layout:{version:1},requestId:4});
    expect(prompts.at(-1)?.action).toBe('Save and refresh');
    expect(report()).toMatchObject({type:'error',requestId:4});
    expect(readFileSync(path,'utf8')).toBe(previous);
  });
  it('rejects a broken layout without scanning and protects concurrent edits', async () => {
    const {folder, scan, command, action, report} = setup();
    const path = join(folder.path, '.sentriflow-layout.json');
    writeFileSync(path, '{"version":1,"version":1}');
    await scan();
    expect(reached).toHaveLength(0);
    expect(messages.at(-1)?.text).toContain('.sentriflow-layout.json');
    writeFileSync(path, JSON.stringify(config));
    await command('configureLayout',folder);
    await action('ready');
    writeFileSync(path, '{"version":1}');
    await action('save', {layout:config, requestId:1});
    expect(report()).toMatchObject({type:'error',requestId:1});
    expect(readFileSync(path,'utf8')).toBe('{"version":1}');
  });
});

describe('configuration consistency Explorer review', () => {
  it('regroups notices locally, exports fingerprints and restores the policy mode after import', async () => {
    const { scan, captures, alpha, beta, gamma, action, report, save, open, acceptImport, command, updates } = setup();
    for (const [host, file] of [['alpha', alpha], ['beta', beta], ['gamma', gamma]] as const) {
      const text = captures.get(file.path)!.replace('\nend', '\nbanner login ^C\nPrivate text for ' + host +
        '\nSite: ' + (host === 'gamma' ? 'East' : 'West') + '\n^C\nend');
      captures.set(file.path, text);
    }
    await scan();
    const dimension = 'loginBanner';
    const check = () => report().report.groups[0]!.checks.find(check => check.dimension === dimension)!;
    expect(check().variants).toHaveLength(3);
    const initial = report().expectationsRevision;
    await action('setNoticeMode', { dimension, mode: 'wildcard' });
    await action('setNoticeMode', { dimension: 'ntp', mode: 'hostname' });
    expect(report().expectationsRevision).toBe(initial);
    await action('setNoticeMode', { dimension, mode: 'hostname' });
    expect(check().majority?.count).toBe(2);
    await action('choose', { dimension, variant: 1, expectationsRevision: initial });
    expect(report().expected).toEqual({});
    await action('setNoticeMode', { dimension, mode: 'hostname+fields' });
    expect(check().majority?.count).toBe(3);
    await action('choose', { dimension, variant: 0 });
    await action('setNoticeMode', { dimension, mode: 'exact' });
    expect(check().noticeMode).toBe('hostname+fields');
    expect(report().expected.loginBanner?.[0]).toMatch(/^sha256\+hostname\+fields:[a-f0-9]{64}$/);
    const selected = report().expected;
    await savePreview(action, 'selected');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected).toEqual(selected);
    await action('remove', { dimension });
    await action('setNoticeMode', { dimension, mode: 'exact' });
    expect(check().variants).toHaveLength(3);
    open.selection = [save.target];
    acceptImport();
    await command('importConsistencyPolicy');
    expect(check().noticeMode).toBe('hostname+fields');
    expect(report().policyMatches?.loginBanner?.matches).toBe(3);
    expect(JSON.stringify([updates, output])).not.toContain('Private text');
    notification.answer = (_text, choices) => choices.find(item => item === 'Detach policy');
    await action('detach');
    expect(check().variants).toHaveLength(3);
  });

  it('refuses stale, untrusted and out-of-range local notice requests', async () => {
    const { scan, action, alpha, captures } = setup({ editSource: true });
    const text = captures.get(alpha.path)!.replace('\nend', '\nbanner login #Private warning#\nend');
    captures.set(alpha.path, text);
    await scan();
    const opened: string[] = [];
    patch(fake.workspace, 'openTextDocument', async (file: Uri) => {
      opened.push(file.path);
      return { getText: () => text + '\n' };
    });
    const fields = { dimension: 'loginBanner', variant: 1 };
    await action('viewNotice', { ...fields, variant: -1 });
    await action('compareNotice', { ...fields, base: 1 });
    await action('viewNotice', { ...fields, revision: -1 });
    expect(opened).toEqual([]);
    await action('viewNotice', fields);
    expect(opened).toEqual([alpha.path]);
    patch(fake.workspace, 'isTrusted', false);
    await action('viewNotice', fields);
    expect(opened).toHaveLength(1);
  });

  it('checks a selected folder and counts an overlapping file only once', async () => {
    const { folder, alpha, scan, roots } = setup();
    const payload = await scan(folder, [folder, alpha, alpha]);
    expect(reached).toHaveLength(4);
    expect(reached.filter(file => file === alpha.path)).toHaveLength(1);
    expect(payload.skipped).toBe(1);
    const ntp = payload.report.groups[0]?.checks.find(check => check.dimension === 'ntp');
    expect(ntp?.majority).toEqual({ count: 2, values: ['192.0.2.10'] });
    expect(ntp?.outliers).toEqual([{ deviceId: 'peers/gamma.cfg', lines: [11], values: ['192.0.2.20'] }]);
    const setting = (await roots())?.find(item => item.label === 'NTP servers');
    expect(setting?.description).toContain('2/3 majority');
    expect(setting?.children?.()[1]?.children?.()[0]?.command?.arguments).toEqual([
      { deviceId: 'peers/gamma.cfg', line: 11, revision: payload.revision },
    ]);
    expect(output.join('\n')).toContain('peers/empty.cfg');
    expect(output.join('\n')).toContain('Skipped 1 file with unrecognized configuration names');
    expect(shown).toEqual([]);
  });

  it('compares each platform independently and keeps separate choices and evidence when switching', async () => {
    const { root, addCapture, scan, report, action, roots, save } = setup();
    addCapture('eos-a.cfg', eos('eos-a', '198.51.100.10'));
    addCapture('eos-b.cfg', eos('eos-b', '198.51.100.10'));
    addCapture('eos-c.cfg', eos('eos-c', '198.51.100.20'));
    const initial = await scan();
    expect(initial.report.groups.map(group => [group.vendor, group.devices])).toEqual([['arista-eos', 3], ['cisco-ios', 3]]);
    expect(initial.activeVendor).toBe('arista-eos');
    expect(initial.report.groups[0]?.checks.map(check => check.dimension)).toEqual(consistencyDimensions(initial.report.groups[0]!.vendor));
    const items = await roots();
    expect(items?.map(item => item.label)).toEqual(['Arista EOS', 'Cisco IOS / IOS XE', 'Excluded captures']);
    const ntp = items?.[0]?.children?.().find(item => item.label === 'NTP servers');
    const source = ntp?.children?.()[1]?.children?.()[0]?.command?.arguments?.[0];
    expect(source).toEqual({ deviceId: 'peers/eos-c.cfg', line: 3, revision: initial.revision });
    await action('open', source);
    expect(shown).toEqual([2]);

    await action('choose', { dimension: 'ntp', variant: 1 });
    const eosRevision = report().expectationsRevision;
    await action('selectPlatform', { vendor: 'cisco-ios' });
    expect(report().expected).toEqual({});
    await action('choose', { dimension: 'ntp', variant: 1, expectationsRevision: eosRevision });
    expect(report().expected).toEqual({});
    await action('choose', { dimension: 'ntp', variant: 0 });
    await action('selectPlatform', { vendor: 'fortinet-fortigate' });
    expect(report().activeVendor).toBe('cisco-ios');
    await action('refresh');
    expect(report().activeVendor).toBe('cisco-ios');
    expect(report().expected).toEqual({ ntp: ['192.0.2.10'] });

    await action('selectPlatform', { vendor: 'arista-eos' });
    expect(report().expected).toEqual({ ntp: ['198.51.100.20'] });
    save.target = uri(join(root, 'eos.json'));
    await action('export', { mode: 'merged', expectationsRevision: eosRevision });
    expect(save.calls).toBe(0);
    await savePreview(action, 'merged');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8'))).toEqual({
      version: 1, vendor: 'arista-eos', expected: { ntp: ['198.51.100.20'], dns: [], syslog: [], aaa: [] },
    });
  });

  it('finds all six eligible platforms in one folder and keeps unsupported captures out of peer groups', async () => {
    const { addCapture, scan } = setup();
    addCapture('arista.cfg', eos('arista', '198.51.100.10'));
    addCapture('nxos.cfg', 'hostname nxos\nfeature interface-vlan\nfeature bgp\nntp server 203.0.113.10\n');
    addCapture('junos.conf', 'version 22.4R3.1;\nsystem {\n host-name junos;\n ntp {\n  server 203.0.113.11;\n }\n}\n');
    addCapture('forti.conf', [
      'config system global', ' set hostname forti', 'end',
      'config system ntp', ' set type custom', ' config ntpserver', '  edit 1',
      '   set server 203.0.113.12', '  next', ' end', 'end',
    ].join('\n'));
    addCapture('routeros.rsc', [
      '/system identity', 'set name=routeros', '/ip dns', 'set servers=203.0.113.13',
      '/system ntp client', 'set enabled=yes', '/system ntp client servers', 'add address=203.0.113.14',
    ].join('\n'));
    addCapture('vyos.conf', 'set system host-name vyos\nset interfaces ethernet eth0 address 203.0.113.15/24\nset service ssh port 22\n');
    const { report } = await scan();
    expect(report.groups.map(group => group.vendor)).toEqual([
      'arista-eos', 'cisco-ios', 'cisco-nxos', 'fortinet-fortigate', 'juniper-junos', 'mikrotik-routeros',
    ]);
    const ntp = report.groups.map(group => group.checks.find(check => check.dimension === 'ntp')?.variants[0]?.values);
    expect(ntp).toEqual([
      ['198.51.100.10'], ['192.0.2.10'], ['203.0.113.10'], ['203.0.113.12'], ['203.0.113.11'], ['203.0.113.14'],
    ]);
    expect(report.excluded).toContainEqual({
      deviceId: 'peers/vyos.conf', reason: 'Platform is not supported for consistency checks.',
    });
  });

  it('resumes a policy for its platform and keeps its choices when that platform disappears', async () => {
    const { addCapture, scan, report, action, open, policyFile, acceptImport, workspaceData, activate, captures } = setup();
    const arista = addCapture('arista.cfg', eos('arista', '198.51.100.10'));
    await scan();
    await action('selectPlatform', { vendor: 'cisco-ios' });
    await action('choose', { dimension: 'ntp', variant: 1 });
    open.selection = [policyFile({ ntp: ['198.51.100.10'] }, 'eos-policy.json', 'arista-eos')];
    acceptImport('selection');
    await action('import');
    expect(report()).toMatchObject({ activeVendor: 'arista-eos', policy: { vendor: 'arista-eos' },
      policyMatches: { ntp: { matches: 1, mismatches: 0 } } });
    await action('selectPlatform', { vendor: 'cisco-ios' });
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });

    open.selection = [policyFile({ ntp: ['203.0.113.10'] }, 'nxos-policy.json', 'cisco-nxos')];
    await action('import');
    expect(messages.at(-1)?.text).toContain('No eligible Cisco NX-OS configurations');
    expect(workspaceData.size).toBe(1);
    expect(report().policy?.name).toBe('eos-policy.json');

    activate();
    expect(await scan()).toMatchObject({ activeVendor: 'arista-eos', policy: { vendor: 'arista-eos' } });
    captures.set(arista.path, '');
    await action('refresh');
    expect(report()).toMatchObject({ activeVendor: 'arista-eos', retainedVendors: ['arista-eos'],
      expected: { ntp: ['198.51.100.10'] }, policyMatches: {} });
    await action('selectPlatform', { vendor: 'cisco-ios' });
    expect(report().expected).toEqual({});
    expect(report().policyMatches?.ntp).toBeUndefined();

    activate();
    expect((await scan()).policy).toBeUndefined();
    await action('choose', { dimension: 'ntp', variant: 1 });
    captures.set(arista.path, eos('arista', '198.51.100.10'));
    await action('refresh');
    expect(report()).toMatchObject({ activeVendor: 'cisco-ios', expected: { ntp: ['192.0.2.20'] },
      policy: { vendor: 'arista-eos' } });
    await action('selectPlatform', { vendor: 'arista-eos' });
    expect(report().policyMatches?.ntp?.matches).toBe(1);
  });

  it('excludes a capture reached through a local directory alias', async () => {
    const { folder, alias, scan } = setup({ aliasedFolder: true });
    const payload = await scan(folder, [folder, alias]);
    expect(reached).toHaveLength(4);
    expect(payload.report.groups[0]?.devices).toBe(3);
    expect(payload.report.excluded.find(row => row.deviceId === 'alias/alpha.cfg')?.reason).toContain('Another selected path');
  });

  it('opens the analyzed source line and rejects other device IDs, lines and revisions', async () => {
    const { scan, action, command, roots } = setup();
    const { revision } = await scan();
    const deviceId = 'peers/gamma.cfg';
    await action('open', { deviceId, line: 10 });
    await action('open', { deviceId, line: 11.5 });
    await action('open', { deviceId, line: 11, revision: revision - 1 });
    await action('open', { deviceId: 'peers/empty.cfg', line: 11 });
    expect(shown).toEqual([]);
    const setting = (await roots())?.find(item => item.label === 'NTP servers');
    const jump = setting?.children?.()[1]?.children?.()[0]?.command;
    await command('openConsistencySource', ...jump!.arguments!);
    await action('open', { deviceId, line: 11 });
    expect(shown).toEqual([10, 10]);
  });

  it('opens both the missing VTY header and the unresolved ACL reference on a partially configured device', async () => {
    const { scan, action, captures, alpha, beta, gamma, roots } = setup();
    for (const file of [alpha, beta, gamma]) {
      captures.set(file.path, captures.get(file.path)!
        .replace(' transport input ssh', ' transport input ssh\nline vty 5 15\n access-class 20 in')
        .replace('end', file === alpha ? 'end' : 'access-list 20 permit 192.0.2.1\nend'));
    }
    const payload = await scan();
    const acl = payload.report.groups[0]?.checks.find(check => check.dimension === 'managementAcl');
    const deviceId = 'peers/alpha.cfg';
    expect(acl?.majority).toEqual({ count: 3, values: ['vty 5-15 ipv4 20'] });
    expect(acl?.vtyIssues?.filter(issue => issue.deviceId === deviceId)).toMatchObject([
      { kind: 'missing', range: '0-4', lines: [8] },
      { kind: 'undefined', range: '5-15', acl: '20', family: 'ipv4', lines: [11] },
    ]);
    expect(acl?.vtyIssues?.filter(issue => issue.kind === 'undefined')).toHaveLength(1);
    const setting = (await roots())?.find(item => item.label === 'Inbound VTY ACLs');
    const children = setting?.children?.();
    expect(children?.some(item => item.label === 'Missing inbound ACL (3)')).toBe(true);
    const unresolved = children?.find(item => item.label === 'Undefined ACL (1)');
    expect(unresolved?.children?.()[0]?.children?.()[0]?.command?.arguments).toEqual([
      { deviceId, line: 11, revision: payload.revision },
    ]);
    await action('open', { deviceId, line: 8 });
    await action('open', { deviceId, line: 11 });
    await action('open', { deviceId, line: 9 });
    expect(shown).toEqual([7, 10]);
  });

  it('warns when the open buffer has changed since the saved capture', async () => {
    const { scan, action } = setup({ editSource: true });
    await scan();
    await action('open', { deviceId: 'peers/gamma.cfg', line: 11 });
    expect(shown).toEqual([]);
    expect(messages[0]?.text).toContain('differs from the analyzed capture');
  });

  it('stops after cancellation without showing conclusions for a partial group', async () => {
    const { scan, panels, roots } = setup({ cancelOnRead: true });
    await scan();
    expect(reached).toHaveLength(1);
    expect(output).toEqual([]);
    expect(panels()).toBe(0);
    expect(await roots()).toEqual([]);
    expect(messages[0]?.text).toMatch(/cancelled/i);
  });

  it('uses observed variants only and preserves choices through same-scope refreshes', async () => {
    const { scan, report, action, captures, gamma, updates } = setup();
    const { revision } = await scan();
    for (const variant of [-1, 9, 0.5, '1']) await action('choose', { dimension: 'ntp', variant });
    await action('choose', { dimension: 'custom', variant: 0 });
    await action('choose', { dimension: 'ntp', values: ['192.0.2.50'] });
    expect(updates).toHaveLength(1);
    await action('choose', { dimension: 'ntp', variant: 1, values: ['192.0.2.50'] });
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    captures.set(gamma.path, ios('gamma', '192.0.2.10'));
    await action('open', { deviceId: 'peers/gamma.cfg', line: 11 });
    expect(messages.at(-1)?.text).toContain('differs from the analyzed capture');
    await action('refresh');
    expect(report().revision).toBeGreaterThan(revision);
    expect(report().scopeChanged).toBe(false);
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    expect(report().report.groups[0]?.checks[0]?.variants).toHaveLength(1);
    await action('remove', { dimension: 'ntp', revision });
    await action('open', { deviceId: 'peers/gamma.cfg', line: 11, revision });
    expect(shown).toEqual([]);
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    await action('remove', { dimension: 'ntp' });
    expect(report().expected).toEqual({});
  });

  it('asks before replacing a selection with engineer choices', async () => {
    const { scan, report, alpha, action } = setup();
    const { revision } = await scan();
    await action('choose', { dimension: 'ntp', variant: 1 });
    await scan(alpha);
    expect(messages.at(-1)?.text).toContain('will clear your current policy choices');
    expect(report().revision).toBe(revision);
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    patch(fake.window, 'showWarningMessage', async () => 'Start new review');
    await scan(alpha);
    expect(report().scopeChanged).toBe(true);
    expect(report().expected).toEqual({});
  });

  it('imports before scanning a folder and shows policy matches in the first dashboard report', async () => {
    const { folder, command, action, report, open, picks, prompts, policyFile, startImport, workspaceData } = setup();
    const expected = { ntp: ['192.0.2.10'], syslog: [] };
    startImport(policyFile(expected), [folder], 'folder');
    notification.answer = (_text, actions) => {
      expect(reached).toEqual([]);
      return actions.find(value => value === 'Apply and scan');
    };

    await command('importConsistencyPolicy');
    await action('ready');

    expect(open.calls).toMatchObject([
      { canSelectFiles: true, canSelectFolders: false, canSelectMany: false },
      { canSelectFiles: false, canSelectFolders: true, canSelectMany: false },
    ]);
    expect(picks.map(items => items.map(item => item.target ?? item.mode))).toEqual([
      ['folder', 'files'], ['review', 'selection'],
    ]);
    expect(prompts).toMatchObject([{ options: { modal: true }, action: 'Apply and scan' }]);
    expect(report().scopeLabel).toContain('peers');
    expect(report().expected).toEqual(expected);
    expect(report().policy).toMatchObject({ name: 'imported.json', scope: 'This report only' });
    expect(report().policyMatches?.ntp).toEqual({ matches: 2, mismatches: 1, variantMatches: [true, false] });
    expect(report().policyMatches?.syslog).toEqual({ matches: 3, mismatches: 0, variantMatches: [true] });
    expect(report().policyMatches?.dns).toBeUndefined();
    expect(workspaceData.size).toBe(0);

    await action('choose', { dimension: 'ntp', variant: 1 });
    expect(report().policyMatches?.ntp).toEqual({ matches: 1, mismatches: 2, variantMatches: [false, true] });
    await action('remove', { dimension: 'syslog' });
    expect(report().policyMatches?.syslog).toBeUndefined();
  });

  it('restores a startup policy for the chosen files after reload and leaves other scopes unlinked', async () => {
    const { folder, alpha, beta, command, action, report, scan, open, policyFile, startImport, workspaceData, activate } = setup();
    const expected = { ntp: ['192.0.2.99'] };
    startImport(policyFile(expected), [alpha, beta], 'files', 'selection');

    await command('importConsistencyPolicy');
    await action('ready');
    expect(open.calls[1]).toMatchObject({ canSelectFiles: true, canSelectFolders: false, canSelectMany: true });
    expect(report().expected).toEqual(expected);
    expect(workspaceData.size).toBeGreaterThan(0);

    activate();
    expect((await scan(beta, [beta, alpha])).expected).toEqual(expected);
    expect((await scan(alpha, [alpha])).policy).toBeUndefined();
    expect((await scan(folder)).policy).toBeUndefined();
    expect((await scan(alpha, [alpha, beta])).expected).toEqual(expected);
  });

  it('uses the capture target picker when Check Consistency is invoked without an Explorer selection', async () => {
    const { folder, command, action, report, open, picks, pickTarget } = setup();
    open.selection = [folder];
    pickTarget('folder');

    await command('checkConsistency');
    await action('ready');

    expect(picks[0]?.map(item => item.target)).toEqual(['folder', 'files']);
    expect(open.calls).toMatchObject([{ canSelectFiles: false, canSelectFolders: true, canSelectMany: false }]);
    expect(report().scopeLabel).toContain('peers');
  });

  it('stops on malformed startup policy JSON before asking for captures', async () => {
    const { command, open, picks, prompts, policyFile, pickTarget, workspaceData, panels } = setup();
    const file = policyFile({ ntp: [] });
    writeFileSync(file.path, '{"version":');
    open.selection = [file];
    pickTarget('folder');

    await command('importConsistencyPolicy');

    expect(messages.at(-1)?.kind).toMatch(/^(error|warning)$/);
    expect(open.calls).toHaveLength(1);
    expect(picks).toEqual([]);
    expect(prompts).toEqual([]);
    expect(reached).toEqual([]);
    expect(workspaceData.size).toBe(0);
    expect(panels()).toBe(0);
  });

  it.each(['capture picker cancelled', 'confirmation dismissed', 'scan cancelled', 'scan failed', 'empty capture', 'policy changed'] as const)(
    'discards the startup policy link when %s',
    async (outcome) => {
      const { alpha, empty, command, open, prompts, policyFile, startImport, workspaceData, panels } = setup({
        cancelOnRead: outcome === 'scan cancelled',
        failOnRead: outcome === 'scan failed',
      });
      const file = policyFile({ ntp: [] });
      const selection = outcome === 'capture picker cancelled' ? undefined : [outcome === 'empty capture' ? empty : alpha];
      startImport(file, selection, 'files', 'selection');
      if (outcome === 'confirmation dismissed') notification.answer = () => undefined;
      if (outcome === 'policy changed') {
        notification.answer = (_text, actions) => {
          writeFileSync(file.path, readFileSync(file.path, 'utf8') + '\n');
          return actions.find(value => value === 'Apply and scan');
        };
      }

      await command('importConsistencyPolicy');

      expect(open.calls).toHaveLength(2);
      expect(prompts).toHaveLength(outcome === 'capture picker cancelled' ? 0 : 1);
      if (outcome === 'capture picker cancelled' || outcome === 'confirmation dismissed') expect(reached).toEqual([]);
      if (outcome === 'scan cancelled' || outcome === 'scan failed') expect(reached).toEqual([alpha.path]);
      expect(workspaceData.size).toBe(0);
      expect(panels()).toBe(0);
    },
  );

  it('imports a policy for this review and replaces all handwritten expectations after confirmation', async () => {
    const { scan, report, command, action, alpha, open, prompts, policyFile, acceptImport, workspaceData } = setup();
    const { scopeLabel, report: analysis } = await scan();
    await action('choose', { dimension: 'syslog', variant: 0 });
    expect(report().expected).toEqual({ syslog: [] });

    const expected = { ntp: ['192.0.2.99'], managementAcl: [] };
    const file = policyFile(expected);
    open.selection = [file];
    acceptImport();
    await command('importConsistencyPolicy');

    expect(open.calls[0]).toMatchObject({ canSelectMany: false, canSelectFolders: false });
    expect(quickPick.shown.map(item => item.mode)).toEqual(['review', 'selection', 'window']);
    expect(prompts.at(-1)).toMatchObject({ options: { modal: true }, action: 'Apply policy' });
    expect(prompts.at(-1)?.options.detail).toContain('imported.json');
    expect(prompts.at(-1)?.options.detail).toContain('192.0.2.99');
    expect(prompts.at(-1)?.options.detail).toContain('no explicit declaration');
    expect(report().scopeLabel).toBe(scopeLabel);
    expect(scopeLabel).toContain('peers');
    expect(report().report).toEqual(analysis);
    expect(report().expected).toEqual(expected);
    expect(report().policy).toEqual({
      name: 'imported.json', vendor: 'cisco-ios', scope: 'This report only', modified: false, dimensions: ['ntp', 'managementAcl'],
    });
    expect(JSON.stringify(report())).not.toContain(file.fsPath);
    expect(workspaceData.size).toBe(0);

    await action('refresh');
    expect(report().scopeChanged).toBe(false);
    expect(report().expected).toEqual(expected);
    await scan(alpha);
    expect(report().scopeChanged).toBe(true);
    expect(report().expected).toEqual({});
    expect(report().policy).toBeUndefined();
    expect(prompts.map(prompt => prompt.action)).toEqual(['Apply policy']);
  });

  it('keeps the current report when file selection, scope selection, or confirmation is declined', async () => {
    const { scan, report, action, open, prompts, policyFile, acceptImport, workspaceData, updates } = setup();
    await scan();
    await action('choose', { dimension: 'ntp', variant: 1 });
    const original = report();
    const initialUpdates = updates.length;
    const file = policyFile({ dns: ['192.0.2.53'] });
    acceptImport('selection');

    await action('import');
    expect(prompts).toEqual([]);
    open.selection = [file];
    quickPick.answer = () => undefined;
    await action('import');
    expect(prompts).toEqual([]);
    acceptImport('selection');
    notification.answer = () => undefined;
    await action('import');
    expect(prompts.map(prompt => prompt.action)).toEqual(['Apply policy']);
    expect(report()).toEqual(original);
    expect(updates).toHaveLength(initialUpdates);
    expect(workspaceData.size).toBe(0);
  });

  it('rejects stale requests and failed imports before displaying a confirmation', async () => {
    const { scan, report, action, open, prompts, policyFile, acceptImport, workspaceData } = setup();
    const { revision } = await scan();
    await action('choose', { dimension: 'ntp', variant: 1 });
    await action('refresh');
    const original = report();
    const file = policyFile({ dns: ['192.0.2.53'] });
    acceptImport('selection');
    open.selection = [file];
    await action('import', { revision });
    expect(open.calls).toEqual([]);

    const invalid = 'config-value-should-stay-private';
    writeFileSync(file.path, JSON.stringify({ version: 1, vendor: 'cisco-ios', expected: { dns: [invalid] } }));
    await action('import');
    expect(messages.at(-1)?.kind).toMatch(/^(error|warning)$/);
    rmSync(file.path);
    await action('import');
    expect(messages.at(-1)?.kind).toMatch(/^(error|warning)$/);
    const nonJson = policyFile({ dns: ['192.0.2.53'] }, 'not-json.txt');
    open.selection = [nonJson];
    await action('import');
    expect(messages.at(-1)?.kind).toMatch(/^(error|warning)$/);

    expect(prompts).toEqual([]);
    expect(report()).toEqual(original);
    expect(workspaceData.size).toBe(0);
    expect(JSON.stringify(messages)).not.toContain(invalid);
    expect(JSON.stringify(messages)).not.toContain(file.fsPath);
  });

  it('does not apply an import to a different selection while confirmation is open', async () => {
    const { scan, report, alpha, action, open, policyFile, acceptImport } = setup();
    const { scopeLabel } = await scan();
    const expected = { ntp: ['192.0.2.99'] };
    open.selection = [policyFile(expected)];
    acceptImport();
    const opened = Promise.withResolvers<void>();
    const answer = Promise.withResolvers<string>();
    patch(fake.window, 'showInformationMessage', async () => {
      opened.resolve();
      return await answer.promise;
    });

    const pending = action('import', { expected: { ntp: ['192.0.2.50'] }, path: alpha.fsPath });
    await opened.promise;
    try {
      expect(report().expected).toEqual({});
      await scan(alpha);
    } finally {
      answer.resolve('Apply policy');
      await pending;
    }
    expect(report().expected).toEqual(report().scopeLabel === scopeLabel ? expected : {});
    await scan(alpha);
    expect(report().expected).toEqual({});
    expect(report().policy).toBeUndefined();
  });

  it('restores an unchanged remembered policy only for the same set of selected URIs', async () => {
    const { folder, sibling, alpha, beta, gamma, scan, report, command, action, open, prompts,
      policyFile, acceptImport, workspaceData, activate, captures, roots } = setup();
    for (const file of [alpha, beta, gamma]) {
      const dns = file === gamma ? '192.0.2.54' : '192.0.2.53';
      const acl = file === gamma ? 'INSIDE' : 'STANDARD';
      captures.set(file.path, captures.get(file.path)!
        .replace(' transport input ssh', ` access-class ${acl} in\n transport input ssh`)
        .replace('end', `ip name-server ${dns}\nend`));
    }
    const expected = { dns: ['192.0.2.53'], managementAcl: ['vty 0-4 ipv4 INSIDE'] };
    const file = policyFile(expected);
    const originalBytes = readFileSync(file.path, 'utf8');
    open.selection = [file];
    acceptImport('selection');

    await scan(folder, [folder, alpha]);
    await command('importConsistencyPolicy');
    expect(report().expected).toEqual(expected);
    const checks = report().report.groups[0]?.checks;
    expect(checks?.find(check => check.dimension === 'dns')?.majority?.values).toEqual(expected.dns);
    const acl = checks?.find(check => check.dimension === 'managementAcl');
    expect(acl?.majority?.values).toEqual(['vty 0-4 ipv4 STANDARD']);
    expect(acl?.variants.map(variant => variant.values)).toContainEqual(expected.managementAcl);
    const dns = (await roots())?.find(item => item.label === 'DNS servers');
    expect(dns?.children?.()[0]?.label).toContain('192.0.2.53');
    expect(dns?.children?.()[0]?.tooltip).toContain('192.0.2.53');
    const vty = (await roots())?.find(item => item.label === 'Inbound VTY ACLs');
    expect(vty?.children?.()[1]?.label).toContain('vty 0-4 ipv4 INSIDE');
    expect(workspaceData.size).toBeGreaterThan(0);
    const stored = JSON.stringify([...workspaceData]);
    expect(stored).not.toContain('192.0.2.53');
    expect(stored).not.toContain('vty 0-4 ipv4 INSIDE');

    expect((await scan(folder)).policy).toBeUndefined();
    expect(report().expected).toEqual({});
    expect((await scan(sibling)).policy).toBeUndefined();
    expect(report().expected).toEqual({});
    expect((await scan(alpha, [alpha, folder, alpha])).expected).toEqual(expected);
    expect(report().policy?.modified).toBe(false);
    expect(open.calls).toHaveLength(1);
    expect(prompts.map(prompt => prompt.action)).toEqual(['Apply policy']);

    activate();
    expect((await scan(folder, [alpha, folder])).expected).toEqual(expected);
    await scan(sibling);
    writeFileSync(file.path, originalBytes + '\n');
    expect((await scan(folder, [folder, alpha])).policy).toBeUndefined();
    expect(report().expected).toEqual({});
    expect(open.calls).toHaveLength(1);
    expect(JSON.stringify(messages)).not.toContain('192.0.2.53');
    expect(JSON.stringify(messages)).not.toContain(file.fsPath);

    writeFileSync(file.path, originalBytes);
    await action('refresh');
    expect(report().scopeChanged).toBe(false);
    expect(report().expected).toEqual(expected);
    expect(report().policy?.name).toBe('imported.json');
    expect(open.calls).toHaveLength(1);
  });

  it('restores the selection policy after a different platform window fallback, preserving manual edits', async () => {
    const { folder, addCapture, scan, report, action, open, policyFile, acceptImport } = setup();
    addCapture('eos-a.cfg', eos('eos-a', '198.51.100.10'));
    await scan(folder);
    open.selection = [policyFile({ ntp: ['192.0.2.20'] }, 'selection.json')];
    acceptImport('selection');
    await action('import');
    open.selection = [policyFile({ ntp: ['198.51.100.10'] }, 'fallback.json', 'arista-eos')];
    acceptImport('window');
    await action('import');
    expect(report().policy?.name).toBe('fallback.json');
    await action('refresh');
    expect(report().policy?.name).toBe('selection.json');
    expect(report().expected).toEqual({});
    await action('selectPlatform', { vendor: 'cisco-ios' });
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    await action('choose', { dimension: 'ntp', variant: 0 });
    await action('refresh');
    expect(report().expected).toEqual({ ntp: ['192.0.2.10'] });
  });

  it('gives remembered selections precedence over the window fallback and detaches each on confirmation', async () => {
    const { folder, sibling, alpha, scan, report, command, action, open, prompts, policyFile, acceptImport } = setup();
    const remembered = { ntp: ['192.0.2.20'] };
    const fallback = { ntp: ['192.0.2.10'] };
    await scan(folder);
    const linked = policyFile(remembered, 'selection.json');
    const originalBytes = readFileSync(linked.path, 'utf8');
    open.selection = [linked];
    acceptImport('selection');
    await action('import');
    open.selection = [policyFile(fallback, 'fallback.json')];
    acceptImport('window');
    await action('import');
    expect(report().expected).toEqual(fallback);
    await action('refresh');
    expect(report().expected).toEqual(remembered);
    expect(report().scopeChanged).toBe(false);
    expect((await scan(alpha)).expected).toEqual(fallback);
    writeFileSync(linked.path, originalBytes + '\n');
    expect((await scan(folder)).expected).toEqual({});
    expect(report().policy).toBeUndefined();
    writeFileSync(linked.path, originalBytes);
    await scan(alpha);
    expect((await scan(folder)).expected).toEqual(remembered);
    expect(report().policy?.name).toBe('selection.json');

    await action('detach');
    expect(report().expected).toEqual(remembered);
    notification.answer = (_text, actions) => actions.find(action => action === 'Detach policy');
    await command('detachConsistencyPolicy');
    expect(prompts.at(-1)).toMatchObject({ options: { modal: true }, action: 'Detach policy' });
    expect(report().expected).toEqual({});
    expect(report().policy).toBeUndefined();
    await action('refresh');
    expect(report().policy).toBeUndefined();

    expect((await scan(alpha)).expected).toEqual(fallback);
    expect((await scan(folder)).expected).toEqual(fallback);
    await action('detach');
    expect(report().expected).toEqual({});
    expect(report().policy).toBeUndefined();
    expect((await scan(sibling)).expected).toEqual({});
  });

  it('keeps window fallback decisions in the current window', async () => {
    const { scan, report, alpha, action, open, policyFile, acceptImport, workspaceData, activate } = setup();
    await scan();
    const expected = { dns: ['192.0.2.53'] };
    open.selection = [policyFile(expected)];
    acceptImport('window');
    await action('import');
    expect((await scan(alpha)).expected).toEqual(expected);
    expect(workspaceData.size).toBe(0);
    activate();
    expect((await scan(alpha)).expected).toEqual({});
    expect(report().policy).toBeUndefined();
  });

  it.each(['no', 'existing'] as const)('refreshes a window policy when matching captures appear with %s manual choices on that platform', async manual => {
    const { folder, scan, report, action, open, policyFile, acceptImport, addCapture, captures, workspaceData } = setup();
    const original = addCapture('original.cfg', eos('original', '198.51.100.10'));
    await scan(original);
    open.selection = [policyFile({ ntp: ['198.51.100.10'] }, 'fallback.json', 'arista-eos')];
    acceptImport('window');
    await action('import');
    captures.set(original.path, '');
    expect((await scan(folder)).policy).toBeUndefined();
    expect(workspaceData.size).toBe(0);

    await action('choose', { dimension: 'ntp', variant: 0 });
    addCapture('new-arista.cfg', eos('new-arista', '198.51.100.20'));
    if (manual === 'existing') {
      patch(fake.workspace, 'isTrusted', false);
      await action('refresh');
      await action('selectPlatform', { vendor: 'arista-eos' });
      await action('choose', { dimension: 'ntp', variant: 0 });
      patch(fake.workspace, 'isTrusted', true);
      await action('selectPlatform', { vendor: 'cisco-ios' });
    }
    await action('refresh');
    expect(report()).toMatchObject({ activeVendor: 'cisco-ios', expected: { ntp: ['192.0.2.10'] } });
    await action('selectPlatform', { vendor: 'arista-eos' });
    if (manual === 'existing') {
      expect(report().policy).toBeUndefined();
      expect(report().expected).toEqual({ ntp: ['198.51.100.20'] });
    } else {
      expect(report()).toMatchObject({ policy: { vendor: 'arista-eos', name: 'fallback.json' },
        expected: { ntp: ['198.51.100.10'] }, policyMatches: { ntp: { mismatches: 1 } } });
    }
  });

  it('treats edits as review changes without mutating a remembered baseline', async () => {
    const { folder, alpha, scan, report, action, open, prompts, policyFile, acceptImport, save } = setup();
    await scan();
    const baseline = { ntp: ['192.0.2.99'], managementAcl: [] };
    const file = policyFile(baseline);
    const originalBytes = readFileSync(file.path, 'utf8');
    open.selection = [file];
    acceptImport('selection');
    await action('import');
    const { revision } = report();
    await action('choose', { dimension: 'ntp', variant: 1 });
    await action('remove', { dimension: 'managementAcl' });
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    expect(report().policy?.modified).toBe(true);
    expect(report().policy?.dimensions).toEqual([]);
    await savePreview(action, 'selected');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected).toEqual({ ntp: ['192.0.2.20'] });
    expect(readFileSync(file.path, 'utf8')).toBe(originalBytes);

    await scan(alpha);
    expect(prompts.at(-1)?.action).toBe('Start new review');
    expect(report().revision).toBe(revision);
    notification.answer = (_text, actions) => actions.find(action => action === 'Start new review');
    expect((await scan(alpha)).expected).toEqual({});
    expect((await scan(folder)).expected).toEqual(baseline);
    expect(report().policy?.modified).toBe(false);
  });

  it('exports selected absence and fills only unset dimensions with a majority', async () => {
    const { scan, report, command, action, captures, gamma, save } = setup();
    const capture = captures.get(gamma.path)!;
    captures.set(gamma.path, capture.replace(/^ntp server .+\n/m, '').replace('end', 'ip name-server 192.0.2.53\nend'));
    const [alphaPath, betaPath] = [...captures.keys()];
    captures.set(alphaPath!, captures.get(alphaPath!)!.replace('end', 'ip name-server 192.0.2.54\nend'));
    captures.set(betaPath!, captures.get(betaPath!)!.replace('end', 'ip name-server 192.0.2.55\nend'));
    const { revision } = await scan();
    expect(report().report.groups[0]?.checks.find(check => check.dimension === 'dns')?.status).toBe('no-majority');
    await command('exportConsistencyPolicy');
    expect(report().preview).toBe(true);
    await action('export', { mode: 'invalid' });
    await action('export', { mode: 'merged', revision: revision - 1 });
    await savePreview(action, 'selected');
    expect(save.calls).toBe(0);
    await action('choose', { dimension: 'ntp', variant: 1 });
    await savePreview(action, 'selected');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8'))).toEqual({
      version: 1, vendor: 'cisco-ios', expected: { ntp: [] },
    });
    save.target = uri(join(save.target.path, '..', 'merged.json'));
    await savePreview(action, 'merged');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected).toEqual({
      ntp: [], syslog: [], aaa: [], managementAcl: [],
    });
  });

  it('does not bind a policy when an existing review has no eligible devices', async () => {
    const { scan, action, command, open, captures, workspaceData, report } = setup();
    for (const path of captures.keys()) captures.set(path, '');
    await scan();
    await command('importConsistencyPolicy');
    await action('import');
    expect(open.calls).toHaveLength(0);
    expect(messages.at(-1)?.text).toContain('No eligible configurations');
    expect(workspaceData.size).toBe(0);
    expect(report().policy).toBeUndefined();
  });

  it('keeps expected choices exportable when a refresh has no eligible devices', async () => {
    const { scan, report, action, captures, save } = setup();
    await scan();
    await action('choose', { dimension: 'ntp', variant: 1 });
    for (const path of captures.keys()) captures.set(path, '');
    await action('refresh');
    expect(report().report.groups).toEqual([]);
    expect(report().expected).toEqual({ ntp: ['192.0.2.20'] });
    await savePreview(action, 'merged');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected).toEqual({ ntp: ['192.0.2.20'] });
  });

  it('clears retained choices and returns to an available platform after removing the last one', async () => {
    const { addCapture, scan, action, report, captures } = setup();
    const arista = addCapture('arista.cfg', eos('arista', '198.51.100.10'));
    await scan();
    await action('choose', { dimension: 'ntp', variant: 0 });
    await action('choose', { dimension: 'dns', variant: 0 });
    await action('selectPlatform', { vendor: 'cisco-ios' });
    await action('choose', { dimension: 'ntp', variant: 1 });
    captures.set(arista.path, '');
    await action('refresh');
    await action('selectPlatform', { vendor: 'arista-eos' });
    expect(report()).toMatchObject({
      activeVendor: 'arista-eos', retainedVendors: ['arista-eos'], expected: { ntp: ['198.51.100.10'], dns: [] },
    });
    const { expectationsRevision } = report();
    await action('remove', { dimension: 'aaa' });
    await action('remove', { dimension: '__proto__' });
    expect(report().expectationsRevision).toBe(expectationsRevision);
    await action('remove', { dimension: 'dns' });
    expect(report()).toMatchObject({ activeVendor: 'arista-eos', expected: { ntp: ['198.51.100.10'] } });
    await action('remove', { dimension: 'ntp' });
    expect(report()).toMatchObject({
      activeVendor: 'cisco-ios', retainedVendors: [], expected: { ntp: ['192.0.2.20'] },
    });
  });

  it('preserves drafts on a command reveal and keeps the same hostname pattern coverage across methods', async () => {
    const { scan, action, report, command, save } = setup();
    await scan();
    const patterns = [{ pattern: '*', group: 'Access' }];
    const hostname = expect.objectContaining({ by: 'hostname', comparable: 3, groups: 1 });
    for (const by of ['hostname', 'directory']) {
      await action('previewGroups', { requestId: 41, patterns, by });
      expect(report()).toMatchObject({ comparisons: expect.arrayContaining([hostname]) });
    }
    await command('showConsistency');
    await action('applyGroups', { requestId: 41 });
    expect(report()).toMatchObject({ grouping: { by: 'directory' } });
    await action('previewPeerExport', { requestId: 42, mode: 'merged' });
    await command('exportConsistencyPolicy');
    await action('export', { requestId: 42, mode: 'merged', acknowledgeWeak: true });
    expect(save.calls).toBe(1);
  });

  it('requires a current preview and explicit acknowledgement only for weak inferred settings', async () => {
    const { scan, action, report, save, empty, captures } = setup();
    captures.set(empty.path, ios('four', '192.0.2.10'));
    await scan();
    await action('export', { mode: 'merged', requestId: 1, acknowledgeWeak: true });
    expect(save.calls).toBe(0);
    await action('previewPeerExport', { requestId: 2, mode: 'merged' });
    expect(report()).toMatchObject({
      type: 'peerExport', weakCount: 1,
      impact: { status: 'mismatch', exitCode: 1, devices: 4, matched: 3, mismatched: 1, unassessed: 0, gaps: [] },
    });
    const preview = report() as unknown as { rows: unknown[]; impact: { rows: { dimension: string }[] } };
    expect(preview.rows).toContainEqual(expect.objectContaining({
      dimension: 'ntp', source: 'majority', agreement: 'Weak', count: 3, compared: 4, devices: 4,
    }));
    const row = preview.impact.rows.findIndex(item => item.dimension === 'ntp');
    expect(row).toBeGreaterThanOrEqual(0);
    await action('impactEvidence', { requestId: 2, row, bucket: 'mismatched' });
    expect(report()).toMatchObject({ type: 'impactEvidence', evidence: [
      { deviceId: expect.stringContaining('gamma.cfg'), lines: [11], canOpen: true },
    ] });
    for (const value of [undefined, false, 'true']) {
      await action('export', { requestId: 2, mode: 'merged', acknowledgeWeak: value });
      expect(save.calls).toBe(0);
    }
    await action('export', { requestId: 2, mode: 'merged', acknowledgeWeak: true });
    expect(save.calls).toBe(1);
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected.ntp).toEqual(['192.0.2.10']);
    await action('export', { requestId: 2, mode: 'merged', acknowledgeWeak: true });
    expect(save.calls).toBe(1);
  });

  it('keeps evidence and approval scoped to a single export and lets engineers revise the selected group', async () => {
    const { scan, action, report, save } = setup();
    await scan();
    await action('previewGroups', { requestId: 1, by: 'directory' });
    expect(report()).toMatchObject({ comparisons: expect.arrayContaining([
      expect.objectContaining({ by: 'directory', groups: 1, comparable: 3, insufficient: 0, excluded: 1 }),
    ]) });
    await action('applyGroups', { requestId: 1 });
    await action('previewPeerExport', { requestId: 2, mode: 'merged' });
    expect(report()).toMatchObject({ weakCount: 1,
      impact: { status: 'incomplete', exitCode: 2, mismatched: 1, gaps: [expect.objectContaining({ canOpen: false })] } });
    const first = report();
    await action('impactEvidence', { requestId: 1, row: 0, bucket: 'mismatched' });
    await action('impactEvidence', { requestId: 2, row: -1, bucket: 'mismatched' });
    expect(report()).toBe(first);
    await action('editImpact', { requestId: 2, row: 0 });
    expect(report()).toMatchObject({ type: 'report', scopeMode: 'group', focusDimension: 'ntp', expected: {} });
    await action('choose', { dimension: 'ntp', variant: 0, scopeMode: 'group' });
    await action('export', { mode: 'merged', requestId: 2, acknowledgeWeak: true });
    expect(save.calls).toBe(0);
    await action('previewPeerExport', { requestId: 3, mode: 'selected' });
    expect(report()).toMatchObject({ weakCount: 0, impact: { rows: [expect.objectContaining({ source: 'group' })] } });
    await action('cancelExport', { requestId: 3 });
    await action('export', { mode: 'selected', requestId: 3 });
    expect(save.calls).toBe(0);
    await action('previewPeerExport', { requestId: 4, mode: 'selected' });
    await action('export', { mode: 'selected', requestId: 4 });
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).platforms['cisco-ios'].groups['.'].ntp).toEqual(['192.0.2.10']);
  });

  it('discards a stale policy preview after a settings change in the same snapshot', async () => {
    const { scan, action, save } = setup();
    const { expectationsRevision } = await scan();
    await action('choose', { dimension: 'ntp', variant: 1 });
    await action('export', { mode: 'merged', expectationsRevision });
    expect(save.calls).toBe(0);
    expect(existsSync(save.target.path)).toBe(false);
  });

  it('replaces the selected policy after Save As and still rejects non-JSON destinations', async () => {
    const { scan, action, save } = setup();
    await scan();
    writeFileSync(save.target.path, 'existing policy');
    await savePreview(action, 'merged');
    expect(JSON.parse(readFileSync(save.target.path, 'utf8')).expected.ntp).toEqual(['192.0.2.10']);
    expect(messages.at(-1)?.text).toMatch(/Policy saved/);
    save.target = uri(save.target.path + '.txt');
    await savePreview(action, 'merged');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages.at(-1)?.text).toContain('local JSON');
  });
});

describe('configuration consistency report export', () => {
  function selectReport(audience = 'internal', extension = 'html', scope = 'consistency'): void {
    quickPick.answer = items => items.find(item => item.scope === scope || item.audience === audience || item.extension === extension);
  }

  it('exports evidence for every platform with expectations scoped to the corresponding captures', async () => {
    const { root, addCapture, scan, action, open, acceptImport, policyFile, save } = setup();
    addCapture('arista.cfg', eos('arista', '198.51.100.10'));
    await scan();
    open.selection = [policyFile({ ntp: ['198.51.100.10'] }, 'arista-policy.json', 'arista-eos')];
    acceptImport();
    await action('import');
    await action('selectPlatform', { vendor: 'cisco-ios' });
    await action('choose', { dimension: 'ntp', variant: 0 });

    selectReport();
    save.target = uri(join(root, 'multi-platform.html'));
    await action('exportReport');

    const html = readFileSync(save.target.path, 'utf8');
    expect(html).toContain('arista.cfg');
    expect(html).toContain('alpha.cfg');
    expect(html).toContain('1 / 1 (100%) match<span class="fleet-value">198.51.100.10</span>');
    expect(html).toContain('2 / 3 (66.7%) match · 1 mismatch<span class="fleet-value">192.0.2.10</span>');
  });

  it('compares grouped and global TACACS+ servers with both source lines and no shared keys', async () => {
    const { root, alpha, beta, gamma, captures, scan, action, save, updates } = setup();
    const globalServer = 'tacacs-server host 192.0.2.1 key 7 dummy';
    const groupServer = ' server-private 192.0.2.1 key 7 dummy';
    const config = captures.get(alpha.path)!.replace(
      /\nend$/, `\n${globalServer}\naaa group server tacacs+ SOMEGROUP\n${groupServer}\nend`,
    );
    captures.set(alpha.path, config);
    for (const file of [beta, gamma]) {
      captures.set(file.path, captures.get(file.path)!.replace(/\nend$/, `\n${globalServer}\nend`));
    }
    const lines = [globalServer, groupServer].map(statement => config.split('\n').indexOf(statement) + 1);
    const deviceId = 'peers/alpha.cfg';
    const endpoint = 'tacacs+ 192.0.2.1';
    const values = [endpoint];

    const review = await scan();
    const aaa = review.report.groups[0]?.checks.find(check => check.dimension === 'aaa');
    expect(aaa).toMatchObject({ status: 'consistent', compared: 3, unknown: [], unassessed: [] });
    expect(aaa?.majority).toEqual({ values, count: 3 });
    expect(aaa?.frequencies).toEqual([{ value: endpoint, count: 3 }]);
    expect(aaa?.variants).toHaveLength(1);
    expect(aaa?.variants[0]?.devices.find(device => device.deviceId === deviceId)).toEqual({ deviceId, lines });
    for (const line of lines) await action('open', { deviceId, line });
    expect(shown).toEqual(lines.map(line => line - 1));

    await action('choose', { dimension: 'aaa', variant: 0 });
    await savePreview(action, 'selected');
    const policy = readFileSync(save.target.path, 'utf8');
    expect(JSON.parse(policy)).toEqual({ version: 1, vendor: 'cisco-ios', expected: { aaa: values } });

    selectReport('internal', 'html', 'complete');
    save.target = uri(join(root, 'tacacs.html'));
    await action('exportReport');
    const html = readFileSync(save.target.path, 'utf8');
    expect(html).toContain('<span class="audience">Internal</span>');
    expect(html).toContain(`3 / 3 (100%) match<span class="fleet-value">${endpoint}</span>`);
    expect(html).toContain(`Source lines ${lines.join(', ')}`);
    for (const exported of [JSON.stringify(updates), JSON.stringify(messages), output.join('\n'), policy]) {
      expect(exported).not.toMatch(/\bdummy\b|key 7/);
    }
    // The security section still flags both type 7 declarations, with the key masked.
    expect(html).toContain('server-private 192.0.2.1 key 7 ****');
    expect(html).toContain('tacacs-server host 192.0.2.1 key 7 ****');
    expect(html).not.toContain('dummy');
  });

  it('exports security, consistency or both from the same saved review and keeps findings out of the webview', async () => {
    const { root, scan, action, command, captures, save, report } = setup();
    const snapshot = await scan();
    expect(snapshot.securityCoverage).toContain('3 of 4');
    expect(JSON.stringify(snapshot)).not.toMatch(/JSON-CISCO-005|trustedRuleIds/);
    await action('choose', { dimension: 'ntp', variant: 1 });
    expect(report().generatedAt).toBe(snapshot.generatedAt);
    const reads = reached.length;
    for (const path of captures.keys()) captures.set(path, '');
    for (const scope of ['complete', 'security', 'consistency']) {
      selectReport('internal', 'html', scope);
      save.target = uri(join(root, scope + '.html'));
      if (scope === 'security') await command('exportReport');
      else await action('exportReport', { scope: 'security', expected: {} });
      const html = readFileSync(save.target.path, 'utf8');
      expect(html.includes('id="finding-rows"')).toBe(scope !== 'consistency');
      expect(html.includes('JSON-CISCO-005')).toBe(scope !== 'consistency');
      expect(html.includes('id="fleet-overview"')).toBe(scope !== 'security');
      expect(html.includes('1 / 3 (33.3%) match')).toBe(scope !== 'security');
      expect(html.includes('id="fleet-snapshot-title"')).toBe(scope === 'complete');
      expect(html).not.toContain(root);
    }
    expect(reached).toHaveLength(reads);
  });

  it('joins both internal sections by safe source paths outside the workspace', async () => {
    const { root, scan, action, save, alpha, beta, captures } = setup();
    patch(fake.workspace, 'asRelativePath', (file: Uri) => file.path);
    for (const file of [alpha, beta]) captures.set(file.path, ios('Shared-Host', '192.0.2.10'));
    await scan();
    selectReport('internal', 'html', 'complete');
    save.target = uri(join(root, 'complete.html'));
    await action('exportReport');
    const html = readFileSync(save.target.path, 'utf8');
    expect(html).not.toContain(root);
    for (const leaf of ['alpha.cfg', 'beta.cfg']) {
      const label = html.match(/<td><strong>([^<]+)<\/strong>/g)?.find(row => row.includes(leaf));
      expect(label).toBeDefined();
      const path = label!.split('>')[2]!.split('<')[0]!;
      expect(html).toContain('Shared-Host<span class="meta">' + path + '</span>');
    }
  });

  it('uses the same anonymous device IDs for security failures and fleet exclusions', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    for (const audience of ['anonymised', 'executive']) {
      selectReport(audience, 'html', 'complete');
      save.target = uri(join(root, audience + '.html'));
      await action('exportReport');
      const html = readFileSync(save.target.path, 'utf8');
      expect(html).not.toMatch(/peers\/|alpha\.cfg|beta\.cfg|empty\.cfg|192\.0\.2\./);
      if (audience === 'executive') {
        expect(html).not.toContain('id="finding-rows"');
        expect(html).not.toContain('id="fleet-gaps-rows"');
      } else {
        const empty = html.match(/<td><strong>(D\d+)<\/strong><\/td>\s*<td>No (?:parsed )?statements/i)?.[1];
        expect(empty).toBeDefined();
        const row = html.match(/<tr>[^]*?<td class="fleet-wide">(D\d+)<\/td><td><span[^>]*>Excluded<\/span>/)?.[1];
        expect(row).toBe(empty);
      }
    }
  });

  it('leads with scan coverage when no selected files qualify as peers', async () => {
    const { scan, action, captures } = setup();
    for (const path of captures.keys()) captures.set(path, '');
    const review = await scan();
    expect(review.securityCoverage).toContain('0 of 4');
    await action('exportReport');
    expect(quickPick.shown.map(item => item.scope)).toEqual(['security', 'complete', 'consistency']);
    expect(quickPick.shown[1]?.detail).toContain('0 eligible devices');
  });

  it('offers only comparison evidence when trust is granted after the scan, until refresh', async () => {
    const { scan, action } = setup();
    patch(fake.workspace, 'isTrusted', false);
    await scan();
    patch(fake.workspace, 'isTrusted', true);
    await action('exportReport');
    expect(quickPick.shown.map(item => item.scope)).toEqual(['consistency']);
    expect(quickPick.options?.placeHolder).toContain('Refresh captures');
    await action('refresh');
    await action('exportReport');
    expect(quickPick.shown.map(item => item.scope)[0]).toBe('complete');
  });

  it('exports HTML from the full review with imported and selected expectations, without rereading any captures', async () => {
    const { root, alpha, gamma, scan, action, open, policyFile, acceptImport, save } = setup();
    const remoteLabel = 'vscode-remote://ssh-remote+private-host/private/capture.cfg';
    patch(fake.workspace, 'asRelativePath', (file: Uri) => file.path === gamma.path ? remoteLabel
      : file.path === alpha.path ? file.path : file.path.slice(root.length + 1));
    const snapshot = await scan();
    expect(snapshot.skipped).toBe(1);
    expect(snapshot.report.excluded).toHaveLength(1);
    const imported = policyFile({ dns: ['192.0.2.99'] }, 'private-policy.json');
    open.selection = [imported];
    acceptImport();
    await action('import');
    await action('choose', { dimension: 'ntp', variant: 1 });
    const reads = reached.length;
    selectReport();
    save.target = uri(join(root, 'review.html'));
    await action('exportReport', { path: imported.fsPath, expected: { dns: ['192.0.2.250'] } });

    expect(reached).toHaveLength(reads);
    expect(save.options?.filters).toEqual({ HTML: ['html'] });
    const html = readFileSync(save.target.path, 'utf8');
    expect(html).toContain('192.0.2.99');
    expect(html).toContain('1 / 3 (33.3%) match · 2 mismatches<span class="fleet-value">192.0.2.20</span>');
    expect(html).toContain('peers/empty.cfg');
    expect(html).toContain('1 device excluded · 1 capture skipped');
    expect(html).not.toContain('192.0.2.250');
    expect(html).not.toContain(root);
    expect(html).not.toContain(remoteLabel);
    expect(html).not.toContain('private-policy.json');
    if (process.platform !== 'win32') expect(statSync(save.target.path).mode & 0o777).toBe(0o600);
  });

  it('uses capture hostnames for internal exports while retaining source identity and device counts', async () => {
    const { root, alpha, beta, gamma, captures, scan, action, save } = setup();
    const hostname = 'private-access-switch';
    captures.set(alpha.path, ios(hostname, '192.0.2.10'));
    captures.set(beta.path, ios(hostname, '192.0.2.10'));
    captures.set(gamma.path, ios(undefined, '192.0.2.20'));

    const review = await scan();
    const ntp = review.report.groups[0]?.checks.find(check => check.dimension === 'ntp');
    expect(ntp?.variants.flatMap(variant => variant.devices.map(row => row.deviceId))).toEqual([
      'peers/alpha.cfg', 'peers/beta.cfg', 'peers/gamma.cfg',
    ]);
    expect(JSON.stringify(review)).not.toContain(hostname);
    await action('open', { deviceId: hostname, line: 11 });
    expect(shown).toEqual([]);
    await action('open', { deviceId: 'peers/alpha.cfg', line: 11 });
    expect(shown).toEqual([10]);
    await action('choose', { dimension: 'ntp', variant: 1 });

    const reads = reached.length;
    captures.set(alpha.path, ios('new-hostname', '192.0.2.10'));
    selectReport();
    save.target = uri(join(root, 'internal.html'));
    await action('exportReport');
    const html = readFileSync(save.target.path, 'utf8');
    expect(html).toContain(`${hostname}<span class="meta">peers/alpha.cfg</span>`);
    expect(html).toContain(`${hostname}<span class="meta">peers/beta.cfg</span>`);
    expect(html).toContain('gamma.cfg<span class="meta">peers/gamma.cfg</span>');
    expect(html).toContain('<dt>Eligible devices</dt><dd>3</dd>');
    expect(html).toContain('<dt>Devices with policy mismatches</dt><dd>2</dd>');
    expect(html).not.toContain('new-hostname');

    for (const audience of ['anonymised', 'executive']) {
      selectReport(audience);
      save.target = uri(join(root, audience + '.html'));
      await action('exportReport');
      const restricted = readFileSync(save.target.path, 'utf8');
      expect(restricted).not.toContain(hostname);
      expect(restricted).not.toContain('alpha.cfg');
      expect(restricted).not.toContain('gamma.cfg');
    }
    expect(reached).toHaveLength(reads);
  });

  it('saves a valid Excel workbook for an executive review', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    selectReport('executive', 'xlsx');
    save.target = uri(join(root, 'review.xlsx'));
    await action('exportReport');
    expect(save.options?.filters).toEqual({ Excel: ['xlsx'] });
    const workbook = readFileSync(save.target.path);
    expect(workbook.subarray(0, 4)).toEqual(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
    expect(workbook.includes('xl/workbook.xml')).toBe(true);
  });

  it('rejects stale capture and expectation revisions before asking for an audience', async () => {
    const { scan, action, save } = setup();
    const original = await scan();
    selectReport();
    await action('choose', { dimension: 'ntp', variant: 1 });
    await action('exportReport', { expectationsRevision: original.expectationsRevision });
    await action('refresh');
    await action('exportReport', { revision: original.revision });
    expect(quickPick.shown).toEqual([]);
    expect(save.calls).toBe(0);
    expect(messages.at(-1)?.text).toContain('consistency review changed');
  });

  it('abandons export when the current expectations change or the review closes during the save dialog', async () => {
    const { root, scan, action, closePanel } = setup();
    await scan();
    selectReport();
    for (const change of [() => action('choose', { dimension: 'ntp', variant: 1 }), closePanel]) {
      const opened = Promise.withResolvers<void>();
      const picked = Promise.withResolvers<Uri>();
      const destination = uri(join(root, 'stale.html'));
      patch(fake.window, 'showSaveDialog', () => {
        opened.resolve();
        return picked.promise;
      });
      const pending = action('exportReport');
      await opened.promise;
      try { await change(); }
      finally {
        picked.resolve(destination);
        await pending;
      }
      expect(existsSync(destination.path)).toBe(false);
      expect(messages.at(-1)?.text).toContain('consistency review changed');
    }
  });

  it('can cancel at the scope, audience, format, or save pickers without writing or prompting again', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    const original = [...messages];
    await action('exportReport');
    expect(quickPick.shown.map(item => item.scope)).toEqual(['complete', 'security', 'consistency']);
    expect(quickPick.options?.placeHolder).toContain('peers');
    quickPick.answer = items => items.find(item => item.scope === 'complete');
    await action('exportReport');
    expect(quickPick.shown.map(item => item.audience)).toEqual(['executive', 'anonymised', 'internal']);
    expect(save.calls).toBe(0);
    quickPick.answer = items => items.find(item => item.scope === 'security' || item.audience === 'anonymised');
    await action('exportReport');
    expect(save.calls).toBe(0);
    selectReport('anonymised');
    save.target = uri(join(root, 'cancelled.html'));
    patch(fake.window, 'showSaveDialog', async () => undefined);
    await action('exportReport');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages).toEqual(original);
  });

  it('refuses a virtual selection at the report command and webview entry points', async () => {
    const { scan, folder, command, action, save } = setup();
    await scan(Object.assign(folder, { scheme: 'memfs' }));
    await command('exportReport');
    await action('exportReport');
    expect(quickPick.shown).toEqual([]);
    expect(save.calls).toBe(0);
    expect(messages.at(-1)?.text).toContain('trusted local workspace');
  });

  it('requires workspace trust and local execution throughout export', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    selectReport();
    patch(fake.workspace, 'isTrusted', false);
    await action('exportReport');
    expect(quickPick.shown).toEqual([]);
    patch(fake.workspace, 'isTrusted', true);
    patch(fake.env, 'remoteName', 'ssh-remote');
    await action('exportReport');
    expect(save.calls).toBe(0);
    expect(messages.at(-1)?.text).toContain('trusted local workspace');

    patch(fake.env, 'remoteName', undefined);
    save.target = uri(join(root, 'untrusted.html'));
    patch(fake.window, 'showSaveDialog', async () => {
      patch(fake.workspace, 'isTrusted', false);
      return save.target;
    });
    await action('exportReport');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages.at(-1)?.text).toContain('trusted local workspace');
  });

  it('cleans up an abandoned export and preserves a different file moved into its place', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    selectReport();
    save.target = uri(join(root, 'abandoned.html'));
    Object.defineProperty(fake.workspace, 'isTrusted', {
      configurable: true,
      get: () => !existsSync(save.target.path),
    });
    await action('exportReport');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages.at(-1)?.text).toContain('trusted local workspace');

    if (process.platform === 'win32') return;
    const moved = join(root, 'moved.html');
    Object.defineProperty(fake.workspace, 'isTrusted', {
      configurable: true,
      get: () => {
        if (!existsSync(save.target.path)) return true;
        renameSync(save.target.path, moved);
        writeFileSync(save.target.path, 'replacement file');
        return false;
      },
    });
    await action('exportReport');
    expect(readFileSync(save.target.path, 'utf8')).toBe('replacement file');
    expect(readFileSync(moved, 'utf8')).toBe('');
    expect(messages.at(-1)?.text).toContain('trusted local workspace');
  });

  it('replaces the selected report and requires a regular local path with the chosen extension', async () => {
    const { root, scan, action, save } = setup();
    await scan();
    selectReport();
    save.target = uri(join(root, 'already-there.html'));
    writeFileSync(save.target.path, 'existing report');
    await action('exportReport');
    expect(readFileSync(save.target.path, 'utf8')).toContain('alpha.cfg');
    expect(messages.at(-1)?.text).toContain('saved as HTML');

    if (process.platform !== 'win32') {
      const missing = join(root, 'missing.html');
      save.target = uri(join(root, 'link.html'));
      symlinkSync(missing, save.target.path);
      await action('exportReport');
      expect(existsSync(missing)).toBe(false);
      expect(messages.at(-1)?.text).toContain('regular local file');
    }

    save.target = Object.assign(uri(join(root, 'network.html')), { authority: 'remote-host' });
    await action('exportReport');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages.at(-1)?.text).toContain('local file');

    save.target = uri('//private-host/share/report.html');
    await action('exportReport');
    expect(messages.at(-1)?.text).toContain('local file');

    save.target = uri(join(root, 'wrong.json'));
    await action('exportReport');
    expect(existsSync(save.target.path)).toBe(false);
    expect(messages.at(-1)?.text).toContain('.html extension');
  });
});

describe('peer grouping and scoped policy review', () => {
  const membership = [
    { path: 'alpha.cfg', peerGroup: 'East' }, { path: 'beta.cfg', peerGroup: 'East' },
    { path: 'gamma.cfg', peerGroup: 'West' },
  ];
  async function inventoryReview() {
    const fixture = setup();
    await fixture.scan();
    const file = uri(join(fixture.root, 'inventory.json'));
    writeFileSync(file.path, JSON.stringify({ devices: membership }));
    fixture.open.selection = [file];
    await fixture.action('loadInventory', { by: 'inventory', requestId: 10 });
    expect(fixture.report()).toMatchObject({ type: 'groupPreview', canApply: true, hasInventory: true });
    await fixture.action('applyGroups', { requestId: 10 });
    return fixture;
  }

  it('previews saved-capture membership, isolates overrides and restores platform defaults without a second scan', async () => {
    const { report, action, save, roots } = await inventoryReview();
    expect(report().report.groups.map(item => [item.group, item.devices])).toEqual([['East', 2], ['West', 1]]);
    expect(report().report.excluded.map(item => item.deviceId)).toEqual(['peers/empty.cfg']);
    expect((await roots())?.map(item => item.label)).toEqual(['Cisco IOS / IOS XE · East', 'Cisco IOS / IOS XE · West', 'Excluded captures']);
    const original = report().expectationsRevision;
    await action('expectationScope', { scopeMode: 'platform' });
    await action('choose', { dimension: 'ntp', variant: 0, scopeMode: 'platform' });
    expect(report().expected.ntp).toEqual(['192.0.2.10']);
    await action('selectGroup', { group: 'West' });
    expect(report().policyMatches?.ntp?.mismatches).toBe(1);
    await action('choose', { dimension: 'ntp', variant: 0, scopeMode: 'platform' });
    await action('choose', { dimension: 'ntp', variant: 0, scopeMode: 'group', expectationsRevision: original });
    expect(report().expected.ntp).toEqual(['192.0.2.10']);
    await action('choose', { dimension: 'ntp', variant: 0, scopeMode: 'group' });
    expect(report()).toMatchObject({ overridden: ['ntp'], expected: { ntp: ['192.0.2.20'] } });
    await action('selectGroup', { group: 'East' });
    expect(report()).toMatchObject({ inherited: ['ntp'], expected: { ntp: ['192.0.2.10'] } });
    expect(reached).toHaveLength(4);
    await action('previewPeerExport', { requestId: 14, mode: 'merged' });
    await action('export', { requestId: 13, mode: 'merged' });
    expect(save.calls).toBe(0);
    await action('export', { requestId: 14, mode: 'merged' });
    expect(JSON.parse(readFileSync(save.target.path, 'utf8'))).toEqual({
      version: 2, grouping: { by: 'inventory', members: membership },
      platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.10'] }, groups: { West: { ntp: ['192.0.2.20'] } } } },
    });
    await action('selectGroup', { group: 'West' });
    await action('remove', { dimension: 'ntp', scopeMode: 'group' });
    expect(report()).toMatchObject({ overridden: [], inherited: ['ntp'], expected: { ntp: ['192.0.2.10'] } });
    output.length = 0;
    await action('refresh');
    expect(output.join('\n')).toContain('West');
    expect(output.join('\n')).toContain('East');
    expect(output.join('\n')).not.toContain('Explorer selection');
  });

  it('applies only a fresh preview, requires trust and preserves embedded membership on platform grouping', async () => {
    const { action, report, save, open } = await inventoryReview();
    const state = report();
    await action('previewGroups', { by: 'directory', requestId: 20 });
    await action('previewGroups', { by: 'platform', requestId: 21 });
    await action('applyGroups', { requestId: 20 });
    expect(report()).toMatchObject({ type: 'groupPreview', requestId: 21 });
    await action('applyGroups', { requestId: 21 });
    expect(report()).toMatchObject({ peerMode: true, grouping: { by: 'platform' } });
    await action('previewPeerExport', { requestId: 22, mode: 'selected' });
    await action('export', { requestId: 22, mode: 'selected' });
    expect(JSON.parse(readFileSync(save.target.path, 'utf8'))).toEqual({
      version: 2, grouping: { by: 'platform', members: membership }, platforms: {},
    });
    await action('previewGroups', { by: 'platform', clearInventory: true, requestId: 23 });
    const before = open.calls.length;
    patch(fake.workspace, 'isTrusted', false);
    await action('applyGroups', { requestId: 23 });
    await action('loadInventory', { by: 'inventory', requestId: 24 });
    expect(open.calls).toHaveLength(before);
    expect(report()).toMatchObject({ type: 'groupPreview', canApply: false });
    expect(report().revision).toBe(state.revision + 1);
  });

  it('imports v2 for an exact selection, preserves restrictive directory membership and detaches on request', async () => {
    const { scan, report, activate, command, open, root, action, workspaceData } = setup();
    await scan();
    const file = uri(join(root, 'grouped.json'));
    const grouping = { by: 'directory', members: membership.slice(0, 2) };
    const platforms = { 'cisco-ios': { expected: { ntp: ['192.0.2.20'] }, groups: { '.': { ntp: ['192.0.2.10'] } } } };
    writeFileSync(file.path, JSON.stringify({ version: 2, grouping, platforms }));
    open.selection = [file];
    quickPick.answer = items => items.find(item => item.mode === 'selection');
    notification.answer = (_text, choices) => choices.find(item => ['Apply policy', 'Apply groups', 'Detach policy'].includes(item));
    await command('importConsistencyPolicy');
    expect(workspaceData.size).toBe(1);
    expect(report()).toMatchObject({ activeGroup: '.', peerFile: { modified: false }, overridden: ['ntp'] });
    expect(report().policyMatches?.ntp?.matches).toBe(2);
    await action('previewGroups', { by: 'directory', requestId: 11 });
    expect(report()).toMatchObject({ hasInventory: true, hasOverrides: false });
    await action('applyGroups', { requestId: 11 });
    expect(report().report.groups[0]?.devices).toBe(2);
    activate();
    await scan();
    expect(report().policyMatches?.ntp?.matches).toBe(2);
    await action('detach');
    expect(workspaceData.size).toBe(0);
    expect(report()).toMatchObject({ peerMode: false, expected: {} });
    expect(report().report.groups[0]?.devices).toBe(3);
  });

  it('retains a loaded inventory while editing an invalid pattern and removes it only explicitly', async () => {
    const { action, scan, open, root, report } = setup();
    await scan();
    const file = uri(join(root, 'inventory.json'));
    writeFileSync(file.path, JSON.stringify({ devices: membership.slice(0, 2) }));
    open.selection = [file];
    await action('loadInventory', { by: 'inventory', requestId: 1 });
    await action('previewGroups', { by: 'hostname', patterns: [{ pattern: '', group: '' }], requestId: 2 });
    expect(report()).toMatchObject({ canApply: false, hasInventory: true });
    await action('previewGroups', { by: 'hostname', patterns: [{ pattern: '*', group: 'Lab' }], requestId: 3 });
    await action('applyGroups', { requestId: 3 });
    expect(report().report.groups[0]?.devices).toBe(2);
    await action('previewGroups', { by: 'hostname', clearInventory: true, requestId: 4 });
    await action('applyGroups', { requestId: 4 });
    expect(report().report.groups[0]?.devices).toBe(3);
  });

  it('will not apply a changed or invalid preview, or permit a forged group to receive a vote', async () => {
    const { action, report, scan } = setup();
    await scan();
    await action('previewGroups', { by: 'hostname', requestId: 1, patterns: [{ pattern: 'a*', group: 'A' }, { pattern: '*', group: 'All' }] });
    expect(report()).toMatchObject({ type: 'groupPreview', canApply: true });
    await action('previewGroups', { by: 'hostname', requestId: 2, patterns: [{ pattern: '[^x]', group: 'A' }] });
    await action('applyGroups', { requestId: 1 });
    expect(report()).toMatchObject({ type: 'groupPreview', canApply: false });
    await action('previewGroups', { by: 'hostname', requestId: 3, patterns: [{ pattern: 'a*', group: 'A' }, { pattern: '*', group: 'All' }] });
    await action('applyGroups', { requestId: 3 });
    expect(report().report.groups).toHaveLength(1);
    expect(report().report.groups[0]?.devices).toBe(2);
    expect(report().report.excluded.some(row => row.deviceId.endsWith('alpha.cfg'))).toBe(true);
    await action('selectGroup', { group: '__proto__' });
    expect(report()).toMatchObject({ activeGroup: 'All' });
  });
});
