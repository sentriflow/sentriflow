import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { RuleEngine } from '@sentriflow/core';
import type { ExtensionContext, SaveDialogOptions, Uri } from 'vscode';
import { editors, fake, messages, notification, quickPick, resetFake } from './fake-vscode';
import type { EditorImpact, EditorInput, EditorPolicy, EditorState } from '../src/consistency/editorTypes';
import type { ExtensionState } from '../src/state/context';

const { assignHierarchy } = await import('../src/consistency/hierarchySetup');
const { registerConsistency } = await import('../src/consistency/review');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');
const { SuppressionManager } = await import('../src/services/suppressionManager');

const restore: (() => void)[] = [];

function patch(target: object, key: string, value: unknown) {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { value, configurable: true, writable: true });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

function uri(path: string): Uri {
  return {
    scheme: 'file', authority: '', query: '', fragment: '', path, fsPath: path,
    toString: () => `file://${path}`,
  } as Uri;
}

const oldNtp = '192.0.2.99';
const campusNtp = '192.0.2.10';
const branchNtp = '192.0.2.20';
const v1: EditorPolicy = { version: 1, vendor: 'cisco-ios', expected: { ntp: [oldNtp], dns: [] } };
const v2: EditorPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {
  'cisco-ios': { expected: { ntp: [oldNtp], dns: [] }, groups: { branch: { ntp: [branchNtp], syslog: [] } } },
} };

function configuration(host: string, ntp: string) {
  return ['version 15.2', `hostname ${host}`, `ntp server ${ntp}`, 'interface GigabitEthernet0/1',
    ' switchport mode access', '!', 'line vty 0 4', ' transport input ssh', '!', 'end'].join('\n');
}

type ReportState = {
  persistence?: EditorState['persistence'];
  peerPolicy?: ReturnType<typeof import('../src/consistency/fleetReview').fleetReview>['peerPolicy'];
  type: 'report'; revision: number; expectationsRevision: number; report: {groups:{group:string}[]; excluded: {reason: string}[]}; expected: Record<string, string[]>;
  showFleet: boolean; canUndoApply: boolean; restoreView: boolean; activeGroup: string;
  comparison?: {groups:{group:string}[]}; changedDevices?: string[]; focusDimension?: string;
  fleet?: {matched:number; mismatched:number; untargeted:number};
  peerFile?: {name: string; scope: string; modified: boolean}; policy?: {name: string; modified: boolean};
};
type Preview = {type: 'preview'; requestId: number; impact?: EditorImpact; error?: string};
type Message = EditorState | ReportState | Preview | {type: 'info' | 'error' | 'stale'; message: string};

function setup(policy: EditorPolicy = v1) {
  const root = mkdtempSync(join(tmpdir(), 'sf-policy-editor-'));
  restore.push(() => rmSync(root, { recursive: true, force: true }));
  const folder = uri(root);
  const campus = uri(join(root, 'campus', 'capture.cfg'));
  const branch = uri(join(root, 'branch', 'capture.cfg'));
  const captures = [campus, branch];
  const source = uri(join(root, 'imported.json'));
  const output = { file: uri(join(root, 'candidate.json')), options: [] as SaveDialogOptions[] };
  writeFileSync(source.fsPath, JSON.stringify(policy));
  for (const [file, host, address] of [[campus, 'campus-01', campusNtp], [branch, 'branch-01', branchNtp]] as const) {
    mkdirSync(dirname(file.fsPath));
    writeFileSync(file.fsPath, configuration(host, address));
  }
  const document = (file: Uri, text = readFileSync(file.fsPath, 'utf8')) => ({
    uri: file, getText: () => text, lineAt: (line: number) => ({ range: { start: { line } } }),
  });
  const reveal: unknown[] = [];
  editors.active = { document: document(campus), selection: { active: { line: 2 } }, viewColumn: 1 };
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.workspace, 'workspaceFolders', [{ uri: folder, name: 'workspace', index: 0 }]);
  patch(fake.workspace, 'asRelativePath', (file: Uri) => relative(root, file.fsPath) || 'workspace');
  patch(fake.workspace, 'fs', {
    stat: async (file: Uri) => {
      const stat = statSync(file.fsPath);
      return { type: stat.isDirectory() ? fake.FileType.Directory : fake.FileType.File, size: stat.size };
    },
    readFile: async (file: Uri) => readFileSync(file.fsPath),
  });
  patch(fake.workspace, 'findFiles', async () => captures);
  patch(fake.workspace, 'openTextDocument', async (file: Uri) => document(file));
  patch(fake.window, 'showTextDocument', async (_: unknown, options: unknown) => { reveal.push(options); });
  patch(fake.window, 'withProgress', async (_: unknown, run: (progress: unknown, token: unknown) => unknown) =>
    run({ report() {} }, { isCancellationRequested: false }));
  patch(fake.window, 'showOpenDialog', async () => [source]);
  patch(fake.window, 'showSaveDialog', async (options: SaveDialogOptions) => { output.options.push(options); return output.file; });
  patch(fake.Uri, 'joinPath', (base: Uri, name: string) => uri(join(base.fsPath, name)));
  patch(fake.env, 'remoteName', undefined);
  patch(fake.ViewColumn, 'Beside', -2);
  quickPick.answer = items => items.find(item => item.mode === 'review');
  notification.answer = (_text, actions) => actions.find(action => action === 'Apply policy' || action === 'Apply groups');

  const commands = new Map<string, (...args: unknown[]) => Promise<void>>();
  const panels = new Map<string, {receive: (data: unknown) => Promise<void>; updates: Message[]; column: number; close(): void}>();
  patch(fake.commands, 'registerCommand', (name: string, handler: (...args: unknown[]) => Promise<void>) => {
    commands.set(name, handler);
    return { dispose: () => commands.delete(name) };
  });
  patch(fake.window, 'createWebviewPanel', (kind: string, _title: string, column: number) => {
    const panel = { receive: async (_: unknown) => {}, updates: [] as Message[], column, close() { panels.delete(kind); onDispose(); } };
    panels.set(kind, panel);
    let onDispose: () => void;
    return {
      viewColumn: column,
      dispose: panel.close,
      reveal() {},
      onDidDispose(handler: () => void) { onDispose = handler; },
      webview: {
        postMessage(message: Message) { panel.updates.push(structuredClone(message)); },
        onDidReceiveMessage(handler: typeof panel.receive) { panel.receive = handler; return { dispose() {} }; },
      },
    };
  });
  const links = new Map<string, unknown>();
  const workspaceState = {
    keys: () => [...links.keys()],
    get: (key: string) => links.get(key),
    update: async (key: string, value: unknown) => {
      if (value === undefined) links.delete(key);
      else links.set(key, value);
    },
  };
  let subscriptions: { dispose(): void }[] = [];
  function activate() {
    subscriptions.forEach(subscription => subscription.dispose());
    subscriptions = [];
    registerConsistency({ workspaceState, subscriptions } as unknown as ExtensionContext);
  }
  activate();
  restore.push(() => subscriptions.forEach(subscription => subscription.dispose()));

  const command = (name: string, ...args: unknown[]) => commands.get('sentriflow.' + name)!(...args);
  const policyEditor = () => panels.get('sentriflow.policyEditor')!;
  const reportPanel = () => panels.get('sentriflow.consistencyReport')!;
  const state = () => policyEditor().updates.findLast(message => message.type === 'state') as EditorState;
  const report = () => reportPanel().updates.findLast(message => message.type === 'report') as ReportState;
  const edit = (type: string, fields: Record<string, unknown> = {}) => policyEditor().receive({ type, revision: state()?.revision, ...fields });
  const stage = (text: string, mode: EditorInput['mode'] = 'exact') => edit('stage', { requestId: 1, input: { mode, text } });
  const scan = async () => {
    await command('checkConsistency', folder);
    await reportPanel().receive({ type: 'ready' });
  };
  const open = async (importPolicy = true) => {
    if (importPolicy) await command('importConsistencyPolicy');
    await command('editConsistencyPolicy');
    await policyEditor().receive({ type: 'ready' });
  };
  return { campus, captures, source, document, reveal, output, links, workspaceState, command, activate, policyEditor, reportPanel, state, report, edit, stage, scan, open };
}

let previousState: ExtensionState | undefined;

beforeEach(() => {
  resetFake();
  previousState = isStateInitialized() ? getState() : undefined;
  initState({
    engine: new RuleEngine({ enableTimeoutProtection: true }), defaultPack: { name: 'sf-default' },
    currentRuleMap: new Map(), rulesVersion: 0, documentVendorOverrides: new Map(),
    suppressionManager: new SuppressionManager(), outputChannel: { appendLine() {}, show() {} },
  } as unknown as ExtensionState);
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  getState().suppressionManager.dispose();
  disposeState();
  if (previousState) initState(previousState);
});

test('closing the editor recovers the latest unsubmitted input only in this review', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  for (const text of ['192.0.2.10', '192.0.2.100']) {
    await host.edit('dirty', {dirty:true, input:{mode:'exact',text}});
  }
  host.policyEditor().close();
  await host.open(false);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'recover', input:{mode:'exact',text:'192.0.2.100'}});
  expect(host.report().expected.ntp).toEqual([oldNtp]);
  expect(host.output.options).toHaveLength(0);
  await host.edit('dirty', {dirty:false});
  host.policyEditor().close();
  await host.open(false);
  expect(host.policyEditor().updates.at(-1)?.type).toBe('state');
  expect(host.state().platform).toEqual([oldNtp]);
});

test('opens beside the v1 capture, previews and undoes a stage, then applies only to the review', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  expect(host.policyEditor().column).toBe(-2);
  expect(host.state()).toMatchObject({ version: 1, file: 'imported.json', focusDevice: 'campus/capture.cfg',
    target: { vendor: 'cisco-ios', group: 'selection', dimension: 'ntp', scope: 'platform' }, platform: [oldNtp] });
  await host.edit('preview', { requestId: 9, input: { mode: 'exact', text: campusNtp } });
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'preview', requestId: 9,
    impact: { before: { matched: 0, mismatched: 2 }, after: { matched: 1, mismatched: 1 } } });
  expect(host.state().changes).toEqual([]);
  await host.stage(campusNtp);
  expect(host.state()).toMatchObject({ canUndo: true, platform: [campusNtp] });
  await host.edit('open', { deviceId: 'campus/capture.cfg', line: 3 });
  expect(host.reveal).toEqual([{ selection: { start: { line: 2 } }, viewColumn: 1 }]);
  expect(host.report().expected).toEqual({ ntp: [oldNtp], dns: [] });
  await host.edit('undo');
  expect(host.state()).toMatchObject({ canUndo: false, platform: [oldNtp] });
  await host.stage(campusNtp);
  await host.edit('apply');
  expect(host.policyEditor().updates.at(-2)).toMatchObject({ type: 'state', changes: [] });
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'applied' });
  expect(host.report().expected).toEqual({ ntp: [campusNtp], dns: [] });
  expect(host.report().policy).toMatchObject({ name: 'imported.json', modified: true });
  expect(host.output.options).toEqual([]);
  expect(host.links.size).toBe(0);
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v1);
  expect(readFileSync(host.campus.fsPath, 'utf8')).toBe(configuration('campus-01', campusNtp));
});

test('saves a v2 group override, leaves the original attached on save only, and reopens a remembered copy', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  expect(host.state()).toMatchObject({ version: 2, grouping: 'directory', target: { group: 'campus', scope: 'group' }, platform: [oldNtp] });
  await host.stage('', 'absent');
  expect(host.state().override).toEqual([]);
  await host.edit('undo');
  expect(host.state().override).toBeUndefined();
  await host.stage(campusNtp);
  expect(host.state()).toMatchObject({ override: [campusNtp], affected: 1, impact: { after: { matched: 2, mismatched: 0 } } });

  await host.edit('saveCopy');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({message:expect.stringContaining('Copy saved to')});
  expect(host.output.options[0]?.defaultUri?.fsPath).toBe(join(dirname(host.source.fsPath), 'sentriflow-peers-policy.json'));
  const written = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(written).toEqual({ version: 2, grouping: { by: 'directory' }, platforms: { 'cisco-ios': {
    expected: { ntp: [oldNtp], dns: [] }, groups: { branch: { ntp: [branchNtp], syslog: [] }, campus: { ntp: [campusNtp] } },
  } } });
  expect(host.report().peerFile?.name).toBe('imported.json');
  expect(host.links.size).toBe(0);

  host.output.file = uri(join(dirname(host.source.fsPath), 'remembered.json'));
  notification.answer = (_text, actions) => actions.find(action => ['Remember for this exact selection','Replace policy'].includes(action));
  await host.edit('saveApply');
  expect(host.links.size).toBe(0);
  await host.edit('remember');
  expect(host.report().peerFile).toMatchObject({ name: 'remembered.json', scope: 'This exact selection' });
  expect(host.links.size).toBe(1);
  host.activate();
  await host.scan();
  await host.open(false);
  expect(host.state()).toMatchObject({ file: 'remembered.json', platform: [oldNtp], override: [campusNtp], changes: [] });
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
});

test.each([false, true])('replaces the attached peer policy and remembers the updated requirements (linked parent %s)', async linked => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  const root = dirname(host.source.fsPath);
  if (linked) symlinkSync(root, join(root, 'alias'), 'junction');
  host.output.file = linked ? uri(join(root, 'alias', 'imported.json')) : host.source;
  notification.answer = (_text, actions) => actions.find(action => ['Remember for this exact selection','Replace policy'].includes(action));
  await host.edit('saveApply');
  expect(host.links.size).toBe(0);
  await host.edit('remember');
  expect(host.links.size).toBe(1);
  expect(host.report().peerFile).toMatchObject({name:'imported.json', scope:'This exact selection'});
  host.activate();
  await host.scan();
  await host.open(false);
  expect(host.state()).toMatchObject({file:'imported.json', override:[campusNtp], changes:[]});
});

test('rejects an attachment changed again after replacement but before approval', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  host.output.file = host.source;
  notification.answer = (_text, actions) => actions.find(action => action === 'Replace policy');
  await host.edit('saveApply');
  expect(host.report().peerFile?.modified).toBe(false);
  notification.answer = (_text, actions) => {
    writeFileSync(host.source.fsPath, JSON.stringify(v1));
    return actions.find(action => action === 'Remember for this exact selection');
  };
  await host.edit('remember');
  expect(host.links.size).toBe(0);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error', message:expect.stringContaining('Policy file changed')});
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v1);
});

test('ignores old webview revisions and guards invalid drafts and refreshed reviews', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  const revision = host.state().revision;
  await host.stage(campusNtp);
  await host.edit('saveApply', { revision });
  await host.edit('stage', { revision, requestId: 8, input: { mode: 'absent', text: '' } });
  expect(host.state().platform).toEqual([campusNtp]);
  await host.edit('dirty', { dirty: true });
  await host.stage('  ');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'error', message: expect.stringContaining('at least one endpoint') });
  await host.edit('saveApply');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'error', message: 'Stage the current edit first.' });
  await host.edit('dirty', {dirty:false});
  await host.edit('undo');
  const policySetting = { ...host.state().target, revision: host.report().revision };
  await host.command('refreshConsistency');
  await host.edit('apply');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'stale' });
  await host.command('editConsistencyPolicy', { policySetting });
  expect(messages.at(-1)?.text).toContain('Choose a setting in the current review.');
  expect(host.report().expected.ntp).toEqual([oldNtp]);
  expect(host.output.options).toEqual([]);
  expect(existsSync(host.output.file.fsPath)).toBe(false);
});

test.each([
  ['capture bytes', /capture differs/], ['unsaved capture', /capture differs/], ['folder membership', /capture differs/],
  ['excluded capture becomes eligible', /capture differs/],
  ['policy bytes', /Policy file changed/], ['unsaved policy', /policy has unsaved changes/], ['trust', /trusted local workspace/],
] as const)(
  'rejects writes after changes during the save dialog (%s)', async (reason, error) => {
    const host = setup(v2);
    const excluded = uri(join(dirname(host.campus.fsPath), 'empty.cfg'));
    if (reason === 'excluded capture becomes eligible') {
      writeFileSync(excluded.fsPath, '');
      host.captures.push(excluded);
    }
    await host.scan();
    await host.open();
    await host.stage(campusNtp);
    let chooserCalls = 0;
    patch(fake.window, 'showSaveDialog', async () => {
      chooserCalls++;
      if (reason === 'capture bytes') writeFileSync(host.campus.fsPath, configuration('campus-01', branchNtp));
      if (reason === 'unsaved capture') editors.documents = [host.document(host.campus, configuration('campus-01', branchNtp))];
      if (reason === 'folder membership') {
        const added = uri(join(dirname(host.campus.fsPath), 'added.cfg'));
        writeFileSync(added.fsPath, configuration('campus-02', campusNtp));
        host.captures.push(added);
      }
      if (reason === 'excluded capture becomes eligible') writeFileSync(excluded.fsPath, configuration('campus-02', campusNtp));
      if (reason === 'policy bytes') writeFileSync(host.source.fsPath, JSON.stringify(v1));
      if (reason === 'unsaved policy') editors.documents = [{ uri: host.source, isDirty: true }];
      if (reason === 'trust') patch(fake.workspace, 'isTrusted', false);
      return host.output.file;
    });
    await host.edit('saveApply');
    expect(chooserCalls).toBe(1);
    expect(existsSync(host.output.file.fsPath)).toBe(false);
    expect(host.links.size).toBe(0);
    expect(host.report().peerFile?.name).toBe('imported.json');
    expect(messages.at(-1)?.text).toMatch(error);
  },
);

function replaceCampus(host: ReturnType<typeof setup>, text: string, line: number) {
  writeFileSync(host.campus.fsPath, text);
  editors.active = { document: host.document(host.campus), selection: { active: { line: line - 1 } }, viewColumn: 1 };
}

test('refreshes the overview and available controls when switching groups, platforms and settings', async () => {
  const host = setup(v2);
  const router = uri(join(dirname(host.campus.fsPath), 'router.rsc'));
  writeFileSync(router.fsPath, [
    '# RouterOS 7.20', '/system identity', 'set name=campus-router', '/ip dns', 'set servers=198.51.100.53',
    '/system ntp client', 'set enabled=yes', '/system ntp client servers', 'add address=198.51.100.10',
    '/ip ssh', 'set strong-crypto=yes',
  ].join('\n'));
  host.captures.push(router);
  await host.scan();
  await host.open();
  const overview = (dimension: string) => host.state().impact.overview.find(row => row.dimension === dimension);
  const campus = host.state().target;
  expect(overview('ntp')).toMatchObject({ source: 'platform', values: [oldNtp], mismatched: 1, total: 1 });
  expect(overview('managementAcl')).toMatchObject({ source: 'unchecked' });
  await host.edit('target', { target: { ...campus, group: 'branch' } });
  expect(overview('ntp')).toMatchObject({ source: 'group', values: [branchNtp], matched: 1, total: 1 });
  const mikrotik = { ...campus, vendor: 'mikrotik-routeros', dimension: 'sshCrypto' } as const;
  await host.edit('target', { target: mikrotik });
  expect(host.state().target).toEqual(mikrotik);
  expect(overview('managementAcl')).toBeUndefined();
  expect(overview('sessionTimeout')).toBeUndefined();
  expect(overview('snmpSecurity')).toMatchObject({ source: 'unchecked' });
  await host.stage('strong-crypto enabled');
  expect(overview('sshCrypto')).toMatchObject({ source: 'group', matched: 1, total: 1 });
  expect(host.state().impact.settingAfter).toMatchObject({ matched: 1, untargeted: 0 });
  await host.edit('target', { target: { ...mikrotik, dimension: 'managementAcl' } });
  expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'error' });
  expect(host.state().target).toEqual(mikrotik);
  await host.edit('target', { target: campus });
  expect(overview('sshCrypto')).toBeUndefined();
  expect(host.state().changes).toMatchObject([{ vendor: 'mikrotik-routeros', dimension: 'sshCrypto' }]);
});

test('can follow either source line when a live preview exposes a second failure before staging', async () => {
  const host = setup();
  replaceCampus(host, configuration('campus-01', campusNtp).replace('interface', 'ip name-server 192.0.2.53\ninterface'), 3);
  await host.scan();
  await host.open();
  const deviceId = 'campus/capture.cfg';
  expect(host.state().impact.rows.find(row => row.deviceId === deviceId)?.lines).toEqual([3]);
  await host.edit('dirty', { dirty: true });
  await host.edit('preview', { requestId: 2, input: { mode: 'exact', text: campusNtp } });
  const preview = host.policyEditor().updates.at(-1) as Preview;
  expect(preview.impact?.rows.find(row => row.deviceId === deviceId)).toMatchObject({
    before: 'mismatched', after: 'mismatched', settingBefore: 'mismatched', settingAfter: 'matched',
    settingLines: [3], issueSetting: 'DNS servers', lines: [4],
    prior: { lines: [3], expected: [oldNtp] },
  });
  await host.edit('open', { deviceId, line: 4 });
  await host.edit('open', { deviceId, line: 3 });
  await host.edit('open', { deviceId, line: 5 });
  expect(host.reveal).toEqual([
    { selection: { start: { line: 3 } }, viewColumn: 1 },
    { selection: { start: { line: 2 } }, viewColumn: 1 },
  ]);
  expect(host.state().changes).toEqual([]);
  expect(host.report().expected.ntp).toEqual([oldNtp]);
});

test('opens at an unbound VTY header and navigates both missing and undefined ranges independently of the gate', async () => {
  const host = setup(v2);
  replaceCampus(host, configuration('campus-01', campusNtp).replace('!\nend', '!\nline vty 5 15\n access-class 20 in\n!\nend'), 7);
  await host.scan();
  await host.open();
  expect(host.state().target.dimension).toBe('managementAcl');
  await host.stage('vty 5-15 ipv4 20');
  const deviceId = 'campus/capture.cfg';
  expect(host.state().impact.rows.find(row => row.deviceId === deviceId)).toMatchObject({
    settingAfter: 'matched', vtyIssues: [
      { kind: 'missing', range: '0-4', lines: [7] },
      { kind: 'undefined', range: '5-15', lines: [11], acl: '20' },
    ],
  });
  await host.edit('open', { deviceId, line: 7 });
  await host.edit('open', { deviceId, line: 11 });
  expect(host.reveal).toEqual([
    { selection: { start: { line: 6 } }, viewColumn: 1 },
    { selection: { start: { line: 10 } }, viewColumn: 1 },
  ]);
});

test('recomputes banner variants for staged text and persists only the comparison fingerprint on apply and save', async () => {
  const host = setup(v2);
  const observed = 'Access reserved for campus-01\nSite: CAMPUS';
  const authored = 'Access reserved for sample-01\nSite: SAMPLE';
  replaceCampus(host, configuration('campus-01', campusNtp).replace('interface', 'banner login ^C\n' + observed + '\n^C\ninterface'), 4);
  await host.scan();
  await host.open();
  expect(host.state().target.dimension).toBe('loginBanner');
  const input: EditorInput = { mode: 'exact', text: authored, noticeMode: 'hostname+fields', hostname: 'sample-01', noticeText: true };
  await host.edit('preview', { requestId: 3, input });
  expect(host.policyEditor().updates.at(-1)).toMatchObject({
    type: 'preview', impact: { settingAfter: { matched: 1, mismatched: 0, untargeted: 1, unassessed: 0 } },
    noticeTemplate: 'Access reserved for {{hostname}}\nSite: {{field}}',
  });
  await host.edit('stage', { requestId: 4, input });
  const digest = host.state().override?.[0];
  expect(digest).toMatch(/^sha256\+hostname\+fields:[0-9a-f]{64}$/);
  expect(host.state().variants).toMatchObject([{ values: [digest], count: 1 }]);
  await host.edit('apply');
  expect(host.state().changes).toHaveLength(0);
  expect(host.state().impact.settingAfter.matched).toBe(1);
  notification.answer = (_text, actions) => actions.find(action => ['Remember for this exact selection','Replace policy'].includes(action));
  await host.edit('saveApply');
  expect(host.links.size).toBe(0);
  await host.edit('remember');
  const json = readFileSync(host.output.file.fsPath, 'utf8');
  expect(JSON.parse(json).platforms['cisco-ios'].groups.campus).toEqual({ loginBanner: [digest] });
  expect(host.links.size).toBe(1);
  const persistent = JSON.stringify([host.state(), host.report(), messages, Array.from(host.links), json]);
  expect(persistent).not.toContain('Access reserved');
  expect(persistent).not.toContain('sample-01');
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
});

test('a conflicting import leaves the review and saved links untouched', async () => {
  const host = setup({ version: 1, vendor: 'cisco-ios', expected: {
    aaaAuthentication: ['login default group PRIVATE_GROUP local', 'login default local'],
  } });
  await host.scan();
  await host.command('importConsistencyPolicy');
  expect(messages.at(-1)?.text).toContain('AAA authentication');
  expect(JSON.stringify(messages)).not.toContain('PRIVATE_GROUP');
  expect(host.report().policy).toBeUndefined();
  expect(host.links.size).toBe(0);
});

test('identical peer overrides produce a warning, can be saved, and clear on inheritance', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(oldNtp);
  expect(host.state().impact.diagnostics).toContainEqual(expect.objectContaining({
    code: 'redundant-override', severity: 'warning', vendor: 'cisco-ios', group: 'campus', dimension: 'ntp',
  }));
  await host.edit('saveApply');
  expect(existsSync(host.output.file.fsPath)).toBe(true);
  await host.stage('', 'clear');
  expect(host.state().impact.diagnostics).toEqual([]);
});

test('a staged cross-setting conflict blocks host apply and save until corrected', async () => {
  const host = setup({ version: 1, vendor: 'mikrotik-routeros', expected: {
    aaaAuthentication: ['local then radius'], aaaAuthorization: ['local group', 'radius group'],
  } });
  for (const [index, file] of host.captures.entries()) {
    writeFileSync(file.fsPath, [
      '# RouterOS 7.20', '/system identity', 'set name=router-' + index, '/ip dns', 'set servers=192.0.2.53',
      '/ip ssh set strong-crypto=yes', '/user aaa set use-radius=yes', '/snmp set enabled=yes trap-version=3',
    ].join('\n'));
  }
  editors.active = { document: host.document(host.campus), selection: { active: { line: 6 } }, viewColumn: 1 };
  await host.scan();
  await host.open();
  expect(host.state().target.dimension).toBe('aaaAuthentication');
  await host.stage('local');
  expect(host.state().impact.diagnostics).toContainEqual(expect.objectContaining({
    code: 'conflict', severity: 'error', dimension: 'aaaAuthorization',
  }));
  for (const action of ['apply', 'saveApply']) {
    await host.edit(action);
    expect(host.policyEditor().updates.at(-1)).toMatchObject({ type: 'error', message: expect.stringContaining('RouterOS') });
  }
  expect(host.output.options).toEqual([]);
  expect(host.report().expected.aaaAuthentication).toEqual(['local then radius']);
  await host.edit('target', { target: { ...host.state().target, dimension: 'aaaAuthorization' } });
  await host.stage('local group');
  expect(host.state().impact.diagnostics).toEqual([]);
  await host.edit('apply');
  expect(host.report().expected.aaaAuthentication).toEqual(['local']);
});

const hierarchy = {
  version: 3,
  members: ['campus', 'branch'].map(site => ({ vendor: 'cisco-ios', site, role: 'access', path: site + '/capture.cfg' })),
  rules: [
    { expected: { ntp: [oldNtp], dns: [] } },
    { vendor: 'cisco-ios', site: 'branch', expected: { ntp: [branchNtp] } },
  ],
};

test('v3 opens on the right device, previews inheritance and saves only authored rules for the exact selection', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy','Remember for this exact selection'].includes(action));
  await host.scan();
  await host.open();
  const initial = host.state();
  expect(initial).toMatchObject({ version:3, target:{group:'campus/capture.cfg', hierarchyScope:'device'},
    hierarchy:{source:'global', inherited:[oldNtp]}, impact:{after:{matched:1,mismatched:1}} });
  await host.edit('target', {target:{...initial.target, hierarchyScope:'role'}});
  await host.stage(campusNtp);
  expect(host.state()).toMatchObject({ hierarchy:{source:'role', affected:1}, impact:{after:{matched:2,mismatched:0}} });
  await host.edit('saveApply');
  await host.edit('remember');
  const saved = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(saved).toEqual({ ...hierarchy, rules: [...hierarchy.rules,
    { vendor:'cisco-ios', site:'campus', role:'access', expected:{ntp:[campusNtp]} },
  ] });
  expect(host.links.size).toBe(1);
  expect(host.report().peerFile?.name).toBe('candidate.json');
  host.activate();
  await host.scan();
  await host.open(false);
  expect(host.state()).toMatchObject({ version:3, hierarchy:{source:'role'}, changes:[], impact:{after:{matched:2}} });
  await host.stage('', 'absent');
  expect(host.state().hierarchy?.source).toBe('device');
  await host.edit('undo');
  expect(host.state().hierarchy?.source).toBe('role');
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'role'}});
  await host.stage('', 'clear');
  await host.edit('apply');
  expect(host.report().expected.ntp).toEqual([oldNtp]);
  expect(host.report().peerFile?.modified).toBe(true);
  expect(JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'))).toEqual(saved);
});

test('a confident parser conflict blocks v3 despite a manual vendor override', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  const branch = host.captures[1]!;
  getState().documentVendorOverrides.set(branch.toString(), 'cisco-ios');
  writeFileSync(branch.fsPath, ['!Command: show running-config', 'version 10.4(4)', 'hostname nexus-1',
    'feature interface-vlan', 'feature bgp', 'ntp server ' + branchNtp].join('\n'));
  notification.answer = (_text, actions) => actions.find(action => action === 'Apply hierarchy' || action === 'Apply policy');
  await host.scan();
  expect(host.report().report.excluded).toEqual([]);
  await host.open();
  expect(host.report().report.excluded).toContainEqual(expect.objectContaining({reason:expect.stringContaining('conflicts')}));
  expect(host.state().impact.after.gaps).toBeGreaterThan(0);
});

for (const change of ['capture', 'attachment', 'none'] as const) {
  test('v3 report export rechecks its inputs before writing with changed input ' + change, async () => {
    const host = setup();
    writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
    notification.answer = (_text, actions) => actions.find(action => action === 'Apply hierarchy' || action === 'Apply policy');
    await host.scan();
    await host.open();
    const {revision, expectationsRevision} = host.report();
    const request = {revision, expectationsRevision, requestId:7, mode:'selected'};
    await host.reportPanel().receive({type:'previewPeerExport', ...request});
    if (change === 'capture') writeFileSync(host.campus.fsPath, configuration('campus-01', oldNtp));
    if (change === 'attachment') writeFileSync(host.source.fsPath, JSON.stringify(v1));
    await host.reportPanel().receive({type:'export', ...request});
    expect(host.output.options.length).toBe(1);
    if (change === 'none') expect(JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'))).toEqual(hierarchy);
    else {
      expect(existsSync(host.output.file.fsPath)).toBe(false);
      expect(messages.at(-1)?.text).toMatch(/differs|changed|unavailable/i);
    }
  });
}

test('hierarchy assignments require complete exact labels and exclude conflicting vendor overrides', () => {
  const capture = {deviceId:'one', vendor:'cisco-ios', path:'campus/access/switch.cfg',
    profile:{hostname:'campus-access-01', ntp:null,dns:null,syslog:null,aaa:null,managementAcl:null}};
  const conflict = {...capture,deviceId:'two',path:'campus/access/other.cfg',conflictingVendor:'cisco-nxos'};
  const member = {path:capture.path, site:'campus',role:'access',vendor:'cisco-ios'} as const;
  for (const method of ['folders','hostname'] as const) expect(assignHierarchy([capture,conflict], method)).toEqual([member]);
  expect(() => assignHierarchy([conflict], 'hostname')).toThrow(/eligible/);
  expect(() => assignHierarchy([capture], 'inventory', [member, member])).toThrow(/one inventory/);
  expect(() => assignHierarchy([capture], 'inventory', [{...member,path:conflict.path}])).toThrow(/exact relative paths/);
  expect(() => assignHierarchy([{...capture,path:'access/one.cfg'}], 'folders')).toThrow(/site\/role/);
  expect(() => assignHierarchy([{...capture,profile:{...capture.profile,hostname:'unknown'}}], 'hostname')).toThrow(/site-role-number/);
});

test('replaces a selected inventory template without modifying the attached peer policy', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  writeFileSync(host.output.file.fsPath, JSON.stringify({devices:[{path:'old.cfg',site:'',role:''}]}));
  quickPick.answer = items => items.find(item => item.assignment === 'template');
  await host.edit('hierarchy');
  const saved = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(saved.devices).toEqual(expect.arrayContaining(['campus', 'branch'].map(site =>
    ({path:site + '/capture.cfg', site:'', role:''}))));
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
  expect(host.state().version).toBe(2);
});

test('an inventory template cannot replace the active policy or another policy file', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  quickPick.answer = items => items.find(item => item.assignment === 'template');
  for (const file of [host.output.file, host.source]) {
    host.output.file = file;
    writeFileSync(file.fsPath, JSON.stringify(v2));
    await host.edit('hierarchy');
    expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error', message:expect.stringContaining('cannot replace a policy')});
    expect(JSON.parse(readFileSync(file.fsPath, 'utf8'))).toEqual(v2);
  }
});

test('new hierarchy will not convert a stale attachment or discard its current review', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  quickPick.answer = items => items.find(item => item.assignment === 'single');
  patch(fake.window, 'showInputBox', async () => 'shared');
  notification.answer = (_text, actions) => actions.find(action => action === 'Keep requirements');
  writeFileSync(host.source.fsPath, JSON.stringify(v1));
  await host.edit('hierarchy');
  expect(host.state().version).toBe(2);
  expect(host.report().peerFile?.name).toBe('imported.json');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error',message:expect.stringMatching(/changed|unavailable/)});
});

test('new hierarchy explains and preserves a singleton override as a device exception only after confirmation', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  const inventory = { devices: hierarchy.members.map(({path,site,role}) => ({path,site,role})) };
  const file = uri(join(dirname(host.source.fsPath), 'inventory.json'));
  writeFileSync(file.fsPath, JSON.stringify(inventory));
  patch(fake.window, 'showOpenDialog', async () => [file]);
  quickPick.answer = items => items.find(item => item.assignment === 'inventory');
  let detail = '';
  const show = fake.window.showInformationMessage;
  patch(fake.window, 'showInformationMessage', async (text:string, options:{detail?:string}, ...actions:string[]) => {
    detail = options?.detail ?? '';
    return show(text, options, ...actions);
  });
  notification.answer = () => undefined;
  await host.edit('hierarchy');
  expect(detail).toContain('Vendor 2 · Site 0 · Role 0 · Device 2');
  expect(detail).toContain('1 device keeps individual overrides');
  expect(host.state().version).toBe(2);
  expect(host.report().peerFile?.name).toBe('imported.json');
  notification.answer = (_text, actions) => actions.find(action => action === 'Keep requirements');
  await host.edit('hierarchy');
  expect(host.state()).toMatchObject({version:3, target:{hierarchyScope:'global'}, impact:{after:{matched:1,mismatched:1}}});
  expect(host.state().pendingHierarchy).toBe(true);
  expect(host.report().peerFile?.name).toBe('imported.json');
  await host.edit('saveCopy');
  expect(host.report().peerFile?.name).toBe('imported.json');
  expect(host.report().fleet).toBeUndefined();
  const saved = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(saved.rules).toEqual([
    {vendor:'cisco-ios', expected:{ntp:[oldNtp],dns:[]}},
    {vendor:'cisco-ios', site:'branch', role:'access', path:'branch/capture.cfg', expected:{ntp:[branchNtp],syslog:[]}},
  ]);
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
});

test('Use repository layout preserves a shared requirement at Role and leaves the source policy intact', async () => {
  const host = setup(v2);
  const root = dirname(host.source.fsPath);
  const sibling = uri(join(root, 'branch', 'capture.conf'));
  host.captures.push(sibling);
  writeFileSync(sibling.fsPath, configuration('branch-02', branchNtp));
  writeFileSync(join(root, '.sentriflow-layout.json'), JSON.stringify({
    version:1, patterns:['{site}/{role}.*'], groupBy:['site','role'],
  }));
  await host.scan();
  await host.open();
  quickPick.answer = items => items.find(item => item.assignment === 'layout');
  notification.answer = (_text, actions) => actions.find(action => action === 'Keep requirements');
  await host.edit('hierarchy');
  expect(host.state()).toMatchObject({version:3, pendingHierarchy:true, impact:{after:{matched:2,mismatched:1}}});
  await host.edit('saveApply');
  expect(JSON.parse(readFileSync(host.output.file.fsPath, 'utf8')).rules).toEqual([
    {vendor:'cisco-ios', expected:{ntp:[oldNtp],dns:[]}},
    {vendor:'cisco-ios', site:'branch', role:'capture', expected:{ntp:[branchNtp],syslog:[]}},
  ]);
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
});

type Host = ReturnType<typeof setup>;

async function reportAction(host: Host, type: string, fields: Record<string, unknown> = {}) {
  const {revision, expectationsRevision} = host.report();
  return host.reportPanel().receive({revision, expectationsRevision, type, ...fields});
}

async function prepareDraft(host: Host, choice: string) {
  quickPick.answer = items => items.find(item => item.assignment === 'single');
  patch(fake.window, 'showInputBox', async () => 'shared');
  notification.answer = (_text, actions) => actions.find(action => action === choice);
  await host.edit('hierarchy');
  expect(host.state()).toMatchObject({pendingHierarchy:true, version:3});
}

test('report toolbar opens the selected setting, rejects stale messages and requires a trusted workspace', async () => {
  const host = setup();
  await host.scan();
  await reportAction(host, 'editPolicy', {dimension:'dns', revision:-1});
  await reportAction(host, 'editPolicy', {dimension:'invalid'});
  expect(host.policyEditor()).toBeUndefined();
  patch(fake.workspace, 'isTrusted', false);
  await reportAction(host, 'editPolicy');
  expect(host.policyEditor()).toBeUndefined();
  patch(fake.workspace, 'isTrusted', true);
  await reportAction(host, 'editPolicy', {dimension:'dns'});
  await host.policyEditor().receive({ type: 'ready' });
  expect(host.state()).toMatchObject({version:1, target:{dimension:'dns', vendor:'cisco-ios'}});
  await host.stage('192.0.2.53');
  await reportAction(host, 'editPolicy');
  expect(host.state().changes).toHaveLength(1);
});

test('hierarchy draft leaves the directory report intact, Apply lands on fleet, Undo restores file, grouping and focus', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await reportAction(host, 'selectGroup', {group:'campus'});
  const before = host.report();
  await prepareDraft(host, 'Start blank');
  expect(host.state().impact).toMatchObject({before:{matched:1,mismatched:1}, after:{untargeted:2}});
  expect(host.report()).toBe(before);
  await reportAction(host, 'editPolicy', {dimension:'dns'});
  expect(host.state().pendingHierarchy).toBe(true);
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'device', group:'campus/capture.cfg', dimension:'ntp'}});
  await host.stage(campusNtp);
  await host.edit('apply');
  expect(host.report()).toMatchObject({showFleet:true,canUndoApply:true,fleet:{matched:1,untargeted:1}});
  expect(host.report().comparison?.groups.map(group => group.group).sort()).toEqual(['branch','campus']);
  expect(host.report().peerFile).toBeUndefined();
  expect(host.state().pendingHierarchy).toBe(false);
  const applied = host.report();
  await reportAction(host, 'inspectDevice', {vendor:'cisco-ios',group:'other.cfg'});
  expect(host.report()).toBe(applied);
  await reportAction(host, 'inspectDevice', {vendor:'cisco-ios',group:'branch/capture.cfg'});
  expect(host.report()).toMatchObject({activeGroup:'branch/capture.cfg',showFleet:false,focusDimension:'ntp'});
  await reportAction(host, 'undoApply');
  expect(host.report()).toMatchObject({canUndoApply:false,restoreView:true,activeGroup:'campus',peerFile:before.peerFile,expected:before.expected});
  expect(host.report().fleet).toBeUndefined();
  expect(host.report().report).toEqual(before.report);
  expect(host.state()).toMatchObject({version:2, target:{group:'campus'}, impact:{after:{matched:1,mismatched:1}}});
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(v2);
  expect(host.output.options).toEqual([]);
});

test('a blank hierarchy is a discardable draft even without edits', async () => {
  const host = setup();
  await host.scan();
  await host.open(false);
  const before = host.report();
  await prepareDraft(host, 'Create hierarchy');
  await host.edit('reload');
  expect(host.state().pendingHierarchy).toBe(true);
  notification.answer = (_text, actions) => actions.find(action => action === 'Discard draft');
  await host.edit('reload');
  expect(host.state()).toMatchObject({version:1, pendingHierarchy:false});
  expect(host.report()).toBe(before);
});

test('hierarchy Undo cannot overwrite pending edits, cross a refresh or bypass capture validation', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy'].includes(action));
  await host.scan();
  await host.open();
  expect(host.report()).toMatchObject({showFleet:true,fleet:{matched:1,mismatched:1}});
  expect(host.report().comparison?.groups).toHaveLength(1);
  await host.stage(campusNtp);
  await host.edit('apply');
  expect(host.report()).toMatchObject({fleet:{matched:2},canUndoApply:true,changedDevices:['campus/capture.cfg']});
  const original = host.report();
  await host.stage(oldNtp);
  await reportAction(host,'undoApply');
  expect(host.report()).toBe(original);
  expect(messages.at(-1)?.text).toMatch(/pending edits/i);
  await host.edit('undo');
  writeFileSync(host.campus.fsPath, configuration('campus-01', oldNtp));
  await reportAction(host,'undoApply');
  expect(host.report()).toBe(original);
  expect(messages.at(-1)?.text).toMatch(/differs/i);
  await host.scan();
  expect(host.report().canUndoApply).toBe(false);
});

test('unmappable groups keep actual before counts and defaults when starting blank', async () => {
  const host = setup({version:2, grouping:{by:'directory'}, platforms:{
    'cisco-ios':{expected:{ntp:[campusNtp]}, groups:{missing:{ntp:[oldNtp]}}},
  }});
  await host.scan();
  await host.open();
  await prepareDraft(host, 'Start blank');
  expect(host.state().impact).toMatchObject({
    before:{matched:1,mismatched:1,untargeted:0}, after:{matched:0,mismatched:0,untargeted:2},
  });
  expect(host.state().impact.rows.every(row => row.prior.expected?.[0] === campusNtp)).toBe(true);
  expect(host.report().peerFile?.name).toBe('imported.json');
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({matched:0,untargeted:2});
  expect(host.report().changedDevices?.sort()).toEqual(['branch/capture.cfg','campus/capture.cfg']);
});

test('new hierarchy marks one changed requirement, Undo restores both panes with prior results', async () => {
  const host = setup();
  await host.scan();
  await host.open(false);
  await prepareDraft(host, 'Create hierarchy');
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'device', group:'campus/capture.cfg', dimension:'ntp'}});
  await host.stage(campusNtp);
  await host.edit('apply');
  expect(host.report().changedDevices).toEqual(['campus/capture.cfg']);
  await host.stage(oldNtp);
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({mismatched:1, matched:0, untargeted:1});
  await reportAction(host, 'undoApply');
  expect(host.report().fleet).toMatchObject({mismatched:0, matched:1, untargeted:1});
  expect(host.state()).toMatchObject({version:3, target:{group:'campus/capture.cfg'}, impact:{after:{matched:1,mismatched:0}}});
});

test('peer comparison retains the original notice comparison mode after hierarchy conversion', async () => {
  const host = setup();
  replaceCampus(host, configuration('campus-01', campusNtp).replace('interface', 'banner login ^C\nHello campus-01\n^C\ninterface'), 4);
  writeFileSync(host.captures[1]!.fsPath, configuration('branch-01', branchNtp).replace('interface', 'banner login ^C\nHello branch-01\n^C\ninterface'));
  await host.scan();
  await host.open(false);
  const input: EditorInput = {mode:'exact', text:'Hello sample-01', noticeMode:'hostname', hostname:'sample-01', noticeText:true};
  await host.edit('stage', {requestId:4, input});
  await host.edit('apply');
  expect(host.state().variants).toMatchObject([{count:2}]);
  const initial = host.report().report;
  await prepareDraft(host, 'Keep requirements');
  await host.edit('apply');
  expect(host.report().comparison).toEqual(initial);
});

test('only real peer evidence lines are navigable for a capture outside the policy inventory', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify({...hierarchy,members:hierarchy.members.slice(0,1),rules:hierarchy.rules.slice(0,1)}));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy'].includes(action));
  await host.scan();
  await host.open();
  expect(host.report().report.excluded).toHaveLength(1);
  await reportAction(host,'open',{deviceId:'branch/capture.cfg',line:123});
  await reportAction(host,'open',{deviceId:'branch/capture.cfg',line:3,revision:-1});
  expect(host.reveal).toHaveLength(0);
  await reportAction(host,'open',{deviceId:'branch/capture.cfg',line:3});
  expect(host.reveal).toHaveLength(1);
});

test('a shadowed Site syslog requirement can explicitly replace narrower rules, undo, apply and refresh', async () => {
  const host = setup();
  const site = {vendor:'cisco-ios', site:'east'};
  const role = {...site, role:'access'};
  const members = hierarchy.members.map(({path}) => ({...role, path}));
  const imported = {version:3, members, rules:[
    {...role, expected:{syslog:[], dns:[]}},
    {...members[1], expected:{syslog:['192.0.2.31']}},
  ]};
  writeFileSync(host.source.fsPath, JSON.stringify(imported));
  writeFileSync(host.captures[1]!.fsPath, configuration('branch-01', branchNtp)
    .replace('interface', 'logging host 192.0.2.31\ninterface'));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy', 'Apply hierarchy'].includes(action));
  await host.scan();
  await host.open();
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'site', dimension:'syslog'}});
  await host.stage('1.1.1.1');
  await host.edit('apply');
  await host.command('refreshConsistency');
  expect(host.report().fleet).toMatchObject({matched:2, mismatched:0});
  await host.edit('reload');
  const shadowed = host.state();
  expect(shadowed.hierarchy).toMatchObject({declared:['1.1.1.1'], overridden:2, affected:0});
  expect(shadowed.impact.settingAfter).toMatchObject({matched:2, mismatched:0});
  let detail = '';
  let confirm = false;
  patch(fake.window, 'showWarningMessage', async (_message:string, options:{detail:string}, ...actions:string[]) => {
    detail = options.detail;
    return confirm ? actions.find(action => action === 'Stage inheritance') : undefined;
  });
  await host.edit('inheritBelow', {revision:shadowed.revision - 1});
  await host.edit('dirty', {dirty:true});
  await host.edit('inheritBelow');
  expect(detail).toBe('');
  await host.edit('dirty', {dirty:false});
  await host.edit('inheritBelow');
  expect(detail).toContain('Site · Cisco IOS / IOS XE · east');
  expect(detail).toContain('Syslog destinations');
  expect(detail).toContain('1.1.1.1');
  expect(detail).toContain('2 narrower overrides');
  expect(detail).toContain('2 inventory devices');
  expect(host.state()).toEqual(shadowed);
  confirm = true;
  await host.edit('inheritBelow');
  expect(host.state().hierarchy).toMatchObject({declared:['1.1.1.1'], overridden:0, affected:2, source:'site'});
  expect(host.state().impact.after).toMatchObject({matched:0, mismatched:2});
  expect(host.report().fleet).toMatchObject({matched:2, mismatched:0});
  await host.edit('undo');
  expect(host.state().hierarchy).toEqual(shadowed.hierarchy);
  expect(host.state().impact.after).toEqual(shadowed.impact.after);
  await host.edit('inheritBelow');
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({matched:0, mismatched:2});
  await host.command('refreshConsistency');
  expect(host.report().fleet).toMatchObject({matched:0, mismatched:2});
  expect(JSON.parse(readFileSync(host.source.fsPath, 'utf8'))).toEqual(imported);
});

test('a confirmed inheritance request cannot mutate the draft after a concurrent refresh', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy'].includes(action));
  await host.scan();
  await host.open();
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'global', dimension:'ntp'}});
  const previous = host.state();
  patch(fake.window, 'showWarningMessage', async () => {
    await host.command('refreshConsistency');
    return 'Stage inheritance';
  });
  await host.edit('inheritBelow');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'stale'});
  expect(host.state()).toEqual(previous);
  expect(host.report().fleet).toMatchObject({matched:1, mismatched:1});
});

test('Site vs Role precedence, enforcement, inspector, save and refresh use one device policy', async () => {
  const host = setup();
  const site = {vendor:'cisco-ios', site:'east'};
  const role = {...site, role:'access'};
  const members = hierarchy.members.map(({path}) => ({...role, path}));
  const original = {version:3, members, rules:[
    {...site, expected:{syslog:['1.1.1.1']}},
    {...role, expected:{syslog:[]}},
    {...members[1], expected:{syslog:[]}},
  ]};
  writeFileSync(host.source.fsPath, JSON.stringify(original));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy','Remember for this exact selection'].includes(action));
  await host.scan();
  await host.open();
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'site', dimension:'syslog'}});
  const initial = host.state();
  expect(initial.impact.settingAfter.matched).toBe(2);
  await host.edit('precedence', {value:'unknown'});
  await host.edit('precedence', {revision:initial.revision - 1, value:'site-wins'});
  expect(host.state()).toEqual(initial);
  await host.edit('precedence', {value:'site-wins'});
  expect(host.state()).toMatchObject({impact:{settingAfter:{mismatched:1}}, changes:[{precedence:{before:'role-wins',after:'site-wins'}}]});
  await host.edit('undo');
  expect(host.state().changes).toHaveLength(0);
  await host.edit('precedence', {value:'site-wins'});
  const input = {mode:'exact', text:'1.1.1.1', enforced:true};
  await host.edit('preview', {requestId:12, input});
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'preview', impact:{settingAfter:{mismatched:2}},
    inspector:{settings:{syslog:{enforced:true, scope:'site'}}}});
  await host.edit('stage', {requestId:13, input});
  expect(host.state().changes[1]).toMatchObject({dimension:'syslog', afterEnforced:true});
  expect(host.report().fleet).toMatchObject({matched:2});
  await host.edit('saveApply');
  await host.edit('remember');
  const saved = JSON.parse(readFileSync(host.output.file.fsPath,'utf8'));
  expect(saved).toEqual({...original, precedence:'site-wins',
    rules:[{...original.rules[0], enforced:['syslog']}, ...original.rules.slice(1)]});
  await host.command('refreshConsistency');
  expect(host.report().fleet).toMatchObject({mismatched:2});
  await host.edit('reload');
  const {revision, expectationsRevision} = host.report();
  const inspect = {type:'inspectPolicy', vendor:'cisco-ios', dimension:'syslog', revision, expectationsRevision};
  const prior = host.state();
  await host.reportPanel().receive({...inspect, group:'unlisted.cfg'});
  expect(host.state()).toEqual(prior);
  await host.reportPanel().receive({...inspect, group:members[1]!.path});
  expect(host.state()).toMatchObject({inspect:true, target:{hierarchyScope:'device'}, inspector:{
    path:members[1]!.path, settings:{syslog:{scope:'site', enforced:true,
      other:[{scope:'role',blocked:false},{scope:'device',blocked:true}]}}}});
  await host.edit('target', {target:{...host.state().target, hierarchyScope:'site'}});
  await host.edit('stage', {requestId:14, input:{...input, enforced:false}});
  expect(host.state().impact.settingAfter).toMatchObject({mismatched:1,matched:1});
  await host.edit('precedence',{value:'role-wins'});
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({matched:2});
  expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8'))).toEqual(saved);
});

test('switching back to implicit precedence keeps saved version 3 policies compatible', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply hierarchy','Apply policy'].includes(action));
  await host.scan();
  await host.open();
  await host.edit('precedence', {value:'site-wins'});
  await host.edit('precedence', {value:'role-wins'});
  expect(host.state().changes).toHaveLength(0);
  await host.edit('saveApply');
  expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8'))).toEqual(hierarchy);
});

test.each([v1, v2])('explicit approved wording stays out of review state and needs confirmation on every save, v$version', async policy => {
  const host = setup(policy);
  const text = 'Access restricted to operations on local-sample\nSite: TEST';
  const name = 'Operations notice';
  await host.scan();
  await host.open();
  await host.edit('target', {target:{...host.state().target, dimension:'motdBanner'}});
  const input: EditorInput = {mode:'exact', text, noticeText:true, templateName:name, storeText:true,
    noticeMode:'hostname+fields', hostname:'local-sample'};
  await host.edit('stage', {requestId:1, input});
  const key = host.state().notice!.expected!;
  expect(key).toMatch(/^sha256\+hostname\+fields:/);
  expect(host.state().templates).toEqual([{fingerprint:key, name, hasText:true}]);
  await host.edit('apply');
  expect(host.report()).toMatchObject({noticeTextAvailable:[key], noticeNames:{[key]:name}});
  expect(JSON.stringify([host.state(), host.report(), messages])).not.toContain('local-sample');
  await host.edit('noticeAction', {action:'edit', requestId:7, fingerprint:key});
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'noticeEdit', requestId:7, text, hostname:'local-sample', templateName:name});
  await host.edit('saveApply');
  expect(existsSync(host.output.file.fsPath)).toBe(false);
  notification.answer = (_text, actions) => actions.find(action => ['Include approved text','Remember for this exact selection'].includes(action));
  await host.edit('saveApply');
  await host.edit('remember');
  const approved = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(approved.noticeTemplates).toEqual([{fingerprint:key, name, text, hostname:'local-sample'}]);
  expect(JSON.stringify([Array.from(host.links), messages, host.state(), host.report()])).not.toContain('local-sample');
  host.activate();
  await host.scan();
  await host.open(false);
  expect(host.state().templates).toEqual([{fingerprint:key, name, hasText:true}]);
  host.output.file = uri(join(dirname(host.output.file.fsPath), 'safe.json'));
  notification.answer = (_text, actions) => actions.find(action => action === 'Fingerprints only');
  await host.edit('saveApply');
  const redacted = JSON.parse(readFileSync(host.output.file.fsPath, 'utf8'));
  expect(redacted).toEqual({...approved, noticeTemplates:[{fingerprint:key,name}]});
  expect(host.state().templates).toEqual([{fingerprint:key,name,hasText:false}]);
  expect(host.report()).toMatchObject({noticeTextAvailable:[]});
});

test('load matching local text only on an explicit current request, then discard metadata without changing evaluation', async () => {
  const host = setup();
  const text = 'Reserved for the network team';
  replaceCampus(host, configuration('campus-01', campusNtp).replace('interface', 'banner login #'+text+'#\ninterface'), 4);
  await host.scan();
  await host.open();
  const notice = host.state().notice!;
  expect(notice.variants).toHaveLength(2);
  const fingerprint = notice.variants.find(entry => entry.fingerprint)!.fingerprint!;
  expect(JSON.stringify(host.state())).not.toContain(text);
  const request = {action:'edit',requestId:2,fingerprint};
  await host.edit('noticeAction', request);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'noticeEdit', text, storeText:false});
  const input = {mode:'exact', text, noticeText:true, templateName:'Legal', storeText:true};
  await host.edit('stage', {requestId:3,input});
  await host.edit('apply');
  await host.edit('stage', {requestId:4,input:{mode:'exact', text:fingerprint, templateName:'',storeText:false}});
  expect(host.state().changes).toMatchObject([{dimension:'noticeTemplates',template:{before:{name:'Legal',hasText:true}}}]);
  expect(host.state().notice?.expected).toBe(fingerprint);
  await host.edit('apply');
  expect(host.report()).toMatchObject({policy:{modified:true},noticeNames:{}, noticeTextAvailable:[]});
  const count = host.policyEditor().updates.length;
  await host.edit('noticeAction', {...request, revision:0});
  await host.edit('noticeAction', {...request, fingerprint:'sha256:'+'0'.repeat(64)});
  expect(host.policyEditor().updates).toHaveLength(count);
  writeFileSync(host.campus.fsPath, 'hostname changed');
  await host.edit('noticeAction', request);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error'});
});

test('hierarchy aggregates notices at the chosen scope and retains shared metadata through precedence, undo and removal', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy','Include approved text'].includes(action));
  await host.scan();
  await host.open();
  const select = (hierarchyScope:string) => host.edit('target',{target:{...host.state().target, dimension:'loginBanner', hierarchyScope}});
  await select('global');
  expect(host.state().notice?.variants).toMatchObject([{count:2}]);
  const input = {mode:'exact', text:'Shared approved wording', noticeText:true, templateName:'Shared', storeText:true};
  await host.edit('stage',{requestId:1,input});
  const key = host.state().notice!.expected!;
  expect(key).toMatch(/^sha256:/);
  await select('site');
  expect(host.state().notice).toMatchObject({expected:key,variants:[{count:1}]});
  await host.stage(key);
  await host.edit('precedence',{value:'site-wins'});
  await select('global');
  await host.stage('', 'clear');
  expect(host.state().templates).toHaveLength(1);
  await select('site');
  await host.stage('', 'absent');
  expect(host.state().templates).toHaveLength(0);
  await host.edit('undo');
  expect(host.state().templates).toEqual([{fingerprint:key,name:'Shared',hasText:true}]);
  await host.edit('saveApply');
  const saved = JSON.parse(readFileSync(host.output.file.fsPath,'utf8'));
  expect(saved.noticeTemplates).toEqual([{fingerprint:key, name:'Shared', text:input.text}]);
  expect(saved.precedence).toBe('site-wins');
  expect(saved.platforms).toBeUndefined();
});

test('an approved reference with ignored values always opens the selected group representative for editing', async () => {
  const host = setup(v2);
  const configure = (hostname:string) => configuration(hostname, campusNtp)
    .replace('interface','banner login #Restricted to '+hostname+'#\ninterface');
  replaceCampus(host, configure('campus-01'), 4);
  writeFileSync(host.captures[1]!.fsPath, configure('branch-01'));
  await host.scan();
  await host.open();
  const input = {mode:'exact',noticeText:true,noticeMode:'hostname',hostname:'sample',text:'Restricted to sample'};
  await host.edit('stage',{requestId:1,input});
  const key = host.state().notice!.expected!;
  expect(key).toMatch(/^sha256\+hostname:/);
  for (const group of ['campus','branch']) {
    await host.edit('target',{target:{...host.state().target, group}});
    await host.edit('stage',{requestId:2,input});
    const request = {action:'edit', requestId:3, fingerprint:key};
    await host.edit('noticeAction',request);
    expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'noticeEdit', hostname:group+'-01', text:'Restricted to '+group+'-01'});
  }
  writeFileSync(host.captures[1]!.fsPath, 'hostname changed');
  await host.edit('noticeAction',{action:'edit', requestId:4, fingerprint:key});
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error'});
});

async function siteReview(sydney: number, melbourne: number) {
  const host = setup();
  const root = dirname(host.source.fsPath);
  host.captures.length = 0;
  writeFileSync(join(root, '.sentriflow-layout.json'), JSON.stringify({
    version:1, patterns:['{site}/{role}/{device}.*'], groupBy:['site','role'],
  }));
  for (const [site, count] of [['Sydney',sydney],['Melbourne',melbourne]] as const) {
    mkdirSync(join(root,site,'access'), {recursive:true});
    for (let i = 0; i < count; i++) {
      const name = site + '-sw' + i;
      const file = uri(join(root,site,'access',name + '.cfg'));
      host.captures.push(file);
      writeFileSync(file.fsPath, configuration(name, campusNtp).replace('interface',
        'logging host ' + (i ? '192.0.2.11' : '192.0.2.12') + '\ninterface'));
    }
  }
  await host.scan();
  await reportAction(host, 'editPolicy');
  await host.policyEditor().receive({type:'ready'});
  quickPick.answer = items => items.find(item => item.assignment === 'layout');
  notification.answer = (_text, actions) => actions.find(action => action === 'Create hierarchy');
  await host.edit('hierarchy');
  const target = {vendor:'cisco-ios', group:'Sydney/access/Sydney-sw0.cfg', scope:'group', hierarchyScope:'site', dimension:'syslog'} as const;
  await host.edit('target', {target});
  expect(host.state().target).toEqual(target);
  await host.stage('1.1.1.1\n2.2.2.2');
  return host;
}

test('Apply keeps site syslog and peer observations distinct across a repository refresh', async () => {
  const host = await siteReview(405,145);
  const expected = ['1.1.1.1','2.2.2.2'];
  expect(host.state().impact).toMatchObject({
    settingBefore:{mismatched:0,untargeted:550}, settingAfter:{mismatched:405,untargeted:145},
  });
  await host.edit('apply');
  const check = () => {
    expect(host.report().fleet).toMatchObject({mismatched:405,untargeted:145});
    expect(host.report().expected.syslog).toEqual(expected);
    expect(host.report().comparison?.groups).toHaveLength(2);
    expect(host.report().peerPolicy?.settings.find(item => item.dimension === 'syslog')).toMatchObject({
      mismatched:405, unchecked:145, rules:[{scope:'site',site:'Sydney',expected,mismatched:405}],
    });
  };
  check();
  await host.command('refreshConsistency');
  check();
}, 45000);

test('peer proposals are scoped, trust checked, undoable and never replace drafts or automatically apply', async () => {
  const host = await siteReview(3,2);
  await host.edit('target', {target:{...host.state().target,dimension:'ntp'}});
  await host.edit('apply');
  const applied = host.report();
  const peer = applied.peerPolicy!.peers.find(item => item.paths.some(path => path.startsWith('Sydney/')))!;
  const target = {vendor:peer.vendor, group:peer.group, dimension:'syslog', variant:0};
  const rule = peer.settings.find(item => item.dimension === 'syslog')!.rules[0]!;
  const location = {...target, hierarchyScope:rule.scope, group:rule.representative};
  expect(applied).toMatchObject({focusDimension:'syslog',appliedTarget:{
    hierarchyScope:'site', dimension:'syslog', selector:{vendor:'cisco-ios',site:'Sydney'},
  }});
  const initial = host.state();
  let picks = 0;
  quickPick.answer = items => {
    picks++;
    return items.find(item => item.label.startsWith('Site ·') && item.label.endsWith('Sydney'));
  };
  for (const fields of [{revision:-1},{expectationsRevision:-1},{variant:-1},{variant:1.5},{variant:88},
    {group:'bogus'},{vendor:'arista-eos'},{dimension:'bogus'}]) {
    await reportAction(host, 'proposeVariant', {...target,...fields});
  }
  await reportAction(host, 'editRequirement', {...location,hierarchyScope:'device'});
  await reportAction(host, 'editRequirement', {...location,group:'bogus'});
  patch(fake.workspace, 'isTrusted', false);
  await reportAction(host, 'editRequirement',location);
  await reportAction(host, 'proposeVariant',target);
  expect(host.state()).toBe(initial);
  expect(picks).toBe(0);
  patch(fake.workspace, 'isTrusted', true);
  await reportAction(host, 'editRequirement',location);
  expect(host.state()).toMatchObject({target:{hierarchyScope:'site',dimension:'syslog',group:rule.representative}});
  await reportAction(host, 'proposeVariant', {...target,values:['203.0.113.255']});
  expect(picks).toBe(1);
  expect(quickPick.shown[0]?.label).toContain('Sydney');
  expect(quickPick.shown.some(item => item.label.includes('Melbourne'))).toBe(false);
  expect(quickPick.shown.some(item => item.label.startsWith('Vendor ·'))).toBe(false); // Site wins for every peer.
  const staged = host.state();
  expect(staged).toMatchObject({proposalStaged:true,canUndo:true, target:{hierarchyScope:'site',dimension:'syslog'},
    hierarchy:{declared:['192.0.2.11']},impact:{settingAfter:{matched:2,mismatched:1,untargeted:2}}});
  await reportAction(host, 'proposeVariant', {...target,variant:1});
  expect(host.state()).toBe(staged);
  expect(host.report()).toBe(applied);
  expect(picks).toBe(1);
  await host.edit('undo');
  expect(host.state().hierarchy?.declared).toEqual(['1.1.1.1','2.2.2.2']);
  await reportAction(host, 'proposeVariant', {...target,variant:1});
  expect(host.state().hierarchy?.declared).toEqual(['192.0.2.12']);
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({matched:1,mismatched:2,untargeted:2});
  await reportAction(host,'undoApply');
  expect(host.report()).toMatchObject({appliedTarget:{dimension:'syslog',selector:{site:'Sydney'}},fleet:{mismatched:3,untargeted:2}});
  expect(host.output.options).toHaveLength(0);
});

test('a remembered Site rule keeps its scope on refresh and peer absence requires explicit staging', async () => {
  const host = await siteReview(3,1);
  notification.answer = (_text, actions) => actions.find(action => ['Remember for this exact selection','Replace policy'].includes(action));
  await host.edit('saveApply');
  expect(host.links.size).toBe(0);
  await host.edit('remember');
  expect(host.report().peerFile?.scope).toBe('This exact selection');
  const saved = readFileSync(host.output.file.fsPath, 'utf8');
  expect(JSON.parse(saved).rules).toEqual([{vendor:'cisco-ios',site:'Sydney',expected:{syslog:['1.1.1.1','2.2.2.2']}}]);
  await host.command('refreshConsistency');
  const applied = host.report();
  expect(applied).toMatchObject({appliedTarget:{hierarchyScope:'site',dimension:'syslog',selector:{site:'Sydney'}}});
  const peer = applied.peerPolicy!.peers.find(item => item.paths.some(path => path.startsWith('Sydney/')))!;
  const target = {vendor:peer.vendor,group:peer.group,dimension:'dns',variant:0};
  const original = host.state();
  quickPick.answer = () => undefined;
  await reportAction(host, 'proposeVariant',target);
  expect(host.state()).toBe(original);
  quickPick.answer = items => items.find(item => item.label.startsWith('Site ·'));
  await reportAction(host, 'proposeVariant',target);
  expect(host.state()).toMatchObject({proposalStaged:true, hierarchy:{declared:[]}, target:{hierarchyScope:'site',dimension:'dns'}});
  expect(host.report()).toBe(applied);
  await host.edit('apply');
  expect(host.report().peerPolicy!.settings.find(item => item.dimension === 'dns')).toMatchObject({
    matched:3, unchecked:1, rules:[{scope:'site',site:'Sydney',expected:[]}],
  });
  expect(readFileSync(host.output.file.fsPath, 'utf8')).toBe(saved);
});

test('report saves the applied hierarchy while newer edits stay in the editor', async () => {
  const host = await siteReview(2,1);
  await host.edit('apply');
  expect(host.report().persistence).toMatchObject({unsaved:true, canSave:true});
  await host.stage('203.0.113.5');
  const newer = host.state();
  await reportAction(host,'saveApplied',{revision:-1});
  await reportAction(host,'saveApplied',{expectationsRevision:-1});
  expect(host.output.options).toHaveLength(0);
  await reportAction(host,'saveApplied');
  expect(host.output.options).toHaveLength(1);
  expect(JSON.parse(readFileSync(host.output.file.fsPath, 'utf8')).rules).toEqual([
    {vendor:'cisco-ios',site:'Sydney',expected:{syslog:['1.1.1.1','2.2.2.2']}},
  ]);
  expect(host.report().persistence).toMatchObject({unsaved:false, remembered:false, file:'candidate.json'});
  expect(host.report().canUndoApply).toBe(false);
  expect(host.links.size).toBe(0);
  expect(host.state()).toBe(newer);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'persistence',persistence:{file:'candidate.json'}});
  await host.edit('apply');
  expect(host.report().expected.syslog).toEqual(['203.0.113.5']);
  expect(host.report().persistence?.unsaved).toBe(true);
});

test('Save & apply never silently changes which exact file will be used next time', async () => {
  const host = setup(v2);
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  const remembered = Array.from(host.links);
  expect(remembered).toHaveLength(1);
  await host.stage(campusNtp);
  await host.edit('saveApply');
  expect(host.report().peerFile?.name).toBe('candidate.json');
  expect(host.report().persistence).toMatchObject({file:'candidate.json', nextScan:'imported.json', remembered:false});
  expect(Array.from(host.links)).toEqual(remembered);
  const candidate = host.output.file;
  host.output.file = host.source;
  await host.stage('203.0.113.9');
  await host.edit('saveCopy');
  expect(JSON.parse(readFileSync(host.source.fsPath,'utf8'))).toEqual(v2);
  writeFileSync(host.source.fsPath,JSON.stringify(v1));
  notification.answer = (_text, actions) => actions.find(action => action === 'Replace policy');
  await host.edit('saveApply');
  expect(JSON.parse(readFileSync(host.source.fsPath,'utf8'))).toEqual(v1);
  expect(host.report().peerFile?.name).toBe('candidate.json');
  writeFileSync(host.source.fsPath,JSON.stringify(v2));
  notification.answer = (_text, actions) => actions.find(action => action === 'Remember for this exact selection');
  await reportAction(host,'remember',{expectationsRevision:-1});
  expect(Array.from(host.links)).toEqual(remembered);
  await reportAction(host,'remember');
  expect(Array.from(host.links.values())).toEqual([{path:candidate.fsPath, digest:expect.stringMatching(/^[a-f0-9]{64}$/)}]);
  host.activate();
  await host.scan();
  await host.open(false);
  expect(host.state()).toMatchObject({file:'candidate.json',override:[campusNtp]});
});

test('copy and cancelled replacement leave the source and draft unchanged', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  const draft = host.state();
  const report = host.report();
  host.output.file = host.source;
  await host.edit('saveCopy');
  await host.edit('saveApply');
  patch(fake.window,'showSaveDialog',async () => undefined);
  await host.edit('saveApply');
  expect(JSON.parse(readFileSync(host.source.fsPath,'utf8'))).toEqual(v2);
  expect(host.state()).toBe(draft);
  expect(host.report()).toBe(report);
  expect(host.links.size).toBe(0);
});

test.each(['editor','report','direct','remembered','undo'])('retry from %s rechecks a verified save without opening a picker or rewriting', async from => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  const fromReport = from === 'report' || from === 'undo';
  if (fromReport || from === 'direct') await host.edit('apply');
  const before = host.report();
  const original = readFileSync(host.campus.fsPath,'utf8');
  let fail = true;
  patch(fake.workspace, 'findFiles', async () => {
    if (fail && existsSync(host.output.file.fsPath)) writeFileSync(host.campus.fsPath,'capture changed');
    return host.captures;
  });
  if (fromReport) await reportAction(host,'saveApplied');
  else await host.edit('saveApply');
  expect(host.report().peerFile).toEqual(before.peerFile);
  fail = false;
  writeFileSync(host.campus.fsPath, original);
  if (fromReport) {
    const pending = host.report();
    expect(pending).toMatchObject({canUndoApply:true,persistence:{retry:true,message:expect.stringContaining('Review unchanged')}});
    const saved = readFileSync(host.output.file.fsPath,'utf8');
    if (from === 'undo') notification.answer = (_text, actions) => actions.find(action => action === 'End retry and continue');
    await reportAction(host,'undoApply');
    expect(messages.at(-1)?.actions).toContain('End retry and continue');
    expect(readFileSync(host.output.file.fsPath,'utf8')).toBe(saved);
    if (from === 'undo') {
      expect(host.report().canUndoApply).toBe(false);
      expect(host.report().persistence?.retry).toBeFalsy();
      return;
    }
    expect(host.report()).toBe(pending);
  } else {
    expect(host.policyEditor().updates.at(-1)).toMatchObject({message:expect.stringContaining('Review unchanged')});
    if (from === 'editor' || from === 'remembered') {
      notification.answer = (_text, actions) => from === 'remembered'
        ? actions.find(action => action === 'Remember for this exact selection') : undefined;
      await reportAction(host, 'remember');
      expect(host.links.size).toBe(from === 'remembered' ? 1 : 0);
    }
    await host.edit('target', {target:{...host.state().target, dimension:'dns'}});
    expect(host.state().retryMessage).toContain('Review unchanged');
    host.policyEditor().close();
    await host.open(false);
    expect(host.state().retryMessage).toContain('Review unchanged');
    const warning = spyOn(fake.window,'showWarningMessage');
    restore.push(() => warning.mockRestore());
    for (const action of ['reload','import']) {
      await host.edit(action);
      expect(warning.mock.calls.at(-1)?.[1]).toMatchObject({modal:true,
        detail:expect.stringMatching(/ends Retry apply.*saved file stays/i)});
      expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'info',message:'Draft retained.'});
    }
  }
  const output = host.output.file.fsPath;
  const saved = readFileSync(output,'utf8');
  const retained = host.report().peerFile;
  const retryReview = host.report();
  await host.command('refreshConsistency');
  expect(host.report()).toBe(retryReview);
  expect(messages.at(-1)?.text).toMatch(/retry|unfinished/i);
  writeFileSync(output,JSON.stringify(v1));
  const retry = () => from === 'report' ? reportAction(host,'retryApplied') : host.edit('retryApply');
  await retry();
  expect(host.report().peerFile).toEqual(retained);
  expect(JSON.parse(readFileSync(output,'utf8'))).toEqual(v1);
  writeFileSync(output,saved);
  const stamp = statSync(output,{bigint:true});
  await retry();
  expect(host.output.options).toHaveLength(1);
  expect(statSync(output,{bigint:true}).mtimeNs).toBe(stamp.mtimeNs);
  expect(host.report().peerFile).toMatchObject({name:'candidate.json',modified:false});
  expect(host.links.size).toBe(from === 'remembered' ? 1 : 0);
});

test('the host never claims to have saved unverified bytes', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  const before = host.report();
  const open = fs.open;
  const spy = spyOn(fs,'open').mockImplementation(async (path,flags,mode) => {
    if (path === host.output.file.fsPath && existsSync(path)) writeFileSync(path,JSON.stringify(v1));
    return open(path,flags,mode);
  });
  restore.push(() => spy.mockRestore());
  await host.edit('saveApply');
  expect(host.report()).toBe(before);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error',message:expect.stringMatching(/could not verify/i)});
  expect(host.links.size).toBe(0);
  expect(host.state().override).toEqual([campusNtp]);
});

test.each([false,true])('approved replacement invalidates the old selection digest until remembered again (linked parent %s)', async linked => {
  const host = setup(v2);
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  const oldLink = Array.from(host.links);
  await host.stage(campusNtp);
  const root = dirname(host.source.fsPath);
  if (linked) symlinkSync(root, join(root, 'alias'), 'junction');
  host.output.file = linked ? uri(join(root,'alias','imported.json')) : host.source;
  notification.answer = (_text, actions) => actions.find(action => action === 'Replace policy');
  await host.edit('saveApply');
  expect(host.report().persistence).toMatchObject({remembered:false, canRemember:true, message:expect.stringMatching(/approval/)});
  expect(Array.from(host.links)).toEqual(oldLink);
  await host.command('refreshConsistency');
  expect(host.report().peerFile?.name).toBe('imported.json');
  host.activate();
  await host.scan();
  expect(host.report().peerFile).toBeUndefined();
  expect(messages.at(-1)?.text).toContain('linked policy changed');
});

test('a changed window default cannot silently bind stale requirements to another selection', async () => {
  const host = setup();
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'window');
  await host.open();
  await host.stage(campusNtp);
  host.output.file = host.source;
  notification.answer = (_text, actions) => actions.find(action => action === 'Replace policy');
  await host.edit('saveApply');
  expect(host.report().expected.ntp).toEqual([campusNtp]);
  await host.command('checkConsistency', host.campus);
  expect(host.report().policy).toBeUndefined();
  expect(host.report().expected).toEqual({});
  expect(messages.at(-1)?.text).toContain('window policy changed');
});

test('the default save target is fresh and a failed copy preserves an existing destination', async () => {
  const host = setup(v2);
  await host.scan();
  await host.open();
  const root = dirname(host.source.fsPath);
  const original = join(root, 'sentriflow-peers-policy.json');
  writeFileSync(original,'existing policy');
  host.output.file = uri(original);
  editors.documents = [{uri:host.output.file, isDirty:true}];
  await host.stage(campusNtp);
  const before = host.report();
  await host.edit('saveCopy');
  const suggested = host.output.options[0]?.defaultUri?.fsPath;
  expect(suggested).toBeDefined();
  expect(suggested).not.toBe(original);
  expect(existsSync(suggested!)).toBe(false);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error',message:expect.stringContaining('unsaved changes')});
  expect(host.report()).toBe(before);
  expect(readFileSync(original,'utf8')).toBe('existing policy');
  expect(host.state().override).toEqual([campusNtp]);
});

test('report save never substitutes another platform for retained requirements', async () => {
  const host = setup();
  const other = uri(join(dirname(host.source.fsPath),'router.rsc'));
  writeFileSync(other.fsPath, [
    '# RouterOS 7.20', '/system identity', 'set name=campus-router', '/ip dns', 'set servers=198.51.100.53',
    '/system ntp client', 'set enabled=yes', '/system ntp client servers', 'add address=198.51.100.10',
    '/ip ssh', 'set strong-crypto=yes',
  ].join('\n'));
  host.captures.push(other);
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  await host.edit('apply');
  host.captures.splice(0,2);
  await host.command('refreshConsistency');
  expect(host.report().expected.ntp).toEqual([campusNtp]);
  await reportAction(host,'saveApplied');
  expect(host.output.options).toHaveLength(1);
  expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8'))).toEqual({
    version:1, vendor:'cisco-ios', expected:{ntp:[campusNtp],dns:[]},
  });
});

test('cancelling refresh leaves a staged Site rule usable in the open editor', async () => {
  const host = await siteReview(3,2);
  const before = host.report();
  const staged = host.state();
  await reportAction(host,'refresh');
  expect(messages.at(-1)?.actions).toContain('Discard draft and continue');
  expect(host.report()).toBe(before);
  expect(host.policyEditor().updates.at(-1)).toBe(staged);
  await host.edit('saveCopy');
  expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8')).rules).toEqual([
    {vendor:'cisco-ios',site:'Sydney',expected:{syslog:['1.1.1.1','2.2.2.2']}},
  ]);
  await host.edit('apply');
  expect(host.report().fleet).toMatchObject({mismatched:3,untargeted:2});
});

test('refresh protects unfinished input and still validates captures before applying', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  const before = host.report();
  await host.edit('dirty', {dirty:true, input:{mode:'exact',text:campusNtp}});
  notification.answer = (_text, actions) => actions.find(action => action === 'Return to draft');
  writeFileSync(host.campus.fsPath, configuration('campus-01',oldNtp));
  await host.command('refreshConsistency');
  expect(host.report()).toBe(before);
  expect(messages.at(-1)?.actions).toContain('Return to draft');
  await host.stage(campusNtp);
  for (const action of ['apply', 'saveApply', 'saveCopy']) {
    await host.edit(action);
    expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'error',message:expect.stringMatching(/capture differs/i)});
    expect(host.report()).toBe(before);
    expect(existsSync(host.output.file.fsPath)).toBe(false);
  }
  writeFileSync(host.campus.fsPath, configuration('campus-01',campusNtp));
  await host.edit('saveCopy');
  expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8')).expected.ntp).toEqual([campusNtp]);
  notification.answer = (_text, actions) => actions.find(action => action === 'Discard draft and continue');
  await host.command('refreshConsistency');
  expect(host.report().revision).toBeGreaterThan(before.revision);
  expect(host.report().expected.ntp).toEqual([oldNtp]);
  expect(host.policyEditor()).toBeUndefined();
  await reportAction(host,'editPolicy');
  await host.policyEditor().receive({type:'ready'});
  expect(host.state().changes).toHaveLength(0);
});

test.each(['applyGroups','restoreLayout'])('%s protects a pending hierarchy before replacing the review', async action => {
  const host = setup();
  if (action === 'restoreLayout') {
    writeFileSync(join(dirname(host.source.fsPath), '.sentriflow-layout.json'), JSON.stringify({
      version:1, patterns:['{site}/{role}.*'], groupBy:['site','role'],
    }));
  }
  await host.scan();
  await host.open(false);
  await prepareDraft(host,'Create hierarchy');
  const before = host.report();
  if (action === 'applyGroups') await reportAction(host,'previewGroups',{by:'directory',requestId:1});
  await reportAction(host,action,{requestId:1});
  expect(messages.at(-1)?.actions).toContain('Return to draft');
  expect(host.report()).toBe(before);
  expect(host.state().pendingHierarchy).toBe(true);
  expect(host.policyEditor().updates.at(-1)?.type).toBe('state');
});

test('a cancelled rescan retains even an approved discard until a new review is ready', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  host.policyEditor().close();
  const before = host.report();
  notification.answer = (_text, actions) => actions.find(action => action === 'Discard draft and continue');
  patch(fake.window, 'withProgress', async () => undefined);
  await host.command('refreshConsistency');
  expect(host.report()).toBe(before);
  await host.open(false);
  expect(host.state().platform).toEqual([campusNtp]);
});

test('a failed policy import keeps the draft and the remembered policy intact', async () => {
  const host = setup();
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  await host.stage(campusNtp);
  const before = host.report();
  const links = Array.from(host.links);
  writeFileSync(host.output.file.fsPath,JSON.stringify(v1));
  patch(fake.window,'showOpenDialog',async () => [host.output.file]);
  notification.answer = (_text, actions) => {
    if (actions.includes('Apply policy')) writeFileSync(host.output.file.fsPath,'{}');
    return actions.find(action => action === 'Apply policy' || action === 'Discard draft and continue');
  };
  await host.command('importConsistencyPolicy');
  expect(messages.at(-1)?.text).toContain('Could not import policy');
  expect(Array.from(host.links)).toEqual(links);
  expect(host.report()).toBe(before);
  expect(host.state().platform).toEqual([campusNtp]);
  await host.edit('apply');
  expect(host.report().expected.ntp).toEqual([campusNtp]);
});

test.each(['import','detach'])('%s restores the binding if the draft changes while updating the link', async action => {
  const host = setup();
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  await host.stage(campusNtp);
  const before = host.report();
  const links = Array.from(host.links);
  expect(links).toHaveLength(1);
  writeFileSync(host.output.file.fsPath,JSON.stringify(v1));
  patch(fake.window,'showOpenDialog',async () => [host.output.file]);
  notification.answer = (_text, actions) => actions.find(item =>
    ['Discard draft and continue','Apply policy','Detach policy'].includes(item));
  const update = host.workspaceState.update;
  let writes = 0;
  patch(host.workspaceState,'update',async (key: string, value: unknown) => {
    await update(key,value);
    if (++writes === 1) await host.stage(branchNtp);
  });
  await host.command(action + 'ConsistencyPolicy');
  expect(writes).toBe(2);
  expect(Array.from(host.links)).toEqual(links);
  expect(host.report()).toBe(before);
  expect(host.state().platform).toEqual([branchNtp]);
  await host.edit('apply');
  expect(host.report().expected.ntp).toEqual([branchNtp]);
});

test('a scan cannot discard a newer edit made after the discard prompt', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  const before = host.report();
  notification.answer = (_text, actions) => actions.find(action => action === 'Discard draft and continue');
  patch(fake.workspace,'findFiles',async () => {
    await host.stage(branchNtp);
    return host.captures;
  });
  await host.command('refreshConsistency');
  expect(host.report()).toBe(before);
  expect(host.state().platform).toEqual([branchNtp]);
  expect(host.policyEditor().updates.at(-1)?.type).toBe('state');
});

test('refresh protects a closed unfinished edit before invalidating its capture selection', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  const previous = host.report();
  await host.edit('dirty', {dirty:true, input:{mode:'exact',text:campusNtp}});
  host.policyEditor().close();
  await host.command('refreshConsistency');
  expect(host.report().revision).toBe(previous.revision);
  await host.open(false);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'recover',input:{text:campusNtp}});
  await host.edit('dirty', {dirty:false});
  await host.command('refreshConsistency');
  expect(host.report().revision).toBeGreaterThan(previous.revision);
});

test('applying the original values restores the saved status in both surfaces', async () => {
  const host = setup();
  await host.scan();
  await host.open();
  await host.stage(campusNtp);
  await host.edit('apply');
  expect(host.state().persistence?.unsaved).toBe(true);
  await host.stage(oldNtp);
  await host.edit('apply');
  expect(host.state().persistence?.unsaved).toBe(false);
  expect(host.report().persistence?.unsaved).toBe(false);
  expect(host.policyEditor().updates.at(-1)).toMatchObject({type:'applied', matchesFile:true});
});

test('resume never promotes the representative device or a cleared picker to an explicit target', async () => {
  const host = setup();
  writeFileSync(host.source.fsPath, JSON.stringify(hierarchy));
  notification.answer = (_text, actions) => actions.find(action => ['Apply policy','Apply hierarchy'].includes(action));
  await host.scan();
  await host.command('importConsistencyPolicy');
  editors.active = undefined;
  quickPick.answer = items => items.find(item => item.dimension === 'ntp');
  await host.open(false);
  expect(host.state()).toMatchObject({explicitTarget:false, target:{hierarchyScope:'device'}});
  async function resume() {
    host.policyEditor().close();
    await reportAction(host,'editPolicy');
    await host.policyEditor().receive({type:'ready'});
  }
  await resume();
  expect(host.state().explicitTarget).toBe(false);
  await host.edit('precedence',{value:'site-wins'});
  await host.edit('apply');
  await resume();
  expect(host.state().explicitTarget).toBe(false);
  await host.edit('target',{target:{...host.state().target, hierarchyScope:'site'}});
  await host.edit('picker',{waitingFor:'role', siteGroup:host.state().target.group});
  await resume();
  expect(host.state()).toMatchObject({waitingFor:'role',explicitTarget:true});
  await host.edit('picker',{waitingFor:'role'});
  await host.edit('precedence',{value:'role-wins'});
  await host.edit('saveApply');
  await resume();
  expect(host.state()).toMatchObject({waitingFor:'role',explicitTarget:false});
  await host.command('refreshConsistency');
  await host.edit('reload');
  await resume();
  expect(host.state()).toMatchObject({waitingFor:'role',explicitTarget:false});
});

test.each(['retry','correct'])('a verified replacement followed by failed apply keeps the old review recoverable (%s)', async action => {
  const host = setup(v2);
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  const links = Array.from(host.links);
  const before = host.report().expected;
  await host.stage(campusNtp);
  const original = readFileSync(host.campus.fsPath);
  const previous = readFileSync(host.source.fsPath);
  let fail = true;
  patch(fake.workspace,'findFiles',async () => {
    if (fail && !readFileSync(host.source.fsPath).equals(previous)) writeFileSync(host.campus.fsPath,'capture changed');
    return host.captures;
  });
  notification.answer = (_text,actions) => actions.find(action => action === 'Replace policy');
  host.output.file = host.source;
  await host.edit('saveApply');
  expect(host.policyEditor().updates.at(-1)).toMatchObject({message:expect.stringContaining('Review unchanged')});
  expect(host.report().expected).toEqual(before);
  expect(host.report().persistence).toMatchObject({unsaved:true,remembered:false,canRemember:false,approvalNeeded:true});
  expect(Array.from(host.links)).toEqual(links);
  fail = false;
  writeFileSync(host.campus.fsPath, original);
  const verified = readFileSync(host.source.fsPath);
  const stamp = statSync(host.source.fsPath,{bigint:true}).mtimeNs;
  if (action === 'retry') {
    await host.edit('retryApply');
    expect(host.report().persistence).toMatchObject({unsaved:false, remembered:false,approvalNeeded:true});
    expect(host.output.options).toHaveLength(1);
    expect(statSync(host.source.fsPath,{bigint:true}).mtimeNs).toBe(stamp);
  } else {
    await host.stage(branchNtp);
    expect(host.state().persistence?.unsaved).toBe(true);
    host.output.file = uri(join(dirname(host.source.fsPath),'corrected.json'));
    writeFileSync(host.source.fsPath,previous);
    await host.edit('saveApply');
    expect(existsSync(host.output.file.fsPath)).toBe(false);
    writeFileSync(host.source.fsPath,verified);
    await host.edit('saveApply');
    expect(host.report().persistence).toMatchObject({unsaved:false,file:'corrected.json', remembered:false,approvalNeeded:true});
    expect(JSON.parse(readFileSync(host.output.file.fsPath,'utf8')).platforms['cisco-ios'].groups.campus.ntp).toEqual([branchNtp]);
  }
  expect(Array.from(host.links)).toEqual(links);
  expect(readFileSync(host.source.fsPath)).toEqual(verified);
});

test('one-off import after replacing a remembered file does not reapprove the next scan', async () => {
  const host = setup(v2);
  await host.scan();
  quickPick.answer = items => items.find(item => item.mode === 'selection');
  await host.open();
  const remembered = Array.from(host.links);
  await host.stage(campusNtp);
  const fresh = host.output.file;
  host.output.file = host.source;
  notification.answer = (_text, actions) => actions.find(action => ['Replace policy','Apply policy','Apply groups'].includes(action));
  await host.edit('saveApply');
  quickPick.answer = items => items.find(item => item.mode === 'review');
  await host.edit('import');
  await host.stage(branchNtp);
  host.output.file = fresh;
  await host.edit('saveApply');
  expect(host.report().persistence).toMatchObject({file:'candidate.json', nextScan:'imported.json', remembered:false, approvalNeeded:true});
  expect(Array.from(host.links)).toEqual(remembered);
});
