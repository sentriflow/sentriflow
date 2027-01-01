import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ExtensionContext, Memento, Uri } from 'vscode';
import { editors, fake, messages, notification, quickPick, resetFake } from './fake-vscode';

const { PolicyBindings } = await import('../src/consistency/policyImport');
const { registerConsistency } = await import('../src/consistency/review');
const consistencyCommand = await import('../src/commands/checkConsistency');
const restore: (() => void)[] = [];

function patch(target: object, key: string, value: unknown): void {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { value, configurable: true, writable: true });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

function uri(path: string, authority = ''): Uri {
  return { scheme: 'file', path, fsPath: path, authority, toString: () => `file://${authority}${path}` } as Uri;
}

let directory: string;
let policyPath: string;
let selection: Uri[];
const policyText = JSON.stringify({ version: 1, vendor: 'cisco-ios', expected: { ntp: ['192.0.2.10'] } });
function setup() {
  const links = new Map<string, unknown>();
  const storage = {
    keys: () => [...links.keys()],
    get: (key: string) => links.get(key),
    update: async (key: string, value: unknown) => {
      if (value === undefined) links.delete(key);
      else links.set(key, value);
    },
  };
  return { links, storage, bindings: new PolicyBindings(storage as Memento) };
}

beforeEach(() => {
  resetFake();
  directory = mkdtempSync(join(tmpdir(), 'sentriflow-policy-files-'));
  policyPath = join(directory, 'policy.json');
  writeFileSync(policyPath, policyText);
  selection = [uri(join(directory, 'capture.cfg'))];
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.env, 'remoteName', undefined);
  patch(fake.window, 'showOpenDialog', async () => [uri(policyPath)]);
  patch(fake.workspace, 'asRelativePath', (file: Uri) => file.path.split('/').at(-1));
  quickPick.answer = items => items[1];
  notification.answer = (_text, actions) => actions.find(action => action === 'Apply policy');
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  rmSync(directory, { recursive: true, force: true });
});

test.each([
  'untrusted workspace',
  'remote host',
  'remote configuration',
])('rejects import before opening a picker with %s', async environment => {
  const { bindings } = setup();
  if (environment === 'untrusted workspace') patch(fake.workspace, 'isTrusted', false);
  if (environment === 'remote host') patch(fake.env, 'remoteName', 'ssh-remote');
  if (environment === 'remote configuration') selection = [uri(selection[0]!.path, 'server')];
  patch(fake.window, 'showOpenDialog', async () => { throw new Error('Unexpected file picker'); });
  await expect(bindings.prepareImport(selection)).rejects.toThrow(/trusted local workspace/);
});

test('rejects a remote authority, UNC path and final symlink before showing policy choices', async () => {
  const { bindings } = setup();
  for (const file of [uri(policyPath, 'server'), uri('//server/share/policy.json'), uri('\\\\server\\share\\policy.json')]) {
    patch(fake.window, 'showOpenDialog', async () => [file]);
    await expect(bindings.prepareImport(selection)).rejects.toThrow(/local JSON policy file/);
  }

  const symlink = join(directory, 'alias.json');
  symlinkSync(policyPath, symlink);
  patch(fake.window, 'showOpenDialog', async () => [uri(symlink)]);
  await expect(bindings.prepareImport(selection)).rejects.toThrow(/regular JSON file/);
  expect(quickPick.shown).toEqual([]);
});

test('rechecks the environment after the picker and approval and rechecks the approved bytes on apply', async () => {
  const { bindings, links } = setup();
  patch(fake.window, 'showOpenDialog', async () => {
    patch(fake.env, 'remoteName', 'ssh-remote');
    return [uri(policyPath)];
  });
  await expect(bindings.prepareImport(selection)).rejects.toThrow(/trusted local workspace/);

  patch(fake.env, 'remoteName', undefined);
  patch(fake.window, 'showOpenDialog', async () => [uri(policyPath)]);
  const request = await bindings.prepareImport(selection);
  expect(request?.policy.name).toBe('policy.json');
  patch(fake.workspace, 'isTrusted', false);
  await expect(bindings.apply(request!)).rejects.toThrow(/trusted local workspace/);
  patch(fake.workspace, 'isTrusted', true);
  writeFileSync(policyPath, policyText.replace('192.0.2.10', '192.0.2.11'));
  await expect(bindings.apply(request!)).rejects.toThrow(/Policy file changed/);
  expect(links.size).toBe(0);

  patch(fake.window, 'showInformationMessage', async () => {
    patch(fake.workspace, 'isTrusted', false);
    return 'Apply policy';
  });
  await expect(bindings.prepareImport(selection)).rejects.toThrow(/trusted local workspace/);
});

test('skips saved links outside a trusted local scope and rejects an unsafe persisted path', async () => {
  const { bindings, links } = setup();
  await bindings.apply((await bindings.prepareImport(selection))!);
  expect(await bindings.resolve(selection)).toMatchObject({ mode: 'selection', expected: { ntp: ['192.0.2.10'] } });
  const [key, link] = [...links][0]!;
  links.set(key, { ...(link as object), path: '//server/private/policy.json' });
  const firstMessageCount = messages.length;
  patch(fake.workspace, 'isTrusted', false);
  expect(await bindings.resolve(selection)).toBeUndefined();
  expect(messages).toHaveLength(firstMessageCount);
  patch(fake.workspace, 'isTrusted', true);
  expect(await bindings.resolve(selection)).toBeUndefined();
  expect(messages.at(-1)?.text).toMatch(/linked policy changed or is unavailable/);
  expect(messages.at(-1)?.text).not.toContain('server/private');
});

test('restores the prior binding if trust changes while storage is updating', async () => {
  const { bindings, links, storage } = setup();
  const request = (await bindings.prepareImport(selection))!;
  const update = storage.update;
  patch(storage, 'update', async (key: string, value: unknown) => {
    await update(key, value);
    if (value) patch(fake.workspace, 'isTrusted', false);
  });
  await expect(bindings.apply(request)).rejects.toThrow(/trusted local workspace/);
  expect(links.size).toBe(0);
});

test.each(['selection','window'] as const)('a failed %s recheck requires approval until the original bytes are verified', async mode => {
  const { bindings } = setup();
  quickPick.answer = items => items.find(item => item.mode === mode);
  await bindings.apply((await bindings.prepareImport(selection))!);
  writeFileSync(policyPath, policyText.replace('192.0.2.10','192.0.2.11'));
  expect(await bindings.resolve(selection)).toBeUndefined();
  expect(bindings.describe(selection)).toMatchObject({approvalNeeded:true, remembered:false});
  expect(bindings.describe(selection).message).toContain('approval');
  expect(await bindings.resolve(selection)).toBeUndefined();
  writeFileSync(policyPath, policyText);
  const verified = await bindings.resolve(selection);
  expect(verified?.mode).toBe(mode);
  expect(bindings.describe(selection,verified).approvalNeeded).toBeUndefined();
});

test('cancelling a dirty import stops before scope selection and edits after approval block attachment', async () => {
  const { bindings,links } = setup();
  const dirty = {uri:uri(policyPath),isDirty:true};
  editors.documents = [dirty];
  expect(await bindings.prepareImport(selection)).toBeUndefined();
  expect(messages.at(-1)?.text).toContain('unsaved changes');
  expect(quickPick.shown).toEqual([]);
  editors.documents = [];
  const approved = (await bindings.prepareImport(selection))!;
  editors.documents = [dirty];
  await expect(bindings.apply(approved)).rejects.toThrow(/unsaved changes/);
  expect(links.size).toBe(0);
  editors.documents = [];
  await bindings.apply(approved);
  editors.documents = [dirty];
  expect(await bindings.resolve(selection)).toBeUndefined();
  expect(bindings.describe(selection).approvalNeeded).toBe(true);
  expect(links.size).toBe(1);
});

test('explicitly choosing the saved copy pins its bytes for this report only', async () => {
  const { bindings, links } = setup();
  editors.documents = [{ uri: uri(policyPath), isDirty: true }];
  notification.answer = (_text, actions) => actions.find(action =>
    action === 'Use saved copy' || action === 'Apply policy');
  const request = (await bindings.prepareImport(selection))!;
  expect(quickPick.shown).toEqual([]);
  expect(request.policy).toMatchObject({ mode: 'review', expected: { ntp: ['192.0.2.10'] } });
  await bindings.apply(request);
  expect(links.size).toBe(0);
  expect(bindings.describe(selection, request.policy)).toMatchObject({
    remembered: false, canRemember: false, message: expect.stringContaining('unsaved changes'),
  });
  editors.documents = [];
  expect(bindings.describe(selection, request.policy).canRemember).toBe(true);
  writeFileSync(policyPath, policyText.replace('192.0.2.10', '192.0.2.11'));
  await expect(bindings.apply(request)).rejects.toThrow(/file changed/);
});

test('an explicit saved copy cannot grant a remembered link permission for dirty input', async () => {
  const { bindings, links } = setup();
  await bindings.apply((await bindings.prepareImport(selection))!);
  const original = [...links.values()];
  editors.documents = [{ uri: uri(policyPath), isDirty: true }];
  notification.answer = (_text, actions) => actions.find(action =>
    action === 'Use saved copy' || action === 'Apply policy');
  const copy = (await bindings.prepareImport(selection))!;
  await bindings.apply(copy);
  expect(copy.policy.mode).toBe('review');
  expect(bindings.describe(selection, copy.policy)).toMatchObject({ remembered: false, approvalNeeded: true });
  expect([...links.values()]).toEqual(original);
  expect(await bindings.resolve(selection)).toBeUndefined();
  editors.documents = [];
  const verified = await bindings.resolve(selection);
  expect(bindings.describe(selection, verified).remembered).toBe(true);
});

test('a completed save during link storage rolls back the new link', async () => {
  const { bindings, storage, links } = setup();
  const request = (await bindings.prepareImport(selection))!;
  const update = storage.update;
  patch(storage, 'update', async (key: string, value: unknown) => {
    await update(key, value);
    if (value) writeFileSync(policyPath, policyText.replace('192.0.2.10', '192.0.2.11'));
  });
  await expect(bindings.apply(request)).rejects.toThrow(/file changed/);
  expect(links.size).toBe(0);
});

test('a dirty edit during link storage rolls back the new link', async () => {
  const {bindings,storage,links} = setup();
  const request = (await bindings.prepareImport(selection))!;
  const update = storage.update;
  patch(storage,'update',async (key:string, value:unknown) => {
    await update(key,value);
    if (value) editors.documents = [{uri:uri(policyPath),isDirty:true}];
  });
  await expect(bindings.apply(request)).rejects.toThrow(/unsaved changes/);
  expect(links.size).toBe(0);
});

test('forgetting a failed link clears the next scan warning', async () => {
  const {bindings} = setup();
  await bindings.apply((await bindings.prepareImport(selection))!);
  writeFileSync(policyPath,'{}');
  notification.answer = (_text,actions) => actions.find(action => action === 'Forget link');
  expect(await bindings.resolve(selection)).toBeUndefined();
  expect(bindings.describe(selection).nextScan).toBeUndefined();
  expect(bindings.describe(selection).approvalNeeded).toBeUndefined();
});

test('cancelling policy approval leaves the selection link untouched', async () => {
  const { bindings, links } = setup();
  notification.answer = () => undefined;
  expect(await bindings.prepareImport(selection)).toBeUndefined();
  expect(links.size).toBe(0);
});

async function setupExport() {
  const scan = spyOn(consistencyCommand, 'cmdCheckConsistency').mockResolvedValue({
    generatedAt: '2026-07-01T00:00:00Z', scope: selection, sources: new Map(), skipped: 0,
    report: { groups: [{ group: 'access', vendor: 'cisco-ios', devices: 1, checks: [] }], excluded: [] },
  });
  const output = spyOn(consistencyCommand, 'printConsistency').mockImplementation(() => {});
  restore.push(() => scan.mockRestore(), () => output.mockRestore());
  const commands = new Map<string, (...args: unknown[]) => Promise<void>>();
  const disposable = { dispose() {} };
  patch(fake.commands, 'registerCommand', (name: string, callback: (...args: unknown[]) => Promise<void>) => {
    commands.set(name, callback);
    return disposable;
  });
  patch(fake.window, 'registerTreeDataProvider', () => disposable);
  let receive!: (message: unknown) => Promise<void>;
  let close!: () => void;
  let update!: { revision: number; expectationsRevision: number };
  patch(fake.window, 'createWebviewPanel', () => ({
    dispose: () => close(), reveal() {}, onDidDispose: (handler: () => void) => { close = handler; },
    webview: {
      postMessage: (payload: typeof update) => { update = payload; },
      onDidReceiveMessage: (handler: typeof receive) => { receive = handler; return disposable; },
    },
  }));
  const subscriptions: { dispose(): void }[] = [];
  const { storage } = setup();
  registerConsistency({ subscriptions, workspaceState: storage } as unknown as ExtensionContext);
  restore.push(() => subscriptions.forEach(subscription => subscription.dispose()));
  await commands.get('sentriflow.checkConsistency')!(undefined, selection);
  await receive({ type: 'ready' });
  await commands.get('sentriflow.importConsistencyPolicy')!();
  const exportPolicy = async (revision = update.revision) => {
    const request = { requestId: 5, mode: 'selected', revision, expectationsRevision: update.expectationsRevision };
    await receive({ type: 'previewPeerExport', ...request });
    await receive({ type: 'export', ...request });
  };
  return { exportPolicy, close: () => close() };
}

test('exports and replaces approved JSON and rejects stale previews and unsafe destinations', async () => {
  const { exportPolicy } = await setupExport();
  const output = join(directory, 'export.json');
  let target = uri(output);
  let pickerCalls = 0;
  patch(fake.window, 'showSaveDialog', async () => { pickerCalls++; return target; });
  await exportPolicy(0);
  expect(pickerCalls).toBe(0);
  for (const unsafe of [uri(output, 'server'), uri('//server/share/export.json'), uri(output.replace('.json', '.html'))]) {
    target = unsafe;
    await exportPolicy();
    expect(messages.at(-1)?.text).toMatch(/local JSON file/);
  }
  target = uri(output);
  await exportPolicy();
  expect(JSON.parse(readFileSync(output, 'utf8'))).toEqual(JSON.parse(policyText));
  writeFileSync(output, 'previous export');
  await exportPolicy();
  expect(messages.at(-1)?.text).toMatch(/Policy saved/);
  expect(JSON.parse(readFileSync(output, 'utf8'))).toEqual(JSON.parse(policyText));
  target = uri(join(directory, '.sentriflow-layout.json'));
  writeFileSync(target.fsPath, 'saved layout');
  await exportPolicy();
  expect(messages.at(-1)?.text).toMatch(/repository layout/);
  expect(readFileSync(target.fsPath, 'utf8')).toBe('saved layout');
});

test.each(['panel closed', 'trust revoked', 'remote host'])('abandons the policy save for %s during the save dialog', async reason => {
  const { exportPolicy, close } = await setupExport();
  const output = join(directory, 'export.json');
  patch(fake.window, 'showSaveDialog', async () => {
    if (reason === 'panel closed') close();
    if (reason === 'trust revoked') patch(fake.workspace, 'isTrusted', false);
    if (reason === 'remote host') patch(fake.env, 'remoteName', 'ssh-remote');
    return uri(output);
  });
  await exportPolicy();
  expect(existsSync(output)).toBe(false);
  expect(messages.at(-1)?.text).toMatch(/preview changed|trusted local workspace/);
});

test('removes JSON if the policy preview closes while the file is closing', async () => {
  const { exportPolicy, close } = await setupExport();
  const output = join(directory, 'export.json');
  patch(fake.window, 'showSaveDialog', async () => uri(output));
  const open = fs.open;
  const spy = spyOn(fs, 'open').mockImplementation(async (path, flags, mode) => {
    const file = await open(path, flags, mode);
    if (path === output) {
      const closeFile = file.close.bind(file);
      file.close = async () => {
        await closeFile();
        close();
      };
    }
    return file;
  });
  restore.push(() => spy.mockRestore());
  await exportPolicy();
  expect(existsSync(output)).toBe(false);
  expect(messages.at(-1)?.text).toMatch(/preview changed/);
});
