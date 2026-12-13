import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { editors, env, quickPick, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';

const { cmdSelectVendor } = await import('../src/commands/rules');
const { onActiveEditorChange, onDocumentClose } = await import('../src/handlers/events');
const { runScan } = await import('../src/services/scanner');
const { forgetEditor } = await import('../src/services/recentEditor');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');
const { IncrementalParser, RuleEngine } = await import('@sentriflow/core');

const IOS = 'Building configuration...\nhostname edge\n!\ninterface Gi0/0\n';
const JUNOS = 'system {\n    host-name edge;\n}\n';
const UNKNOWN = 'notes for the maintenance window\n';
const diagnostics = new Map<string, unknown[]>();
let previous: ExtensionState | undefined;

function open(path: string, text: string) {
  const uri = { scheme: 'file', fsPath: path, toString: () => `file://${path}` };
  const document = {
    uri,
    fileName: path,
    languageId: 'network-config',
    version: 1,
    isClosed: false,
    lineCount: text.split('\n').length,
    getText: () => text,
    lineAt: (line: number) => ({ range: { start: { line, character: 0 } } }),
  };
  const editor = { document };
  editors.documents.push(document);
  editors.tabs.push(uri);
  activate(editor);
  return editor;
}

type Editor = ReturnType<typeof open>;

function activate(editor: Editor): void {
  editors.active = editor;
  onActiveEditorChange(editor as never);
}

function scan(editor: Editor): void {
  runScan(editor.document as never, true);
}

const vendorItem = () => getState().vendorStatusBarItem;
const mainItem = () => getState().statusBarItem;
const pick = (id: string) => quickPick.shown.find((item) => item['vendorId'] === id);

beforeEach(() => {
  previous = isStateInitialized() ? getState() : undefined;
  if (previous) disposeState();
  resetFake();
  env.folderOpen = false;
  diagnostics.clear();

  initState({
    context: { workspaceState: { update: async () => undefined } },
    outputChannel: { appendLine() {} },
    diagnosticCollection: {
      set: (uri: { toString(): string }, list: unknown[]) => diagnostics.set(uri.toString(), list),
      get: (uri: { toString(): string }) => diagnostics.get(uri.toString()),
      has: (uri: { toString(): string }) => diagnostics.has(uri.toString()),
      delete: (uri: { toString(): string }) => diagnostics.delete(uri.toString()),
    },
    statusBarItem: {},
    vendorStatusBarItem: { show() {}, hide() {} },
    ipAddressesTreeProvider: { updateFromDocument() {} },
    rulesTreeProvider: { getPackRules: () => [] },
    defaultPack: { name: 'sf-default', version: '0', publisher: '', priority: 0, rules: [] },
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    incrementalParser: new IncrementalParser(),
    engine: new RuleEngine(),
    rulesVersion: 0,
    currentRuleMap: new Map(),
    currentVendor: null,
    documentVendorOverrides: new Map(),
    scanVersions: new Map(),
    debounceTimers: new Map(),
    suppressionManager: new SuppressionManager(),
  } as unknown as ExtensionState);
});

afterEach(() => {
  for (const document of editors.documents) onDocumentClose(document as never);
  forgetEditor();
  disposeState();
  if (previous) initState(previous);
});

describe('vendor selection for the current configuration', () => {
  it('shows the detected platform on the bar and in the picker', async () => {
    scan(open('/work/edge.cfg', JUNOS));
    expect(vendorItem().text).toContain('Juniper JunOS (detected)');
    await cmdSelectVendor();
    expect(pick('auto')).toMatchObject({
      label: expect.stringContaining('$(check)'),
      description: expect.stringContaining('Juniper JunOS'),
    });
  });

  it('shows a file override and restores the workspace default when cleared', async () => {
    scopes.user.defaultVendor = 'juniper-junos';
    scopes.workspace.defaultVendor = 'cisco-ios';
    const editor = open('/work/edge.cfg', IOS);
    getState().documentVendorOverrides.set(editor.document.uri.toString(), 'juniper-junos');
    scan(editor);
    expect(vendorItem().text).toContain('Juniper JunOS (file override)');

    quickPick.answer = (items) => items.find((item) => item['vendorId'] === 'auto');
    await cmdSelectVendor();

    expect(pick('juniper-junos')?.label).toContain('$(check)');
    expect(pick('auto')).toMatchObject({
      label: 'Use Default Vendor',
      description: expect.stringContaining('Cisco IOS'),
    });
    expect(getState().incrementalParser.getCachedVendor(editor.document.uri.toString())?.id).toBe('cisco-ios');
    expect(vendorItem().text).toContain('Cisco IOS/IOS-XE (workspace default)');
    expect(scopes.user.defaultVendor).toBe('juniper-junos');
    expect(scopes.workspace.defaultVendor).toBe('cisco-ios');
  });

  it('offers file-specific recovery after returning to an undetected configuration', () => {
    const notes = open('/work/notes.cfg', UNKNOWN);
    scan(notes);
    scan(open('/work/edge.cfg', JUNOS));
    activate(notes);

    expect(vendorItem().text).toContain('Choose Vendor');
    expect(vendorItem().command).toMatchObject({
      command: 'sentriflow.selectVendor',
      arguments: [notes.document.uri],
    });
    expect(mainItem().text).toContain('no vendor');
  });

  it('scans an explicitly named background file without changing the active file status', async () => {
    const notes = open('/work/notes.cfg', UNKNOWN);
    scan(notes);
    scan(open('/work/edge.cfg', JUNOS));
    const text = vendorItem().text;
    const main = mainItem().text;

    quickPick.answer = (items) => items.find((item) => item['vendorId'] === 'cisco-ios');
    await cmdSelectVendor(notes.document.uri);

    expect(getState().documentVendorOverrides.get(notes.document.uri.toString())).toBe('cisco-ios');
    expect(vendorItem().text).toBe(text);
    expect(mainItem().text).toBe(main);
    expect(getState().currentVendor?.id).toBe('juniper-junos');
  });
});
