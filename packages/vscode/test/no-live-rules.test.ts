/**
 * The extension takes no live rules and exports no API: activate() returns
 * nothing, no source names the removed registration API, and a scan runs the
 * built-in rules plus the custom JSON rule files only. Runs on the fake
 * `vscode` module in fake-vscode.ts.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { env, fake, messages, resetFake, scopes } from './fake-vscode';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { JsonRule } from '@sentriflow/core';

const PKG_DIR = join(import.meta.dir, '..');
const SRC_DIR = join(PKG_DIR, 'src');

const disposable = { dispose(): void {} };
const event = (): typeof disposable => disposable;
const win = fake.window as unknown as Record<string, unknown>;
const ws = fake.workspace as unknown as Record<string, unknown>;
const langs = fake.languages as unknown as Record<string, unknown>;
const cmds = fake.commands as unknown as Record<string, unknown>;

/** What this file adds to the fake, put back after the tests. */
const saved: { target: Record<string, unknown>; key: string; had: boolean; value: unknown }[] = [];
function patch(target: Record<string, unknown>, key: string, value: unknown): void {
  saved.push({ target, key, had: Object.prototype.hasOwnProperty.call(target, key), value: target[key] });
  target[key] = value;
}
patch(cmds, 'registerCommand', () => disposable);
patch(win, 'createStatusBarItem', () => ({ show() {}, hide() {}, dispose() {}, text: '', tooltip: '', command: '' }));
patch(win, 'createTreeView', () => ({
  dispose() {},
  onDidChangeVisibility: event,
  onDidChangeSelection: event,
  description: '',
  message: '',
}));
patch(win, 'registerWebviewViewProvider', () => disposable);
patch(win, 'onDidChangeActiveTextEditor', event);
patch(win, 'onDidChangeVisibleTextEditors', event);
for (const name of [
  'onDidChangeTextDocument',
  'onDidCloseTextDocument',
  'onDidOpenTextDocument',
  'onDidSaveTextDocument',
  'onDidChangeWorkspaceFolders',
]) {
  patch(ws, name, event);
}
patch(ws, 'createFileSystemWatcher', () => ({ onDidChange: event, onDidCreate: event, onDidDelete: event, dispose() {} }));
patch(langs, 'createDiagnosticCollection', () => ({
  set() {},
  delete() {},
  clear() {},
  dispose() {},
  get: () => undefined,
  forEach() {},
}));

const extension = await import('../src/extension');
const { disposeState, getState, isStateInitialized } = await import('../src/state/context');
const { getAllRules } = await import('../src/services/ruleManager');
const { allRules, getRulesByVendor } = await import('@sentriflow/rules-default');

const state = new Map<string, unknown>();
function context(): Record<string, unknown> {
  return {
    subscriptions: [],
    extension: { id: 'sentriflow.sentriflow-vscode' },
    extensionUri: { fsPath: PKG_DIR },
    extensionPath: PKG_DIR,
    globalStorageUri: { fsPath: join(PKG_DIR, 'test', '.no-global-storage') },
    globalState: {
      get: (key: string, fallback?: unknown) => (state.has(key) ? state.get(key) : fallback),
      update: async (key: string, value: unknown) => {
        state.set(key, value);
      },
      keys: () => [...state.keys()],
      setKeysForSync() {},
    },
    // the first-run prompts count as already answered
    workspaceState: { get: () => true, update: async () => {}, keys: () => [] },
  };
}

let returned: unknown = 'not run';

beforeAll(async () => {
  resetFake();
  env.folderOpen = false;
  if (isStateInitialized()) disposeState();
  returned = extension.activate(context() as never);
  // the first-run steps and the custom rules loader finish after activate() returns
  await new Promise((resolve) => setTimeout(resolve, 50));
});

afterAll(() => {
  try {
    extension.deactivate();
  } catch {
    // nothing to clean up
  }
  if (isStateInitialized()) disposeState();
  for (const { target, key, had, value } of saved.reverse()) {
    if (had) target[key] = value;
    else delete target[key];
  }
});

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith('.ts') ? [path] : [];
  });
}

const CUSTOM: JsonRule = {
  id: 'CUST-ONLY-1',
  vendor: 'cisco-ios',
  category: 'A',
  metadata: { level: 'warning', obu: 't', owner: 't' },
  check: { type: 'match', pattern: 'zz' },
} as JsonRule;

function useCustomRules(rules: JsonRule[]): void {
  (getState() as unknown as { customRulesLoader: unknown }).customRulesLoader = {
    getRules: () => rules,
    getRulesForDisplay: () => rules,
  };
}

describe('the extension takes no live rules', () => {
  test('the extension exports nothing', () => {
    // activation finished (a failed one also returns nothing)
    expect(isStateInitialized()).toBe(true);
    expect(messages.filter((m) => m.kind === 'error')).toEqual([]);
    expect(returned).toBeUndefined();
    expect(Object.keys(extension)).not.toContain('registerRulePack');
  });

  test('no source file names the removed API', () => {
    const banned = ['registerRulePack', 'registerRules', 'registeredPacks', 'unregisterRulePack', 'apiRateLimiter'];
    const found: string[] = [];
    for (const file of sourceFiles(SRC_DIR)) {
      const text = readFileSync(file, 'utf8');
      for (const word of banned) if (text.includes(word)) found.push(`${file}: ${word}`);
    }
    expect(found).toEqual([]);
  });

  test('rules come from the built-in set and the custom rule files only', () => {
    const builtIn = getRulesByVendor('cisco-ios').map((r) => r.id);
    expect(builtIn.length).toBeGreaterThan(0);
    useCustomRules([]);
    expect(getAllRules('cisco-ios').map((r) => r.id)).toEqual(builtIn);
    useCustomRules([CUSTOM]);
    expect(getAllRules('cisco-ios').map((r) => r.id)).toEqual([...builtIn, 'CUST-ONLY-1']);
    expect(getAllRules().length).toBe(allRules.length + 1);
  });

  test('a packOverrides entry for a pack that no longer exists is ignored', () => {
    useCustomRules([]);
    const before = getAllRules('cisco-ios').map((r) => r.id);
    scopes.workspace['packOverrides'] = { acme: { disabledVendors: ['cisco-ios'] } };
    scopes.workspace['blockedPacks'] = ['acme'];
    const packs = getState().rulesTreeProvider.getChildren(undefined).filter((n) => n.itemType === 'pack');
    expect(packs.map((n) => n.packName)).toEqual(['sf-default']);
    expect(getAllRules('cisco-ios').map((r) => r.id)).toEqual(before);
  });
});

describe('settings left behind by the removed API', () => {
  test('a blockedPacks value left in settings changes nothing', () => {
    useCustomRules([]);
    scopes.workspace['packOverrides'] = {};
    scopes.workspace['blockedPacks'] = ['sf-default', 'Custom Rules', 'acme'];
    const ids = getAllRules('cisco-ios').map((r) => r.id);
    expect(ids).toEqual(getRulesByVendor('cisco-ios').map((r) => r.id));
    const packs = getState().rulesTreeProvider.getChildren(undefined).filter((n) => n.itemType === 'pack');
    expect(packs.map((n) => [n.packName, n.state])).toEqual([['sf-default', 'enabled']]);
  });
});
