/**
 * The Get Started walkthrough (`contributes.walkthroughs`, id
 * `sentriflow.welcome`): its steps, their markdown pages, the commands their
 * buttons run, the completion events VS Code accepts, and the
 * "SentriFlow: Get Started" command that opens it, once by itself on the
 * first activation (src/services/firstRun.ts).
 *
 * The last part activates the real extension against the fake `vscode`
 * module, with a small model of an editor group: the walkthrough opens as a
 * preview tab and replaces the group's preview tab unless it was pinned
 * (VS Code's editor group behaviour).
 */
import { afterAll, describe, expect, test } from 'bun:test';
import {
  editors,
  env,
  executed,
  executedArgs,
  fake,
  messages,
  quickPick,
  resetFake,
} from './fake-vscode';
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, join, normalize, relative } from 'node:path';
import { tmpdir } from 'node:os';
import { FRAMEWORK_BANNED } from '../../site/src/lib/text';
import { NOTE_BANNED } from '../../../scripts/site-data/frameworks';
import {
  WALKTHROUGH_ID,
  WALKTHROUGH_SHOWN_KEY,
  shouldOpenWalkthrough,
  walkthroughRef,
} from '../src/services/firstRun';

interface Step {
  id: string;
  title: string;
  description?: string;
  media: { markdown?: string; image?: unknown; svg?: unknown };
  completionEvents?: string[];
}

interface Walkthrough {
  id: string;
  title: string;
  description: string;
  steps: Step[];
}

interface MenuEntry {
  command: string;
  when?: string;
  group?: string;
}

const PKG_DIR = join(import.meta.dir, '..');
const WALKTHROUGH_DIR = join(PKG_DIR, 'walkthrough');
const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
  contributes: {
    commands: { command: string; title: string; category?: string; icon?: string }[];
    configuration: { properties: Record<string, unknown> };
    menus: Record<string, MenuEntry[] | undefined>;
    views: Record<string, { id: string }[] | undefined>;
    walkthroughs?: Walkthrough[];
  };
};

const walkthrough = pkg.contributes.walkthroughs?.find((w) => w.id === WALKTHROUGH_ID);
if (walkthrough === undefined) throw new Error(`no walkthrough ${WALKTHROUGH_ID} in package.json`);
const steps = walkthrough.steps;

/** The text of a step's markdown page. */
function page(step: Step): string {
  const path = step.media.markdown;
  if (path === undefined) throw new Error(`step ${step.id} has no markdown page`);
  return readFileSync(join(PKG_DIR, path), 'utf8');
}

const commandIds = new Set(pkg.contributes.commands.map((c) => c.command));
const viewIds = new Set(Object.values(pkg.contributes.views).flatMap((views) => (views ?? []).map((v) => v.id)));
const settingKeys = new Set(Object.keys(pkg.contributes.configuration.properties));

/** VS Code commands the walkthrough uses. */
const BUILT_IN_COMMANDS = new Set([
  'workbench.action.files.openFile',
  'workbench.action.files.newUntitledFile',
  'workbench.action.openSettings',
]);

/** A declared command, a VS Code command above, or the `<view id>.focus` command VS Code generates for a view. */
function isKnownCommand(id: string): boolean {
  if (commandIds.has(id) || BUILT_IN_COMMANDS.has(id)) return true;
  return id.endsWith('.focus') && viewIds.has(id.slice(0, -'.focus'.length));
}

/** Every `command:` link (id and decoded arguments) in a text. */
function commandLinks(text: string): { id: string; args: unknown }[] {
  return Array.from(text.matchAll(/\]\(command:([^)?\s]+)(?:\?([^)\s]*))?\)/g), (m) => ({
    id: m[1] ?? '',
    args: m[2] === undefined ? undefined : (JSON.parse(decodeURIComponent(m[2])) as unknown),
  }));
}

/** The completion events of each step: each step checks itself off when its own action runs. */
const EXPECTED_EVENTS: Record<string, string[]> = {
  sampleConfig: ['onCommand:sentriflow.openSampleConfig'],
  openConfig: [
    'onCommand:workbench.action.files.openFile',
    'onCommand:workbench.action.files.newUntitledFile',
    'onCommand:sentriflow.setLanguage',
  ],
  vendor: ['onCommand:sentriflow.selectVendor', 'onSettingChanged:sentriflow.defaultVendor'],
  scan: ['onCommand:sentriflow.scan', 'onCommand:sentriflow.scanSelection', 'onCommand:sentriflow.scanBulk'],
  readFinding: ['onCommand:sentriflow.suppressOccurrence', 'onCommand:sentriflow.suppressRuleInFile'],
  suppressPaths: ['onCommand:sentriflow.suppressInExplorer'],
  rules: [
    'onCommand:sentriflow.disableTreeItem',
    'onCommand:sentriflow.enableTreeItem',
    'onCommand:sentriflow.filterByFramework',
    'onSettingChanged:sentriflow.treeGrouping',
  ],
  customise: ['onCommand:sentriflow.createCustomRulesFile', 'onCommand:sentriflowSettings.focus'],
};

/** Completion event types VS Code registers a listener for (gettingStartedService.ts, 1.80 and later). */
const COMPLETION_EVENT_TYPES = new Set([
  'onLink',
  'onEvent',
  'onView',
  'onSettingChanged',
  'onContext',
  'onStepSelected',
  'stepSelected',
  'onCommand',
  'onExtensionInstalled',
  'extensionInstalled',
]);

describe('Get Started walkthrough', () => {
  test('steps in order', () => {
    expect(walkthrough.title).toBe('Get Started with SentriFlow');
    expect(steps.map((s) => s.id)).toEqual(['sampleConfig', 'openConfig', 'vendor', 'scan', 'readFinding', 'suppressPaths', 'rules', 'customise']);
  });

  test('every step has a markdown page that exists and is packaged', () => {
    for (const step of steps) {
      const path = step.media.markdown;
      expect({ step: step.id, path }).toEqual({ step: step.id, path: expect.stringMatching(/^walkthrough\/[a-z-]+\.md$/) });
      if (path === undefined) continue;
      const full = normalize(join(PKG_DIR, path));
      expect(relative(WALKTHROUGH_DIR, full).startsWith('..')).toBe(false);
      expect({ path, exists: existsSync(full) }).toEqual({ path, exists: true });
      expect(Object.keys(step.media)).toEqual(['markdown']);
      expect(page(step).trim().length).toBeGreaterThan(0);
    }

    // vsce matches .vscodeignore lines against the path relative to the package
    const ignore = readFileSync(join(PKG_DIR, '.vscodeignore'), 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#') && !line.startsWith('!'));
    expect(ignore).toContain('*.ts');
    expect(ignore).toContain('**/*.test.ts');
    // vsce also ignores everything under a pattern that names a directory
    const ignores = (pattern: string, path: string): boolean => {
      const dir = pattern.replace(/\/+$/, '');
      return new Bun.Glob(pattern).match(path) || new Bun.Glob(`${dir}/**`).match(path);
    };
    expect(ignores('walkthrough', 'walkthrough/scan.md')).toBe(true);
    expect(ignores('walkthrough/', 'walkthrough/scan.md')).toBe(true);
    for (const step of steps) {
      const path = step.media.markdown ?? '';
      const matching = ignore.filter((pattern) => ignores(pattern, path));
      expect({ path, matching }).toEqual({ path, matching: [] });
    }
  });

  test('every command link names a real command', () => {
    const texts = [
      walkthrough.description,
      ...steps.flatMap((step) => [step.title, step.description ?? '', page(step)]),
    ];
    const links = texts.flatMap(commandLinks);
    expect(links.length).toBeGreaterThan(10);
    for (const { id } of links) {
      expect({ id, known: isKnownCommand(id) }).toEqual({ id, known: true });
    }
    expect(isKnownCommand('sentriflowSetting.focus')).toBe(false);

    // Open Settings links name a real setting
    const settings = links.filter((l) => l.id === 'workbench.action.openSettings');
    expect(settings.length).toBe(2);
    for (const { args } of settings) {
      const key = Array.isArray(args) ? args[0] : undefined;
      expect({ args, known: typeof key === 'string' && settingKeys.has(key) }).toEqual({ args, known: true });
    }

    // Every step has a button, on a line of its own (only those render as buttons).
    for (const step of steps) {
      const buttons = (step.description ?? '').split('\n').filter((line) => /^\[[^\]]+\]\(command:[^)]+\)$/.test(line));
      expect({ step: step.id, buttons: buttons.length > 0 }).toEqual({ step: step.id, buttons: true });
    }

  });

  test('completion events are ones VS Code knows, and name real commands and settings', () => {
    for (const step of steps) {
      expect({ step: step.id, events: step.completionEvents }).toEqual({
        step: step.id,
        events: EXPECTED_EVENTS[step.id],
      });
      for (const event of step.completionEvents ?? []) {
        const type = /^([^:]*)/.exec(event)?.[1] ?? '';
        const argument = event.slice(type.length + 1);
        expect({ event, type: COMPLETION_EVENT_TYPES.has(type) }).toEqual({ event, type: true });
        if (type === 'onCommand') expect({ event, known: isKnownCommand(argument) }).toEqual({ event, known: true });
        if (type === 'onView') expect({ event, known: viewIds.has(argument) }).toEqual({ event, known: true });
        if (type === 'onSettingChanged') expect({ event, known: settingKeys.has(argument) }).toEqual({ event, known: true });
      }
    }
  });

  test('no images and no banned wording', () => {
    const texts = [
      walkthrough.title,
      walkthrough.description,
      ...steps.flatMap((step) => [step.title, step.description ?? '', page(step)]),
    ];
    for (const step of steps) {
      const text = page(step);
      for (const image of ['![', '.png', '.svg', '.gif', '<img']) {
        expect({ step: step.id, image, found: text.includes(image) }).toEqual({ step: step.id, image, found: false });
      }
      expect(text.split(/\r?\n/).length).toBeLessThanOrEqual(16);
    }
    for (const text of texts) {
      const rest = text
        .replaceAll('does not assess or certify compliance', '')
        .replaceAll('not evidence of compliance', '')
        .replaceAll('non-compliance', '');
      expect({ text, banned: FRAMEWORK_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect({ text, banned: NOTE_BANNED.exec(rest)?.[0] }).toEqual({ text, banned: undefined });
      expect(text).not.toMatch(/\bCIS\b/);
    }
  });

  test('markdown pages use CRLF line endings', () => {
    for (const step of steps) {
      const text = page(step);
      expect({ step: step.id, lf: /(^|[^\r])\n/.test(text) }).toEqual({ step: step.id, lf: false });
    }
  });
});

describe('SentriFlow: Get Started', () => {
  test('Get Started is in the palette and the Rules view menu', () => {
    const command = pkg.contributes.commands.find((c) => c.command === 'sentriflow.getStarted');
    expect(command).toEqual({ command: 'sentriflow.getStarted', title: 'Get Started', category: 'SentriFlow', icon: '$(book)' });

    const hidden = (pkg.contributes.menus['commandPalette'] ?? []).filter((m) => m.command === 'sentriflow.getStarted');
    expect(hidden).toEqual([]);

    const title = (pkg.contributes.menus['view/title'] ?? []).filter((m) => m.command === 'sentriflow.getStarted');
    expect(title).toEqual([{ command: 'sentriflow.getStarted', when: 'view == sentriflowRules', group: '9_help@1' }]);
  });

  test('walkthroughRef', () => {
    expect(walkthroughRef('sentriflow.sentriflow-vscode')).toBe('sentriflow.sentriflow-vscode#sentriflow.welcome');
    expect(WALKTHROUGH_ID).toBe('sentriflow.welcome');
    expect(WALKTHROUGH_SHOWN_KEY).toBe('sentriflow.walkthroughShown');

    expect(shouldOpenWalkthrough(undefined)).toBe(true);
    expect(shouldOpenWalkthrough(false)).toBe(true);
    expect(shouldOpenWalkthrough('true')).toBe(true);
    expect(shouldOpenWalkthrough(true)).toBe(false);

    const extension = readFileSync(join(PKG_DIR, 'src', 'extension.ts'), 'utf8');
    expect(extension).toMatch(/globalState\.get(<[^>]+>)?\(\s*WALKTHROUGH_SHOWN_KEY\s*\)/);
    expect(extension).toMatch(/globalState\.update\(\s*WALKTHROUGH_SHOWN_KEY,\s*true\s*\)/);
    expect(extension).toMatch(/registerCommand\(\s*'sentriflow\.getStarted'/);
  });

  test('firstRun.ts does not import vscode', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'services', 'firstRun.ts'), 'utf8');
    expect(source).not.toMatch(/from 'vscode'|require\('vscode'\)/);
  });
});

// ---------------------------------------------------------------------------
// The extension, activated against the fake vscode module
// ---------------------------------------------------------------------------

type Handler = (...args: unknown[]) => unknown;
const handlers = new Map<string, Handler>();
const disposable = { dispose(): void {} };
const event = (): typeof disposable => disposable;
const commandsTarget = fake.commands as unknown as Record<string, unknown>;
const win = fake.window as unknown as Record<string, unknown>;
const ws = fake.workspace as unknown as Record<string, unknown>;
const langs = fake.languages as unknown as Record<string, unknown>;
const uriApi = fake.Uri as unknown as Record<string, unknown>;

/** What this file adds to the fake, put back after the tests. */
const saved: { target: Record<string, unknown>; key: string; had: boolean; value: unknown }[] = [];
function patch(target: Record<string, unknown>, key: string, value: unknown): void {
  saved.push({ target, key, had: Object.prototype.hasOwnProperty.call(target, key), value: target[key] });
  target[key] = value;
}

/** A model of one editor group: the file's tab, and whether it was pinned. */
const group = { pinned: false };
let activeEditorChanged: ((editor: unknown) => void) | undefined;
let documentClosed: ((document: unknown) => Promise<void> | void) | undefined;
const diagnosticsByUri = new Map<string, { message: string }[]>();
/** The value of the first-run flag when the walkthrough opened. */
let flagWhenOpened: unknown;
/** The messages shown before the walkthrough opened (the default rules question must come after it). */
let messagesWhenOpened: string[] | undefined;
let state = new Map<string, unknown>();
const inputBoxes: unknown[] = [];

patch(commandsTarget, 'registerCommand', (id: string, fn: Handler) => {
  handlers.set(id, fn);
  return disposable;
});
patch(commandsTarget, 'executeCommand', async (id: string, ...args: unknown[]): Promise<unknown> => {
  executed.push(id);
  executedArgs.push(args);
  if (id === 'workbench.action.keepEditor') {
    if (editors.active !== undefined) group.pinned = true;
    return undefined;
  }
  if (id === 'workbench.action.openWalkthrough') {
    flagWhenOpened = state.get(WALKTHROUGH_SHOWN_KEY);
    messagesWhenOpened = messages.map((m) => m.text);
    // The walkthrough becomes the active tab of the group; a preview file tab is replaced.
    if (!group.pinned) editors.tabs = [];
    editors.active = undefined;
    editors.visible = [];
    activeEditorChanged?.(undefined);
    return undefined;
  }
  const fn = handlers.get(id);
  return fn ? await fn(...args) : undefined;
});
patch(win, 'createStatusBarItem', () => ({ show() {}, hide() {}, dispose() {}, text: '', tooltip: '', command: '' }));
patch(win, 'createTreeView', () => ({
  dispose() {},
  onDidChangeVisibility: event,
  onDidChangeSelection: event,
  description: '',
  message: '',
}));
patch(win, 'registerWebviewViewProvider', () => disposable);
patch(win, 'onDidChangeActiveTextEditor', (listener: (editor: unknown) => void) => {
  activeEditorChanged = listener;
  return disposable;
});
patch(win, 'onDidChangeVisibleTextEditors', event);
patch(win, 'showInputBox', async (options: unknown) => {
  inputBoxes.push(options);
  return undefined;
});
for (const name of [
  'onDidChangeTextDocument',
  'onDidOpenTextDocument',
  'onDidSaveTextDocument',
  'onDidChangeWorkspaceFolders',
]) {
  patch(ws, name, event);
}
patch(ws, 'onDidCloseTextDocument', (listener: typeof documentClosed) => {
  documentClosed = listener;
  return disposable;
});
patch(ws, 'createFileSystemWatcher', () => ({ onDidChange: event, onDidCreate: event, onDidDelete: event, dispose() {} }));
patch(langs, 'createDiagnosticCollection', () => ({
  set(uri: { toString(): string }, diagnostics: { message: string }[]) {
    diagnosticsByUri.set(uri.toString(), diagnostics);
  },
  delete(uri: { toString(): string }) { diagnosticsByUri.delete(uri.toString()); },
  clear() { diagnosticsByUri.clear(); },
  dispose() {},
  get: (uri: { toString(): string }) => diagnosticsByUri.get(uri.toString()),
  has: (uri: { toString(): string }) => diagnosticsByUri.has(uri.toString()),
  forEach() {},
}));

/** Runs a command the way VS Code does: through `executeCommand`, recorded. */
function run(id: string, ...args: unknown[]): Promise<unknown> {
  const execute = commandsTarget['executeCommand'] as (id: string, ...args: unknown[]) => Promise<unknown>;
  return execute(id, ...args);
}

const extension = await import('../src/extension');
const { disposeState, isStateInitialized } = await import('../src/state/context');
const { forgetEditor } = await import('../src/services/recentEditor');
const { folderNeededText } = await import('../src/commands/suppressions');

const EXTENSION_ID = 'sentriflow.sentriflow-vscode';
const CONFIG = 'version 15.2\nhostname edge\nline vty 0 4\n transport input telnet\n';

/** A Network Config document on disk. */
function document(name: string): Record<string, unknown> {
  const path = `/work/${name}`;
  return {
    uri: { scheme: 'file', fsPath: path, path, toString: () => `file://${path}` },
    fileName: path,
    languageId: 'network-config',
    isClosed: false,
    version: 1,
    getText: () => CONFIG,
    lineCount: CONFIG.split('\n').length,
    lineAt: () => ({ text: '', range: {} }),
  };
}

/** A fresh window with no folder, and `name` open in a preview (single-click) tab. */
function freshWindow(name?: string): void {
  resetFake();
  env.folderOpen = false;
  handlers.clear();
  forgetEditor();
  if (isStateInitialized()) disposeState();
  group.pinned = false;
  flagWhenOpened = undefined;
  messagesWhenOpened = undefined;
  inputBoxes.length = 0;
  activeEditorChanged = undefined;
  documentClosed = undefined;
  diagnosticsByUri.clear();
  if (name === undefined) return;
  const doc = document(name);
  const editor = { document: doc, selection: { isEmpty: true } };
  editors.active = editor;
  editors.visible = [editor];
  editors.tabs = [doc['uri']];
  editors.documents = [doc];
}

function context(): Record<string, unknown> {
  return {
    subscriptions: [],
    extension: { id: EXTENSION_ID },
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
    workspaceState: { get: (_key: string, fallback?: unknown) => fallback, update: async () => {}, keys: () => [] },
  };
}

async function activate(): Promise<void> {
  extension.activate(context() as never);
  // the walkthrough and the default rules prompt run after activate() returns
  await new Promise((resolve) => setTimeout(resolve, 50));
}

const OPEN_SEQUENCE = ['sentriflow.getStarted', 'workbench.action.keepEditor', 'workbench.action.openWalkthrough'];

/** The commands of the walkthrough open sequence, in the order they ran. */
function openSequence(): string[] {
  return executed.filter((id) => OPEN_SEQUENCE.includes(id));
}

afterAll(async () => {
  try {
    await extension.deactivate();
  } catch {
    // nothing to clean up
  }
  if (isStateInitialized()) disposeState();
  forgetEditor();
  for (const { target, key, had, value } of saved.reverse()) {
    if (had) target[key] = value;
    else delete target[key];
  }
});

describe('first run, on the extension', () => {
  test('the first activation opens the walkthrough once, flag first, keeps the file, then asks about the default rules', async () => {
    state = new Map();
    freshWindow('edge-ios.cfg');
    await activate();

    expect(messages.filter((m) => m.kind === 'error')).toEqual([]);
    expect(openSequence()).toEqual(OPEN_SEQUENCE);
    expect(executedArgs[executed.indexOf('workbench.action.openWalkthrough')]).toEqual([
      `${EXTENSION_ID}#sentriflow.welcome`,
      false,
    ]);
    expect(flagWhenOpened).toBe(true);
    expect(state.get(WALKTHROUGH_SHOWN_KEY)).toBe(true);
    expect(messages.map((m) => m.text)).toEqual([
      'SentriFlow: Would you like to enable the built-in default rules for configuration validation?',
    ]);

    // The file opened with a single click keeps its tab, so the buttons act on it.
    expect(group.pinned).toBe(true);
    expect(editors.active).toBeUndefined();
    messages.length = 0;
    quickPick.answer = () => undefined;
    await run('sentriflow.selectVendor');
    expect(quickPick.options?.['placeHolder']).toBe('Select vendor for edge-ios.cfg');
    expect(messages).toEqual([]);
  });

  test('the walkthrough opens before the default rules question, which comes after it', async () => {
    state = new Map();
    freshWindow('edge-ios.cfg');
    await activate();
    // Nothing was shown when the walkthrough opened; the question followed.
    expect(messagesWhenOpened).toEqual([]);
    expect(messages.map((m) => m.text)).toEqual([
      'SentriFlow: Would you like to enable the built-in default rules for configuration validation?',
    ]);
  });

  test('without pinning, the walkthrough replaces the preview tab and the buttons find no file', async () => {
    state = new Map([[WALKTHROUGH_SHOWN_KEY, true], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow('edge-ios.cfg');
    await activate();
    await run('workbench.action.openWalkthrough', `${EXTENSION_ID}#sentriflow.welcome`, false);
    for (const id of ['sentriflow.scan', 'sentriflow.selectVendor', 'sentriflow.setLanguage']) {
      messages.length = 0;
      await run(id);
      expect({ id, messages: messages.map((m) => m.text) }).toEqual({
        id,
        messages: ['SentriFlow: Open a configuration file first.'],
      });
    }
  });

  test('later activations do not open it', async () => {
    state = new Map([[WALKTHROUGH_SHOWN_KEY, true], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow('edge-ios.cfg');
    await activate();
    expect(openSequence()).toEqual([]);
    expect(messages).toEqual([]);
  });

  test('a stored flag that is not exactly true opens it', async () => {
    state = new Map<string, unknown>([[WALKTHROUGH_SHOWN_KEY, 'true'], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow();
    await activate();
    expect(openSequence()).toEqual(OPEN_SEQUENCE);
    expect(state.get(WALKTHROUGH_SHOWN_KEY)).toBe(true);
  });

  test('SentriFlow: Get Started opens it again', async () => {
    state = new Map([[WALKTHROUGH_SHOWN_KEY, true], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow('edge-ios.cfg');
    await activate();
    executed.length = 0;
    executedArgs.length = 0;
    await run('sentriflow.getStarted');
    expect(executed).toEqual(OPEN_SEQUENCE);
    expect(executedArgs[2]).toEqual([`${EXTENSION_ID}#sentriflow.welcome`, false]);
    expect(editors.tabs.length).toBe(1);
  });

  test('suppressing with no folder open says what to do before asking for a reason', async () => {
    state = new Map([[WALKTHROUGH_SHOWN_KEY, true], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow('edge-ios.cfg');
    await activate();
    for (const [id, args] of [
      ['sentriflow.suppressRuleInFile', { ruleId: 'NET-MGMT-001', filePath: 'config.cfg' }],
      ['sentriflow.suppressOccurrence', { ruleId: 'NET-MGMT-001', filePath: 'config.cfg', lineNumber: 3 }],
    ] as const) {
      messages.length = 0;
      await run(id, args);
      expect({ id, messages, inputBoxes }).toEqual({
        id,
        messages: [{ kind: 'warning', text: folderNeededText('edge-ios.cfg') }],
        inputBoxes: [],
      });
    }
    expect(folderNeededText('edge-ios.cfg')).toBe(
      'SentriFlow: To suppress findings in edge-ios.cfg, open the folder that holds it (File > Open Folder...). Suppressions are saved in .sentriflow-suppressions.json at the root of that folder.',
    );
  });
});


describe('SentriFlow: Open Sample Configuration', () => {
  test('opens an editable Cisco IOS practice file and clears the finding after the edit', async () => {
    state = new Map([[WALKTHROUGH_SHOWN_KEY, true], ['sentriflow.defaultRulesPrompted', true]]);
    freshWindow();
    type TestUri = { scheme: 'file'; fsPath: string; path: string; toString(): string };
    const output: string[] = [];
    patch(win, 'createOutputChannel', () => ({ appendLine: (line: string) => output.push(line), show() {}, clear() {}, dispose() {} }));
    let opened: TestUri | undefined;
    let contents = '';
    const makeUri = (path: string): TestUri => ({ scheme: 'file', fsPath: path, path, toString: () => `file://${path}` });
    patch(uriApi, 'file', makeUri);
    const doc = {
      get uri() { return opened; },
      get fileName() { return opened?.fsPath; },
      languageId: 'network-config',
      isClosed: false,
      version: 1,
      getText: () => contents,
      get lineCount() { return contents.split('\n').length; },
      lineAt: (line: number) => ({ text: contents.split('\n')[line] ?? '', range: { start: { line } } }),
    };
    patch(ws, 'openTextDocument', async (uri: TestUri) => {
      opened = uri;
      contents = await Bun.file(uri.fsPath).text();
      return doc;
    });
    patch(win, 'showTextDocument', async (document: typeof doc, options: unknown) => {
      expect(options).toEqual({ preview: false });
      const editor = { document, selection: { isEmpty: true } };
      editors.active = editor;
      editors.documents = [document];
      editors.visible = [editor];
      editors.tabs = [document.uri];
      activeEditorChanged?.(editor);
      return editor;
    });
    await activate();

    await run('sentriflow.openSampleConfig');
    if (!opened || !existsSync(opened.fsPath)) throw new Error(`sample document did not open: ${output.join(' | ')}`);
    expect(basename(opened.fsPath)).toBe('sample-edge-router.cfg');
    expect(dirname(dirname(opened.fsPath))).toBe(tmpdir());
    const finding = () => diagnosticsByUri.get(opened?.toString() ?? '')?.some((entry) => entry.message.includes('NET-MGMT-001'));
    await run('sentriflow.scan');
    expect(finding()).toBe(true);

    const missingSettings = () => (diagnosticsByUri.get(opened?.toString() ?? '') ?? [])
      .filter(({ message }) => message.startsWith('[NET-SVC-002]') || message.startsWith('[CISCO-MGMT-004]'));
    expect(missingSettings()).toHaveLength(2);
    for (const finding of missingSettings()) {
      expect(finding).toMatchObject({ range: { start: { line: 1 } } });
      expect(finding.message).toContain('The highlighted line is a reference point for the missing setting.');
    }
    contents = contents.replace('version 15.2', 'version 15.2\nno ip source-route\nip ssh version 2');
    doc.version++;
    await run('sentriflow.scan');
    expect(missingSettings()).toEqual([]);
    expect(finding()).toBe(true);

    contents = contents.replace('transport input telnet ssh', 'transport input ssh');
    doc.version++;
    await run('sentriflow.scan');
    expect(finding() ?? false).toBe(false);

    await documentClosed?.(doc);
    expect(existsSync(opened.fsPath)).toBe(true);
    editors.tabs = [];
    await documentClosed?.(doc);
    expect(existsSync(opened.fsPath)).toBe(false);
  });
});
