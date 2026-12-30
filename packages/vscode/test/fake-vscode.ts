/**
 * A fake `vscode` module for tests that drive the extension's glue (the
 * Rules view, its commands and the rule selection of a scan) without VS Code.
 *
 * Settings live in two scopes, user and workspace, merged the way VS Code
 * merges them: objects are deep-merged, arrays and other values are replaced
 * by the higher scope. Messages shown to the user are recorded.
 *
 * Import this module before any module that imports `vscode`, and load those
 * with a dynamic `await import(...)`, so the mock is in place first.
 */
import { mock } from 'bun:test';

type Scope = Record<string, unknown>;

/** Settings by key without the `sentriflow.` prefix, per scope. */
export const scopes: { user: Scope; workspace: Scope } = { user: {}, workspace: {} };
/** Every message shown, in order, with its buttons when it has any. */
export const messages: { kind: 'info' | 'warning' | 'error'; text: string; actions?: string[] }[] = [];
/**
 * Scripted notification buttons: `answer` chooses the button a message's
 * user clicks (undefined closes it). Every command run is recorded in `executed`.
 */
export const notification: { answer: (text: string, actions: readonly string[]) => string | undefined } = {
  answer: () => undefined,
};
export const executed: string[] = [];
/** The arguments of each command in `executed`, in the same order. */
export const executedArgs: unknown[][] = [];
/**
 * The window's editors: the active text editor, the visible ones, the URIs
 * shown in editor tabs, and the open documents (`workspace.textDocuments`).
 */
export const editors: { active: unknown; visible: unknown[]; tabs: unknown[]; documents: unknown[] } = {
  active: undefined,
  visible: [],
  tabs: [],
  documents: [],
};
/** Whether a folder is open (workspace settings can only be written then). */
export const env = { folderOpen: true };
/** The URIs passed to `env.openExternal`, as strings, in order. */
export const openedExternal: string[] = [];

/** A quick pick item as the tests see it. */
export interface PickItem {
  readonly label: string;
  readonly description?: string;
  readonly [key: string]: unknown;
}

/**
 * Scripted quick picks: `answer` chooses from the items shown (undefined
 * cancels), and `shown` and `options` record the items and options of the
 * last quick pick.
 */
export const quickPick: {
  answer: (items: readonly PickItem[]) => PickItem | undefined;
  shown: readonly PickItem[];
  options: Readonly<Record<string, unknown>> | undefined;
} = { answer: () => undefined, shown: [], options: undefined };

const DEFAULTS: Record<string, unknown> = {
  disabledRules: [],
  'customRules.disabledRules': [],
  packOverrides: {},
  enableDefaultRules: true,
  'customRules.enabled': true,
  treeGrouping: 'vendor',
  showTagsSection: true,
  tagTypeFilter: 'all',
  frameworkFilter: 'all',
  revealResultsOnScan: true,
  debug: false,
};

/** Reset settings, messages and the folder to a fresh window with a folder open. */
export function resetFake(): void {
  scopes.user = {};
  scopes.workspace = {};
  messages.length = 0;
  executed.length = 0;
  executedArgs.length = 0;
  openedExternal.length = 0;
  notification.answer = () => undefined;
  editors.active = undefined;
  editors.visible = [];
  editors.tabs = [];
  editors.documents = [];
  env.folderOpen = true;
  quickPick.answer = () => undefined;
  quickPick.shown = [];
  quickPick.options = undefined;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function clone<T>(v: T): T {
  return v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T);
}

function deepMerge(a: unknown, b: unknown): unknown {
  if (isObject(a) && isObject(b)) {
    const out: Record<string, unknown> = { ...clone(a) };
    for (const [k, v] of Object.entries(b)) out[k] = k in out ? deepMerge(out[k], v) : clone(v);
    return out;
  }
  return clone(b);
}

/** The effective value of a setting, as `getConfiguration().get` returns it. */
export function effective(key: string): unknown {
  let value: unknown = clone(DEFAULTS[key]);
  for (const scope of [scopes.user, scopes.workspace]) {
    if (key in scope) value = deepMerge(value, scope[key]);
  }
  return value;
}

const ConfigurationTarget = { Global: 1, Workspace: 2, WorkspaceFolder: 3 };

function getConfiguration(section?: string) {
  const full = (key: string): string => (section ? `${section}.${key}` : key).replace(/^sentriflow\./, '');
  return {
    get<T>(key: string, fallback?: T): T | undefined {
      const value = effective(full(key));
      return (value === undefined ? fallback : value) as T | undefined;
    },
    has: (key: string): boolean => effective(full(key)) !== undefined,
    inspect: (key: string) => ({
      key,
      defaultValue: DEFAULTS[full(key)],
      globalValue: scopes.user[full(key)],
      workspaceValue: scopes.workspace[full(key)],
    }),
    async update(key: string, value: unknown, target: number): Promise<void> {
      const k = full(key);
      if (target === ConfigurationTarget.Workspace && !env.folderOpen) {
        throw new Error('Unable to write to Workspace Settings because no workspace is opened.');
      }
      const scope = target === ConfigurationTarget.Global ? scopes.user : scopes.workspace;
      if (value === undefined) delete scope[k];
      else scope[k] = clone(value);
    },
  };
}

/** A value usable as a class, a function and an object, for APIs these tests do not use. */
type Stub = { (...args: unknown[]): Stub; new (...args: unknown[]): Stub; readonly [key: string]: Stub };
function stub(name: string): Stub {
  const target = function () {} as unknown as Stub;
  return new Proxy(target, {
    get(_t, p): unknown {
      if (p === 'then') return undefined;
      if (p === Symbol.toPrimitive) return () => name;
      return stub(`${name}.${String(p)}`);
    },
    apply(): Stub {
      return stub(`${name}()`);
    },
    construct(): Stub {
      return stub(`new ${name}`);
    },
  });
}

class EventEmitter<T> {
  private listeners: ((e: T) => void)[] = [];
  event = (listener: (e: T) => void): { dispose(): void } => {
    this.listeners.push(listener);
    return { dispose() {} };
  };
  fire(e: T): void {
    for (const listener of this.listeners) listener(e);
  }
  dispose(): void {}
}

class TreeItem {
  contextValue?: string;
  iconPath?: unknown;
  description?: string;
  tooltip?: unknown;
  constructor(
    public label: unknown,
    public collapsibleState?: unknown,
  ) {}
}

class ThemeColor {
  constructor(public id: string) {}
}

class ThemeIcon {
  constructor(
    public id: string,
    public color?: ThemeColor,
  ) {}
}

class MarkdownString {
  value = '';
  isTrusted?: boolean;
  supportThemeIcons?: boolean;
  constructor(value = '') {
    this.value = value;
  }
  appendText(text: string): MarkdownString {
    this.value += text;
    return this;
  }
  appendMarkdown(text: string): MarkdownString {
    this.value += text;
    return this;
  }
}

class Hover {
  constructor(
    public contents: unknown,
    public range?: unknown,
  ) {}
}

class TabInputText {
  constructor(public uri: unknown) {}
}

class Diagnostic {
  source?: string;
  code?: unknown;
  constructor(
    public range: unknown,
    public message: string,
    public severity?: number,
  ) {}
}

const say =
  (kind: 'info' | 'warning' | 'error') =>
  async (text: string, ...rest: unknown[]): Promise<string | undefined> => {
    const actions = rest.filter((a): a is string => typeof a === 'string');
    messages.push(actions.length > 0 ? { kind, text, actions } : { kind, text });
    return actions.length > 0 ? notification.answer(text, actions) : undefined;
  };

/** Commands: executeCommand is recorded; everything else is a stub. */
const commands = new Proxy(
  {
    executeCommand: async (id: string, ...args: unknown[]): Promise<undefined> => {
      executed.push(id);
      executedArgs.push(args);
      return undefined;
    },
  } as Record<string, unknown>,
  { get: (t, p) => (typeof p === 'string' && p in t ? t[p] : stub(`commands.${String(p)}`)) },
);

export const fake = {
  ConfigurationTarget,
  CancellationTokenSource: class {
    token = { isCancellationRequested: false };
    dispose() {}
  },
  ViewColumn: { Active: -1 },
  TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
  EventEmitter,
  TreeItem,
  ThemeColor,
  ThemeIcon,
  MarkdownString,
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  StatusBarAlignment: { Left: 1, Right: 2 },
  ProgressLocation: { Notification: 15, Window: 10, SourceControl: 1 },
  QuickPickItemKind: { Separator: -1, Default: 0 },
  FileType: { Unknown: 0, File: 1, Directory: 2, SymbolicLink: 64 },
  CompletionItemKind: stub('CompletionItemKind'),
  TextEditorRevealType: stub('TextEditorRevealType'),
  CodeActionKind: stub('CodeActionKind'),
  CodeAction: class { constructor(public title: string, public kind: unknown) {} },
  CompletionItem: stub('CompletionItem'),
  CompletionList: stub('CompletionList'),
  Diagnostic,
  TabInputText,
  Disposable: stub('Disposable'),
  Hover,
  Position: stub('Position'),
  Range: stub('Range'),
  RelativePattern: class { constructor(readonly base: unknown, readonly pattern: string) {} },
  Selection: stub('Selection'),
  SnippetString: stub('SnippetString'),
  // Uri.parse keeps the text, so tests can read what was opened; the rest is a stub
  Uri: new Proxy({ parse: (value: string) => ({ toString: () => value }) } as Record<string, unknown>, {
    get: (t, p) => (typeof p === 'string' && p in t ? t[p] : stub(`Uri.${String(p)}`)),
  }),
  commands,
  languages: new Proxy(
    {
      // VS Code reopens the document in the new language; the fake changes it in place
      setTextDocumentLanguage: async (document: { languageId: string }, languageId: string) => {
        document.languageId = languageId;
        return document;
      },
    } as Record<string, unknown>,
    { get: (t, p) => (typeof p === 'string' && p in t ? t[p] : stub(`languages.${String(p)}`)) },
  ),
  env: new Proxy(
    {
      openExternal: async (uri: { toString(): string }): Promise<boolean> => {
        openedExternal.push(uri.toString());
        return true;
      },
    } as Record<string, unknown>,
    { get: (t, p) => (typeof p === 'string' && p in t ? t[p] : stub(`env.${String(p)}`)) },
  ),
  window: {
    showInformationMessage: say('info'),
    showWarningMessage: say('warning'),
    showErrorMessage: say('error'),
    showQuickPick: async (
      items: readonly PickItem[],
      options?: Readonly<Record<string, unknown>>,
    ): Promise<PickItem | undefined> => {
      quickPick.shown = items;
      quickPick.options = options;
      return quickPick.answer(items);
    },
    registerTreeDataProvider: () => ({ dispose() {} }),
    createOutputChannel: () => ({ appendLine() {}, show() {}, clear() {}, dispose() {} }),
    get activeTextEditor(): unknown {
      return editors.active;
    },
    get visibleTextEditors(): unknown[] {
      return editors.visible;
    },
    get tabGroups(): { all: { tabs: { input: TabInputText }[] }[] } {
      return { all: [{ tabs: editors.tabs.map((uri) => ({ input: new TabInputText(uri) })) }] };
    },
  },
  workspace: {
    getConfiguration,
    get workspaceFolders(): { uri: Stub; name: string; index: number }[] | undefined {
      return env.folderOpen ? [{ uri: stub('uri'), name: 'w', index: 0 }] : undefined;
    },
    get textDocuments(): unknown[] {
      return editors.documents;
    },
    asRelativePath: (): string => 'config.cfg',
    onDidChangeConfiguration: () => ({ dispose() {} }),
    getWorkspaceFolder: (): undefined => undefined,
  },
};

// Build-time define read by extension.ts
(globalThis as Record<string, unknown>)['__VERSION__'] = '0.0.0-test';
mock.module('vscode', () => fake);
