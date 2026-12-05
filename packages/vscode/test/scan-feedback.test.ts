/**
 * Scan feedback: what a scan the user starts shows (a notification, the
 * Problems view) and what a scan on open, edit or save never shows.
 *
 * The decisions are pure (scanFeedback.ts). The commands that act on them run
 * here on the fake `vscode` module in fake-vscode.ts, with the real parser,
 * rule engine, built-in rules and suppression handling.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { editors, env, executed, fake, messages, notification, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';
import type { ScanOutcome } from '../src/services/scanFeedback';

const { bulkScanFeedback, findingsText, scanFeedback, NO_EDITOR_TEXT } = await import('../src/services/scanFeedback');
const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');
const scanning = await import('../src/commands/scanning');
const { cmdSelectVendor } = await import('../src/commands/rules');
const { runScan, scheduleScan } = await import('../src/services/scanner');
const { onDocumentChange, onActiveEditorChange, onConfigurationChange } = await import('../src/handlers/events');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { IncrementalParser, RuleEngine } = await import('@sentriflow/core');

const SRC = join(import.meta.dir, '..', 'src');
const source = (...parts: string[]): string => readFileSync(join(SRC, ...parts), 'utf8');

// ============================================================================
// The decisions
// ============================================================================

const OUTCOMES: readonly ScanOutcome[] = [
  { kind: 'scanned', findings: 3 },
  { kind: 'scanned', findings: 0 },
  { kind: 'undetected', reason: 'no vendor markers' },
  { kind: 'empty' },
  { kind: 'unsaved' },
  { kind: 'skipped' },
  { kind: 'superseded' },
  { kind: 'failed' },
];

describe('scanFeedback', () => {
  it('automatic scans never reveal or notify', () => {
    for (const outcome of OUTCOMES) {
      for (const autoReveal of [true, false]) {
        expect(scanFeedback('automatic', outcome, 'edge.cfg', autoReveal)).toEqual({ revealProblems: false });
      }
    }
  });

  it('explicit scan with findings reveals when the setting is on', () => {
    const message = { level: 'info', text: 'SentriFlow: 3 findings in edge.cfg', actions: ['Show'] } as const;
    expect(scanFeedback('explicit', { kind: 'scanned', findings: 3 }, 'edge.cfg', true)).toEqual({ message, revealProblems: true });
    expect(scanFeedback('explicit', { kind: 'scanned', findings: 3 }, 'edge.cfg', false)).toEqual({ message, revealProblems: false });
  });

  it('explicit scan without findings says so and reveals nothing', () => {
    for (const autoReveal of [true, false]) {
      expect(scanFeedback('explicit', { kind: 'scanned', findings: 0 }, 'edge.cfg', autoReveal)).toEqual({
        message: { level: 'info', text: 'SentriFlow: No findings in edge.cfg', actions: [] },
        revealProblems: false,
      });
    }
  });

  it('singular finding', () => {
    expect(findingsText(1, 'edge.cfg')).toBe('SentriFlow: 1 finding in edge.cfg');
    expect(findingsText(0, 'edge.cfg')).toBe('SentriFlow: No findings in edge.cfg');
    expect(findingsText(3, 'edge.cfg')).toBe('SentriFlow: 3 findings in edge.cfg');
    expect(scanFeedback('explicit', { kind: 'scanned', findings: 1 }, 'the selection', true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 1 finding in the selection', actions: ['Show'] },
      revealProblems: true,
    });
  });

  it('undetected vendor offers Select Vendor', () => {
    expect(scanFeedback('explicit', { kind: 'undetected', reason: 'no vendor markers' }, 'edge.cfg', true)).toEqual({
      message: {
        level: 'warning',
        text: "SentriFlow: Couldn't detect the vendor of edge.cfg (no vendor markers). Choose one to scan it.",
        actions: ['Select Vendor'],
      },
      revealProblems: false,
    });
  });

  it('empty document', () => {
    expect(scanFeedback('explicit', { kind: 'empty' }, 'edge.cfg', true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: edge.cfg is empty. Nothing to scan.', actions: [] },
      revealProblems: false,
    });
  });

  it('unsaved document', () => {
    expect(scanFeedback('explicit', { kind: 'unsaved' }, 'Untitled-1', true)).toEqual({
      message: { level: 'warning', text: 'SentriFlow: Save Untitled-1 as a file (for example .cfg) to scan it.', actions: [] },
      revealProblems: false,
    });
  });

  it('language not scanned', () => {
    expect(scanFeedback('explicit', { kind: 'skipped' }, 'notes.md', true)).toEqual({
      message: {
        level: 'warning',
        text: 'SentriFlow: notes.md was not scanned because of its language. Run "SentriFlow: Set as Network Config" and scan again.',
        actions: [],
      },
      revealProblems: false,
    });
  });

  it('superseded scan stays silent', () => {
    expect(scanFeedback('explicit', { kind: 'superseded' }, 'edge.cfg', true)).toEqual({ revealProblems: false });
  });

  it('failed scan offers Show Log', () => {
    expect(scanFeedback('explicit', { kind: 'failed' }, 'edge.cfg', true)).toEqual({
      message: {
        level: 'warning',
        text: 'SentriFlow: The scan of edge.cfg failed. Turn on "SentriFlow: Toggle Debug Logging" and scan again to see why.',
        actions: ['Show Log'],
      },
      revealProblems: false,
    });
  });

  it('bulk feedback', () => {
    expect(bulkScanFeedback(4, 7, 0, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 7 findings in 4 files', actions: ['Show'] },
      revealProblems: true,
    });
    expect(bulkScanFeedback(4, 7, 0, false)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 7 findings in 4 files', actions: ['Show'] },
      revealProblems: false,
    });
    expect(bulkScanFeedback(4, 0, 1, true)).toEqual({
      message: { level: 'warning', text: 'SentriFlow: No findings in 4 files (1 file could not be scanned)', actions: ['Show Log'] },
      revealProblems: false,
    });
    expect(bulkScanFeedback(1, 1, 0, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 1 finding in 1 file', actions: ['Show'] },
      revealProblems: true,
    });
    expect(bulkScanFeedback(3, 2, 2, true)).toEqual({
      message: { level: 'warning', text: 'SentriFlow: 2 findings in 3 files (2 files could not be scanned)', actions: ['Show', 'Show Log'] },
      revealProblems: true,
    });
    expect(bulkScanFeedback(2, 0, 0, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: No findings in 2 files', actions: [] },
      revealProblems: false,
    });
  });

  it('only the scan commands announce', () => {
    for (const file of [['services', 'scanner.ts'], ['handlers', 'events.ts'], ['extension.ts']]) {
      const text = source(...file);
      expect(text).not.toContain('announceScanResult');
      expect(text).not.toContain('workbench.action.problems.focus');
      expect(text).not.toContain('scanFeedback(');
    }
    const commands = source('commands', 'scanning.ts');
    expect(commands).toContain('announceScanResult');
    expect(commands).toContain('workbench.action.problems.focus');
    // the Problems view's own toggle command would close the view when it has focus
    expect(commands).not.toContain('workbench.actions.view.problems');
  });
});

// ============================================================================
// The commands, on the fake vscode module
// ============================================================================

const EDGE_IOS = `version 15.2
service timestamps debug datetime msec
hostname example-edge
!
enable secret 9 $9$exampleexampleexampleexampleexampleexample
username netadmin privilege 15 secret 9 $9$exampleexampleexampleexampleexampleexample
!
interface GigabitEthernet0/0
 description WAN uplink
 ip address 192.0.2.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 description LAN
 ip address 198.51.100.1 255.255.255.0
 no shutdown
!
snmp-server community example-ro RO
!
line vty 0 4
 transport input telnet
 login local
!
end
`;
/** The rule findings in EDGE_IOS: 2 errors, 6 warnings, 1 info. */
const EDGE_IOS_FINDINGS = 9;
const NOT_A_CONFIG = 'Shopping list\nmilk\neggs\n';

interface FakeUri {
  scheme: string;
  fsPath: string;
  path: string;
  toString(): string;
}
interface Line {
  text: string;
  range: { start: { line: number; character: number }; end: { line: number; character: number } };
}
interface Sel {
  isEmpty: boolean;
  start: { line: number };
  end: { line: number };
}
interface FakeDoc {
  uri: FakeUri;
  fileName: string;
  languageId: string;
  version: number;
  isClosed: boolean;
  lineCount: number;
  getText(range?: Sel): string;
  lineAt(line: number): Line;
}
interface FakeEditor {
  document: FakeDoc;
  selection: Sel;
}

function makeDoc(name: string, text: string, opts: { scheme?: string; languageId?: string; throws?: boolean } = {}): FakeDoc {
  const scheme = opts.scheme ?? 'file';
  const fsPath = scheme === 'file' ? `/work/${name}` : name;
  const lines = text.split('\n');
  const lineAt = (n: number): Line => {
    const t = lines[n] ?? '';
    return { text: t, range: { start: { line: n, character: 0 }, end: { line: n, character: t.length } } };
  };
  return {
    uri: { scheme, fsPath, path: fsPath, toString: () => `${scheme}:${fsPath}` },
    fileName: fsPath,
    languageId: opts.languageId ?? 'network-config',
    version: 1,
    isClosed: false,
    lineCount: lines.length,
    getText(range?: Sel): string {
      if (opts.throws) throw new Error('the document cannot be read');
      return range ? lines.slice(range.start.line, range.end.line + 1).join('\n') : text;
    },
    lineAt,
  };
}

const WHOLE: Sel = { isEmpty: true, start: { line: 0 }, end: { line: 0 } };
const editorOf = (document: FakeDoc, selection: Sel = WHOLE): FakeEditor => ({ document, selection });

const diagnostics = new Map<string, unknown[]>();
const outputLines: string[] = [];
const logShown: boolean[] = [];

function makeState(): ExtensionState {
  const state = {
    defaultPack: { name: 'sf-default', version: '0', publisher: '', priority: 0, rules: [] },
    registeredPacks: new Map(),
    disabledRuleIds: new Set<string>(),
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    lastIndexedVersion: -1,
    lastIndexedVendorId: null,
    currentVendor: null,
    categoryFilter: undefined,
    outputChannel: {
      appendLine: (line: string) => outputLines.push(line),
      show: (preserveFocus?: boolean) => logShown.push(preserveFocus === true),
    },
    diagnosticCollection: {
      set: (uri: FakeUri, list: unknown[]) => diagnostics.set(uri.toString(), list),
      get: (uri: FakeUri) => diagnostics.get(uri.toString()),
      delete: (uri: FakeUri) => diagnostics.delete(uri.toString()),
    },
    statusBarItem: { text: '', tooltip: '', backgroundColor: undefined },
    vendorStatusBarItem: { text: '', tooltip: '', show() {}, hide() {} },
    incrementalParser: new IncrementalParser(),
    engine: new RuleEngine(),
    suppressionManager: new SuppressionManager(),
    scanVersions: new Map<string, number>(),
    debounceTimers: new Map<string, unknown>(),
    documentVendorOverrides: new Map<string, string>(),
    debugMode: false,
    rulesTreeProvider: { refresh() {}, getPackRules: () => [] },
    settingsWebviewProvider: { refresh() {} },
    ipAddressesTreeProvider: { updateFromDocument() {} },
    context: { workspaceState: { get: () => undefined, update: async () => undefined } },
  };
  return state as unknown as ExtensionState;
}

const settle = (ms = 0): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const REVEAL_KEEP_FOCUS = ['workbench.action.problems.focus', 'workbench.action.focusActiveEditorGroup'];
const findingsIn = (doc: FakeDoc): number =>
  (diagnostics.get(doc.uri.toString()) ?? []).filter((d) => (d as { source?: string }).source === 'SentriFlow').length;

// Another test file may have set the extension state up: put it back afterwards
let previous: ExtensionState | null = null;
beforeAll(() => {
  if (isStateInitialized()) {
    previous = getState();
    disposeState();
  }
  initState(makeState());
});
afterAll(() => {
  disposeState();
  if (previous) initState(previous);
});
beforeEach(() => {
  resetFake();
  // no folder: no suppression file to look for
  env.folderOpen = false;
  diagnostics.clear();
  outputLines.length = 0;
  logShown.length = 0;
  onActiveEditorChange(undefined);
});

describe('explicit scans: Scan Configuration (editor menu, Command Palette, status bar, walkthrough)', () => {
  it('a file with findings opens Problems, gives focus back to the editor and says how many', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    editors.active = editorOf(doc);
    await scanning.cmdScanFile();
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`, actions: ['Show'] },
    ]);
  });

  it('with the setting off it only notifies, and Show still opens Problems', async () => {
    scopes.user['revealResultsOnScan'] = false;
    notification.answer = (_text, actions) => (actions.includes('Show') ? 'Show' : undefined);
    editors.active = editorOf(makeDoc('edge-ios.cfg', EDGE_IOS));
    await scanning.cmdScanFile();
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`, actions: ['Show'] },
    ]);
    await settle();
    // only the click opened it
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);
  });

  it('with the setting off and no click nothing opens', async () => {
    scopes.workspace['revealResultsOnScan'] = false;
    editors.active = editorOf(makeDoc('edge-ios.cfg', EDGE_IOS));
    await scanning.cmdScanFile();
    await settle();
    expect(executed).toEqual([]);
    expect(messages.length).toBe(1);
  });

  it('a clean file says No findings and opens nothing', async () => {
    const doc = makeDoc('clean.cfg', 'hostname example\n');
    editors.active = editorOf(doc);
    await scanning.cmdScanFile();
    await settle();
    expect(findingsIn(doc)).toBe(0);
    expect(executed).toEqual([]);
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: No findings in clean.cfg' }]);
  });

  it('an untitled document asks to be saved and is not scanned', async () => {
    const doc = makeDoc('Untitled-1', EDGE_IOS, { scheme: 'untitled', languageId: 'plaintext' });
    editors.active = editorOf(doc);
    await scanning.cmdScanFile();
    expect(diagnostics.size).toBe(0);
    expect(executed).toEqual([]);
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: Save Untitled-1 as a file (for example .cfg) to scan it.' },
    ]);
  });

  it('an empty file says so', async () => {
    editors.active = editorOf(makeDoc('empty.cfg', '  \n'));
    await scanning.cmdScanFile();
    expect(executed).toEqual([]);
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: empty.cfg is empty. Nothing to scan.' }]);
  });

  it('an undetected vendor offers Select Vendor, which runs the command', async () => {
    notification.answer = () => 'Select Vendor';
    const doc = makeDoc('notes.cfg', NOT_A_CONFIG);
    editors.active = editorOf(doc);
    await scanning.cmdScanFile();
    await settle();
    const [message] = messages;
    expect(message?.kind).toBe('warning');
    expect(message?.text).toMatch(/^SentriFlow: Couldn't detect the vendor of notes\.cfg \(.+\)\. Choose one to scan it\.$/);
    expect(message?.actions).toEqual(['Select Vendor']);
    expect(executed).toEqual(['sentriflow.selectVendor']);
  });

  it('a file in a language SentriFlow does not scan on its own is still scanned', async () => {
    const doc = makeDoc('edge-ios.conf', EDGE_IOS, { languageId: 'properties' });
    editors.active = editorOf(doc);
    await scanning.cmdScanFile();
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    expect(messages[0]?.text).toBe(`SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.conf`);
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);
  });

  it('a scan that throws says it failed, and Show Log shows the log without taking focus', async () => {
    notification.answer = () => 'Show Log';
    editors.active = editorOf(makeDoc('broken.cfg', EDGE_IOS, { throws: true }));
    await scanning.cmdScanFile();
    await settle();
    expect(messages).toEqual([
      {
        kind: 'warning',
        text: 'SentriFlow: The scan of broken.cfg failed. Turn on "SentriFlow: Toggle Debug Logging" and scan again to see why.',
        actions: ['Show Log'],
      },
    ]);
    expect(logShown).toEqual([true]);
    expect(executed).toEqual([]);
  });

  it('with the walkthrough tab active it scans the editor that was active last', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    const editor = editorOf(doc);
    onActiveEditorChange(editor as never);
    editors.active = undefined; // the walkthrough is not a text editor
    await scanning.cmdScanFile();
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    expect(messages[0]?.text).toBe(`SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`);
  });

  it('a closed last editor is skipped for the first visible one', async () => {
    const closed = makeDoc('closed.cfg', EDGE_IOS);
    closed.isClosed = true;
    onActiveEditorChange(editorOf(closed) as never);
    const visible = makeDoc('clean.cfg', 'hostname example\n');
    editors.visible = [editorOf(visible)];
    await scanning.cmdScanFile();
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: No findings in clean.cfg' }]);
  });

  it('with no editor at all the scan, vendor and language commands say to open a file', async () => {
    await scanning.cmdScanFile();
    await scanning.cmdScanSelection();
    await cmdSelectVendor();
    await scanning.cmdSetLanguage();
    expect(messages).toEqual([
      { kind: 'warning', text: NO_EDITOR_TEXT },
      { kind: 'warning', text: NO_EDITOR_TEXT },
      { kind: 'warning', text: NO_EDITOR_TEXT },
      { kind: 'warning', text: NO_EDITOR_TEXT },
    ]);
    expect(NO_EDITOR_TEXT).toBe('SentriFlow: Open a configuration file first.');
    expect(executed).toEqual([]);
  });
});

describe('explicit scans: Scan Selected Text', () => {

  it('findings in the selection open Problems and are counted', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 0 }, end: { line: doc.lineCount - 1 } });
    await scanning.cmdScanSelection();
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${findingsIn(doc)} findings in the selection`, actions: ['Show'] },
    ]);
    expect(findingsIn(doc)).toBeGreaterThan(0);
  });

  it('the vendor chosen for the file applies to its selection', async () => {
    const doc = makeDoc('notes.cfg', NOT_A_CONFIG);
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 0 }, end: { line: 2 } });
    await scanning.cmdScanSelection();
    expect(messages[0]?.text).toMatch(/^SentriFlow: Couldn't detect the vendor of the selection \(.+\)\. Choose one to scan it\.$/);
    messages.length = 0;
    const state = getState();
    state.documentVendorOverrides.set(doc.uri.toString(), 'cisco-ios');
    await scanning.cmdScanSelection();
    state.documentVendorOverrides.clear();
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: No findings in the selection' }]);
  });

  it('findings of a selection below the first line land on their own lines', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    // line vty 0 4, transport input telnet, login local (lines 20-22)
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 19 }, end: { line: 21 } });
    getState().documentVendorOverrides.set(doc.uri.toString(), 'cisco-ios');
    await scanning.cmdScanSelection();
    getState().documentVendorOverrides.clear();
    const lines = (diagnostics.get(doc.uri.toString()) ?? []).map((d) => {
      const { message, range } = d as { message: string; range: { start: { line: number } } };
      return `${range.start.line + 1} ${message.slice(0, message.indexOf(']') + 1)}`;
    });
    expect(lines).toEqual(['21 [NET-MGMT-001]', '20 [JSON-CISCO-005]']);
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: 2 findings in the selection', actions: ['Show'] }]);
  });

  it('a selection scan that throws says it failed', async () => {
    const doc = makeDoc('broken.cfg', EDGE_IOS, { throws: true });
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 0 }, end: { line: 2 } });
    await scanning.cmdScanSelection();
    expect(messages).toEqual([
      {
        kind: 'warning',
        text: 'SentriFlow: The scan of the selection failed. Turn on "SentriFlow: Toggle Debug Logging" and scan again to see why.',
        actions: ['Show Log'],
      },
    ]);
  });

  it('no old "Selection scanned" message', () => {
    expect(source('commands', 'scanning.ts')).not.toContain('Selection scanned');
  });
});

describe('explicit scans: Explorer "Scan with SentriFlow"', () => {
  function explorer(files: Record<string, FakeDoc | Error>): void {
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.File }) },
      openTextDocument: async (uri: FakeUri) => {
        const entry = files[uri.path];
        if (entry === undefined || entry instanceof Error) throw entry ?? new Error('missing');
        return entry;
      },
    });
    Object.assign(fake.window, {
      withProgress: async (
        _options: unknown,
        task: (progress: { report(): void }, token: { isCancellationRequested: boolean }) => Promise<unknown>,
      ) => task({ report() {} }, { isCancellationRequested: false }),
    });
  }
  const uriOf = (path: string): FakeUri => ({ scheme: 'file', fsPath: path, path, toString: () => `file:${path}` });

  it('findings across files focus Problems and leave focus there', async () => {
    const a = makeDoc('edge-ios.cfg', EDGE_IOS);
    const b = makeDoc('clean.cfg', 'hostname example\n');
    explorer({ [a.uri.path]: a, [b.uri.path]: b });
    await scanning.cmdScanBulk(undefined, [uriOf(a.uri.path), uriOf(b.uri.path)] as never);
    expect(executed).toEqual(['workbench.action.problems.focus']);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in 2 files`, actions: ['Show'] },
    ]);
  });

  it('files that could not be scanned are logged always and offered with Show Log', async () => {
    const b = makeDoc('clean.cfg', 'hostname example\n');
    explorer({ [b.uri.path]: b, '/work/locked.cfg': new Error('permission denied') });
    notification.answer = () => 'Show Log';
    await scanning.cmdScanBulk(undefined, [uriOf(b.uri.path), uriOf('/work/locked.cfg')] as never);
    await settle();
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: No findings in 2 files (1 file could not be scanned)', actions: ['Show Log'] },
    ]);
    expect(outputLines).toContain('SentriFlow could not scan /work/locked.cfg: permission denied');
    expect(logShown).toEqual([true]);
    expect(executed).toEqual([]);
  });

  it('with the setting off it only notifies', async () => {
    scopes.user['revealResultsOnScan'] = false;
    const a = makeDoc('edge-ios.cfg', EDGE_IOS);
    explorer({ [a.uri.path]: a });
    await scanning.cmdScanBulk(uriOf(a.uri.path) as never);
    await settle();
    expect(executed).toEqual([]);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in 1 file`, actions: ['Show'] },
    ]);
  });
});

describe('automatic scans (open, edit, save, settings) never pop anything', () => {
  it('an edit scans after the debounce and stays silent', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    editors.active = editorOf(doc);
    onDocumentChange({ document: doc, contentChanges: [{}] } as never);
    await settle(400);
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    expect(messages).toEqual([]);
    expect(executed).toEqual([]);
    expect(logShown).toEqual([]);
  });

  it('open and save (scheduleScan) stay silent for every outcome', async () => {
    const docs = [
      makeDoc('edge-ios.cfg', EDGE_IOS),
      makeDoc('clean.cfg', 'hostname example\n'),
      makeDoc('notes.cfg', NOT_A_CONFIG),
      makeDoc('empty.cfg', ''),
      makeDoc('Untitled-1', EDGE_IOS, { scheme: 'untitled', languageId: 'plaintext' }),
      makeDoc('notes.md', EDGE_IOS, { languageId: 'markdown' }),
    ];
    for (const doc of docs) scheduleScan(doc as never, 0);
    await settle(50);
    expect(findingsIn(docs[0] as FakeDoc)).toBe(EDGE_IOS_FINDINGS);
    expect(messages).toEqual([]);
    expect(executed).toEqual([]);
  });

  it('runScan returns its outcome and never tells the user', () => {
    const cases: [FakeDoc, boolean, ScanOutcome][] = [
      [makeDoc('edge-ios.cfg', EDGE_IOS), false, { kind: 'scanned', findings: EDGE_IOS_FINDINGS }],
      [makeDoc('clean.cfg', 'hostname example\n'), false, { kind: 'scanned', findings: 0 }],
      [makeDoc('empty.cfg', ''), false, { kind: 'empty' }],
      [makeDoc('Untitled-1', EDGE_IOS, { scheme: 'untitled' }), true, { kind: 'unsaved' }],
      [makeDoc('notes.md', EDGE_IOS, { languageId: 'markdown' }), false, { kind: 'skipped' }],
      [makeDoc('broken.cfg', EDGE_IOS, { throws: true }), false, { kind: 'failed' }],
    ];
    for (const [doc, force, expected] of cases) {
      expect(runScan(doc as never, force)).toEqual(expected);
    }
    const undetected = runScan(makeDoc('notes.cfg', NOT_A_CONFIG) as never, true);
    expect(undetected.kind).toBe('undetected');
    expect(messages).toEqual([]);
    expect(executed).toEqual([]);
  });

  it('suppressed findings are not counted', () => {
    const suppressed = `! sentriflow-disable-file NET-MGMT-001\n${EDGE_IOS}`;
    expect(runScan(makeDoc('suppressed.cfg', suppressed) as never, true)).toEqual({
      kind: 'scanned',
      findings: EDGE_IOS_FINDINGS - 1,
    });
  });

  it('a settings change refreshes the Settings view and opens nothing', () => {
    let refreshed = 0;
    const state = makeState();
    disposeState();
    initState({ ...state, settingsWebviewProvider: { refresh: () => refreshed++ } } as unknown as ExtensionState);
    onConfigurationChange({ affectsConfiguration: (key: string) => key === 'sentriflow.revealResultsOnScan' } as never);
    disposeState();
    initState(makeState());
    expect(refreshed).toBe(1);
    expect(messages).toEqual([]);
    expect(executed).toEqual([]);
  });
});

describe('the Settings view', () => {
  it('has an "Open Problems After a Scan" toggle in General that writes revealResultsOnScan', async () => {
    const { SettingsWebviewProvider } = await import('../src/providers/SettingsWebviewProvider');
    const view = new SettingsWebviewProvider(undefined as never);
    const state = getState();
    view.initialize(() => state.defaultPack, () => state.registeredPacks, () => [], () => new Set<string>());
    let handler: (message: unknown) => Promise<void> = async () => undefined;
    const posted: unknown[] = [];
    const webviewView = {
      webview: {
        options: {},
        html: '',
        onDidReceiveMessage: (h: (message: unknown) => Promise<void>) => {
          handler = h;
          return { dispose() {} };
        },
        postMessage: async (message: unknown) => {
          posted.push(message);
          return true;
        },
      },
    };
    view.resolveWebviewView(webviewView as never, {} as never, {} as never);
    const html = webviewView.webview.html;
    const general = html.slice(html.indexOf('<h3>General</h3>'), html.indexOf('<h3>', html.indexOf('<h3>General</h3>') + 1));
    expect(general).toMatch(/Open Problems After a Scan\s*<div class="setting-description">When a scan you start finds issues<\/div>\s*<\/div>\s*<div class="toggle" id="revealResultsOnScan"><\/div>/);
    const listener = html.match(/revealResultsToggle\.addEventListener\('click', \(\) => \{([\s\S]*?)\}\);/)?.[1] ?? '';
    expect(listener).toContain("key: 'revealResultsOnScan'");
    expect(listener).toContain("command: 'updateSetting'");
    expect(html).toContain("revealResultsToggle.classList.toggle('active', data.settings.revealResultsOnScan !== false);");

    await handler({ command: 'getSettings' });
    const sent = (): { settings: { revealResultsOnScan?: boolean } } =>
      posted[posted.length - 1] as { settings: { revealResultsOnScan?: boolean } };
    expect(sent().settings.revealResultsOnScan).toBe(true);
    await handler({ command: 'updateSetting', key: 'revealResultsOnScan', value: false });
    expect(scopes.user['revealResultsOnScan']).toBe(false);
    expect(sent().settings.revealResultsOnScan).toBe(false);
  });
});
