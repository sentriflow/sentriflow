/**
 * Scan feedback: what a scan the user starts shows (a notification, the
 * Problems view) and what a scan on open, edit or save never shows.
 *
 * The decisions are pure (scanFeedback.ts). The commands that act on them run
 * here on the fake `vscode` module in fake-vscode.ts, with the real parser,
 * rule engine, built-in rules and suppression handling.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { editors, env, executed, executedArgs, fake, messages, notification, quickPick, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';
import type { ScanOutcome } from '../src/services/scanFeedback';

const PANOS_XML = readFileSync(join(import.meta.dir, '../../core/test/fixtures/paloalto-panos/basic-config.xml'), 'utf8');
const { bulkScanFeedback, findingsText, scanFeedback, NO_EDITOR_TEXT, SELECTION_DIAGNOSTIC_SOURCE } = await import('../src/services/scanFeedback');
const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');
const scanning = await import('../src/commands/scanning');
const { clearRetainedScanReports } = await import('../src/commands/assessmentReport');
const { cmdSelectVendor } = await import('../src/commands/rules');
const { runScan, scheduleScan } = await import('../src/services/scanner');
const { forgetEditor } = await import('../src/services/recentEditor');
const { onDocumentChange, onActiveEditorChange, onConfigurationChange } = await import('../src/handlers/events');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { IncrementalParser, RuleEngine } = await import('@sentriflow/core');

const SRC = join(import.meta.dir, '..', 'src');
const source = (...parts: string[]): string => readFileSync(join(SRC, ...parts), 'utf8');
/** Every .ts file under a directory, recursively. */
function tsFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return tsFiles(path);
    return name.endsWith('.ts') ? [path] : [];
  });
}

// ============================================================================
// The decisions
// ============================================================================

const OUTCOMES: readonly ScanOutcome[] = [
  { kind: 'scanned', findings: 3 },
  { kind: 'scanned', findings: 0 },
  { kind: 'undetected', reason: 'no vendor markers' },
  { kind: 'empty' },
  { kind: 'unsaved' },
  { kind: 'notFile' },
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

  it('a document that is not a file on disk', () => {
    expect(scanFeedback('explicit', { kind: 'notFile' }, 'edge.cfg', true)).toEqual({
      message: { level: 'warning', text: 'SentriFlow: edge.cfg is not a file on disk, so it is not scanned.', actions: [] },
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

  it('bulk feedback counts only the files it scanned', () => {
    const counts = { scanned: 4, findings: 7, undetected: 0, tooLarge: 0, failed: 0 };
    const LIMIT = 500_000;
    expect(bulkScanFeedback(counts, LIMIT, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 7 findings in 4 files', actions: ['Show'] },
      revealProblems: true,
    });
    expect(bulkScanFeedback(counts, LIMIT, false)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 7 findings in 4 files', actions: ['Show'] },
      revealProblems: false,
    });
    expect(bulkScanFeedback({ ...counts, scanned: 1, findings: 1 }, LIMIT, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: 1 finding in 1 file', actions: ['Show'] },
      revealProblems: true,
    });
    expect(bulkScanFeedback({ ...counts, scanned: 2, findings: 0 }, LIMIT, true)).toEqual({
      message: { level: 'info', text: 'SentriFlow: No findings in 2 files', actions: [] },
      revealProblems: false,
    });
    expect(bulkScanFeedback({ ...counts, scanned: 3, findings: 0, failed: 1 }, LIMIT, true)).toEqual({
      message: { level: 'warning', text: 'SentriFlow: No findings in 3 files. Not scanned: 1 file with an error.', actions: ['Show Log'] },
      revealProblems: false,
    });
    expect(bulkScanFeedback({ scanned: 1, findings: 9, undetected: 1, tooLarge: 1, failed: 2 }, LIMIT, true)).toEqual({
      message: {
        level: 'warning',
        text: 'SentriFlow: 9 findings in 1 file. Not scanned: 1 file whose vendor could not be detected, 1 file over 500,000 characters, 2 files with an error.',
        actions: ['Show', 'Show Log'],
      },
      revealProblems: true,
    });
    // never "No findings" for a file that was not scanned
    expect(bulkScanFeedback({ scanned: 0, findings: 0, undetected: 1, tooLarge: 0, failed: 0 }, LIMIT, true)).toEqual({
      message: {
        level: 'warning',
        text: 'SentriFlow: No file was scanned. Not scanned: 1 file whose vendor could not be detected.',
        actions: ['Show Log'],
      },
      revealProblems: false,
    });
    expect(bulkScanFeedback({ scanned: 0, findings: 0, undetected: 0, tooLarge: 2, failed: 0 }, LIMIT, true).message?.text).toBe(
      'SentriFlow: No file was scanned. Not scanned: 2 files over 500,000 characters.',
    );
  });

  it('only the scan commands announce', () => {
    const files = tsFiles(SRC).map((f) => relative(SRC, f).split(sep).join('/'));
    expect(files).toContain('commands/scanning.ts');
    for (const file of files) {
      if (file === 'commands/scanning.ts' || file === 'services/scanFeedback.ts') continue;
      const text = source(file);
      expect(text).not.toContain('announceScanResult');
      expect(text).not.toContain('workbench.action.problems.focus');
      expect(text).not.toContain('workbench.action.focusActiveEditorGroup');
      expect(text).not.toContain('scanFeedback(');
      // scanAndAnnounce is for commands the user runs: Select Vendor, in commands/rules.ts
      if (file !== 'commands/rules.ts') expect(text).not.toContain('scanAndAnnounce');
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
const NVUE_YAML = '- set:\n    system:\n      hostname: switch01\n';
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

function makeDoc(name: string, text: string, opts: { scheme?: string; languageId?: string; throws?: boolean; root?: string } = {}): FakeDoc {
  const scheme = opts.scheme ?? 'file';
  const fsPath = scheme === 'file' ? join(opts.root ?? '/work', name) : name;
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
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    currentVendor: null,
    categoryFilter: undefined,
    outputChannel: {
      appendLine: (line: string) => outputLines.push(line),
      show: (preserveFocus?: boolean) => logShown.push(preserveFocus === true),
    },
    diagnosticCollection: {
      set: (uri: FakeUri, list: unknown[]) => diagnostics.set(uri.toString(), list),
      get: (uri: FakeUri) => diagnostics.get(uri.toString()) ?? [],
      has: (uri: FakeUri) => diagnostics.has(uri.toString()),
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
  (diagnostics.get(doc.uri.toString()) ?? []).filter((d) => ['SentriFlow', SELECTION_DIAGNOSTIC_SOURCE].includes((d as { source?: string }).source ?? '')).length;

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
  forgetEditor();
});

/** Open a document in an editor tab and make it the active editor, as VS Code reports it. */
function open(document: FakeDoc, selection: Sel = WHOLE): FakeEditor {
  const editor = editorOf(document, selection);
  if (!editors.tabs.includes(document.uri)) editors.tabs.push(document.uri);
  if (!editors.documents.includes(document)) editors.documents.push(document);
  editors.active = editor;
  onActiveEditorChange(editor as never);
  return editor;
}
/** Close a document's tab (VS Code may keep the document itself open for a while). */
function closeTab(document: FakeDoc): void {
  editors.tabs = editors.tabs.filter((u) => u !== document.uri);
}
/** A scripted answer to the vendor quick pick: the item for a vendor id or 'auto', or undefined (Esc). */
const pickVendor = (id: string | undefined) => (items: readonly { readonly [key: string]: unknown }[]) =>
  id === undefined ? undefined : (items.find((i) => i['vendorId'] === id) as never);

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

  it('checks Cisco IOS VTY access-class presence and resolves ACL references in full scans', async () => {
    const name = 'vty-acl.cfg';
    const config = [
      'line vty 0 4',
      ' transport input ssh',
      'line vty 5 15',
      ' transport input ssh',
      ' access-class 20 in',
    ].join('\n');
    const doc = makeDoc(name, config);
    const vtyFindings = () => (diagnostics.get(doc.uri.toString()) ?? []).flatMap((d) => {
      const { message, range } = d as { message: string; range: { start: { line: number } } };
      const rule = message.match(/^\[(JSON-CISCO-005|CISCO-REF-001)\]/);
      return rule ? [`${range.start.line + 1} ${rule[0]}`] : [];
    }).sort();
    scopes.user['defaultVendor'] = 'cisco-ios';
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 0 }, end: { line: 4 } });

    await scanning.cmdScanSelection();
    expect(vtyFindings()).toEqual(['1 [JSON-CISCO-005]']);

    await scanning.cmdScanFile();
    expect(vtyFindings()).toEqual(['1 [JSON-CISCO-005]', '5 [CISCO-REF-001]']);

    const updated = makeDoc(name, `${config}\naccess-list 20 permit 192.0.2.0 0.0.0.255`);
    updated.version = doc.version + 1;
    editors.active = editorOf(updated);
    await scanning.cmdScanFile();
    expect(vtyFindings()).toEqual(['1 [JSON-CISCO-005]']);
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

  it('unknown formats explain why the file was not analyzed before and after choosing a vendor', async () => {
    const doc = makeDoc('startup.yaml', NVUE_YAML);
    open(doc);
    await scanning.cmdScanFile();
    expect(messages[0]?.text).toContain('nv config show -o commands');
    expect(messages[0]?.text).toContain('Did not analyze');
    expect(getState().statusBarItem.text).toContain('Not analyzed');
    getState().documentVendorOverrides.set(doc.uri.toString(), 'cumulus-linux');
    await scanning.cmdScanFile();
    expect(messages[1]?.text).toContain('nv config show -o commands');
    expect(messages[1]?.text).toContain('Did not analyze');
    expect(getState().statusBarItem.text).toContain('Not analyzed');
  });

  it.each([
    ['juniper-junos', 'system {\n host-name edge;\n', 'UNBALANCED_BRACES'],
    ['paloalto-panos', '<config><devices><entry name="local"></devices></config>', 'XML_MALFORMED'],
  ])('unexpected recovery on %s is a partial scan', async (vendor, input, code) => {
    const doc = makeDoc('partial.cfg', input);
    open(doc);
    getState().documentVendorOverrides.set(doc.uri.toString(), vendor);
    await scanning.cmdScanFile();
    expect(messages[0]?.kind).toBe('warning');
    expect(messages[0]?.text).toContain('Partial scan of partial.cfg. The parser recovered from configuration problems.');
    expect(diagnostics.get(doc.uri.toString())?.map((d) => (d as { code: string }).code)).toContain(code);
    onActiveEditorChange(editors.active as never);
    expect(getState().statusBarItem.text).toContain('Partial');
  });

  it('an ignored XML DOCTYPE remains an advisory notice', async () => {
    const doc = makeDoc('export.xml', '<!DOCTYPE config><config><devices><entry name="local" /></devices></config>');
    open(doc);
    getState().documentVendorOverrides.set(doc.uri.toString(), 'paloalto-panos');
    await scanning.cmdScanFile();
    expect(messages[0]?.text).not.toContain('Partial');
    expect(diagnostics.get(doc.uri.toString())?.map((d) => (d as { code: string }).code)).toContain('XML_DTD_IGNORED');
    expect(getState().statusBarItem.text).not.toContain('Partial');
  });

  it('a document without a scan result never gets the clean indicator', () => {
    const doc = makeDoc('new.md', EDGE_IOS, { languageId: 'markdown' });
    open(doc);
    onActiveEditorChange(editors.active as never);
    expect(getState().statusBarItem.text).toContain('Not analyzed');
  });

  it('a comment-only file with an explicit platform is not analyzed', async () => {
    const doc = makeDoc('comments.cfg', '! Export notes\n! No device configuration\n');
    open(doc);
    getState().documentVendorOverrides.set(doc.uri.toString(), 'cisco-ios');
    await scanning.cmdScanFile();
    expect(messages).toEqual([{
      kind: 'warning', text: 'SentriFlow: Did not analyze comments.cfg. No configuration statements were parsed.',
    }]);
    expect(diagnostics.get(doc.uri.toString())?.map((d) => (d as { code: string }).code))
      .toEqual(['NO_CONFIGURATION_STATEMENTS']);
    onActiveEditorChange(editors.active as never);
    expect(getState().statusBarItem.text).toContain('Not analyzed');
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

  it('a document that is not a file on disk is not scanned and says so', async () => {
    for (const scheme of ['git', 'vscode-vfs']) {
      open(makeDoc('edge-ios.cfg', EDGE_IOS, { scheme }));
      await scanning.cmdScanFile();
    }
    expect(diagnostics.size).toBe(0);
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: edge-ios.cfg is not a file on disk, so it is not scanned.' },
      { kind: 'warning', text: 'SentriFlow: edge-ios.cfg is not a file on disk, so it is not scanned.' },
    ]);
  });

  it('an empty file says so', async () => {
    editors.active = editorOf(makeDoc('empty.cfg', '  \n'));
    await scanning.cmdScanFile();
    expect(executed).toEqual([]);
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: empty.cfg is empty. Nothing to scan.' }]);
  });

  it('an undetected vendor offers Select Vendor, which runs the command on the scanned file', async () => {
    notification.answer = () => 'Select Vendor';
    const doc = makeDoc('notes.cfg', NOT_A_CONFIG);
    open(doc);
    await scanning.cmdScanFile();
    await settle();
    const [message] = messages;
    expect(message?.kind).toBe('warning');
    expect(message?.text).toMatch(/^SentriFlow: Couldn't detect the vendor of notes\.cfg \(.+\)\. Choose one to scan it\.$/);
    expect(message?.actions).toEqual(['Select Vendor']);
    expect(executed).toEqual(['sentriflow.selectVendor']);
    // the scanned file, even if another editor is active by the time the button is clicked
    expect(executedArgs).toEqual([[doc.uri]]);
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
    open(doc);
    editors.active = undefined; // the walkthrough is not a text editor
    await scanning.cmdScanFile();
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    expect(messages[0]?.text).toBe(`SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`);
  });

  it('the editor active at activation is remembered', () => {
    const extension = source('extension.ts');
    const remember = extension.indexOf('rememberEditor(vscode.window.activeTextEditor);');
    expect(remember).toBeGreaterThan(0);
    // before the first scan of the active editor, in activate()
    expect(remember).toBeLessThan(extension.indexOf('scheduleScan(vscode.window.activeTextEditor.document, 0);'));
    expect(extension.indexOf('export function activate')).toBeLessThan(remember);
    expect(source('handlers', 'events.ts')).toMatch(/export function onActiveEditorChange[\s\S]*?rememberEditor\(editor\);/);
  });

  it('with the Output panel focused it scans the editor that was active last', async () => {
    const doc = makeDoc('ether.cfg', 'interface ether1\n');
    open(doc);
    const output = editorOf(makeDoc('extension-output-1', 'log line', { scheme: 'output' }));
    editors.active = output;
    onActiveEditorChange(output as never);
    await scanning.cmdScanFile();
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: 1 finding in ether.cfg', actions: ['Show'] }]);
  });

  it('a last editor whose tab is closed, or whose document is closed, is skipped', async () => {
    const tabClosed = makeDoc('closed-tab.cfg', EDGE_IOS);
    open(tabClosed);
    closeTab(tabClosed); // the document stays open in VS Code for a while
    editors.active = undefined;
    await scanning.cmdScanFile();
    expect(messages).toEqual([{ kind: 'warning', text: NO_EDITOR_TEXT }]);
    messages.length = 0;

    const closed = makeDoc('closed.cfg', EDGE_IOS);
    open(closed);
    closed.isClosed = true;
    editors.active = undefined;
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

describe('explicit scans: Select Vendor and Set as Network Config scan and say what they found', () => {
  it('Command Palette, vendor status bar item and walkthrough: the chosen vendor is scanned and announced', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    open(doc);
    quickPick.answer = pickVendor('cisco-ios');
    await cmdSelectVendor();
    expect(quickPick.options?.['placeHolder']).toBe('Select vendor for edge-ios.cfg');
    expect(getState().documentVendorOverrides.get(doc.uri.toString())).toBe('cisco-ios');
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`, actions: ['Show'] },
    ]);
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);

    // the walkthrough's Select Vendor runs with the walkthrough tab active
    messages.length = 0;
    executed.length = 0;
    editors.active = undefined;
    quickPick.answer = pickVendor('auto');
    await cmdSelectVendor();
    expect(quickPick.options?.['placeHolder']).toBe('Select vendor for edge-ios.cfg');
    expect(getState().documentVendorOverrides.has(doc.uri.toString())).toBe(false);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`, actions: ['Show'] },
    ]);

    // every entry point runs the same command: palette, status bar item, tooltips, walkthrough, quick fix
    expect(source('extension.ts')).toContain("vendorStatusBarItem.command = 'sentriflow.selectVendor';");
    expect(source('ui', 'statusBar.ts')).toContain("vendorStatusBarItem.command = 'sentriflow.selectVendor';");
    const manifest = readFileSync(join(SRC, '..', 'package.json'), 'utf8');
    expect(manifest).toContain('(command:sentriflow.selectVendor)');
  });

  it('back to Auto-detect on a file whose vendor cannot be detected says why', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    open(notes);
    quickPick.answer = pickVendor('cisco-ios');
    await cmdSelectVendor();
    expect((diagnostics.get(notes.uri.toString()) ?? []).length).toBe(0);
    quickPick.answer = pickVendor('auto');
    await cmdSelectVendor();
    expect(messages).toEqual([
      { kind: 'info', text: 'SentriFlow: No findings in notes.cfg' },
      {
        kind: 'warning',
        text: "SentriFlow: Couldn't detect the vendor of notes.cfg (No vendor-specific syntax recognised). Choose one to scan it.",
        actions: ['Select Vendor'],
      },
    ]);
    expect(diagnostics.get(notes.uri.toString())?.map((d) => (d as { message: string }).message)).toEqual([
      "SentriFlow couldn't detect the vendor (No vendor-specific syntax recognised) — choose one",
    ]);
  });

  it('Esc in the vendor quick pick changes nothing and says nothing', async () => {
    open(makeDoc('edge-ios.cfg', EDGE_IOS));
    quickPick.answer = pickVendor(undefined);
    await cmdSelectVendor();
    expect(messages).toEqual([]);
    expect(executed).toEqual([]);
    expect(diagnostics.size).toBe(0);
  });

  it('the quick fix names its file, so another active editor does not matter', async () => {
    expect(source('providers', 'CodeActionProvider.ts')).toMatch(
      /command: 'sentriflow\.selectVendor',\s*title: 'Select Vendor',\s*arguments: \[document\.uri\],/,
    );
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    open(notes);
    open(makeDoc('edge-ios.cfg', EDGE_IOS));
    quickPick.answer = pickVendor('cisco-ios');
    await cmdSelectVendor(notes.uri);
    getState().documentVendorOverrides.clear();
    getState().incrementalParser.invalidate(notes.uri.toString());
    expect(quickPick.options?.['placeHolder']).toBe('Select vendor for notes.cfg');
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: No findings in notes.cfg' }]);
  });

  it('Scan Configuration, then "Couldn\'t detect the vendor", then Select Vendor, then the result', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    open(notes);
    notification.answer = (_text, actions) => (actions.includes('Select Vendor') ? 'Select Vendor' : undefined);
    await scanning.cmdScanFile();
    await settle();
    expect(executed).toEqual(['sentriflow.selectVendor']);
    // the user clicks into another file before choosing
    open(makeDoc('edge-ios.cfg', EDGE_IOS));
    // VS Code runs the command the button asked for, with its argument
    quickPick.answer = pickVendor('cisco-ios');
    await cmdSelectVendor(...(executedArgs[0] ?? []));
    getState().documentVendorOverrides.clear();
    getState().incrementalParser.invalidate(notes.uri.toString());
    expect(quickPick.options?.['placeHolder']).toBe('Select vendor for notes.cfg');
    expect(messages.map((m) => m.text)).toEqual([
      "SentriFlow: Couldn't detect the vendor of notes.cfg (No vendor-specific syntax recognised). Choose one to scan it.",
      'SentriFlow: No findings in notes.cfg',
    ]);
  });

  it('Select Vendor from the notification after its file was closed says so and changes no other file', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    open(notes);
    notification.answer = (_text, actions) => (actions.includes('Select Vendor') ? 'Select Vendor' : undefined);
    await scanning.cmdScanFile();
    await settle();
    // notes.cfg is closed, and the user clicks into another file
    closeTab(notes);
    editors.documents = editors.documents.filter((d) => d !== notes);
    const edge = makeDoc('edge-ios.cfg', EDGE_IOS);
    open(edge);
    messages.length = 0;
    quickPick.answer = pickVendor('juniper-junos');
    await cmdSelectVendor(...(executedArgs[0] ?? []));
    expect(messages).toEqual([{ kind: 'warning', text: 'SentriFlow: notes.cfg is no longer open.' }]);
    expect(quickPick.shown).toEqual([]);
    expect(getState().documentVendorOverrides.has(edge.uri.toString())).toBe(false);
  });

  it('Set as Network Config scans the file and says what it found', async () => {
    const md = makeDoc('edge-ios.md', EDGE_IOS, { languageId: 'markdown' });
    open(md);
    await scanning.cmdSetLanguage();
    expect(md.languageId).toBe('network-config');
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.md`, actions: ['Show'] },
    ]);
    expect(executed).toEqual(REVEAL_KEEP_FOCUS);
  });

  it('Set as Network Config on an untitled document asks to save it and claims no scan', async () => {
    const doc = makeDoc('Untitled-1', EDGE_IOS, { scheme: 'untitled', languageId: 'plaintext' });
    open(doc);
    await scanning.cmdSetLanguage();
    expect(doc.languageId).toBe('network-config');
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: Save Untitled-1 as a file (for example .cfg) to scan it.' },
    ]);
    expect(diagnostics.size).toBe(0);
    expect(source('commands', 'scanning.ts')).not.toContain('Language set to Network Config');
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

  it('after a file scan, the selection count is the selection\'s own', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    open(doc);
    await scanning.cmdScanFile();
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 19 }, end: { line: 21 } });
    await scanning.cmdScanSelection();
    expect(messages.map((m) => m.text)).toEqual([
      `SentriFlow: ${EDGE_IOS_FINDINGS} findings in edge-ios.cfg`,
      'SentriFlow: 2 findings in the selection',
    ]);
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
  });

  it('a selection scan preserves an unresolved ACL finding from the whole file', async () => {
    const doc = makeDoc('undefined-acl.cfg', EDGE_IOS.replace(' no shutdown', ' ip access-group EDGE-IN in\n no shutdown'));
    open(doc);
    await scanning.cmdScanFile();
    const before = diagnostics.get(doc.uri.toString()) ?? [];
    const acl = before.find((d) => (d as { message: string }).message.startsWith('[CISCO-REF-001]'));
    expect(acl).toBeDefined();
    editors.active = editorOf(doc, { isEmpty: false, start: { line: 7 }, end: { line: 10 } });
    await scanning.cmdScanSelection();
    expect(diagnostics.get(doc.uri.toString())).toContain(acl);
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

describe('local sanitised copies', () => {
  it('requires confirmation and opens a separate masked copy for review', async () => {
    const { cmdSanitiseConfig } = await import('../src/commands/sanitise');
    const text = 'hostname example-edge\nusername operator privilege 15 password 0 LocalExampleSecret42\n';
    const doc = makeDoc('private-running.cfg', text);
    open(doc);

    const folder = mkdtempSync(join(tmpdir(), 'sentriflow-sanitise-ui-'));
    const destination = join(folder, 'sanitised-config.cfg');
    const uri = { scheme: 'file', fsPath: destination, toString: () => 'file:' + destination };
    const window = fake.window as typeof fake.window & { showSaveDialog?: unknown; showTextDocument?: unknown };
    const original = { showSaveDialog: window.showSaveDialog, showTextDocument: window.showTextDocument };
    const opened: unknown[] = [];
    let saves = 0;
    Object.assign(window, {
      showSaveDialog: async () => { saves++; return uri; },
      showTextDocument: async (target: unknown) => { opened.push(target); },
    });
    try {
      await cmdSanitiseConfig();
      expect(saves).toBe(0);
      expect(messages[0]?.text).toContain('Create a sanitised configuration copy?');

      notification.answer = () => 'Create Copy';
      await cmdSanitiseConfig();
      expect(saves).toBe(1);
      expect(doc.getText()).toBe(text);
      const copy = readFileSync(destination, 'utf8');
      expect(copy).toContain('username');
      expect(copy).not.toContain('LocalExampleSecret42');
      expect(opened).toEqual([uri]);
    } finally {
      Object.assign(window, original);
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('creates folder copies in a separate location selected in the prompt', async () => {
    const { cmdSanitiseFolder } = await import('../src/commands/sanitise');
    const parent = mkdtempSync(join(tmpdir(), 'sentriflow-sanitise-folder-ui-'));
    const input = join(parent, 'devices');
    const output = join(parent, 'review');
    mkdirSync(input);
    mkdirSync(output);
    const config = join(input, 'private-router.cfg');
    const originalText = 'hostname example-edge\nusername operator privilege 15 password 0 LocalExampleSecret42\n';
    writeFileSync(config, originalText);
    writeFileSync(join(input, 'empty.cfg'), '');
    writeFileSync(join(input, 'readme.md'), 'Synthetic workspace notes.');

    const window = fake.window as typeof fake.window & { showOpenDialog?: unknown; withProgress?: unknown };
    const original = { showOpenDialog: window.showOpenDialog, withProgress: window.withProgress };
    const uri = (path: string) => ({ scheme: 'file', fsPath: path, toString: () => 'file:' + path });
    Object.assign(window, {
      showOpenDialog: async () => [uri(output)],
      withProgress: async (_options: unknown, task: (progress: unknown, token: { isCancellationRequested: boolean }) => Promise<unknown>) =>
        task({}, { isCancellationRequested: false }),
    });
    notification.answer = (_text, actions) => actions.find((action) => action === 'Create Copies' || action === 'Review Copies');
    try {
      await cmdSanitiseFolder(uri(input) as never);
      expect(readFileSync(config, 'utf8')).toBe(originalText);
      const folders = readdirSync(output);
      expect(folders).toHaveLength(1);
      const folder = join(output, folders[0]!);
      expect(readdirSync(folder)).toEqual(['config-1.cfg']);
      expect(readFileSync(join(folder, 'config-1.cfg'), 'utf8')).not.toContain('LocalExampleSecret42');
      expect(quickPick.shown).toContainEqual(expect.objectContaining({ label: 'private-router.cfg', description: 'config-1.cfg' }));
      expect(quickPick.shown).toContainEqual(expect.objectContaining({ label: 'empty.cfg', description: 'Skipped', detail: 'The configuration is empty.' }));
      expect(quickPick.shown).toContainEqual(expect.objectContaining({ label: 'readme.md', description: 'Skipped', detail: 'The filename does not match a configuration format.' }));
    } finally {
      Object.assign(window, original);
      rmSync(parent, { recursive: true, force: true });
    }
  });
});

describe('explicit scans: Explorer "SentriFlow: Scan Files or Folders"', () => {
  const originalRelativePath = fake.workspace.asRelativePath;
  const originalWindow = { ...fake.window };

  beforeEach(() => {
    Object.assign(fake.workspace, {
      isTrusted: true,
      asRelativePath: (uri: FakeUri) => uri.path,
    });
  });

  afterEach(() => {
    Object.assign(fake.workspace, { isTrusted: undefined, asRelativePath: originalRelativePath });
    Object.assign(fake.window, {
      showInformationMessage: originalWindow.showInformationMessage,
      showWarningMessage: originalWindow.showWarningMessage,
      showSaveDialog: undefined,
    });
    delete fake.env['remoteName'];
  });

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

  it('shows scope, analyzed files and the reason for partial and skipped files', async () => {
    const edge = makeDoc('edge.cfg', EDGE_IOS);
    const partial = makeDoc('partial.cfg', 'system {\n host-name edge;\n');
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    const readme = makeDoc('README.md', NOT_A_CONFIG);
    const locked = uriOf('/work/locked.cfg');
    explorer({
      [edge.uri.path]: edge,
      [partial.uri.path]: partial,
      [notes.uri.path]: notes,
      [readme.uri.path]: readme,
      [locked.path]: new Error('permission denied'),
    });
    getState().documentVendorOverrides.set(partial.uri.toString(), 'juniper-junos');
    const folder = uriOf('/work');
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async () => [edge.uri, partial.uri, notes.uri, readme.uri, locked],
    });
    notification.answer = () => 'View Coverage';
    quickPick.answer = (items) => items.find((item) => item.description === 'Partial');
    await scanning.cmdScanBulk(folder as never);
    await settle();

    expect(executed).toContain('vscode.open');
    expect(executedArgs[executed.indexOf('vscode.open')]).toEqual([partial.uri]);
    expect(quickPick.options?.title).toBe('SentriFlow: Scan Coverage');
    expect(quickPick.shown).toEqual(expect.arrayContaining([
      expect.objectContaining({ label: 'Retry Scan', detail: expect.stringContaining('node_modules') }),
      expect.objectContaining({ label: '/work', description: 'Selected' }),
      expect.objectContaining({ label: '/work/edge.cfg', description: 'Analyzed', detail: expect.stringContaining('Cisco') }),
      expect.objectContaining({ label: '/work/partial.cfg', description: 'Partial', detail: expect.stringContaining('the hierarchy around them may be wrong') }),
      expect.objectContaining({ label: '/work/notes.cfg', description: 'Skipped', detail: expect.stringContaining('vendor not detected') }),
      expect.objectContaining({ label: '/work/README.md', description: 'Skipped', detail: expect.stringContaining('configuration filename') }),
      expect.objectContaining({ label: '/work/locked.cfg', description: 'Skipped', detail: expect.stringContaining('permission denied') }),
    ]));
    getState().documentVendorOverrides.delete(partial.uri.toString());
  });

  it('opens the exact undetected file before offering vendor selection and rescan', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    explorer({ [notes.uri.path]: notes });
    notification.answer = () => 'View Coverage';
    quickPick.answer = (items) => items.find((item) => item.description === 'Skipped');
    Object.assign(fake.window, {
      showTextDocument: async (uri: FakeUri) => {
        expect(uri).toBe(notes.uri);
        editors.documents.push(notes);
      },
    });

    await scanning.cmdScanBulk(notes.uri as never);
    await settle();
    expect(executed).toEqual(['sentriflow.selectVendor']);
    expect(executedArgs).toEqual([[notes.uri]]);
  });

  it('keeps the original folder and glob available to retry an empty matching scan', async () => {
    const folder = uriOf('/work');
    const searches: unknown[] = [];
    explorer({});
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async (pattern: unknown) => (searches.push(pattern), []),
    });
    notification.answer = () => searches.length === 1 ? 'View Coverage' : undefined;
    quickPick.answer = (items) => items.find((item) => item.label === 'Retry Scan');
    await scanning.cmdScanBulk(folder as never, undefined, '**/*.backup');
    await settle();
    expect(messages[0]?.text).toContain('No files matched the pattern');
    expect(quickPick.shown[0]?.detail).toContain('**/*.backup');
    expect(searches).toEqual([
      expect.objectContaining({ base: folder, pattern: '**/*.backup' }),
      expect.objectContaining({ base: folder, pattern: '**/*.backup' }),
    ]);
  });

  it('includes PAN-OS XML when discovering files in a folder', async () => {
    const doc = makeDoc('panorama.XML', PANOS_XML, { languageId: 'xml' });
    const empty = makeDoc('empty.xml', '', { languageId: 'xml' });
    const unrelated = makeDoc('project.xml', '<project><name>demo</name></project>', { languageId: 'xml' });
    explorer({ [doc.uri.path]: doc, [empty.uri.path]: empty, [unrelated.uri.path]: unrelated });
    const folder = uriOf('/work');
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async () => [doc.uri, empty.uri, unrelated.uri],
    });
    await scanning.cmdScanBulk(folder as never);
    expect(findingsIn(doc)).toBeGreaterThan(0);
    expect(messages[0]?.text).toContain('in 1 file');
    expect(outputLines).toContain('SentriFlow did not scan /work/empty.xml: The file is empty.');
    expect(outputLines.join('\n')).toContain('only PAN-OS XML is supported');
  });

  it('scans files with unusual names when the user supplies a folder pattern', async () => {
    const doc = makeDoc('edge.backup', EDGE_IOS);
    explorer({ [doc.uri.path]: doc });
    const folder = uriOf('/work');
    const patterns: string[] = [];
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async ({ pattern }: { pattern: string }) => (patterns.push(pattern), [doc.uri]),
    });
    Object.assign(fake.window, { showInputBox: async () => '**/*.backup' });
    await scanning.cmdScanMatchingFiles(folder as never);
    expect(patterns).toEqual(['**/*.backup']);
    expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
    Object.assign(fake.window, { showInputBox: async () => undefined });
    await scanning.cmdScanMatchingFiles(folder as never);
    expect(patterns).toHaveLength(1);
  });

  it('findings across files focus Problems and leave focus there', async () => {
    const a = makeDoc('edge-ios.cfg', EDGE_IOS);
    const b = makeDoc('clean.cfg', 'hostname example\n');
    explorer({ [a.uri.path]: a, [b.uri.path]: b });
    await scanning.cmdScanBulk(undefined, [uriOf(a.uri.path), uriOf(b.uri.path)] as never);
    expect(executed).toEqual(['workbench.action.problems.focus']);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in 2 files`, actions: ['Show', 'View Coverage', 'Generate Report'] },
    ]);
  });

  it('files that could not be scanned are logged always and offered with Show Log', async () => {
    const b = makeDoc('clean.cfg', 'hostname example\n');
    explorer({ [b.uri.path]: b, '/work/locked.cfg': new Error('permission denied') });
    notification.answer = () => 'Show Log';
    await scanning.cmdScanBulk(undefined, [uriOf(b.uri.path), uriOf('/work/locked.cfg')] as never);
    await settle();
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: No findings in 1 file. Not scanned: 1 file with an error.', actions: ['Show Log', 'View Coverage', 'Generate Report'] },
    ]);
    expect(outputLines).toEqual(['SentriFlow could not scan /work/locked.cfg: permission denied']);
    expect(logShown).toEqual([true]);
    expect(executed).toEqual([]);
  });

  it('a comment-only export is counted separately from analyzed files', async () => {
    const notes = makeDoc('comments.cfg', '! Export notes\n');
    explorer({ [notes.uri.path]: notes });
    getState().documentVendorOverrides.set(notes.uri.toString(), 'cisco-ios');
    await scanning.cmdScanBulk(uriOf(notes.uri.path) as never);
    expect(messages).toEqual([{
      kind: 'warning',
      text: 'SentriFlow: No file was scanned. Not scanned: 1 file with no parsed configuration statements.',
      actions: ['Show Log', 'View Coverage'],
    }]);
    expect(outputLines).toEqual(['SentriFlow did not scan /work/comments.cfg: No configuration statements were parsed.']);
  });

  it('a file whose vendor is not detected is not called clean', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    explorer({ [notes.uri.path]: notes });
    await scanning.cmdScanBulk(uriOf(notes.uri.path) as never);
    expect(messages).toEqual([
      {
        kind: 'warning',
        text: 'SentriFlow: No file was scanned. Not scanned: 1 file whose vendor could not be detected.',
        actions: ['Show Log', 'View Coverage'],
      },
    ]);
    expect(outputLines).toEqual([
      'SentriFlow did not scan /work/notes.cfg: vendor not detected (No vendor-specific syntax recognised)',
    ]);
    // the hint at line 1 still offers to choose a vendor
    expect((diagnostics.get(notes.uri.toString()) ?? []).length).toBe(1);
  });

  it('scanned, undetected and oversized files are counted apart', async () => {
    const edge = makeDoc('edge-ios.cfg', EDGE_IOS);
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    const big = makeDoc('big.cfg', `hostname big\n${'!\n'.repeat(250_001)}`);
    explorer({ [edge.uri.path]: edge, [notes.uri.path]: notes, [big.uri.path]: big });
    await scanning.cmdScanBulk(undefined, [uriOf(edge.uri.path), uriOf(notes.uri.path), uriOf(big.uri.path)] as never);
    expect(messages).toEqual([
      {
        kind: 'warning',
        text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in 1 file. Not scanned: 1 file whose vendor could not be detected, 1 file over 500,000 characters.`,
        actions: ['Show', 'Show Log', 'View Coverage', 'Generate Report'],
      },
    ]);
    expect(outputLines).toEqual([
      'SentriFlow did not scan /work/notes.cfg: vendor not detected (No vendor-specific syntax recognised)',
      'SentriFlow did not scan /work/big.cfg: 500,015 characters, over the 500,000 limit',
    ]);
    expect(executed).toEqual(['workbench.action.problems.focus']);
  });

  it('the vendor chosen for a file applies to its Explorer scan', async () => {
    const doc = makeDoc('edge-ios.cfg', EDGE_IOS);
    explorer({ [doc.uri.path]: doc });
    getState().documentVendorOverrides.set(doc.uri.toString(), 'juniper-junos');
    open(doc);
    await scanning.cmdScanFile();
    await scanning.cmdScanBulk(uriOf(doc.uri.path) as never);
    getState().documentVendorOverrides.clear();
    getState().incrementalParser.invalidate(doc.uri.toString());
    const [file, bulk] = messages.map((m) => m.text);
    const fileCount = file?.match(/^SentriFlow: (\d+) findings? in edge-ios\.cfg$/)?.[1];
    expect(fileCount).toBeDefined();
    expect(fileCount).not.toBe(String(EDGE_IOS_FINDINGS));
    expect(bulk).toBe(`SentriFlow: ${fileCount} finding${fileCount === '1' ? '' : 's'} in 1 file`);
  });

  it('Show after an Explorer scan opens Problems and leaves the focus there', async () => {
    scopes.user['revealResultsOnScan'] = false;
    notification.answer = () => 'Show';
    const a = makeDoc('edge-ios.cfg', EDGE_IOS);
    explorer({ [a.uri.path]: a });
    await scanning.cmdScanBulk(uriOf(a.uri.path) as never);
    await settle();
    expect(executed).toEqual(['workbench.action.problems.focus']);
  });

  it('a cancelled scan counts only the files it scanned and still logs the ones it did not', async () => {
    const notes = makeDoc('notes.cfg', NOT_A_CONFIG);
    const edge = makeDoc('edge-ios.cfg', EDGE_IOS);
    explorer({ [notes.uri.path]: notes, [edge.uri.path]: edge });
    // the user cancels once the first file has been opened
    let opened = 0;
    const open = fake.workspace as unknown as { openTextDocument: (uri: FakeUri) => Promise<FakeDoc> };
    const openFile = open.openTextDocument;
    open.openTextDocument = async (uri) => (opened++, openFile(uri));
    Object.assign(fake.window, {
      withProgress: async (
        _options: unknown,
        task: (progress: { report(): void }, token: { readonly isCancellationRequested: boolean }) => Promise<unknown>,
      ) =>
        task({ report() {} }, {
          get isCancellationRequested() {
            return opened >= 1;
          },
        }),
    });
    notification.answer = () => 'View Coverage';
    await scanning.cmdScanBulk(undefined, [uriOf(notes.uri.path), uriOf(edge.uri.path)] as never);
    await settle();
    expect(opened).toBe(1);
    expect(quickPick.shown).toContainEqual(expect.objectContaining({
      label: edge.uri.path, description: 'Not reached', detail: expect.stringContaining('cancelled'),
    }));
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: Scan cancelled (0/2 files scanned)', actions: ['View Coverage'] }]);
    expect(outputLines).toEqual([
      'SentriFlow did not scan /work/notes.cfg: vendor not detected (No vendor-specific syntax recognised)',
    ]);
  });

  it('with the setting off it only notifies', async () => {
    scopes.user['revealResultsOnScan'] = false;
    const a = makeDoc('edge-ios.cfg', EDGE_IOS);
    explorer({ [a.uri.path]: a });
    await scanning.cmdScanBulk(uriOf(a.uri.path) as never);
    await settle();
    expect(executed).toEqual([]);
    expect(messages).toEqual([
      { kind: 'info', text: `SentriFlow: ${EDGE_IOS_FINDINGS} findings in 1 file`, actions: ['Show', 'View Coverage', 'Generate Report'] },
    ]);
  });

  async function savedReport(destination: string): Promise<string> {
    for (let attempt = 0; attempt < 100; attempt++) {
      if (messages.some((message) => message.text === 'SentriFlow: Assessment report saved.')) {
        return readFileSync(destination, 'utf8');
      }
      await settle(10);
    }
    throw new Error('The assessment report was not saved');
  }

  const exportChoice = (items: typeof quickPick.shown) =>
    items.find(({ label }) => label === 'Security assessment' || label === 'Internal' || label === 'HTML');

  it('requires a deliberate new review and keeps a matching scan limited to discovered files', async () => {
    const folder = uriOf('/work');
    const match = makeDoc('selected.cfg', 'hostname example\n');
    explorer({ [match.uri.path]: match });
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async () => [match.uri],
    });
    notification.answer = (_text, actions) => actions.find(action => action === 'Generate Report');
    quickPick.answer = () => undefined;
    await scanning.cmdScanBulk(folder as never);
    await settle();
    expect(executed).not.toContain('sentriflow.checkConsistency');
    quickPick.answer = items => items.find(item => item.label === 'Review security and consistency…');
    await scanning.cmdScanBulk(folder as never, undefined, '**/selected*.cfg');
    await settle();
    expect(executed.at(-1)).toBe('sentriflow.checkConsistency');
    expect(executedArgs.at(-1)).toEqual([undefined, [match.uri]]);
    await scanning.cmdScanBulk(folder as never);
    await settle();
    expect(executedArgs.at(-1)).toEqual([undefined, [folder]]);
  });

  it('exports the finished folder scan from its notification with the original masked findings', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const root = join(output, 'private-folder');
    const folder = uriOf(root);
    const suppressionFile = join(root, '.sentriflow-suppressions.json');
    mkdirSync(root);
    writeFileSync(suppressionFile, JSON.stringify({
      version: 1,
      suppressions: [{ ruleId: 'NET-SNMP-004', file: 'site-a/edge.cfg', reason: 'Private test suppression' }],
    }));
    const inaccessible = uriOf(join(output, 'private-discovery-failure'));
    const edited = makeDoc('site-a/edge.cfg',
      'version 15.2\nhostname edge\nsnmp-server community test RW\nline vty 0 4\n transport input telnet\n',
      { root });
    const second = makeDoc('site-b/edge.cfg',
      'version 15.2\nhostname edge-b\nsnmp-server community private RO\nline vty 0 4\n transport input telnet\n',
      { root });
    const unknown = makeDoc('notes.cfg', NOT_A_CONFIG, { root });
    const ignored = makeDoc('private-readme.md', NOT_A_CONFIG, { root });
    const broken = uriOf(join(root, 'broken.cfg'));
    const docs = { [edited.uri.path]: edited, [second.uri.path]: second, [unknown.uri.path]: unknown };
    const readPaths: string[] = [];

    explorer(docs);
    Object.assign(fake.workspace, {
      fs: {
        stat: async (uri: FakeUri) => {
          if (uri === inaccessible) throw new Error('private exception details');
          return { type: uri === folder ? fake.FileType.Directory : fake.FileType.File };
        },
      },
      findFiles: async () => [edited.uri, second.uri, unknown.uri, ignored.uri, broken],
      openTextDocument: async (uri: FakeUri) => {
        readPaths.push(uri.path);
        if (uri === second.uri) {
          writeFileSync(suppressionFile, 'invalid after the first file was scanned');
          getState().categoryFilter = undefined;
        }
        const doc = docs[uri.path];
        if (!doc) throw new Error('private exception details');
        return doc;
      },
    });
    const baseline = { category: getState().categoryFilter, version: getState().rulesVersion };
    const suppressions = getState().suppressionManager;
    const locateSuppressionFile = suppressions.getSuppressionFileFor;
    suppressions.getSuppressionFileFor = () => suppressionFile;
    getState().categoryFilter = 'Protocol-Security';
    editors.documents.push(edited);

    let choose: ((action: string) => void) | undefined;
    Object.assign(fake.window, {
      showWarningMessage: async (text: string, ...actions: string[]) => {
        messages.push({ kind: 'warning', text, actions });
        if (!actions.includes('Generate Report')) return undefined;
        return new Promise<string>((resolve) => { choose = resolve; });
      },
      showSaveDialog: async () => uriOf(destination),
    });
    quickPick.answer = exportChoice;
    try {
      await scanning.cmdScanBulk(folder as never, [folder, edited.uri, inaccessible] as never);
      const finding = (diagnostics.get(edited.uri.toString()) ?? []).find(
        (diagnostic) => (diagnostic as { message: string }).message.includes('CISCO-SNMP-001'),
      );
      expect(finding).toBeDefined();
      expect((finding as { message: string }).message).toContain('string "****"');
      expect(messages[0]?.actions).toContain('Generate Report');

      // A successful export must only use the captured scan.
      edited.getText = () => { throw new Error('edited again'); };
      getState().categoryFilter = 'Unrelated';
      getState().rulesVersion++;
      scopes.user['enableDefaultRules'] = false;
      editors.active = editorOf(makeDoc('other.cfg', 'hostname unrelated\n'));
      choose?.('Generate Report');

      const html = await savedReport(destination);
      expect(html).toContain('site-a/edge.cfg');
      expect(html).toContain('site-b/edge.cfg');
      expect(html).toContain('notes.cfg');
      expect(html).toContain('broken.cfg');
      expect(html).toContain('CISCO-SNMP-001');
      expect(html).toContain('NET-SNMP-002');
      expect(html).toContain('****');
      expect(html).toContain('Line 3');
      for (const excluded of [
        'NET-SNMP-004', 'NET-MGMT-001', 'private-readme.md', output,
        'private exception details', 'private-discovery-failure', 'Private test suppression',
      ]) {
        expect(html).not.toContain(excluded);
      }
      expect(html).not.toMatch(/string (?:&quot;|")test(?:&quot;|")/);
      expect(readPaths).toEqual([edited.uri.path, second.uri.path, unknown.uri.path, broken.path]);
    } finally {
      suppressions.getSuppressionFileFor = locateSuppressionFile;
      getState().categoryFilter = baseline.category;
      getState().rulesVersion = baseline.version + 2;
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('exports the completed matching scan from View Coverage even when it found nothing', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const folder = uriOf('/work');
    const clean = makeDoc('unusual.backup', 'hostname example\n');
    const patterns: unknown[] = [];
    explorer({ [clean.uri.path]: clean });
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.Directory }) },
      findFiles: async (pattern: unknown, exclude: unknown) => (patterns.push({ pattern, exclude }), [clean.uri]),
    });
    Object.assign(fake.window, {
      showInputBox: async () => ' **/*.backup ',
      showSaveDialog: async () => uriOf(destination),
    });
    notification.answer = (_text, actions) => actions.find((item) => item === 'View Coverage');
    const offered: string[] = [];
    quickPick.answer = (items) => {
      offered.push(...items.map(({ label }) => label));
      return items.find(({ label }) => label === 'Generate Report') ?? exportChoice(items);
    };
    try {
      await scanning.cmdScanMatchingFiles(folder as never);
      const html = await savedReport(destination);
      expect(messages[0]?.text).toBe('SentriFlow: No findings in 1 file');
      expect(messages[0]?.actions).toContain('Generate Report');
      expect(offered).toContain('Generate Report');
      expect(offered).toContain('Retry Scan');
      expect(html).toContain('unusual.backup');
      expect(patterns).toEqual([
        { pattern: expect.objectContaining({ base: folder, pattern: '**/*.backup' }), exclude: '**/node_modules/**' },
      ]);
    } finally {
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('gives selected files with the same basename distinct report labels', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const edgeA = makeDoc('internal-folder-a/edge.cfg', EDGE_IOS);
    const edgeB = makeDoc('internal-folder-b/edge.cfg', EDGE_IOS);
    explorer({ [edgeA.uri.path]: edgeA, [edgeB.uri.path]: edgeB });
    Object.assign(fake.window, { showSaveDialog: async () => uriOf(destination) });
    notification.answer = (_text, actions) => actions.find((item) => item === 'Generate Report');
    quickPick.answer = exportChoice;
    try {
      await scanning.cmdScanBulk(edgeA.uri as never, [edgeA.uri, edgeB.uri] as never);
      const html = await savedReport(destination);
      expect(html).toContain('edge.cfg');
      expect(html).toContain('edge (2).cfg');
      expect(html).not.toContain('internal-folder');
    } finally {
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('preserves the reasons files were excluded from the assessment report', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const clean = makeDoc('clean-config.cfg', 'hostname example\n');
    const large = makeDoc('large-config.cfg', 'a'.repeat(500_001));
    const blank = makeDoc('blank-config.cfg', '\n');
    const unsupported = makeDoc('unsupported-config.cfg', NVUE_YAML);
    const recovery = makeDoc('recovery-config.cfg', '}');
    const docs = [clean, large, blank, unsupported, recovery];
    explorer(Object.fromEntries(docs.map((doc) => [doc.uri.path, doc])));
    getState().documentVendorOverrides.set(recovery.uri.toString(), 'juniper-junos');
    Object.assign(fake.window, { showSaveDialog: async () => uriOf(destination) });
    notification.answer = (_text, actions) => actions.find((item) => item === 'Generate Report');
    quickPick.answer = exportChoice;

    try {
      await scanning.cmdScanBulk(clean.uri as never, docs.map(({ uri }) => uri) as never);
      const html = await savedReport(destination);
      for (const [file, status] of [
        [large, 'Over size limit'],
        [blank, 'No statements'],
        [unsupported, 'Unsupported'],
        [recovery, 'Partial'],
      ] as const) {
        const coverageRow = html.split(`<strong>${file.fileName.split('/').at(-1)}</strong>`)[1]?.split('</tr>')[0];
        expect(coverageRow).toContain(`<td>${status}`);
        expect(coverageRow).toContain('Excluded');
      }
    } finally {
      getState().documentVendorOverrides.delete(recovery.uri.toString());
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('keeps the most recent scans for repeated export without holding them in notifications', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const scans = Array.from({ length: 4 }, (_, index) => makeDoc(`retained-${index}.cfg`, EDGE_IOS));
    explorer(Object.fromEntries(scans.map((doc) => [doc.uri.path, doc])));
    const exports: (() => Promise<void>)[] = [];
    notification.answer = (_text, actions) => actions.find((item) => item === 'View Coverage');
    quickPick.answer = (items) => {
      const item = items.find(({ label }) => label === 'Generate Report') as { run?: () => Promise<void> } | undefined;
      if (item?.run) exports.push(item.run);
      return undefined;
    };
    let saved = 0;
    const destinations: string[] = [];
    const exported = (): string | undefined => destinations.length ? readFileSync(destinations.at(-1) ?? '', 'utf8') : undefined;
    try {
      for (const doc of scans) {
        await scanning.cmdScanBulk(doc.uri as never);
        await settle();
      }
      expect(exports).toHaveLength(4);
      let reads = 0;
      Object.assign(fake.workspace, { openTextDocument: async () => { reads++; throw new Error('read again'); } });
      Object.assign(fake.window, {
        showSaveDialog: async () => {
          destinations.push(join(output, `export-${++saved}.html`));
          return uriOf(destinations.at(-1) ?? '');
        },
      });
      notification.answer = () => undefined;
      quickPick.answer = exportChoice;
      messages.length = 0;

      // The newest scan exports twice.
      await exports[3]?.();
      expect(exported()).toContain('retained-3.cfg');
      await exports[3]?.();
      expect(exported()).toContain('retained-3.cfg');
      expect(saved).toBe(2);

      // The oldest of four scans is gone and is never exported in place of another scan.
      await exports[0]?.();
      expect(saved).toBe(2);
      expect(messages.at(-1)).toEqual({
        kind: 'warning', text: 'SentriFlow: This scan is no longer available for export. Run the scan again.',
      });
      await exports[1]?.();
      expect(exported()).toContain('retained-1.cfg');
      expect(exported()).not.toContain('retained-0.cfg');

      // Deactivation clears the retained scans.
      clearRetainedScanReports();
      await exports[3]?.();
      expect(saved).toBe(3);
      expect(messages.at(-1)?.text).toBe('SentriFlow: This scan is no longer available for export. Run the scan again.');
      expect(reads).toBe(0);
    } finally {
      clearRetainedScanReports();
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('reports findings without a valid line that Problems cannot show', async () => {
    const state = getState();
    const originalEngine = state.engine;
    class LoclessEngine extends RuleEngine {
      override run(...[input, rules, context]: Parameters<InstanceType<typeof RuleEngine>['run']>) {
        return super.run(input, rules?.map((rule) => rule.id !== 'NET-SNMP-002' ? rule : {
          ...rule,
          check: (node) => [
            { passed: false, ruleId: rule.id, nodeId: node.id, level: 'warning', message: 'Locless canary' },
            {
              passed: false, ruleId: rule.id, nodeId: node.id, level: 'warning', message: 'Out-of-range canary',
              loc: { startLine: 999, endLine: 999 },
            },
          ],
        }), context);
      }
    }

    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const text = 'version 15.2\nsnmp-server community public RO\n';
    const visible = makeDoc('locless.cfg', text);
    const suppressed = makeDoc('locless-suppressed.cfg', `! sentriflow-disable-file NET-SNMP-002\n${text}`);
    explorer({ [visible.uri.path]: visible, [suppressed.uri.path]: suppressed });
    notification.answer = (_text, actions) => actions.find((item) => item === 'Generate Report');
    quickPick.answer = exportChoice;
    Object.assign(fake.window, { showSaveDialog: async () => uriOf(destination) });
    try {
      state.engine = new LoclessEngine();
      await scanning.cmdScanBulk(visible.uri as never, [visible.uri, suppressed.uri] as never);
      const html = await savedReport(destination);
      const shown = (diagnostics.get(visible.uri.toString()) ?? []) as { message: string }[];
      expect(shown.some(({ message }) => message.includes('canary'))).toBe(false);
      expect(html).toContain('Locless canary');
      expect(html).toContain('Out-of-range canary');
      expect(html).not.toContain('Line 1000');
      const row = (name: string) => html.split(`<strong>${name}</strong>`)[1]?.split('</tr>')[0];
      expect(row('locless-suppressed.cfg')).toContain('2 suppressed');
    } finally {
      state.engine = originalEngine;
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('marks execution failures, timeouts and zero applicable rules as partial', async () => {
    const state = getState();
    const originalEngine = state.engine;
    let threw = false;
    class ErrorEngine extends RuleEngine {
      override run(...[input, rules, context]: Parameters<InstanceType<typeof RuleEngine>['run']>) {
        return super.run(input, rules?.map((rule) => rule.id !== 'NET-SNMP-002' ? rule : {
          ...rule,
          check: () => {
            threw = true;
            throw new Error('private check exception');
          },
        }), context);
      }
    }

    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const text = 'version 15.2\nsnmp-server community public RO\n';
    const config = makeDoc('error.cfg', `! sentriflow-disable-file NET-SNMP-002\n${text}`);
    const visible = makeDoc('visible-error.cfg', text);
    explorer({ [config.uri.path]: config, [visible.uri.path]: visible });
    notification.answer = (_text, actions) => actions.find((item) => item === 'Generate Report');
    quickPick.answer = exportChoice;
    Object.assign(fake.window, { showSaveDialog: async () => uriOf(destination) });
    try {
      state.engine = new ErrorEngine({ enableTimeoutProtection: true });
      await scanning.cmdScanBulk(config.uri as never);
      const html = await savedReport(destination);
      expect(threw).toBe(true);
      expect(messages[0]?.text).toContain('Rule evaluation was incomplete in 1 file');
      expect(html).toContain('error.cfg');
      expect(html).not.toContain('NET-SNMP-002');
      expect(html).not.toContain('private check exception');

      notification.answer = () => 'View Coverage';
      quickPick.answer = () => undefined;
      await scanning.cmdScanBulk(visible.uri as never);
      await settle();
      const failure = (diagnostics.get(visible.uri.toString()) ?? []).find(
        (diagnostic) => (diagnostic as { message: string }).message.includes('failed to execute'),
      );
      expect(failure).toBeDefined();
      const findings = findingsIn(visible) - 1;
      expect(messages.at(-1)?.text).toContain(`${findings} finding${findings === 1 ? '' : 's'} across 1 file`);

      let timeouts = 0;
      state.engine = new RuleEngine({
        enableTimeoutProtection: true,
        executionOptions: {
          timeoutMs: -1,
          maxTimeouts: Number.POSITIVE_INFINITY,
          onTimeout: () => { timeouts++; },
        },
      });
      await scanning.cmdScanBulk(config.uri as never);
      await settle();
      expect(timeouts).toBeGreaterThan(0);
      expect(messages.at(-1)?.text).toContain('Rule evaluation was incomplete in 1 file');

      scopes.user['enableDefaultRules'] = false;
      state.rulesVersion++;
      await scanning.cmdScanBulk(config.uri as never);
      await settle();
      expect(messages.at(-1)?.text).toContain('Rule evaluation was incomplete in 1 file');
      expect(quickPick.shown).toContainEqual(expect.objectContaining({
        description: 'Partial',
        detail: expect.stringContaining('Rule evaluation was incomplete.'),
      }));
    } finally {
      state.engine = originalEngine;
      state.rulesVersion++;
      rmSync(output, { recursive: true, force: true });
    }
  });

  it('keeps ordinary diagnostics and withholds export when fresh suppressions cannot be read', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const suppressionFile = join(root, '.sentriflow-suppressions.json');
    const doc = makeDoc('with-suppression.cfg', 'version 15.2\nsnmp-server community test RW\n', { root });
    explorer({ [doc.uri.path]: doc });
    const suppressions = getState().suppressionManager;
    const locateSuppressionFile = suppressions.getSuppressionFileFor;
    suppressions.getSuppressionFileFor = () => suppressionFile;
    try {
      writeFileSync(suppressionFile, JSON.stringify({
        version: 1,
        suppressions: [{ ruleId: 'NET-SNMP-004', file: 'with-suppression.cfg', reason: 'Test suppression' }],
      }));
      suppressions.scanOptions(doc.uri as never);
      writeFileSync(suppressionFile, 'private invalid content');
      notification.answer = () => 'View Coverage';
      await scanning.cmdScanBulk(doc.uri as never);
      await settle();

      const diagnosticText = (diagnostics.get(doc.uri.toString()) ?? [])
        .map((diagnostic) => (diagnostic as { message: string }).message).join(' ');
      expect(diagnosticText).toContain('CISCO-SNMP-001');
      expect(diagnosticText).not.toContain('NET-SNMP-004');
      expect(messages[0]?.actions).not.toContain('Generate Report');
      expect(quickPick.shown.map(({ label }) => label)).not.toContain('Generate Report');
      expect(quickPick.shown).toContainEqual(expect.objectContaining({
        detail: expect.stringContaining('Workspace suppressions could not be verified for reporting.'),
      }));
    } finally {
      suppressions.getSuppressionFileFor = locateSuppressionFile;
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('marks a file partial if no rules in the active category apply', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(root, 'assessment.html');
    const doc = makeDoc('category.cfg', EDGE_IOS);
    const state = getState();
    const previousCategory = state.categoryFilter;
    state.categoryFilter = 'Category with no active rules';
    explorer({ [doc.uri.path]: doc });
    notification.answer = (_text, actions) => actions.find((item) => item === 'Generate Report');
    quickPick.answer = exportChoice;
    Object.assign(fake.window, { showSaveDialog: async () => uriOf(destination) });
    try {
      await scanning.cmdScanBulk(doc.uri as never);
      const html = await savedReport(destination);
      expect(messages[0]?.text).toContain('Partial scan');
      expect(findingsIn(doc)).toBe(0);
      expect(html).toContain('1 partial');
      expect(html).toContain('Findings limited to the selected rule category.');
    } finally {
      state.categoryFilter = previousCategory;
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('does not offer export when cancellation arrives while the final file is read', async () => {
    const doc = makeDoc('last-file.cfg', EDGE_IOS);
    explorer({ [doc.uri.path]: doc });
    let cancelled = false;
    Object.assign(fake.workspace, {
      openTextDocument: async () => (cancelled = true, doc),
    });
    Object.assign(fake.window, {
      withProgress: async (
        _options: unknown,
        task: (progress: { report(): void }, token: { readonly isCancellationRequested: boolean }) => Promise<unknown>,
      ) => task({ report() {} }, { get isCancellationRequested() { return cancelled; } }),
    });
    notification.answer = (_text, actions) => actions.find((item) => item === 'View Coverage');
    await scanning.cmdScanBulk(doc.uri as never);
    await settle();
    expect(messages[0]?.text).toContain('Scan cancelled');
    expect(messages[0]?.actions).toEqual(['View Coverage']);
    expect(quickPick.shown.map(({ label }) => label)).not.toContain('Generate Report');
  });

  it('only offers export for a trusted local scope', async () => {
    for (const [trusted, remoteName, scheme, authority] of [
      [false, undefined, 'file', ''],
      [true, 'ssh-remote', 'file', ''],
      [true, undefined, 'custom-scheme', ''],
      [true, undefined, 'file', 'network-share'],
    ] as const) {
      Object.assign(fake.workspace, { isTrusted: trusted });
      fake.env['remoteName'] = remoteName;
      const doc = makeDoc('edge.cfg', EDGE_IOS, { scheme });
      const uri = { ...doc.uri, authority };
      explorer({ [uri.path]: doc });
      notification.answer = (_text, actions) => actions.find((item) => item === 'View Coverage');
      await scanning.cmdScanBulk(uri as never);
      await settle();
      expect(findingsIn(doc)).toBe(EDGE_IOS_FINDINGS);
      expect(messages.at(-1)?.actions).not.toContain('Generate Report');
      expect(quickPick.shown.map(({ label }) => label)).not.toContain('Generate Report');
    }
  });

  it('refuses to write a previously offered report after the workspace loses trust', async () => {
    const output = mkdtempSync(join(tmpdir(), 'sentriflow-bulk-report-'));
    const destination = join(output, 'assessment.html');
    const doc = makeDoc('edge.cfg', EDGE_IOS);
    explorer({ [doc.uri.path]: doc });
    notification.answer = (_text, actions) => actions.find((action) => action === 'Generate Report');
    quickPick.answer = exportChoice;
    Object.assign(fake.window, {
      showSaveDialog: async () => {
        Object.assign(fake.workspace, { isTrusted: false });
        return uriOf(destination);
      },
    });
    try {
      await scanning.cmdScanBulk(doc.uri as never);
      await settle();
      expect(messages[0]?.actions).toContain('Generate Report');
      expect(messages.at(-1)?.text).toContain('trusted local workspace');
      expect(existsSync(destination)).toBe(false);
    } finally {
      rmSync(output, { recursive: true, force: true });
    }
  });
});

describe('automatic scans (open, edit, save, settings) never pop anything', () => {
  it('automatically scans PAN-OS XML and leaves unrelated XML alone', async () => {
    const config = makeDoc('panorama.xml', PANOS_XML, { languageId: 'xml' });
    const unrelated = makeDoc('project.xml', '<project><name>demo</name></project>', { languageId: 'xml' });
    open(config);
    scheduleScan(config as never, 0);
    scheduleScan(unrelated as never, 0);
    await settle();
    expect(findingsIn(config)).toBeGreaterThan(0);
    expect(config.languageId).toBe('xml');
    expect(diagnostics.has(unrelated.uri.toString())).toBe(false);
    expect(messages).toEqual([]);
  });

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
      [makeDoc('edge-ios.cfg', EDGE_IOS, { scheme: 'git' }), true, { kind: 'notFile' }],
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
    view.initialize(() => state.defaultPack, () => [], () => new Set<string>());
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

describe('Compare Configuration with Baseline', () => {
  const window = fake.window as typeof fake.window & { showOpenDialog?: unknown };
  const workspace = fake.workspace as typeof fake.workspace & { fs?: unknown };

  it('distinguishes findings across the same IOS interface pair as CLI comparison and preserves diagnostics', async () => {
    const { cmdCompareConfiguration } = await import('../src/commands/compareConfiguration');
    const ios = (interfaces: number[]) => 'version 15.2\nhostname example\n!\n' + interfaces.map((port) =>
      `interface GigabitEthernet0/${port}\n ip access-group MISSING in\n!\n`).join('');
    const baseline = ios([1, 2]);
    const doc = makeDoc('edge-compare.cfg', '\n! inserted layout\n' + ios([1, 3]));
    open(doc);
    const marker = { source: 'SentriFlow', message: 'Existing diagnostic' };
    diagnostics.set(doc.uri.toString(), [marker]);
    const originalWindow = window.showOpenDialog;
    const originalFs = workspace.fs;
    Object.assign(fake.window, { showOpenDialog: async () => [{ scheme: 'file', fsPath: '/work/baseline.cfg' }] });
    Object.assign(fake.workspace, {
      fs: {
        stat: async () => ({ type: fake.FileType.File, size: baseline.length }),
        readFile: async () => new TextEncoder().encode(baseline),
      },
    });
    try {
      await cmdCompareConfiguration();
      const report = outputLines.join('\n');
      const [introduced, resolved] = report.split(/\nResolved since baseline[^\n]*\n|\nBaseline findings requiring manual comparison/);
      expect(introduced).toMatch(/Introduced in current configuration[\s\S]*line 10 \[CISCO-REF-001\]/);
      expect(resolved).toMatch(/line 8 \[CISCO-REF-001\]/);
      expect(report.match(/\[CISCO-REF-001\]/g)).toHaveLength(2);
      expect(logShown).toEqual([true]);
      expect(diagnostics.get(doc.uri.toString())).toEqual([marker]);
    } finally {
      Object.assign(fake.window, { showOpenDialog: originalWindow });
      Object.assign(fake.workspace, { fs: originalFs });
    }
  });

  it('stops when a nonblank baseline contains only comments', async () => {
    const { cmdCompareConfiguration } = await import('../src/commands/compareConfiguration');
    const doc = makeDoc('edge-compare.cfg', 'version 15.2\nhostname example\n');
    open(doc);
    getState().documentVendorOverrides.set(doc.uri.toString(), 'cisco-ios');
    const originalWindow = window.showOpenDialog;
    const originalFs = workspace.fs;
    Object.assign(fake.window, { showOpenDialog: async () => [{ scheme: 'file', fsPath: '/work/baseline.cfg' }] });
    Object.assign(fake.workspace, {
      fs: {
        stat: async () => ({ type: fake.FileType.File, size: 16 }),
        readFile: async () => new TextEncoder().encode('! comments only\n'),
      },
    });
    try {
      await cmdCompareConfiguration();
      expect(messages[0]?.text).toContain('Baseline contains no parsed configuration statements');
      expect(outputLines).toEqual([]);
    } finally {
      getState().documentVendorOverrides.delete(doc.uri.toString());
      Object.assign(fake.window, { showOpenDialog: originalWindow });
      Object.assign(fake.workspace, { fs: originalFs });
    }
  });

  it('stops when the baseline has an unsupported format', async () => {
    const { cmdCompareConfiguration } = await import('../src/commands/compareConfiguration');
    const doc = makeDoc('nv-compare.cfg', 'nv set system hostname candidate\n');
    open(doc);
    getState().documentVendorOverrides.set(doc.uri.toString(), 'cumulus-linux');
    const originalWindow = window.showOpenDialog;
    const originalFs = workspace.fs;
    Object.assign(fake.window, { showOpenDialog: async () => [{ scheme: 'file', fsPath: '/work/startup.yaml' }] });
    Object.assign(fake.workspace, {
      fs: {
        stat: async () => ({ type: fake.FileType.File, size: 70 }),
        readFile: async () => new TextEncoder().encode('- set:\n    system:\n      hostname: example\n'),
      },
    });
    try {
      await cmdCompareConfiguration();
      expect(messages[0]?.text).toContain('nv config show -o commands');
      expect(outputLines).toEqual([]);
    } finally {
      getState().documentVendorOverrides.delete(doc.uri.toString());
      Object.assign(fake.window, { showOpenDialog: originalWindow });
      Object.assign(fake.workspace, { fs: originalFs });
    }
  });
});
