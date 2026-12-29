/**
 * The editor scans (on open, edit and save; on a selection; from the
 * Explorer) report what core's scan() reports for the same text and options,
 * and build no pipeline of their own.
 *
 * The commands run on the fake `vscode` module in fake-vscode.ts, with the
 * real parser, rule engine, built-in rules and suppression handling.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll, spyOn } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { editors, env, fake, messages, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';
import type { RuleResult, RuleSource, ScanOptions } from '@sentriflow/core';

const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');
const scanning = await import('../src/commands/scanning');
const commands = await import('../src/commands');
const { onActiveEditorChange, onDocumentChange } = await import('../src/handlers/events');
const { forgetEditor } = await import('../src/services/recentEditor');
const { updateVendorStatusBar } = await import('../src/ui/statusBar');
const { runScan, mapSeverity } = await import('../src/services/scanner');
const { ruleSource } = await import('../src/services/ruleManager');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const core = await import('@sentriflow/core');
const { IncrementalParser, RuleEngine, scan, getVendor, isValidVendor, detectVendorWithConfidence } = core;
const { getRulesByVendor } = await import('@sentriflow/rules-default');

const ROOT = join(import.meta.dir, '..', '..', '..');
const FIXTURES = join(ROOT, 'packages', 'core', 'test', 'fixtures');
const source = (...parts: string[]): string => readFileSync(join(ROOT, ...parts), 'utf8');

// ============================================================================
// Fakes: documents, editors and the extension state
// ============================================================================

interface FakeUri {
  scheme: string;
  fsPath: string;
  path: string;
  toString(): string;
}
interface Sel {
  isEmpty: boolean;
  start: { line: number; character?: number };
  end: { line: number; character?: number };
}
interface FakeDoc {
  uri: FakeUri;
  fileName: string;
  languageId: string;
  version: number;
  isClosed: boolean;
  lineCount: number;
  getText(range?: Sel): string;
  lineAt(line: number): { text: string; range: { start: { line: number }; end: { line: number } } };
  /** Replace the text, as an edit does (the version rises). */
  setText(text: string): void;
}

function makeDoc(path: string, initial: string): FakeDoc {
  let lines = initial.split('\n');
  const uri: FakeUri = { scheme: 'file', fsPath: path, path, toString: () => `file:${path}` };
  const doc: FakeDoc = {
    uri,
    fileName: path,
    languageId: 'network-config',
    version: 1,
    isClosed: false,
    lineCount: lines.length,
    getText: (range?: Sel) => {
      if (!range) return lines.join('\n');
      const selected = lines.slice(range.start.line, range.end.line + 1);
      if (range.end.character !== undefined) {
        selected[selected.length - 1] = (selected.at(-1) ?? '').slice(0, range.end.character);
      }
      selected[0] = (selected[0] ?? '').slice(range.start.character ?? 0);
      return selected.join('\n');
    },
    lineAt: (n: number) => {
      const t = lines[n] ?? '';
      return { text: t, range: { start: { line: n }, end: { line: n } } };
    },
    setText(text: string) {
      lines = text.split('\n');
      doc.lineCount = lines.length;
      doc.version++;
    },
  };
  return doc;
}

const diagnostics = new Map<string, unknown[]>();

function makeState(): ExtensionState {
  const state = {
    defaultPack: { name: 'sf-default', version: '0', publisher: '', priority: 0, rules: [] },
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    currentVendor: null,
    categoryFilter: undefined,
    outputChannel: { appendLine() {}, show() {} },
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
  env.folderOpen = false;
  diagnostics.clear();
});

// ============================================================================
// What a scan reports, as (rule id, line, severity)
// ============================================================================

type Finding = [ruleId: string, line: number, severity: number];

/** The rule diagnostics set for a document, in order (vendor and parser notices left out). */
function editorFindings(doc: FakeDoc): Finding[] {
  return (diagnostics.get(doc.uri.toString()) ?? []).flatMap((d) => {
    const { message, severity, range } = d as { message: string; severity: number; range: { start: { line: number } } };
    const id = /^\[([^\]]+)\] \(/.exec(message)?.[1];
    return id ? [[id, range.start.line, severity] as Finding] : [];
  });
}

/** The failed results with a location on one of the document's lines, as the editor shows them. */
function findingsOf(results: readonly RuleResult[], lineCount: number): Finding[] {
  return results.flatMap((r) =>
    !r.passed && r.loc && r.loc.startLine >= 0 && r.loc.startLine < lineCount
      ? [[r.ruleId, r.loc.startLine, mapSeverity(r.level) as number] as Finding]
      : []
  );
}

/** The command line tool's rules: the built-in rules for the vendor. */
const CLI_RULES: RuleSource = { forVendor: (vendorId) => getRulesByVendor(vendorId) };

/** scan() on its own: a fresh engine, the plain parser, the CLI's rules. */
function scanFindings(text: string, vendorId: string, lineCount: number, options: Partial<ScanOptions> = {}): Finding[] {
  return findingsOf(scan(text, { vendor: getVendor(vendorId), rules: CLI_RULES, ...options }).results, lineCount);
}

interface Fixture {
  name: string;
  vendorId: string;
  text: string;
}

/**
 * Every fixture, with its directory's vendor, or the detected one where the
 * directory is not a vendor id. A fixture of an unsupported platform (Cisco
 * ASA) has neither, and no rules run on it.
 */
const FIXTURE_LIST: Fixture[] = readdirSync(FIXTURES)
  .filter((dir) => statSync(join(FIXTURES, dir)).isDirectory() && dir !== 'sanitize')
  .flatMap((dir) =>
    readdirSync(join(FIXTURES, dir))
      .sort()
      .flatMap((file) => {
        const text = readFileSync(join(FIXTURES, dir, file), 'utf8');
        const vendorId = isValidVendor(dir) ? dir : detectVendorWithConfidence(text).vendor?.id;
        return vendorId ? [{ name: `${dir}/${file}`, vendorId, text }] : [];
      })
  );

let docNo = 0;
/** A document for a fixture, with its vendor chosen for the file. */
function fixtureDoc(f: Fixture): FakeDoc {
  const doc = makeDoc(`/work/${++docNo}-${f.name.replace(/[/.]/g, '-')}.cfg`, f.text);
  getState().documentVendorOverrides.set(doc.uri.toString(), f.vendorId);
  return doc;
}

/** A small seeded generator, so the edits are the same on every run. */
function seeded(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

// ============================================================================
// Tests
// ============================================================================

describe('scan parity', () => {
  it('the editor, the selection and the bulk scan report what scan() reports', async () => {
    expect(FIXTURE_LIST.length).toBeGreaterThan(100);
    const opened = new Map<string, FakeDoc>();
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.File }) },
      openTextDocument: async (uri: FakeUri) => opened.get(uri.path),
    });
    Object.assign(fake.window, {
      withProgress: async (
        _options: unknown,
        task: (progress: { report(): void }, token: { isCancellationRequested: boolean }) => Promise<unknown>
      ) => task({ report() {} }, { isCancellationRequested: false }),
    });
    let total = 0;
    for (const f of FIXTURE_LIST) {
      const doc = fixtureDoc(f);
      const expected = scanFindings(f.text, f.vendorId, doc.lineCount);
      total += expected.length;

      // On open, edit and save
      diagnostics.clear();
      expect(runScan(doc as never, true).kind).toBe('scanned');
      expect([f.name, editorFindings(doc)]).toEqual([f.name, expected]);

      // From the Explorer
      diagnostics.clear();
      opened.set(doc.uri.path, doc);
      await scanning.cmdScanBulk(undefined, [doc.uri] as never);
      expect([f.name, editorFindings(doc)]).toEqual([f.name, expected]);

      // A selection from a third of the way down to the end: a snippet, no suppressions
      const start = Math.floor(doc.lineCount / 3);
      const selection: Sel = { isEmpty: false, start: { line: start }, end: { line: doc.lineCount - 1 } };
      const snippet = doc.getText(selection);
      diagnostics.clear();
      editors.active = { document: doc, selection };
      await scanning.cmdScanSelection();
      expect([f.name, editorFindings(doc)]).toEqual([
        f.name,
        scanFindings(snippet, f.vendorId, doc.lineCount, { source: 'snippet', startLine: start, suppressions: false }),
      ]);
    }
    expect(total).toBeGreaterThan(800);
  });

  it('after an edit the editor reports what a scan of the new text reports', () => {
    const picks = ['cisco-ios', 'juniper-junos', 'arista-eos', 'fortinet-fortigate', 'paloalto-panos'].map((dir) => {
      const f = FIXTURE_LIST.filter((x) => x.name.startsWith(`${dir}/`)).sort((a, b) => b.text.length - a.text.length)[0];
      if (!f) throw new Error(`no fixture for ${dir}`);
      return f;
    });
    const parser = getState().incrementalParser;
    let incremental = 0;
    for (const [i, f] of picks.entries()) {
      const doc = fixtureDoc(f);
      runScan(doc as never, true);
      const random = seeded(i + 1);
      for (let edit = 0; edit < 16; edit++) {
        const lines = doc.getText().split('\n');
        const at = Math.floor(random() * lines.length);
        const from = lines[Math.floor(random() * lines.length)] ?? '';
        const kind = edit % 4;
        if (kind === 0) lines[at] = from;
        else if (kind === 1) lines.splice(at, 0, from);
        else if (kind === 2) lines.splice(at, 1);
        else lines[at] = `${lines[at] ?? ''} `;
        doc.setText(lines.join('\n'));
        diagnostics.clear();
        runScan(doc as never, true);
        if (parser.getLastStats()?.fullParse === false) incremental++;
        expect([f.name, edit, editorFindings(doc)]).toEqual([
          f.name,
          edit,
          scanFindings(doc.getText(), f.vendorId, doc.lineCount),
        ]);
      }
    }
    // The editor still parses only the sections an edit touches
    expect(incremental).toBeGreaterThan(10);
  });

  it('a rule toggle makes one new rule list per vendor', () => {
    const state = getState();
    const first = ruleSource().forVendor('cisco-ios');
    expect(ruleSource().forVendor('cisco-ios')).toBe(first);
    state.rulesVersion++;
    const second = ruleSource().forVendor('cisco-ios');
    expect(second).not.toBe(first);
    expect(second).toEqual(first);
    expect(ruleSource().forVendor('cisco-ios')).toBe(second);

    // Each vendor scanned after the toggle builds its index once
    state.rulesVersion++;
    const ios = fixtureDoc(FIXTURE_LIST.find((f) => f.vendorId === 'cisco-ios') as Fixture);
    const junos = fixtureDoc(FIXTURE_LIST.find((f) => f.vendorId === 'juniper-junos') as Fixture);
    const before = state.engine.getIndexVersion();
    for (let round = 0; round < 3; round++) {
      runScan(ios as never, true);
      runScan(junos as never, true);
    }
    expect(state.engine.getIndexVersion()).toBe(before + 2);
  });

  it('the editor builds no pipeline of its own', () => {
    for (const file of ['services/scanner.ts', 'commands/scanning.ts']) {
      const text = source('packages', 'vscode', 'src', ...file.split('/'));
      for (const pattern of ['engine.run(', 'buildIndex(', 'new SchemaAwareParser(', 'applyToResults(']) {
        expect([file, pattern, text.includes(pattern)]).toEqual([file, pattern, false]);
      }
      expect(text).toContain('scan(text, {');
    }
    expect(source('tests', 'scripts', 'one-pipeline.test.ts')).not.toContain("'packages/vscode/src/");
  });

  it('with no vendor chosen, an edit keeps the vendor the editor detected', () => {
    const ios = FIXTURE_LIST.find((f) => f.name === 'cisco-ios/basic-router.txt') ?? FIXTURE_LIST.find((f) => f.vendorId === 'cisco-ios');
    const junos = FIXTURE_LIST.find((f) => f.vendorId === 'juniper-junos');
    if (!ios || !junos) throw new Error('fixtures missing');
    const parser = getState().incrementalParser;
    const doc = makeDoc(`/work/${++docNo}-auto.cfg`, ios.text);
    runScan(doc as never, true);
    expect(parser.getCachedVendor(doc.uri.toString())?.id).toBe('cisco-ios');

    // The text becomes JunOS: the document keeps Cisco IOS, as the parser keeps it for 'auto'
    doc.setText(junos.text);
    diagnostics.clear();
    runScan(doc as never, true);
    expect(parser.getCachedVendor(doc.uri.toString())?.id).toBe('cisco-ios');
    const asIos = scanFindings(junos.text, 'cisco-ios', doc.lineCount);
    expect(editorFindings(doc)).toEqual(asIos);
    expect(asIos).not.toEqual(scanFindings(junos.text, 'juniper-junos', doc.lineCount));

    // Once the parser forgets the document, the vendor is detected again
    parser.clearAll();
    diagnostics.clear();
    runScan(doc as never, true);
    expect(parser.getCachedVendor(doc.uri.toString())?.id).toBe('juniper-junos');
    expect(editorFindings(doc)).toEqual(scanFindings(junos.text, 'juniper-junos', doc.lineCount));
  });

  it('the editor scan applies suppressions added through the suppression file', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sf-scan-parity-'));
    const workspace = fake.workspace as Record<string, unknown>;
    const original = Object.getOwnPropertyDescriptor(workspace, 'workspaceFolders');
    Object.defineProperty(workspace, 'workspaceFolders', {
      configurable: true,
      get: () => [{ uri: { scheme: 'file', fsPath: root, path: root, toString: () => `file:${root}` }, name: 'w', index: 0 }],
    });
    try {
      env.folderOpen = true;
      const ios = FIXTURE_LIST.find((f) => f.vendorId === 'cisco-ios' && scanFindings(f.text, 'cisco-ios', 1e9).length >= 3);
      if (!ios) throw new Error('no Cisco IOS fixture with findings');
      mkdirSync(join(root, 'cfg'));
      const doc = makeDoc(join(root, 'cfg', 'r1.cfg'), ios.text);
      writeFileSync(doc.uri.fsPath, ios.text);
      getState().documentVendorOverrides.set(doc.uri.toString(), 'cisco-ios');
      runScan(doc as never, true);
      const before = editorFindings(doc);
      const [first] = before;
      const last = before[before.length - 1];
      if (!first || !last || first[0] === last[0]) throw new Error('need findings of two rules');
      const manager = getState().suppressionManager;

      expect((await manager.suppressLine(doc as never, first[1], first[0], 'reviewed in the lab')).success).toBe(true);
      runScan(doc as never, true);
      const afterLine = before.filter((f) => !(f[0] === first[0] && f[1] === first[1]));
      expect(editorFindings(doc)).toEqual(afterLine);

      expect((await manager.suppressFile(doc as never, last[0], 'reviewed in the lab')).success).toBe(true);
      runScan(doc as never, true);
      expect(editorFindings(doc)).toEqual(afterLine.filter((f) => f[0] !== last[0]));
    } finally {
      if (original) Object.defineProperty(workspace, 'workspaceFolders', original);
      else delete workspace['workspaceFolders'];
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('after a switch to another vendor and back, diagnostics keep their categories', () => {
    const state = getState();
    state.rulesVersion++;
    const ios = fixtureDoc(FIXTURE_LIST.find((f) => f.vendorId === 'cisco-ios') as Fixture);
    const junos = fixtureDoc(FIXTURE_LIST.find((f) => f.vendorId === 'juniper-junos') as Fixture);
    const messages = (doc: FakeDoc): string[] =>
      (diagnostics.get(doc.uri.toString()) ?? []).map((d) => (d as { message: string }).message);
    runScan(ios as never, true);
    const first = messages(ios);
    expect(first.some((m) => /^\[[^\]]+\] \((?!general\))/.test(m))).toBe(true);
    runScan(junos as never, true);
    runScan(ios as never, true);
    expect(messages(ios)).toEqual(first);
    for (const [id] of editorFindings(ios)) expect(state.currentRuleMap.get(id)?.id).toBe(id);
  });

  it('a selection scan applies no suppressions, inline directives included', async () => {
    const ios = FIXTURE_LIST.find((f) => f.vendorId === 'cisco-ios' && scanFindings(f.text, 'cisco-ios', 1e9).length > 0);
    if (!ios) throw new Error('no Cisco IOS fixture with findings');
    const lines = ios.text.split('\n');
    const [target] = scanFindings(ios.text, 'cisco-ios', lines.length);
    if (!target) throw new Error('no finding');
    lines.splice(target[1], 0, `! sentriflow-disable-next-line ${target[0]} -- lab`);
    const doc = fixtureDoc({ ...ios, text: lines.join('\n') });
    const moved: Finding = [target[0], target[1] + 1, target[2]];

    // The editor scan honours the directive
    runScan(doc as never, true);
    expect(editorFindings(doc)).not.toContainEqual(moved);

    // A selection over the directive and the finding still shows it
    const selection: Sel = { isEmpty: false, start: { line: 0 }, end: { line: doc.lineCount - 1 } };
    editors.active = { document: doc, selection };
    diagnostics.clear();
    await scanning.cmdScanSelection();
    expect(editorFindings(doc)).toContainEqual(moved);
  });
});

describe('on-demand vendor detection explanation', () => {
  beforeEach(() => {
    forgetEditor();
    const state = getState();
    state.incrementalParser.clearAll();
    state.documentVendorOverrides.clear();
    state.currentVendor = null;
  });

  it('explains the open file once and keeps the scan cache and diagnostics intact', () => {
    const doc = makeDoc(
      '/work/explain-current.cfg',
      'frr version 9.1\r\n/interface ethernet\r\n# example-private-comment\r\n'
    );
    const current = { document: doc } as never;
    editors.active = current;
    editors.tabs = [doc.uri];
    const state = getState();
    const explain = spyOn(core, 'explainVendorDetection');
    const output = spyOn(state.outputChannel, 'appendLine');
    const show = spyOn(state.outputChannel, 'show');
    const uri = doc.uri.toString();
    try {
      onActiveEditorChange(current);
      runScan(doc as never, false);
      onDocumentChange({ document: doc, contentChanges: [{}] } as never);
      expect(explain).not.toHaveBeenCalled();
      const diagnosticsBefore = diagnostics.get(uri);
      const timer = state.debounceTimers.get(uri);
      const version = state.scanVersions.get(uri);
      const cache = state.incrementalParser.getCachedVendor(uri);
      expect(diagnosticsBefore).toBeDefined();
      expect(timer).toBeDefined();
      expect(cache?.id).toBe('cumulus-linux');

      commands.cmdExplainVendorDetection();

      expect(explain).toHaveBeenCalledTimes(1);
      const text = output.mock.calls.map(([line]) => line).join('\n');
      expect(text).toContain('Fresh automatic detection selected NVIDIA Cumulus Linux.');
      expect(text).toContain('Advisory confidence is low.');
      expect(text).toContain('Automatic scan confidence is high.');
      expect(text).toContain(getVendor('mikrotik-routeros').name);
      expect(text).toContain('frr config (line 1)');
      expect(text).toContain('interface path (line 2)');
      expect(text).not.toContain('frr version 9.1');
      expect(text).not.toContain('example-private-comment');
      expect(show).toHaveBeenCalledTimes(1);
      expect(show).toHaveBeenCalledWith(true);
      expect(diagnostics.get(uri)).toBe(diagnosticsBefore);
      expect(state.debounceTimers.get(uri)).toBe(timer);
      expect(state.scanVersions.get(uri)).toBe(version);
      expect(state.incrementalParser.getCachedVendor(uri)).toBe(cache);
    } finally {
      clearTimeout(state.debounceTimers.get(uri));
      state.debounceTimers.delete(uri);
      show.mockRestore();
      output.mockRestore();
      explain.mockRestore();
    }
  });

  it('uses the recent open tab URI and separates cached choice from fresh evidence', () => {
    const doc = makeDoc('/work/explain-recent.cfg', 'Building configuration...\nhostname example\n');
    const other = makeDoc('/work/explain-other.cfg', 'system { host-name example; }\n');
    const state = getState();
    runScan(doc as never, false);
    runScan(other as never, false);
    const uri = doc.uri.toString();
    expect(state.incrementalParser.getCachedVendor(uri)?.id).toBe('cisco-ios');
    expect(state.incrementalParser.getCachedVendor(other.uri.toString())?.id).toBe('juniper-junos');
    const recent = { document: doc } as never;
    editors.active = recent;
    editors.tabs = [doc.uri, other.uri];
    onActiveEditorChange(recent);
    editors.active = { document: { uri: { scheme: 'output' } } } as never;
    editors.visible = [{ document: other }];
    doc.setText(other.getText());
    const cached = spyOn(state.incrementalParser, 'getCachedVendor');
    const output = spyOn(state.outputChannel, 'appendLine');
    try {
      commands.cmdExplainVendorDetection();
      expect(cached.mock.calls).toEqual([[uri]]);
      const text = output.mock.calls.map(([line]) => line).join('\n');
      expect(text).toContain('Cached scan vendor is ' + getVendor('cisco-ios').name + '.');
      expect(text).toContain('Fresh automatic detection selected ' + getVendor('juniper-junos').name + '.');
      expect(text).toContain('Fresh evidence');
      expect(text).not.toContain('host-name example');
    } finally {
      output.mockRestore();
      cached.mockRestore();
    }
  });

  it('ignores a stale file override and explains the current setting or automatic choice', () => {
    const doc = makeDoc('/work/explain-overrides.cfg', 'ordinary unknown text\n');
    editors.active = { document: doc };
    const state = getState();
    const uri = doc.uri.toString();
    const explain = spyOn(core, 'explainVendorDetection');
    const read = spyOn(doc, 'getText');
    const output = spyOn(state.outputChannel, 'appendLine');
    const text = () => output.mock.calls.map(([line]) => line).join('\n');
    try {
      scopes.workspace = { defaultVendor: 'cisco-ios' };
      state.documentVendorOverrides.set(uri, 'juniper-junos');
      commands.cmdExplainVendorDetection();
      expect(text()).toContain('Vendor chosen for this file: juniper-junos');
      expect(text()).not.toContain('Vendor set in settings');
      expect(explain).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();

      output.mockClear();
      state.documentVendorOverrides.delete(uri);
      commands.cmdExplainVendorDetection();
      expect(text()).toContain('Vendor set in settings: cisco-ios');
      expect(explain).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();

      output.mockClear();
      state.documentVendorOverrides.set(uri, 'invalid-old-override');
      commands.cmdExplainVendorDetection();
      expect(text()).toContain('Vendor set in settings: cisco-ios');
      expect(text()).not.toContain('Vendor chosen for this file');
      expect(explain).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();

      output.mockClear();
      scopes.workspace = { defaultVendor: 'auto' };
      commands.cmdExplainVendorDetection();
      expect(text()).toContain('Fresh automatic detection did not identify a vendor.');
      expect(text()).toContain('No vendor-specific syntax recognised');
      expect(text()).not.toContain('ordinary unknown text');
      expect(explain).toHaveBeenCalledTimes(1);
      expect(read).toHaveBeenCalledTimes(1);
      expect(state.documentVendorOverrides.get(uri)).toBe('invalid-old-override');
      expect(diagnostics.has(uri)).toBe(false);
    } finally {
      output.mockRestore();
      read.mockRestore();
      explain.mockRestore();
    }
  });

  it('offers a static trusted link and skips an unsupported active document', () => {
    const doc = makeDoc('/work/explain-notes.md', '[example](command:workbench.action.closeAllEditors)');
    doc.languageId = 'markdown';
    editors.active = { document: doc };
    const explain = spyOn(core, 'explainVendorDetection');
    const read = spyOn(doc, 'getText');
    try {
      updateVendorStatusBar();
      expect(getState().vendorStatusBarItem.tooltip).toMatchObject({
        isTrusted: { enabledCommands: ['sentriflow.selectVendor', 'sentriflow.explainVendorDetection'] },
        value: expect.stringContaining('[Explain Vendor Detection](command:sentriflow.explainVendorDetection)'),
      });
      commands.cmdExplainVendorDetection();
      expect(messages).toEqual([{ kind: 'warning', text: 'SentriFlow: Open a configuration file first.' }]);
      expect(explain).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();
    } finally {
      read.mockRestore();
      explain.mockRestore();
    }
  });
});

describe('partial Junos inheritance', () => {
  const code = 'JUNOS_INHERITANCE_UNRESOLVED';
  const missing = 'set apply-groups GROUP_CANARY';
  const junos = (text: string) => fixtureDoc({ name: 'partial', vendorId: 'juniper-junos', text });
  const notices = (doc: FakeDoc) => (diagnostics.get(doc.uri.toString()) ?? []) as {
    code: string; message: string; range: { start: { line: number } };
  }[];

  it('preserves a notice on the end-exclusive line of a selection', async () => {
    const doc = junos('# context\n' + missing);
    const selection: Sel = { isEmpty: false, start: { line: 0 }, end: { line: 1, character: 0 } };
    editors.active = { document: doc, selection };
    expect(runScan(doc as never, true)).toMatchObject({ kind: 'scanned', partial: true });
    expect(doc.getText(selection)).toBe('# context\n');
    await scanning.cmdScanSelection();
    expect(notices(doc).filter((d) => d.code === code)).toMatchObject([{ range: { start: { line: 1 } } }]);
    expect(getState().statusBarItem.text).toContain('Partial');
  });

  it('keeps the unresolved notice and partial feedback when scanning a fragment of its line', async () => {
    for (const [start, end] of [[17, missing.length], [0, 3]] as const) {
      const doc = junos(missing);
      const selection: Sel = { isEmpty: false, start: { line: 0, character: start }, end: { line: 0, character: end } };
      editors.active = { document: doc, selection };
      expect(runScan(doc as never, true)).toMatchObject({ kind: 'scanned', partial: true });
      expect(doc.getText(selection)).toBe(missing.slice(start, end));
      await scanning.cmdScanSelection();
      expect(notices(doc).filter((d) => d.code === code)).toHaveLength(1);
      expect(getState().statusBarItem.text).toContain('Partial');
      expect(messages.at(-1)?.text).toContain('Partial scan');
    }
  });

  it('replaces a notice when scanning a fragment still emits a warning on that line', async () => {
    const doc = junos('  ' + missing);
    const selection: Sel = { isEmpty: false, start: { line: 0, character: 2 }, end: { line: 0, character: missing.length + 2 } };
    editors.active = { document: doc, selection };
    expect(runScan(doc as never, true)).toMatchObject({ kind: 'scanned', partial: true });
    await scanning.cmdScanSelection();
    expect(notices(doc).filter((d) => d.code === code)).toHaveLength(1);
    expect(getState().statusBarItem.text).toContain('Partial');
  });

  it('restores partial status when the selected text has no detectable vendor', async () => {
    const doc = makeDoc('/work/auto-partial.cfg', '# context\n' + missing);
    const selection: Sel = { isEmpty: false, start: { line: 0 }, end: { line: 0 } };
    editors.active = { document: doc, selection };
    expect(runScan(doc as never, true)).toMatchObject({ kind: 'scanned', partial: true });
    await scanning.cmdScanSelection();
    expect(notices(doc).filter((d) => d.code === code)).toHaveLength(1);
    expect(getState().statusBarItem.text).toContain('Partial');
  });

  it('keeps the active partial status and vendor when delayed scans finish on another file', () => {
    const doc = junos(missing);
    editors.active = { document: doc };
    expect(runScan(doc as never, true)).toMatchObject({ kind: 'scanned', partial: true });
    const state = getState();
    const status = state.statusBarItem;
    const vendor = state.currentVendor;
    expect(status.text).toContain('Partial');
    const other = fixtureDoc({ name: 'other', vendorId: 'cisco-ios', text: 'hostname other' });
    expect(runScan(other as never, false).kind).toBe('scanned');
    expect(diagnostics.has(other.uri.toString())).toBe(true);
    expect(status.text).toContain('Partial');
    expect(state.currentVendor).toBe(vendor);
    other.setText('');
    expect(runScan(other as never, false).kind).toBe('empty');
    expect(status.text).toContain('Partial');
    const unknown = makeDoc('/work/unknown.cfg', '# context');
    expect(runScan(unknown as never, false).kind).toBe('undetected');
    expect(status.text).toContain('Partial');
    unknown.getText = () => { throw new Error('failed background read'); };
    expect(runScan(unknown as never, false).kind).toBe('failed');
    expect(status.text).toContain('Partial');
  });

  it('publishes background partial diagnostics without changing the active clean status', () => {
    const doc = fixtureDoc({ name: 'active-clean', vendorId: 'cisco-ios', text: 'hostname clean' });
    editors.active = { document: doc };
    expect(runScan(doc as never, true).kind).toBe('scanned');
    const status = getState().statusBarItem;
    const clean = status.text;
    expect(clean).toContain('$(check)');
    const other = junos(missing);
    expect(runScan(other as never, false)).toMatchObject({ kind: 'scanned', partial: true });
    expect(notices(other).filter((d) => d.code === code)).toHaveLength(1);
    expect(status.text).toBe(clean);
  });

  it('keeps incremental parser notices, flags partial analysis, and clears stale warnings on edit', async () => {
    const doc = junos(missing + '\ndeactivate protocols ospf');
    await scanning.scanAndAnnounce(doc as never);
    expect(notices(doc).filter((d) => d.code === code)).toMatchObject([{ range: { start: { line: 0 } } }]);
    expect(notices(doc).filter((d) => d.message.includes('could not be structured'))).toHaveLength(1);
    expect(editorFindings(doc)).toEqual([]);
    expect(messages.at(-1)).toMatchObject({ kind: 'warning', actions: ['Show'] });
    expect(messages.at(-1)?.text).toContain('Partial scan');
    expect(JSON.stringify([notices(doc), messages])).not.toContain('GROUP_CANARY');
    expect(getState().statusBarItem.text).toContain('Partial');
    onActiveEditorChange({ document: doc } as never);
    expect(getState().statusBarItem.text).toContain('Partial');
    doc.setText('set interfaces xe-0/0/1 disable');
    expect(runScan(doc as never, true).kind).toBe('scanned');
    expect(notices(doc).some((d) => d.code === code)).toBe(false);
    expect(getState().statusBarItem.text).not.toContain('Partial');
  });

  it('recomputes inheritance after an incremental brace edit without changing finding counts', () => {
    const lines = ['groups {', '  G {', '    interfaces {', '      xe-1 {', '        description ok;', '      }',
      '    }', '  }', '}', 'interfaces {', '  xe-1 {', '    apply-groups G;', '  }', '}', 'snmp {', '  contact ops;', '}'];
    const doc = junos(lines.join('\n'));
    runScan(doc as never, true);
    doc.setText(lines.join('\n').replace('apply-groups G;', 'apply-groups MISSING;'));
    const result = runScan(doc as never, true);
    expect(getState().incrementalParser.getLastStats()?.fullParse).toBe(false);
    expect(result).toMatchObject({ kind: 'scanned', partial: true, findings: editorFindings(doc).length });
    expect(notices(doc).filter((d) => d.code === code)).toMatchObject([{ range: { start: { line: 11 } } }]);
    doc.setText(lines.join('\n'));
    runScan(doc as never, true);
    expect(notices(doc).some((d) => d.code === code)).toBe(false);
  });

  it('uses absolute selection coordinates and warns in both selection and Explorer summaries', async () => {
    const doc = junos('# context\n' + missing);
    const selection: Sel = { isEmpty: false, start: { line: 1 }, end: { line: 1 } };
    editors.active = { document: doc, selection };
    Object.assign(fake.workspace, {
      fs: { stat: async () => ({ type: fake.FileType.File }) },
      openTextDocument: async () => doc,
    });
    Object.assign(fake.window, {
      withProgress: async (_options: unknown, task: (progress: { report(): void }, token: { isCancellationRequested: boolean }) => Promise<unknown>) =>
        task({ report() {} }, { isCancellationRequested: false }),
    });
    for (const execute of [() => scanning.cmdScanSelection(), () => scanning.cmdScanBulk(undefined, [doc.uri] as never)]) {
      diagnostics.clear();
      messages.length = 0;
      await execute();
      expect(editorFindings(doc)).toEqual([]);
      expect(notices(doc).filter((d) => d.code === code)).toMatchObject([{ range: { start: { line: 1 } } }]);
      expect(messages.at(-1)?.kind).toBe('warning');
      expect(messages.at(-1)?.text).toContain('Partial scan');
      expect(messages.at(-1)?.text).not.toContain('No findings');
      expect(getState().statusBarItem.text).toContain('Partial');
    }
    doc.setText('# Corrected export');
    await scanning.cmdScanBulk(undefined, [doc.uri] as never);
    expect(getState().statusBarItem.text).not.toContain('Partial');
    expect(notices(doc).some((d) => d.code === code)).toBe(false);
  });
});

it('never echoes an inherited secret or unresolved group in Junos scan feedback', async () => {
  const marker = 'Synthetic' + 'EditorValue';
  const doc = fixtureDoc({ name: 'secret', vendorId: 'juniper-junos', text: [
    'set groups A system radius-server 192.0.2.1 secret ' + marker,
    'set apply-groups [ A UNRESOLVED_CANARY ]',
  ].join('\n') });
  await scanning.scanAndAnnounce(doc as never);
  expect(messages.at(-1)?.kind).toBe('warning');
  const displayed = JSON.stringify([diagnostics.get(doc.uri.toString()), messages, getState().statusBarItem.tooltip]);
  expect(displayed).not.toContain(marker);
  expect(displayed).not.toContain('UNRESOLVED_CANARY');
  expect(displayed).toContain('display inheritance');
});
