/**
 * "SentriFlow: Suppress..." in the Explorer: files, folders, workspace roots
 * and several at once, in one or several workspace folders.
 *
 * The command runs on the fake `vscode` module with real files in a temporary
 * directory, the real suppression manager, parser, rule engine and built-in
 * rules. Files are scanned with "Scan with SentriFlow" before and after, so
 * the findings the command hides at once are the ones the next scan hides.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import type { Uri } from 'vscode';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fake, messages, quickPick, resetFake } from './fake-vscode';
import type { PickItem } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';

const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');
const { cmdSuppressInExplorer, cmdRemoveSuppression, cmdClearFileSuppressions, cmdClearAllSuppressions, folderNeededText, ALL_RULES_DETAIL } =
  await import('../src/commands/suppressions');
const scanning = await import('../src/commands/scanning');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { SuppressionsTreeProvider } = await import('../src/providers/SuppressionsTreeProvider');
const { ruleIdOf } = await import('../src/services/diagnosticCode');
const { IncrementalParser, RuleEngine, loadSuppressionFile } = await import('@sentriflow/core');

// Fails several built-in rules: enable password, SNMP community, HTTP server, Telnet on the VTY lines.
const CONFIG = 'version 15.2\nhostname r1\nenable password cisco\nsnmp-server community public RO\nip http server\nline vty 0 4\n transport input telnet\n';
const SFILE = '.sentriflow-suppressions.json';
const WINDOWS_REJECTS_NAMES = process.platform === 'win32'; // Windows file names cannot hold * ? \

interface FakeUri {
  scheme: string;
  fsPath: string;
  path: string;
  toString(): string;
}
const uriOf = (path: string): FakeUri => ({ scheme: 'file', fsPath: path, path, toString: () => `file://${path}` });

function makeDoc(path: string): Record<string, unknown> {
  const text = readFileSync(path, 'utf8');
  const lines = text.split('\n');
  return {
    uri: uriOf(path),
    fileName: path,
    languageId: 'network-config',
    version: 1,
    isClosed: false,
    lineCount: lines.length,
    getText: () => text,
    lineAt: (n: number) => {
      const t = lines[n] ?? '';
      return { text: t, range: { start: { line: n, character: 0 }, end: { line: n, character: t.length } } };
    },
  };
}

// ---------------------------------------------------------------------------
// The fake window and workspace this file needs, put back afterwards
// ---------------------------------------------------------------------------

const ws = fake.workspace as unknown as Record<string, unknown>;
const win = fake.window as unknown as Record<string, unknown>;
const saved: { target: Record<string, unknown>; key: string; descriptor: PropertyDescriptor | undefined }[] = [];
function patch(target: Record<string, unknown>, key: string, descriptor: PropertyDescriptor): void {
  saved.push({ target, key, descriptor: Object.getOwnPropertyDescriptor(target, key) });
  Object.defineProperty(target, key, { configurable: true, enumerable: true, ...descriptor });
}

/** The open workspace folders (none: no folder open). */
let folders: string[] = [];
/** Answers to the reason input box, in order (undefined: Esc). */
let reasons: (string | undefined)[] = [];
const inputBoxes: { title?: string; prompt?: string }[] = [];

/** The innermost workspace folder holding a path, as VS Code's getWorkspaceFolder finds it. */
function folderOf(path: string): string | undefined {
  return folders
    .filter((f) => path === f || path.startsWith(`${f}/`))
    .sort((a, b) => b.length - a.length)[0];
}

patch(ws, 'workspaceFolders', {
  get: () => (folders.length > 0 ? folders.map((f, index) => ({ uri: uriOf(f), name: f.split('/').pop(), index })) : undefined),
});
patch(ws, 'getWorkspaceFolder', {
  value: (uri: FakeUri) => {
    const f = folderOf(uri.fsPath);
    return f === undefined ? undefined : { uri: uriOf(f), name: f.split('/').pop(), index: folders.indexOf(f) };
  },
});
patch(ws, 'fs', {
  value: {
    // as VS Code reports it: a link to a folder is Directory | SymbolicLink
    stat: async (uri: FakeUri) => {
      const s = statSync(uri.fsPath);
      const link = lstatSync(uri.fsPath).isSymbolicLink() ? fake.FileType.SymbolicLink : 0;
      return { type: (s.isDirectory() ? fake.FileType.Directory : fake.FileType.File) | link };
    },
  },
});
let discovered: FakeUri[] = [];
const opened: string[] = [];
const outputLines: string[] = [];
patch(ws, 'findFiles', { value: async () => discovered });
patch(ws, 'openTextDocument', {
  value: async (uri: FakeUri) => {
    opened.push(uri.fsPath);
    return makeDoc(uri.fsPath);
  },
});
patch(win, 'withProgress', {
  value: async (_o: unknown, task: (p: { report(): void }, t: { isCancellationRequested: boolean }) => Promise<unknown>) =>
    task({ report() {} }, { isCancellationRequested: false }),
});
patch(win, 'showInputBox', {
  value: async (options: { title?: string; prompt?: string }) => {
    inputBoxes.push(options);
    return reasons.shift();
  },
});

// ---------------------------------------------------------------------------
// Extension state
// ---------------------------------------------------------------------------

const diagnostics = new Map<string, [FakeUri, { source?: string; code?: unknown }[]]>();

function makeState(): ExtensionState {
  const state = {
    defaultPack: { name: 'sf-default', version: '0', publisher: '', priority: 0, rules: [] },
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    currentVendor: null,
    categoryFilter: undefined,
    outputChannel: { appendLine(line: string) { outputLines.push(line); }, show() {} },
    diagnosticCollection: {
      set: (uri: FakeUri, list: { source?: string; code?: unknown }[]) => diagnostics.set(uri.toString(), [uri, list]),
      get: (uri: FakeUri) => diagnostics.get(uri.toString())?.[1] ?? [],
      has: (uri: FakeUri) => diagnostics.has(uri.toString()),
      delete: (uri: FakeUri) => diagnostics.delete(String(uri.toString())),
      forEach: (fn: (uri: FakeUri, list: { source?: string; code?: unknown }[]) => void) => {
        for (const [uri, list] of [...diagnostics.values()]) fn(uri, list);
      },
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
  };
  return state as unknown as ExtensionState;
}

let tmp = '';
let previous: ExtensionState | null = null;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), 'sf-suppress-explorer-'));
  if (isStateInitialized()) {
    previous = getState();
    disposeState();
  }
});
afterAll(() => {
  if (isStateInitialized()) disposeState();
  if (previous) initState(previous);
  for (const { target, key, descriptor } of saved.reverse()) {
    if (descriptor) Object.defineProperty(target, key, descriptor);
    else delete target[key];
  }
  rmSync(tmp, { recursive: true, force: true });
});

let caseNo = 0;
/** A fresh directory with the given files (each holds CONFIG unless given). */
function project(files: Record<string, string | undefined>): string {
  const dir = join(tmp, `case-${++caseNo}`);
  for (const [rel, text] of Object.entries(files)) {
    const p = join(dir, rel);
    mkdirSync(join(p, '..'), { recursive: true });
    writeFileSync(p, text ?? CONFIG);
  }
  return dir;
}

beforeEach(() => {
  resetFake();
  if (isStateInitialized()) disposeState();
  initState(makeState());
  diagnostics.clear();
  discovered = [];
  opened.length = 0;
  outputLines.length = 0;
  folders = [];
  reasons = [];
  inputBoxes.length = 0;
});

/** The rule ids of a file's SentriFlow findings, sorted. */
function findings(path: string): string[] {
  return (diagnostics.get(uriOf(path).toString())?.[1] ?? [])
    .filter((d) => d.source === 'SentriFlow')
    .map((d) => ruleIdOf(d.code) ?? '?')
    .sort();
}

async function scan(...paths: string[]): Promise<void> {
  await scanning.cmdScanBulk(undefined, paths.map(uriOf) as never);
  messages.length = 0;
}

/** The entries of a suppression file without their date. */
function entries(dir: string): Record<string, unknown>[] {
  const path = join(dir, SFILE);
  if (!existsSync(path)) return [];
  return loadSuppressionFile(readFileSync(path, 'utf8')).entries.map(({ created: _created, ...e }) => e);
}

/** Answer the rules quick pick with the items whose rule id is listed. */
function pick(...ruleIds: string[]): void {
  quickPick.answer = (items) => items.filter((i) => ruleIds.includes(String(i['ruleId']))) as never;
}

const ruleItems = (): PickItem[] => quickPick.shown.filter((i) => i['ruleId'] !== undefined);

describe('Scan Network Configs from the Explorer', () => {
  test('recurses into folders, includes explicit files, and scans overlapping selections once', async () => {
    const w = project({
      'site/running-config': undefined,
      'startup-config': undefined,
      'site/router.CFG': undefined,
      'router.export': undefined,
      'ignored.md': undefined,
    });
    const files = ['site/running-config', 'startup-config', 'site/router.CFG', 'router.export', 'ignored.md'].map((file) => join(w, file));
    const [running, startup, byExtension, explicit, ignored] = files;
    if (!running || !startup || !byExtension || !explicit || !ignored) throw new Error('missing fixture path');
    discovered = files.map(uriOf);

    await scanning.cmdScanBulk(undefined, [w, byExtension, explicit].map(uriOf) as unknown as Uri[]);

    expect(opened).toEqual([running, startup, byExtension, explicit]);
    expect(findings(running).length).toBeGreaterThan(0);
    expect(findings(startup).length).toBeGreaterThan(0);
    expect(findings(explicit).length).toBeGreaterThan(0);
  });

  test('reports an inaccessible selection even when no files can be scanned', async () => {
    const w = project({ 'router.cfg': undefined });
    const missing = join(w, 'unavailable.cfg');

    await scanning.cmdScanBulk(undefined, [uriOf(missing)] as unknown as Uri[]);

    expect(opened).toEqual([]);
    expect(messages).toContainEqual({
      kind: 'warning',
      text: expect.stringContaining('No file was scanned'),
      actions: ['Show Log', 'View Coverage'],
    });
    expect(outputLines).toContainEqual(expect.stringContaining(`SentriFlow could not access ${missing}:`));
  });
});

describe('Suppress... on files, folders and workspace roots', () => {
  test('a file, a folder and a root across two workspace folders; a path outside both is refused', async () => {
    const w1 = project({ 'a.cfg': undefined });
    const w2 = project({ 'site/b.cfg': undefined, 'c.cfg': undefined });
    const outside = project({ 'x.cfg': undefined });
    folders = [w1, w2];
    await scan(join(w1, 'a.cfg'), join(w2, 'site', 'b.cfg'), join(w2, 'c.cfg'));
    const before = findings(join(w1, 'a.cfg'));
    expect(new Set(before).size).toBeGreaterThanOrEqual(3);
    const [r1, r2, keep] = [...new Set(before)];
    if (r1 === undefined || r2 === undefined || keep === undefined) throw new Error('too few findings');

    pick(r1, r2);
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w1, 'a.cfg')), [
      uriOf(join(w1, 'a.cfg')),
      uriOf(join(w2, 'site')),
      uriOf(w2),
      uriOf(join(outside, 'x.cfg')),
    ]);

    expect(entries(w1)).toEqual([
      { ruleId: r1, file: 'a.cfg', reason: 'lab' },
      { ruleId: r2, file: 'a.cfg', reason: 'lab' },
    ]);
    expect(entries(w2)).toEqual([
      { ruleId: r1, file: 'site/**', reason: 'lab' },
      { ruleId: r2, file: 'site/**', reason: 'lab' },
      { ruleId: r1, file: '**', reason: 'lab' },
      { ruleId: r2, file: '**', reason: 'lab' },
    ]);
    expect(existsSync(join(outside, SFILE))).toBe(false);
    expect(messages).toEqual([
      { kind: 'warning', text: 'SentriFlow: Not suppressed, outside every workspace folder: x.cfg' },
      { kind: 'info', text: 'SentriFlow: Suppressed 2 rules for a.cfg, site/**, **' },
    ]);
    expect(inputBoxes.map((b) => b.title)).toEqual(['SentriFlow: Suppression reason']);
    expect(inputBoxes[0]?.prompt).toBe(`Why are ${r1}, ${r2} accepted for a.cfg, site/**, **? Recorded in ${SFILE}.`);

    // the findings go at once, and the next scan agrees
    const now = [join(w1, 'a.cfg'), join(w2, 'site', 'b.cfg'), join(w2, 'c.cfg')].map(findings);
    for (const list of now) {
      expect(list).not.toContain(r1);
      expect(list).not.toContain(r2);
      expect(list).toContain(keep);
    }
    await scan(join(w1, 'a.cfg'), join(w2, 'site', 'b.cfg'), join(w2, 'c.cfg'));
    expect([join(w1, 'a.cfg'), join(w2, 'site', 'b.cfg'), join(w2, 'c.cfg')].map(findings)).toEqual(now);
  });

  test('the quick pick: rules with findings first with counts, then All rules, then the other built-in rules', async () => {
    const w = project({ 'lab/a.cfg': undefined, 'lab/b.cfg': undefined, 'prod/c.cfg': undefined });
    folders = [w];
    await scan(join(w, 'lab', 'a.cfg'), join(w, 'lab', 'b.cfg'), join(w, 'prod', 'c.cfg'));
    await cmdSuppressInExplorer(uriOf(join(w, 'lab')));
    expect(quickPick.options).toMatchObject({ title: 'SentriFlow: Suppress Findings', canPickMany: true });
    expect(String(quickPick.options?.['placeHolder'])).toBe('Rules to suppress for lab/**');

    const shown = quickPick.shown;
    const allAt = shown.findIndex((i) => i['ruleId'] === '*');
    const found = shown.slice(0, allAt - 1);
    const perFile = findings(join(w, 'lab', 'a.cfg'));
    // two files under lab, prod not counted
    expect(found.map((i) => i.label)).toEqual([...new Set(perFile)].sort());
    for (const item of found) {
      const n = perFile.filter((id) => id === item.label).length * 2;
      expect(item.description).toBe(`${n} findings`);
    }
    expect(shown[allAt - 1]?.['kind']).toBe(fake.QuickPickItemKind.Separator);
    expect(shown[allAt]).toMatchObject({ label: 'All rules', detail: ALL_RULES_DETAIL, ruleId: '*' });
    expect(shown[allAt + 1]).toMatchObject({ label: 'Other built-in rules', kind: fake.QuickPickItemKind.Separator });
    const others = shown.slice(allAt + 2).map((i) => String(i['ruleId']));
    expect(others.length).toBeGreaterThan(400);
    for (const id of found.map((i) => i.label)) expect(others).not.toContain(id);
    expect(new Set(ruleItems().map((i) => i['ruleId'])).size).toBe(ruleItems().length);
    // Esc in the quick pick: no reason asked, nothing written
    expect(inputBoxes).toEqual([]);
    expect(existsSync(join(w, SFILE))).toBe(false);

    // a folder never scanned: no counts, and the list starts with All rules
    diagnostics.clear();
    await cmdSuppressInExplorer(uriOf(join(w, 'prod')));
    expect(quickPick.shown[0]).toMatchObject({ label: 'All rules', ruleId: '*' });
  });

  test('All rules writes only the * entry, hides every finding there, and the next scan agrees', async () => {
    const w = project({ 'lab/a.cfg': undefined, 'prod/b.cfg': undefined });
    folders = [w];
    await scan(join(w, 'lab', 'a.cfg'), join(w, 'prod', 'b.cfg'));
    const prod = findings(join(w, 'prod', 'b.cfg'));
    const first = findings(join(w, 'lab', 'a.cfg'))[0] ?? '';
    pick('*', first, 'NET-AAA-003');
    reasons = ['lab only'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lab')), [uriOf(join(w, 'lab'))]);
    expect(entries(w)).toEqual([{ ruleId: '*', file: 'lab/**', reason: 'lab only' }]);
    expect(messages).toEqual([{ kind: 'info', text: 'SentriFlow: Suppressed all rules for lab/**' }]);
    expect(inputBoxes[0]?.prompt).toBe(`Why are all findings accepted for lab/**? Recorded in ${SFILE}.`);
    expect(findings(join(w, 'lab', 'a.cfg'))).toEqual([]);
    expect(findings(join(w, 'prod', 'b.cfg'))).toEqual(prod);
    await scan(join(w, 'lab', 'a.cfg'), join(w, 'prod', 'b.cfg'));
    expect(findings(join(w, 'lab', 'a.cfg'))).toEqual([]);
    expect(findings(join(w, 'prod', 'b.cfg'))).toEqual(prod);
  });

  test('the workspace root writes ** to its own file; a nested workspace folder keeps its own', async () => {
    const w = project({ 'a.cfg': undefined, 'inner/b.cfg': undefined });
    const inner = join(w, 'inner');
    folders = [w, inner];
    await scan(join(w, 'a.cfg'), join(inner, 'b.cfg'));
    const innerBefore = findings(join(inner, 'b.cfg'));
    pick('*');
    reasons = ['retired site'];
    await cmdSuppressInExplorer(uriOf(w));
    expect(entries(w)).toEqual([{ ruleId: '*', file: '**', reason: 'retired site' }]);
    expect(existsSync(join(inner, SFILE))).toBe(false);
    expect(findings(join(w, 'a.cfg'))).toEqual([]);
    // inner/b.cfg is scanned with inner's own suppression file
    expect(findings(join(inner, 'b.cfg'))).toEqual(innerBefore);
    await scan(join(w, 'a.cfg'), join(inner, 'b.cfg'));
    expect(findings(join(inner, 'b.cfg'))).toEqual(innerBefore);

    // a file of the nested folder goes to the nested folder's file
    pick('*');
    reasons = ['x'];
    await cmdSuppressInExplorer(uriOf(join(inner, 'b.cfg')));
    expect(entries(inner)).toEqual([{ ruleId: '*', file: 'b.cfg', reason: 'x' }]);
    expect(findings(join(inner, 'b.cfg'))).toEqual([]);
  });

  test('with no folder open it says what to do and asks nothing', async () => {
    const w = project({ 'a.cfg': undefined });
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(messages).toEqual([{ kind: 'warning', text: folderNeededText('a.cfg') }]);
    expect(messages[0]?.text).toBe(
      'SentriFlow: To suppress findings in a.cfg, open the folder that holds it (File > Open Folder...). Suppressions are saved in .sentriflow-suppressions.json at the root of that folder.'
    );
    expect(quickPick.shown).toEqual([]);
    expect(inputBoxes).toEqual([]);
  });

  test('only paths outside every folder: refused by name, nothing asked', async () => {
    const w = project({ 'a.cfg': undefined });
    const other = project({ 'b.cfg': undefined, 'c.cfg': undefined });
    folders = [w];
    await cmdSuppressInExplorer(undefined, [uriOf(join(other, 'b.cfg')), uriOf(join(other, 'c.cfg'))]);
    expect(messages).toEqual([{ kind: 'warning', text: 'SentriFlow: Not suppressed, outside every workspace folder: b.cfg, c.cfg' }]);
    expect(quickPick.shown).toEqual([]);
  });

  test('Esc at the reason writes nothing; the same suppression twice says it is already there', async () => {
    const w = project({ 'a.cfg': undefined });
    folders = [w];
    pick('NET-AAA-003');
    reasons = [undefined];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(existsSync(join(w, SFILE))).toBe(false);
    expect(messages).toEqual([]);

    reasons = ['lab', 'lab again'];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'a.cfg', reason: 'lab' }]);
    expect(messages.map((m) => m.text)).toEqual([
      'SentriFlow: Suppressed 1 rule for a.cfg',
      'SentriFlow: Already suppressed: 1 rule for a.cfg',
    ]);
  });

  test('suppressPaths needs a reason and a rule, and writes nothing without them', async () => {
    const w = project({ 'a.cfg': undefined });
    folders = [w];
    const manager = getState().suppressionManager;
    const writes = [{ suppressionFile: join(w, SFILE), root: w, file: 'a.cfg' }];
    expect(manager.suppressPaths(writes, ['NET-AAA-003'], '  ')).toEqual({
      success: false,
      error: 'A reason is required',
      added: 0,
      existing: 0,
      failed: [],
    });
    expect(manager.suppressPaths(writes, [], 'lab')).toMatchObject({ success: false, added: 0 });
    expect(existsSync(join(w, SFILE))).toBe(false);
    // the same rule twice, in any case, is one entry
    expect(manager.suppressPaths(writes, ['NET-AAA-003', 'net-aaa-003'], ' lab ')).toMatchObject({ success: true, added: 1, existing: 0 });
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'a.cfg', reason: 'lab' }]);
    // with * among the rules only the * entry is written
    expect(manager.suppressPaths(writes, ['NET-MGMT-001', '*'], 'all')).toMatchObject({ success: true, added: 1 });
    expect(entries(w)).toEqual([
      { ruleId: 'NET-AAA-003', file: 'a.cfg', reason: 'lab' },
      { ruleId: '*', file: 'a.cfg', reason: 'all' },
    ]);
  });

  test('one invalid file of two: the other is written and only its findings go', async () => {
    const bad = '{ "version": 1, "suppressions": [ { "ruleId": "X" } ] }';
    const w1 = project({ 'a.cfg': undefined, [SFILE]: bad });
    const w2 = project({ 'b.cfg': undefined });
    folders = [w1, w2];
    await scan(join(w1, 'a.cfg'), join(w2, 'b.cfg'));
    const before = findings(join(w1, 'a.cfg'));
    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(undefined, [uriOf(join(w1, 'a.cfg')), uriOf(join(w2, 'b.cfg'))]);
    expect(readFileSync(join(w1, SFILE), 'utf8')).toBe(bad);
    expect(entries(w2)).toEqual([{ ruleId: '*', file: 'b.cfg', reason: 'lab' }]);
    expect(messages.map((m) => m.kind)).toEqual(['info', 'error']);
    expect(messages[0]?.text).toBe('SentriFlow: Suppressed all rules for b.cfg');
    expect(messages[1]?.text.startsWith(`SentriFlow: Failed to suppress - ${join(w1, SFILE)}: `)).toBe(true);
    expect(findings(join(w1, 'a.cfg'))).toEqual(before);
    expect(findings(join(w2, 'b.cfg'))).toEqual([]);
  });

  test('an invalid suppression file is not overwritten, and its findings stay', async () => {
    const w = project({ 'a.cfg': undefined, [SFILE]: '{ "version": 1, "suppressions": [ { "ruleId": "X" } ] }' });
    folders = [w];
    await scan(join(w, 'a.cfg'));
    const before = findings(join(w, 'a.cfg'));
    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(readFileSync(join(w, SFILE), 'utf8')).toBe('{ "version": 1, "suppressions": [ { "ruleId": "X" } ] }');
    expect(messages).toHaveLength(1);
    expect(messages[0]?.kind).toBe('error');
    expect(messages[0]?.text.startsWith(`SentriFlow: Failed to suppress - ${join(w, SFILE)}: `)).toBe(true);
    expect(findings(join(w, 'a.cfg'))).toEqual(before);
  });
});

describe('the Suppressions view, remove and clear', () => {
  test('* entries read "All rules — <path>" under their pattern; remove and clear work on them', async () => {
    const w = project({ 'lab/a.cfg': undefined, 'b.cfg': undefined });
    folders = [w];
    await scan(join(w, 'lab', 'a.cfg'), join(w, 'b.cfg'));
    const labBefore = findings(join(w, 'lab', 'a.cfg'));
    const manager = getState().suppressionManager;
    let changes = 0;
    manager.onDidChange(() => changes++);

    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lab')));
    pick('*', 'NET-AAA-003');
    reasons = ['root'];
    await cmdSuppressInExplorer(uriOf(w));
    pick('NET-AAA-003');
    reasons = ['one rule'];
    await cmdSuppressInExplorer(uriOf(join(w, 'b.cfg')));
    expect(changes).toBe(3);

    const tree = new SuppressionsTreeProvider();
    tree.setSuppressionManager(manager);
    const nodes = tree.getChildren();
    expect(nodes.map((n) => [n.label, n.description, n.filePath])).toEqual([
      ['**', '1', '**'],
      ['b.cfg', '1', 'b.cfg'],
      ['lab/**', '1', 'lab/**'],
    ]);
    expect(nodes.map((n) => (n.children ?? []).map((c) => [c.label, c.description]))).toEqual([
      [['All rules — **', 'entire file']],
      [['NET-AAA-003', 'entire file']],
      [['All rules — lab/**', 'entire file']],
    ]);

    // remove the root entry, then clear lab/**: lab's findings come back on the next scan
    const rootItem = nodes[0]?.children?.[0];
    if (rootItem === undefined) throw new Error('no root entry');
    await cmdRemoveSuppression(rootItem);
    expect(entries(w).map((e) => e['file'])).toEqual(['lab/**', 'b.cfg']);
    await cmdClearFileSuppressions({ filePath: 'lab/**' });
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'b.cfg', reason: 'one rule' }]);
    expect(messages.at(-1)?.text).toBe('SentriFlow: Removed 1 suppression from file');
    await scan(join(w, 'lab', 'a.cfg'), join(w, 'b.cfg'));
    expect(findings(join(w, 'lab', 'a.cfg'))).toEqual(labBefore);
    expect(findings(join(w, 'b.cfg'))).not.toContain('NET-AAA-003');
  });
});

describe('names with glob characters, two-dot names and links', () => {
  test.skipIf(WINDOWS_REJECTS_NAMES)('All rules on folders a?, * and [x] and the file r*.cfg hides exactly those paths', async () => {
    const w = project({
      'a?/y.cfg': undefined,
      'ab/y.cfg': undefined,
      '*/y.cfg': undefined,
      'prod/y.cfg': undefined,
      '[x]/y.cfg': undefined,
      'x/y.cfg': undefined,
      'r*.cfg': undefined,
      'r1.cfg': undefined,
    });
    folders = [w];
    const all = ['a?/y.cfg', 'ab/y.cfg', '*/y.cfg', 'prod/y.cfg', '[x]/y.cfg', 'x/y.cfg', 'r*.cfg', 'r1.cfg'].map((r) => join(w, r));
    await scan(...all);
    const before = all.map(findings);
    for (const list of before) expect(list.length).toBeGreaterThanOrEqual(3);
    for (const [target, isFolder] of [['a?', true], ['*', true], ['[x]', true], ['r*.cfg', false]] as const) {
      pick('*');
      reasons = ['odd names'];
      await cmdSuppressInExplorer(uriOf(join(w, target)));
      expect(isFolder).toBe(statSync(join(w, target)).isDirectory());
    }
    expect(entries(w).map((e) => e['file'])).toEqual(['a\\?/**', '\\*/**', '\\[x\\]/**', 'r\\*.cfg']);
    const hidden = ['a?/y.cfg', '*/y.cfg', '[x]/y.cfg', 'r*.cfg'].map((r) => join(w, r));
    const kept = ['ab/y.cfg', 'prod/y.cfg', 'x/y.cfg', 'r1.cfg'].map((r) => join(w, r));
    const check = (): void => {
      for (const f of hidden) expect({ f, n: findings(f).length }).toEqual({ f, n: 0 });
      for (const f of kept) expect({ f, list: findings(f) }).toEqual({ f, list: before[all.indexOf(f)] ?? [] });
    };
    check();
    await scan(...all);
    check();
  });

  test('a folder whose name starts with two dots stays suppressed after a rescan', async () => {
    const w = project({ '..lab/x.cfg': undefined, 'lab/x.cfg': undefined });
    folders = [w];
    await scan(join(w, '..lab', 'x.cfg'), join(w, 'lab', 'x.cfg'));
    const lab = findings(join(w, 'lab', 'x.cfg'));
    pick('*');
    reasons = ['dots'];
    await cmdSuppressInExplorer(uriOf(join(w, '..lab')));
    expect(entries(w).map((e) => e['file'])).toEqual(['..lab/**']);
    expect(findings(join(w, '..lab', 'x.cfg'))).toEqual([]);
    await scan(join(w, '..lab', 'x.cfg'), join(w, 'lab', 'x.cfg'));
    expect(findings(join(w, '..lab', 'x.cfg'))).toEqual([]);
    expect(findings(join(w, 'lab', 'x.cfg'))).toEqual(lab);
  });

  test.skipIf(WINDOWS_REJECTS_NAMES)('the editor action escapes the file name too', async () => {
    const w = project({ 'r*.cfg': undefined, 'r1.cfg': undefined });
    folders = [w];
    const result = await getState().suppressionManager.suppressFile(
      { uri: uriOf(join(w, 'r*.cfg')) } as never,
      'NET-AAA-003',
      'lab'
    );
    expect(result.success).toBe(true);
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'r\\*.cfg', reason: 'lab' }]);
    await scan(join(w, 'r*.cfg'), join(w, 'r1.cfg'));
    expect(findings(join(w, 'r*.cfg'))).not.toContain('NET-AAA-003');
    expect(findings(join(w, 'r1.cfg'))).toContain('NET-AAA-003');
  });

  test('a folder reached through a link is suppressed as a folder', async () => {
    const w = project({ 'real/x.cfg': undefined });
    symlinkSync(join(w, 'real'), join(w, 'lnk'));
    folders = [w];
    pick('*');
    reasons = ['link'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lnk')));
    // the entry names the real folder, as the CLI matches real paths
    expect(entries(w).map((e) => e['file'])).toEqual(['real/**']);
  });

  test('a folder reached through a link: the file is hidden by both paths, at once and after a rescan', async () => {
    const w = project({ 'real/x.cfg': undefined });
    symlinkSync(join(w, 'real'), join(w, 'lnk'));
    folders = [w];
    const both = [join(w, 'lnk', 'x.cfg'), join(w, 'real', 'x.cfg')];
    await scan(...both);
    expect(both.map(findings).map((f) => f.length > 0)).toEqual([true, true]);
    pick('*');
    reasons = ['link'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lnk')));
    expect(both.map(findings)).toEqual([[], []]);
    await scan(...both);
    expect(both.map(findings)).toEqual([[], []]);
  });

  test('a suppression file that is a link is not written, and nothing is created through it', async () => {
    const w = project({ 'a.cfg': undefined });
    const target = join(w, '..', `outside-${caseNo}.json`);
    symlinkSync(target, join(w, SFILE));
    folders = [w];
    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(existsSync(target)).toBe(false);
    expect(messages).toHaveLength(1);
    expect(messages[0]?.kind).toBe('error');
    expect(messages[0]?.text).toContain('is a symbolic link and is not written');
  });

  test('when nothing is added, findings shown stay as they are', async () => {
    const w = project({ 'a.cfg': undefined });
    folders = [w];
    await scan(join(w, 'a.cfg'));
    // an entry already in the file, the diagnostics not rescanned since
    writeFileSync(
      join(w, SFILE),
      JSON.stringify({ version: 1, suppressions: [{ ruleId: 'NET-AAA-003', file: 'a.cfg', reason: 'by hand' }] })
    );
    const before = findings(join(w, 'a.cfg'));
    expect(before).toContain('NET-AAA-003');
    pick('NET-AAA-003');
    reasons = ['again'];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    expect(messages.map((m) => m.text)).toEqual(['SentriFlow: Already suppressed: 1 rule for a.cfg']);
    expect(findings(join(w, 'a.cfg'))).toEqual(before);
  });
});

describe('removing a suppression brings the findings back at once, also in files that are not open', () => {
  test.skipIf(WINDOWS_REJECTS_NAMES)('Remove on a folder entry, Clear on an All rules entry for an escaped name, Clear All', async () => {
    const w = project({ 'lab/a.cfg': undefined, 'lab?/b.cfg': undefined, 'c.cfg': undefined });
    folders = [w];
    const files = [join(w, 'lab', 'a.cfg'), join(w, 'lab?', 'b.cfg'), join(w, 'c.cfg')];
    await scan(...files);
    const before = files.map(findings);
    const manager = getState().suppressionManager;
    const tree = new SuppressionsTreeProvider();
    tree.setSuppressionManager(manager);

    pick('NET-AAA-003');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lab')));
    expect(findings(files[0] ?? '')).not.toContain('NET-AAA-003');
    const labNode = tree.getChildren().find((n) => n.filePath === 'lab/**');
    const labEntry = labNode?.children?.[0];
    if (labEntry === undefined) throw new Error('no lab entry');
    await cmdRemoveSuppression(labEntry);
    expect(files.map(findings)).toEqual(before);

    pick('*');
    reasons = ['odd'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lab?')));
    expect(findings(files[1] ?? '')).toEqual([]);
    await cmdClearFileSuppressions({ filePath: 'lab\\?/**' });
    expect(files.map(findings)).toEqual(before);

    pick('*');
    reasons = ['all'];
    await cmdSuppressInExplorer(uriOf(w));
    expect(files.map(findings)).toEqual([[], [], []]);
    const warn = fake.window as unknown as Record<string, unknown>;
    const said = warn['showWarningMessage'];
    warn['showWarningMessage'] = async (text: string, ...rest: unknown[]) => {
      messages.push({ kind: 'warning', text });
      return rest.includes('Clear All') ? 'Clear All' : undefined;
    };
    try {
      await cmdClearAllSuppressions();
    } finally {
      warn['showWarningMessage'] = said;
    }
    expect(files.map(findings)).toEqual(before);
  });
});

describe('real paths and reasons at the call sites', () => {
  test('Suppress Rule in This File on a file opened through a link writes its real path, which scans of both paths apply', async () => {
    const w = project({ 'real/x.cfg': undefined, 'real/y.cfg': undefined });
    symlinkSync(join(w, 'real'), join(w, 'lnk'));
    folders = [w];
    const manager = getState().suppressionManager;
    const result = await manager.suppressFile({ uri: uriOf(join(w, 'lnk', 'x.cfg')) } as never, 'NET-AAA-003', 'lab');
    expect(result.success).toBe(true);
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'real/x.cfg', reason: 'lab' }]);
    await scan(join(w, 'lnk', 'x.cfg'), join(w, 'real', 'x.cfg'), join(w, 'real', 'y.cfg'));
    expect(findings(join(w, 'lnk', 'x.cfg'))).not.toContain('NET-AAA-003');
    expect(findings(join(w, 'real', 'x.cfg'))).not.toContain('NET-AAA-003');
    expect(findings(join(w, 'real', 'y.cfg'))).toContain('NET-AAA-003');
  });

  test('removing an entry rescans a file shown by its link path, so its findings come back at once', async () => {
    const w = project({ 'real/x.cfg': undefined });
    symlinkSync(join(w, 'real'), join(w, 'lnk'));
    folders = [w];
    const shown = join(w, 'lnk', 'x.cfg');
    await scan(shown);
    const before = findings(shown);
    expect(before).toContain('NET-AAA-003');
    pick('NET-AAA-003');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(join(w, 'lnk')));
    expect(entries(w)).toEqual([{ ruleId: 'NET-AAA-003', file: 'real/**', reason: 'lab' }]);
    await scan(shown);
    expect(findings(shown)).not.toContain('NET-AAA-003');
    const tree = new SuppressionsTreeProvider();
    tree.setSuppressionManager(getState().suppressionManager);
    const entry = tree.getChildren().find((n) => n.filePath === 'real/**')?.children?.[0];
    if (entry === undefined) throw new Error('no real/** entry');
    await cmdRemoveSuppression(entry);
    expect(findings(shown)).toEqual(before);
  });

  test('two workspace folders, one a link into the other: the entry goes to the file each scan reads', async () => {
    const top = project({ 'ws/sub/r.cfg': undefined, 'ws/sub/r2.cfg': undefined });
    const ws = join(top, 'ws');
    const blink = join(top, 'blink');
    symlinkSync(join(ws, 'sub'), blink);
    folders = [ws, blink];
    const viaWs = join(ws, 'sub', 'r.cfg');
    const viaLink = join(blink, 'r2.cfg');
    await scan(viaWs, viaLink);
    expect(findings(viaWs).length).toBeGreaterThan(0);
    expect(findings(viaLink).length).toBeGreaterThan(0);

    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(viaWs));
    pick('*');
    reasons = ['lab'];
    await cmdSuppressInExplorer(uriOf(viaLink));
    // ws/sub/r.cfg belongs to the folder ws as written; blink/r2.cfg to blink
    expect(entries(ws)).toEqual([{ ruleId: '*', file: 'sub/r.cfg', reason: 'lab' }]);
    expect(entries(blink)).toEqual([{ ruleId: '*', file: 'r2.cfg', reason: 'lab' }]);
    expect([findings(viaWs), findings(viaLink)]).toEqual([[], []]);
    await scan(viaWs, viaLink);
    expect([findings(viaWs), findings(viaLink)]).toEqual([[], []]);
  });

  test('every reason check refuses a reason without a letter or digit, and takes letters and digits of any script', async () => {
    const w = project({ 'a.cfg': undefined });
    folders = [w];
    const manager = getState().suppressionManager;
    const doc = { uri: uriOf(join(w, 'a.cfg')), lineCount: 1, lineAt: () => ({ text: 'enable password cisco' }) } as never;
    const writes = [{ suppressionFile: join(w, SFILE), root: w, file: 'a.cfg' }];
    const refused = 'A reason needs a letter or digit';
    for (const reason of ['--', '...', '\u200b', '\u00ad']) {
      expect({ reason, r: await manager.suppressLine(doc, 0, 'NET-AAA-003', reason) }).toMatchObject({ reason, r: { success: false, error: refused } });
      expect({ reason, r: await manager.suppressFile(doc, 'NET-AAA-003', reason) }).toMatchObject({ reason, r: { success: false, error: refused } });
      expect({ reason, r: manager.suppressPaths(writes, ['NET-AAA-003'], reason) }).toMatchObject({ reason, r: { success: false, error: refused } });
    }
    for (const reason of ['   ', '\t', '\u3000']) {
      expect(await manager.suppressFile(doc, 'NET-AAA-003', reason)).toMatchObject({ success: false, error: 'A reason is required' });
    }
    expect(existsSync(join(w, SFILE))).toBe(false);

    // the input box says why, as you type
    pick('NET-AAA-003');
    reasons = [undefined];
    await cmdSuppressInExplorer(uriOf(join(w, 'a.cfg')));
    const validate = (inputBoxes[0] as { validateInput?: (v: string) => string | undefined }).validateInput;
    if (validate === undefined) throw new Error('no validateInput');
    expect(['', '  ', '--', '\u200b', 'ok', '\u043e\u043a', '\u5b9e\u9a8c', '\u0663'].map(validate)).toEqual([
      'A reason is required',
      'A reason is required',
      refused,
      refused,
      undefined,
      undefined,
      undefined,
      undefined,
    ]);

    // Cyrillic, CJK and Arabic-Indic digits only: written, and the file loads
    expect(manager.suppressPaths(writes, ['NET-AAA-003'], '\u043e\u043a')).toMatchObject({ success: true, added: 1 });
    expect(manager.suppressPaths(writes, ['NET-MGMT-001'], '\u5b9e\u9a8c')).toMatchObject({ success: true, added: 1 });
    expect(await manager.suppressFile(doc, 'NET-SNMP-002', '\u0663')).toMatchObject({ success: true });
    expect(entries(w).map((e) => e['reason'])).toEqual(['\u043e\u043a', '\u5b9e\u9a8c', '\u0663']);
  });
});
