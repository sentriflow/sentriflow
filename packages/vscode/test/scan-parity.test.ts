/**
 * The editor scans (on open, edit and save; on a selection; from the
 * Explorer) report what core's scan() reports for the same text and options,
 * and build no pipeline of their own.
 *
 * The commands run on the fake `vscode` module in fake-vscode.ts, with the
 * real parser, rule engine, built-in rules and suppression handling.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { editors, env, fake, resetFake } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';
import type { RuleResult, RuleSource, ScanOptions } from '@sentriflow/core';

const { initState, disposeState, getState, isStateInitialized } = await import('../src/state/context');
const scanning = await import('../src/commands/scanning');
const { runScan, mapSeverity } = await import('../src/services/scanner');
const { ruleSource } = await import('../src/services/ruleManager');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { IncrementalParser, RuleEngine, scan, getVendor, isValidVendor, detectVendorWithConfidence } = await import(
  '@sentriflow/core'
);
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
    getText: (range?: Sel) => (range ? lines.slice(range.start.line, range.end.line + 1) : lines).join('\n'),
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
});
