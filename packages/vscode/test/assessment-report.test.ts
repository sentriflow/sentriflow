import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import { RuleSet, scan } from '@sentriflow/core';
import type { IRule } from '@sentriflow/core';
import { editors, fake, messages, notification, openedExternal, quickPick, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';
import type { ReportInput } from '../../reports/src/model';

const {
  cmdGenerateAssessmentReport, retainScanReport, saveAssessmentReport, saveRetainedAssessmentReport,
} = await import('../src/commands/assessmentReport');
const { ruleSource } = await import('../src/services/ruleManager');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');
const { MAX_FILE_SIZE } = await import('../src/utils/helpers');

const CONFIG = 'version 15.2\nhostname device-private\nline vty 0 4\n transport input telnet\n';
const VTY_RULE = 'NET-MGMT-001';
const uri = (fsPath: string, scheme = 'file') => ({ fsPath, scheme, toString: () => `${scheme}:${fsPath}` });

type TestUri = ReturnType<typeof uri>;

const restore: (() => void)[] = [];
function patch(target: object, key: string, value: unknown): void {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { configurable: true, value });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

let previous: ExtensionState | undefined;
let directory: string;
let output: TestUri;
let chooseDestination: () => TestUri | undefined;
let manager: InstanceType<typeof SuppressionManager>;
const showSaveDialog = () => Promise.resolve(chooseDestination());

function activeDocument(text = CONFIG) {
  const document = {
    uri: uri(join(directory, 'device-private.cfg')),
    version: 1,
    isClosed: false,
    isDirty: false,
    getText: () => text,
  };
  editors.active = { document };
  return document;
}

function select(audience = 'Internal', format = 'HTML'): void {
  quickPick.answer = (items) => items.find(({ label }) => label === audience || label === format);
}

function useRules(rules: readonly IRule[]): void {
  const spy = spyOn(ruleSource(), 'forVendor').mockReturnValue(rules);
  restore.push(() => spy.mockRestore());
}

beforeEach(() => {
  resetFake();
  directory = mkdtempSync(join(tmpdir(), 'sentriflow-assessment-'));
  output = uri(join(directory, 'assessment.html'));
  chooseDestination = () => output;
  manager = new SuppressionManager();
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.workspace, 'workspaceFolders', [{ uri: uri(directory), name: 'workspace', index: 0 }]);
  patch(fake.workspace, 'getWorkspaceFolder', () => ({ uri: uri(directory) }));
  patch(fake.workspace, 'asRelativePath', () => 'configurations/device-private.cfg');
  patch(fake.window, 'showSaveDialog', showSaveDialog);
  patch(fake.Uri, 'file', uri);
  patch(fake.env, 'remoteName', undefined);
  patch(globalThis, '__CORE_VERSION__', '0.0.0-assessment-test');
  previous = isStateInitialized() ? getState() : undefined;
  if (previous) disposeState();
  initState({
    defaultPack: { name: 'sf-default' },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    suppressionManager: manager,
    documentVendorOverrides: new Map(),
    debugMode: false,
  } as unknown as ExtensionState);
  select();
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  manager.dispose();
  disposeState();
  if (previous) initState(previous);
  rmSync(directory, { recursive: true, force: true });
});

describe('active configuration assessment', () => {
  test('requires a saved local file in the active editor', async () => {
    await cmdGenerateAssessmentReport();
    activeDocument().uri.scheme = 'untitled';
    await cmdGenerateAssessmentReport();
    expect(quickPick.shown).toHaveLength(0);
    expect(messages.map(({ text }) => text)).toEqual([
      'SentriFlow: Open a saved local configuration to generate an assessment report.',
      'SentriFlow: Open a saved local configuration to generate an assessment report.',
    ]);
  });

  test('reads the active buffer after the pickers and uses the document vendor override and core version', async () => {
    const document = activeDocument('line vty 0 4\n transport input telnet\n');
    document.isDirty = true;
    scopes.workspace.defaultVendor = 'juniper-junos';
    getState().documentVendorOverrides.set(document.uri.toString(), 'cisco-ios');
    const read = spyOn(document, 'getText');
    chooseDestination = () => {
      expect(read).not.toHaveBeenCalled();
      return output;
    };
    notification.answer = (_, actions) => actions.find((action) => action === 'Open Report');
    await cmdGenerateAssessmentReport();
    const html = readFileSync(output.fsPath, 'utf8');
    expect(html).toContain(VTY_RULE);
    expect(html).toContain('configurations/device-private.cfg');
    expect(html).toContain('0.0.0-assessment-test');
    expect(html).not.toContain(directory);
    expect(openedExternal).toEqual([output.toString()]);
    if (process.platform !== 'win32') expect(statSync(output.fsPath).mode & 0o777).toBe(0o600);
  });

  test('honours the configured vendor when detection is inconclusive', async () => {
    activeDocument('hostname configured-vendor\n');
    scopes.workspace.defaultVendor = 'cisco-ios';
    await cmdGenerateAssessmentReport();
    expect(readFileSync(output.fsPath, 'utf8')).toContain('cisco-ios');
  });

  test('uses inline suppressions and newly saved workspace suppressions despite a warmed cache', async () => {
    activeDocument('! sentriflow-disable-file NET-MGMT-001\n' + CONFIG + 'ip http server\n');
    const httpRule = 'NET-MGMT-005';
    const before = join(directory, 'before.html');
    chooseDestination = () => uri(before);
    await cmdGenerateAssessmentReport();
    const first = readFileSync(before, 'utf8');
    expect(first).not.toContain(VTY_RULE);
    expect(first).toContain(httpRule);

    const suppressionFile = join(directory, '.sentriflow-suppressions.json');
    expect(manager.suppressionFileForRoot(directory)).toBe(suppressionFile);
    expect(manager.getSuppressionCount()).toBe(0);
    writeFileSync(suppressionFile, JSON.stringify({
      version: 1,
      suppressions: [{ ruleId: httpRule, file: 'device-private.cfg', reason: 'Accepted exception' }],
    }));
    chooseDestination = () => output;
    await cmdGenerateAssessmentReport();
    const second = readFileSync(output.fsPath, 'utf8');
    expect(second).not.toContain(httpRule);
    expect(second).not.toContain(VTY_RULE);
    expect(second).toContain('device-private.cfg');
  });

  test('refuses an invalid suppression file even though normal scans keep working', async () => {
    const document = activeDocument();
    writeFileSync(join(directory, '.sentriflow-suppressions.json'), '{');
    expect(manager.scanOptions(document.uri as Parameters<typeof manager.scanOptions>[0]).file).toEqual([]);
    await cmdGenerateAssessmentReport();
    expect(messages.at(-1)?.text).toMatch(/valid workspace suppressions/i);
    expect(existsSync(output.fsPath)).toBe(false);
  });

  test('a bulk suppression snapshot keeps the first fresh read of its workspace file', () => {
    const document = activeDocument();
    const source = document.uri as Parameters<typeof manager.scanOptions>[0];
    const suppressionFile = join(directory, '.sentriflow-suppressions.json');
    const entry = { ruleId: VTY_RULE, file: 'device-private.cfg', reason: 'Accepted exception' };
    writeFileSync(suppressionFile, JSON.stringify({ version: 1, suppressions: [entry] }));
    const firstScan = manager.createScanOptionsSnapshot();
    expect(firstScan(source).file).toEqual([entry]);
    writeFileSync(suppressionFile, '{');
    expect(firstScan(source).file).toEqual([entry]);
    const secondScan = manager.createScanOptionsSnapshot();
    expect(() => secondScan(source)).toThrow();
    rmSync(suppressionFile);
    expect(() => secondScan(source)).toThrow();
    expect(manager.createScanOptionsSnapshot()(source).file).toEqual([]);
  });

  test.each([
    ['edited', (document: ReturnType<typeof activeDocument>) => { document.version++; }],
    ['closed', (document: ReturnType<typeof activeDocument>) => { document.isClosed = true; }],
    ['switched', () => { activeDocument('some other config'); }],
    ['untrusted', () => { patch(fake.workspace, 'isTrusted', false); }],
  ])('stops before reading when the destination picker returns with the source %s', async (_, change) => {
    const document = activeDocument();
    const read = spyOn(document, 'getText');
    chooseDestination = () => {
      change(document);
      return output;
    };
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(read).not.toHaveBeenCalled();
    expect(messages.at(-1)?.kind).toBe('warning');
  });

  test('removes the new file if the editor changes while its file handle is opening', async () => {
    const document = activeDocument();
    Object.defineProperty(document, 'version', { get: () => existsSync(output.fsPath) ? 2 : 1 });
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/active configuration changed/i);
  });

  test.each([
    ['', /no statements/i],
    ['! Comment only\n', /no statements/i],
    ['x'.repeat(MAX_FILE_SIZE + 1), /size limit/i],
    [CONFIG + `hostname ${'x'.repeat(20_000)}\n`, /complete scan/i],
  ])('refuses an incomplete or oversized buffer with a reason', async (text, reason) => {
    activeDocument(text);
    scopes.workspace.defaultVendor = 'cisco-ios';
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(reason);
  });

  test('refuses a complete parse when the vendor has no enabled rules', async () => {
    activeDocument();
    scopes.workspace.enableDefaultRules = false;
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/at least one rule/i);
  });

  test.each([
    ['ordinary prose', /vendor could not be detected/i],
    ['<unrecognised><xml/></unrecognised>', /format is unsupported/i],
  ])('refuses an undetected or unsupported platform', async (text, reason) => {
    activeDocument(text);
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(reason);
  });

  test('refuses a failed evaluation even when a file-level directive suppresses its result', async () => {
    const text = `! sentriflow-disable-file TEST-001\n${CONFIG}`;
    activeDocument(text);
    const check = () => ({
      passed: false, level: 'error' as const, ruleId: 'TEST-001', nodeId: 'test',
      message: 'Rule execution error: Unavailable data',
    });
    const rules: IRule[] = [{ id: 'TEST-001', selector: 'hostname', metadata: { obu: 'test', owner: 'test', level: 'error' }, check }];
    expect(scan(text, { rules: new RuleSet(rules) }).suppressed).toHaveLength(1);
    useRules(rules);
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/complete scan/i);
  });

  test('refuses a report when a rule exceeds the editor evaluation timeout', async () => {
    activeDocument();
    useRules([{
      id: 'TEST-001',
      selector: 'hostname',
      metadata: { obu: 'test', owner: 'test', level: 'error' },
      check: (node) => {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120);
        return { passed: true, level: 'error', ruleId: 'TEST-001', nodeId: node.id, message: 'Slow check' };
      },
    }]);
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/complete scan/i);
  });

  test('explains a rule result the report cannot use instead of blaming the destination', async () => {
    activeDocument();
    useRules([{
      id: 'TEST-001',
      selector: 'hostname',
      metadata: { obu: 'test', owner: 'test', level: 'error' },
      check: (node) => ({
        passed: false, level: 'critical' as 'error', ruleId: 'TEST-001', nodeId: node.id, message: 'Unknown severity',
      }),
    }]);
    await cmdGenerateAssessmentReport();
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toStartWith('SentriFlow: Cannot build the assessment report. Invalid report result.');
  });

  test('treats a custom object with a built-in ID as custom in an executive report', async () => {
    activeDocument();
    select('Executive');
    const rule = allRules.find(({ id }) => id === VTY_RULE);
    if (!rule) throw new Error(`Missing fixture rule ${VTY_RULE}`);
    useRules([{ ...rule, metadata: { ...rule.metadata, description: 'Private custom title', remediation: 'Private custom remediation' } }]);
    await cmdGenerateAssessmentReport();
    const html = readFileSync(output.fsPath, 'utf8');
    expect(html).not.toContain(VTY_RULE);
    expect(html).not.toContain('device-private');
    expect(html).not.toContain('Private custom');
  });
});

const snapshot: ReportInput = {
  generatedAt: '2026-07-01T00:00:00Z',
  version: 'test-snapshot',
  files: [{ name: 'state-at-scan.cfg', state: 'scanned', results: [] }],
};

describe('assessment report save', () => {
  test('saves an Excel report from a completed snapshot with no active editor', async () => {
    disposeState();
    select('Internal', 'Excel');
    output = uri(join(directory, 'assessment.xlsx'));
    writeFileSync(output.fsPath, 'previous workbook');
    await saveAssessmentReport(snapshot);
    expect(readFileSync(output.fsPath).subarray(0, 4)).toEqual(Buffer.from([80, 75, 3, 4]));
    expect(messages.at(-1)?.text).toMatch(/report saved/i);
  });

  test('explains evidence the report cannot use when exporting an Explorer scan', async () => {
    const invalid: ReportInput = {
      ...snapshot,
      files: [{
        name: 'state-at-scan.cfg', state: 'scanned',
        results: [{ passed: false, ruleId: 'TEST-001', message: 'Unknown severity', level: 'critical' as 'error' }],
      }],
    };
    await saveRetainedAssessmentReport(retainScanReport(invalid));
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toStartWith('SentriFlow: Cannot build the assessment report. Invalid report result.');
  });

  test('replaces only the selected destination and never the active configuration', async () => {
    writeFileSync(output.fsPath, 'old report');
    await saveAssessmentReport(snapshot);
    expect(readFileSync(output.fsPath, 'utf8')).toContain('state-at-scan.cfg');
    expect(messages.at(-1)?.text).toMatch(/report saved/i);
    activeDocument().uri = output;
    writeFileSync(output.fsPath, CONFIG);
    await cmdGenerateAssessmentReport();
    expect(readFileSync(output.fsPath, 'utf8')).toBe(CONFIG);
    expect(messages.at(-1)?.text).toMatch(/scan input/i);
    expect(openedExternal).toHaveLength(0);
  });

  test('refuses untrusted or remote sessions before opening the save prompts', async () => {
    patch(fake.workspace, 'isTrusted', false);
    await saveAssessmentReport(snapshot);
    expect(quickPick.shown).toHaveLength(0);
    patch(fake.workspace, 'isTrusted', true);
    patch(fake.env, 'remoteName', 'ssh-remote');
    await saveAssessmentReport(snapshot);
    expect(quickPick.shown).toHaveLength(0);
    expect(messages.at(-1)?.text).toMatch(/trusted local workspace/i);
  });

  test('refuses a non-local destination and a mismatched format extension', async () => {
    chooseDestination = () => uri(output.fsPath, 'vscode-remote');
    await saveAssessmentReport(snapshot);
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/local destination/i);
    select('Internal', 'Excel');
    chooseDestination = () => output;
    await saveAssessmentReport(snapshot);
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages.at(-1)?.text).toMatch(/\.xlsx/);
  });

  test('cancelling any picker silently keeps the destination untouched', async () => {
    quickPick.answer = () => undefined;
    await saveAssessmentReport(snapshot);
    quickPick.answer = (items) => items.find(({ label }) => label === 'Internal');
    await saveAssessmentReport(snapshot);
    select();
    chooseDestination = () => undefined;
    await saveAssessmentReport(snapshot);
    expect(existsSync(output.fsPath)).toBe(false);
    expect(messages).toHaveLength(0);
  });
});
