import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { editors, fake, messages, quickPick, resetFake } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';

const { cmdCompareConfiguration } = await import('../src/commands/compareConfiguration');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');

const ios = (interfaces: number[]) => 'version 15.2\nhostname example\n!\n' + interfaces.map((port) =>
  `interface GigabitEthernet0/${port}\n ip access-group MISSING in\n!\n`).join('');

function revision(name: string, text: string) {
  const fsPath = `/work/${name}`;
  return {
    uri: { scheme: 'file', fsPath, toString: () => `file:${fsPath}` },
    fileName: fsPath,
    text,
    getText() { return this.text; },
    lineAt(line: number) {
      const text = this.text.split('\n')[line];
      if (text === undefined) throw new Error('Line out of range');
      return { range: { start: { line, character: 0 }, end: { line, character: text.length } } };
    },
  };
}

const restore: (() => void)[] = [];
function patch(target: object, key: string, value: unknown): void {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { value, configurable: true, writable: true });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

const output: string[] = [];
const outputFocus: (boolean | undefined)[] = [];
const shown: { file: string; selection?: { start: { line: number } } }[] = [];
let previous: ExtensionState | undefined;

function setup(baselineText = ios([1, 2]), candidateText = '\n! inserted layout\n' + ios([1, 3])) {
  const baseline = revision('baseline.cfg', baselineText);
  const candidate = revision('candidate.cfg', candidateText);
  editors.active = { document: candidate };
  patch(fake.window, 'showOpenDialog', async () => [baseline.uri]);
  patch(fake.workspace, 'fs', {
    stat: async () => ({ type: fake.FileType.File, size: baselineText.length }),
    readFile: async () => new TextEncoder().encode(baselineText),
  });
  patch(fake.workspace, 'openTextDocument', async (uri: typeof baseline.uri) => {
    if (uri === baseline.uri) return baseline;
    if (uri === candidate.uri) return candidate;
    throw new Error('Unexpected document');
  });
  patch(fake.window, 'showTextDocument', async (doc: typeof candidate, options?: { selection?: { start: { line: number } } }) => {
    shown.push({ file: doc.fileName, selection: options?.selection });
  });
  return { candidate, baseline };
}

beforeEach(() => {
  resetFake();
  output.length = 0;
  outputFocus.length = 0;
  shown.length = 0;
  previous = isStateInitialized() ? getState() : undefined;
  if (previous) disposeState();
  initState({
    defaultPack: { name: 'sf-default' },
    customRulesLoader: { getRules: () => [], getRulesForDisplay: () => [] },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    outputChannel: {
      appendLine: (line: string) => output.push(line),
      show: (preserveFocus?: boolean) => outputFocus.push(preserveFocus),
    },
    suppressionManager: { scanOptions: () => ({}) },
    documentVendorOverrides: new Map(),
    debugMode: false,
  } as unknown as ExtensionState);
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  disposeState();
  if (previous) initState(previous);
});

describe('navigating baseline comparison results', () => {
  it.each([
    ['Candidate · line 10', '/work/candidate.cfg', 9],
    ['Baseline · line 8', '/work/baseline.cfg', 7],
  ])('opens %s at the analyzed location', async (description, file, line) => {
    setup();
    quickPick.answer = (items) => items.find((item) => item.label.includes('CISCO-REF-001') && item.description?.includes(description));
    await cmdCompareConfiguration();
    expect(shown.map((editor) => [editor.file, editor.selection?.start.line])).toEqual([[file, line]]);
  });

  it('puts introduced findings first and surfaces unchanged and manual-review counts', async () => {
    setup();
    await cmdCompareConfiguration();
    const labels = quickPick.shown.filter((item) => item.kind === fake.QuickPickItemKind.Separator).map((item) => item.label);
    expect(labels.slice(0, 2)).toEqual(['Introduced in current configuration (2)', 'Resolved since baseline (2)']);
    expect(labels.some((label) => /manual review/i.test(label))).toBe(true);
    expect(quickPick.options?.title).toMatch(/\d+ unchanged.*\d+ manual review/i);
    expect(shown).toEqual([]);
  });

  it('can focus the full comparison report with its policy context', async () => {
    const { candidate } = setup();
    getState().documentVendorOverrides.set(candidate.uri.toString(), 'cisco-ios');
    quickPick.answer = (items) => items.find((item) => item.label.includes('Show Comparison Output'));
    await cmdCompareConfiguration();
    expect(outputFocus.at(-1)).toBe(false);
    expect(output.join('\n')).toMatch(/Vendor chosen for this file: cisco-ios/);
    expect(output.join('\n')).toMatch(/\d+ active rules/);
    expect(output.join('\n')).toMatch(/Inline directives.*each revision/);
  });

  it('reports when an inline directive suppresses a finding in only one revision', async () => {
    const baseline = ios([1]);
    setup(baseline, `! sentriflow-disable-file CISCO-REF-001\n${baseline}`);
    await cmdCompareConfiguration();
    const reference = quickPick.shown.filter((item) => item.label.startsWith('[CISCO-REF-001]'));
    expect(reference).toHaveLength(1);
    expect(reference[0]?.description).toContain('Baseline · line 5');
    expect(output.join('\n')).toContain('Suppressed findings: 1 candidate, 0 baseline.');
  });

  it('evaluates workspace suppressions against the candidate path in both revisions', async () => {
    const { candidate } = setup();
    getState().suppressionManager.scanOptions = (uri) => ({
      filePath: uri.fsPath === candidate.uri.fsPath ? 'candidate.cfg' : 'baseline.cfg',
      file: [{ ruleId: 'CISCO-REF-001', file: 'candidate.cfg', reason: 'Accepted for this device' }],
    });
    await cmdCompareConfiguration();
    expect(quickPick.shown.map((item) => item.label)).not.toContain('[CISCO-REF-001]');
    expect(output.join('\n')).toContain('Suppressed findings: 2 candidate, 2 baseline.');
  });

  it('leaves the editor alone when the analyzed baseline differs from its open buffer', async () => {
    const { baseline } = setup();
    baseline.text = '\n' + baseline.text;
    quickPick.answer = (items) => items.find((item) => item.description?.includes('Baseline · line 8'));
    await cmdCompareConfiguration();
    expect(shown).toEqual([]);
    expect(messages[0]?.text).toMatch(/differs.*comparison/i);
  });
});
