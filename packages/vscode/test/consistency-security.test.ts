import { detectVendorWithConfidence, RuleEngine, scan } from '@sentriflow/core';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import type { Uri } from 'vscode';
import { fake, resetFake, scopes } from './fake-vscode';
import type { ExtensionState } from '../src/state/context';

const { ruleSource } = await import('../src/services/ruleManager');
const { SuppressionManager } = await import('../src/services/suppressionManager');
const { cmdCheckConsistency } = await import('../src/commands/checkConsistency');
const { disposeState, getState, initState, isStateInitialized } = await import('../src/state/context');
const restore: (() => void)[] = [];
let previous: ExtensionState | undefined;

function patch(target: object, key: string, value: unknown): void {
  const original = Object.getOwnPropertyDescriptor(target, key);
  Object.defineProperty(target, key, { value, configurable: true, writable: true });
  restore.push(() => {
    if (original) Object.defineProperty(target, key, original);
    else Reflect.deleteProperty(target, key);
  });
}

function uri(path: string): Uri {
  return { scheme: 'file', authority: '', path, fsPath: path, toString: () => `file:${path}` } as Uri;
}

const reads: string[] = [];
let root: string;

beforeEach(() => {
  resetFake();
  previous = isStateInitialized() ? getState() : undefined;
  if (previous) disposeState();
  initState({
    engine: new RuleEngine({ enableTimeoutProtection: true }),
    defaultPack: { name: 'sf-default' },
    currentRuleMap: new Map(),
    rulesVersion: 0,
    suppressionManager: new SuppressionManager(),
    documentVendorOverrides: new Map(),
    outputChannel: { appendLine() {} },
    diagnosticCollection: { set() { throw new Error('Unexpected diagnostic change'); } },
  } as unknown as ExtensionState);
  root = mkdtempSync(join(tmpdir(), 'sf-consistency-security-'));
  reads.length = 0;
  patch(fake.workspace, 'isTrusted', true);
  patch(fake.env, 'remoteName', undefined);
  patch(fake.workspace, 'workspaceFolders', [{ uri: uri(root), name: 'workspace', index: 0 }]);
  patch(fake.workspace, 'asRelativePath', (file: Uri) => basename(file.path));
  patch(fake.workspace, 'fs', {
    stat: async (file: Uri) => ({ type: fake.FileType.File, size: (await stat(file.fsPath)).size }),
    readFile: (file: Uri) => {
      reads.push(file.fsPath);
      return readFile(file.fsPath);
    },
  });
  patch(fake.window, 'withProgress', async (_options: unknown, run: (
    progress: { report(): void }, token: { isCancellationRequested: boolean },
  ) => unknown) => run({ report() {} }, { isCancellationRequested: false }));
});

afterEach(() => {
  for (const reset of restore.splice(0).reverse()) reset();
  rmSync(root, { force: true, recursive: true });
  getState().suppressionManager.dispose();
  disposeState();
  if (previous) initState(previous);
});

const capture = 'version 15.2\nhostname edge\nip domain-name example.test\ninterface GigabitEthernet0/1\n switchport mode access\n!\nip http server\nend\n';

test('captures built-in findings, inline suppression, and excluded inputs in one saved-text scan', async () => {
  const plain = uri(join(root, 'plain.cfg'));
  const suppressed = uri(join(root, 'suppressed.cfg'));
  const empty = uri(join(root, 'empty.cfg'));
  const partial = uri(join(root, 'partial.cfg'));
  const inaccessible = uri(join(root, 'inaccessible.cfg'));
  writeFileSync(plain.fsPath, capture);
  writeFileSync(suppressed.fsPath, '! sentriflow-disable-file NET-MGMT-005 -- lab device\n' + capture);
  writeFileSync(empty.fsPath, '');
  writeFileSync(partial.fsPath, 'set system host-name edge\nset apply-groups G\n');

  const snapshot = await cmdCheckConsistency(undefined, [plain, suppressed, empty, partial, inaccessible]);
  expect(reads).toEqual([plain.fsPath, suppressed.fsPath, empty.fsPath, partial.fsPath]);
  expect(snapshot?.report.groups[0]?.devices).toBe(2);
  expect(snapshot?.report.excluded.map(row => row.deviceId)).toEqual(['empty.cfg', 'inaccessible.cfg', 'partial.cfg']);
  const security = snapshot?.security;
  expect(security?.input.generatedAt).toBe(snapshot?.generatedAt);
  expect(security?.input.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T.*Z$/);
  expect(security?.deviceIds).toEqual(['inaccessible.cfg', 'plain.cfg', 'suppressed.cfg', 'empty.cfg', 'partial.cfg']);
  expect(security?.input.discoveryWarnings).toBe(1);
  const [failed, normal, withDirective, blank, incomplete] = security?.input.files ?? [];
  expect(failed).toMatchObject({ name: 'inaccessible.cfg', state: 'error' });
  expect(normal?.results.some(result => result.ruleId === 'NET-MGMT-005')).toBe(true);
  expect(security?.input.trustedRuleIds?.has('NET-MGMT-005')).toBe(true);
  expect(withDirective?.results.some(result => result.ruleId === 'NET-MGMT-005')).toBe(false);
  expect(withDirective?.suppressed).toBe(1);
  expect(blank).toMatchObject({ name: 'empty.cfg', state: 'noStatements' });
  expect(incomplete).toMatchObject({ name: 'partial.cfg', state: 'partial' });
  expect(JSON.stringify(snapshot)).not.toContain('switchport mode access');
});

test('keeps fleet review available when security evidence is disabled by trust or remote context', async () => {
  const file = uri(join(root, 'peer.cfg'));
  writeFileSync(file.fsPath, capture);
  patch(fake.workspace, 'isTrusted', false);
  const untrusted = await cmdCheckConsistency(file);
  expect(untrusted?.report.groups[0]?.devices).toBe(1);
  expect(untrusted?.security).toBeUndefined();

  patch(fake.workspace, 'isTrusted', true);
  patch(fake.env, 'remoteName', 'ssh-remote');
  const remote = await cmdCheckConsistency(file);
  expect(remote?.report.groups[0]?.devices).toBe(1);
  expect(remote?.security).toBeUndefined();
});

test('uses enabled pack rules, resolves custom overrides, and respects workspace suppressions', async () => {
  const plain = uri(join(root, 'plain.cfg'));
  const suppressed = uri(join(root, 'suppressed.cfg'));
  writeFileSync(plain.fsPath, capture);
  writeFileSync(suppressed.fsPath, capture);
  writeFileSync(join(root, '.sentriflow-suppressions.json'), JSON.stringify({
    version: 1,
    suppressions: [{ ruleId: 'NET-MGMT-005', file: 'suppressed.cfg', reason: 'Accepted exception' }],
  }));

  scopes.workspace.disabledRules = ['NET-MGMT-001'];
  scopes.workspace.packOverrides = { 'sf-default': { disabledCategories: ['Service-Hardening'] } };
  const options = getState();
  patch(options, 'customRulesLoader', { getRules: () => [{
    id: 'NET-MGMT-005',
    vendor: 'cisco-ios',
    selector: 'ip http',
    category: 'Workspace',
    check: { type: 'match', pattern: 'ip http server' },
    metadata: { level: 'warning', obu: 'test', owner: 'test', description: 'Local HTTP check' },
  }] });

  const snapshot = await cmdCheckConsistency(undefined, [plain, suppressed]);
  const security = snapshot?.security?.input;
  const [withFinding, withException] = security?.files ?? [];
  expect(withFinding?.results).toContainEqual(expect.objectContaining({ ruleId: 'NET-MGMT-005', level: 'warning' }));
  expect(withFinding?.results.map(result => result.ruleId)).not.toContain('NET-MGMT-001');
  expect(security?.trustedRuleIds?.has('NET-MGMT-005')).toBe(false);
  expect(security?.guidance?.('NET-MGMT-005')?.title).toBe('Local HTTP check');
  expect(withException?.results.map(result => result.ruleId)).not.toContain('NET-MGMT-005');
  expect(withException?.suppressed).toBe(1);

  scopes.workspace['customRules.enabled'] = false;
  options.rulesVersion++;
  const packOverride = await cmdCheckConsistency(plain);
  expect(packOverride?.security?.input.files[0]?.results.map(result => result.ruleId)).not.toContain('NET-MGMT-005');
});

test('marks automatically disabled rules as incomplete while keeping other findings', async () => {
  const file = uri(join(root, 'peer.cfg'));
  writeFileSync(file.fsPath, capture);
  getState().engine.getExecutor()?.disableRule('NET-MGMT-005');

  const snapshot = await cmdCheckConsistency(file);
  const security = snapshot?.security?.input.files[0];
  expect(snapshot?.report.groups[0]?.devices).toBe(1);
  expect(security?.state).toBe('partial');
  expect(security?.results.some(result => result.ruleId === 'NET-MGMT-005')).toBe(false);
  expect(security?.results.length).toBeGreaterThan(0);
});

test('keeps fleet results available when workspace suppressions cannot be verified', async () => {
  const file = uri(join(root, 'peer.cfg'));
  writeFileSync(file.fsPath, capture);
  writeFileSync(join(root, '.sentriflow-suppressions.json'), '{');

  const snapshot = await cmdCheckConsistency(file);
  expect(snapshot?.report.groups[0]?.devices).toBe(1);
  expect(snapshot?.security).toBeUndefined();
});

test.each(['timeout', 'error'] as const)('marks a rule %s as incomplete without exporting it as a finding', async (condition) => {
  const file = uri(join(root, 'peer.cfg'));
  writeFileSync(file.fsPath, capture);
  const engine = new RuleEngine({ enableTimeoutProtection: true, executionOptions: { timeoutMs: 1 } });
  patch(getState(), 'engine', engine);
  const rules = spyOn(ruleSource(), 'forVendor').mockReturnValue([{
    id: 'TEST-COVERAGE',
    selector: 'hostname',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check(node) {
      if (condition === 'error') throw new Error('private rule failure');
      Bun.sleepSync(5);
      return { passed: true, message: 'Passed', ruleId: 'TEST-COVERAGE', nodeId: node.id, level: 'warning' };
    },
  }]);
  restore.push(() => rules.mockRestore());

  const snapshot = await cmdCheckConsistency(file);
  expect(snapshot?.report.groups[0]?.devices).toBe(1);
  expect(snapshot?.security?.input.files[0]).toMatchObject({ state: 'partial', results: [] });
  expect(engine.getExecutor()?.getTimeoutCount('TEST-COVERAGE')).toBe(condition === 'timeout' ? 1 : 0);
  expect(JSON.stringify(snapshot)).not.toContain('private rule failure');
});

test.each([
  { vendorId: 'cisco-ios', text: 'hostname edge\nip http server\n' },
  { vendorId: 'juniper-junos', text: 'set system host-name edge\nset system name-server 192.0.2.53\n' },
])('assesses security for a low-confidence $vendorId capture excluded from peer analysis', async ({ vendorId, text }) => {
  const file = uri(join(root, 'generic.cfg'));
  writeFileSync(file.fsPath, text);

  const detection = detectVendorWithConfidence(text);
  expect(detection.confidence).toBe('low');
  expect(detection.vendor?.id).toBe(vendorId);
  const ordinary = scan(text, { rules: ruleSource(), engine: getState().engine });

  const snapshot = await cmdCheckConsistency(file);
  expect(reads).toEqual([file.fsPath]);
  expect(snapshot?.sources.size).toBe(0);
  expect(snapshot?.report.groups).toEqual([]);
  expect(snapshot?.report.excluded).toEqual([
    expect.objectContaining({ deviceId: 'generic.cfg', reason: expect.stringMatching(/Vendor uncertain/) }),
  ]);
  const security = snapshot?.security?.input.files[0];
  expect(security).toMatchObject({ state: 'scanned', vendor: vendorId, suppressed: 0 });
  expect(security?.results.map(result => result.ruleId)).toEqual(
    ordinary.results.filter(result => !result.passed).map(result => result.ruleId),
  );
  if (vendorId === 'cisco-ios') expect(security?.results.map(result => result.ruleId)).toContain('NET-MGMT-005');
});
