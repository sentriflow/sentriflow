import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'findings-compare-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function fixture(name: string, text: string): string {
  writeFileSync(join(dir, name), text);
  return name;
}

function run(...args: string[]) {
  const process = Bun.spawnSync(['bun', entry, '--no-config', ...args], {
    cwd: dir,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return { code: process.exitCode, stdout: process.stdout.toString(), stderr: process.stderr.toString() };
}

function ios(interfaces: number[]): string {
  return 'version 15.2\nhostname example\n!\n' + interfaces.map((port) =>
    `interface GigabitEthernet0/${port}\n ip access-group MISSING in\n!\n`).join('');
}

describe('--compare', () => {
  const baseline = fixture('baseline.cfg', ios([1, 2]));
  const candidate = fixture('candidate.cfg', '\n! inserted layout\n' + ios([1, 3]));

  test('distinguishes identical findings on different interfaces and ignores line shifts', () => {
    const runResult = run('--compare', baseline, candidate);
    expect(runResult.code).toBe(1);
    const report = JSON.parse(runResult.stdout);
    expect(report.baseline.status).toBe('complete');
    expect(report.candidate.status).toBe('complete');
    const refs = (findings: Array<{ ruleId: string }>) => findings.filter((f) => f.ruleId === 'CISCO-REF-001');
    expect(refs(report.delta.introduced)).toHaveLength(1);
    expect(refs(report.delta.resolved)).toHaveLength(1);
    const match = report.delta.unchanged.filter((pair: { candidate: { ruleId: string } }) => pair.candidate.ruleId === 'CISCO-REF-001');
    expect(match).toHaveLength(1);
    expect(match[0].candidate.loc.startLine - match[0].baseline.loc.startLine).toBe(2);
    expect(runResult.stdout).not.toContain('objectIdentity');
    expect(runResult.stdout).not.toContain('nodeId');
  });

  test('combines provenance with a selective gate while retaining advisory findings', () => {
    for (const [rule, code] of [['CISCO-REF-001', 1], ['NET-AAA-003', 0]] as const) {
      const result = run('--compare', baseline, candidate, '-v', 'cisco-ios', '--gate-rule', rule, '--provenance');
      expect(result.code).toBe(code);
      const report = JSON.parse(result.stdout);
      expect(report.delta.introduced).toContainEqual(expect.objectContaining({ ruleId: 'CISCO-REF-001' }));
      expect(report.provenance).toMatchObject({ vendor: 'cisco-ios', gateRuleIds: [rule] });
      expect(report.provenance.ruleSelection.sha256).toMatch(/^[a-f0-9]{64}$/);
    }
  });

  test('the human report shows both inputs and the delta', () => {
    const runResult = run('--compare', baseline, candidate, '-f', 'human', '--fail-on', 'never');
    expect(runResult.code).toBe(0);
    expect(runResult.stdout).toContain('Baseline');
    expect(runResult.stdout).toContain('Candidate');
    expect(runResult.stdout).toContain('Introduced');
    expect(runResult.stdout).toContain('Resolved');
    expect(runResult.stdout).toContain('Unchanged');
  });

  test('unsupported input cannot produce a comparison on either side', () => {
    const supported = fixture('nv.cfg', 'nv set system hostname example\n');
    const unsupported = fixture('startup.yaml', '- set:\n    system:\n      hostname: sample-switch\n');
    for (const failedSide of ['baseline', 'candidate'] as const) {
      const inputs = failedSide === 'baseline' ? [unsupported, supported] : [supported, unsupported];
      const runResult = run('--compare', ...inputs, '-v', 'cumulus-linux', '--fail-on', 'never');
      expect(runResult.code).toBe(2);
      const report = JSON.parse(runResult.stdout);
      expect(report[failedSide].status).toBe('not-analyzed');
      expect(report[failedSide].reason).toContain('nv config show -o commands');
      expect(report.delta).toBeNull();
    }
  });

  test('an explicitly selected comment-only input cannot resolve baseline findings', () => {
    const candidate = fixture('comment-only.cfg', '! export comment\n');
    const result = run('--compare', baseline, candidate, '-v', 'cisco-ios', '--fail-on', 'never');
    expect(result.code).toBe(2);
    const report = JSON.parse(result.stdout);
    expect(report.baseline.status).toBe('complete');
    expect(report.candidate.status).toBe('not-analyzed');
    expect(report.candidate.reason).toContain('configuration statements');
    expect(report.delta).toBeNull();
  });

  test('an unreadable input is reported separately from the valid input', () => {
    const runResult = run('--compare', 'missing.cfg', candidate);
    expect(runResult.code).toBe(2);
    const report = JSON.parse(runResult.stdout);
    expect(report.baseline).toMatchObject({ status: 'not-analyzed' });
    expect(report.baseline.reason).toContain('not found');
    expect(report.delta).toBeNull();
  });

  test('applies file suppressions to the logical candidate on both sides', () => {
    const suppressions = fixture('accepted.json', JSON.stringify({
      version: 1,
      suppressions: [{ file: candidate, ruleId: 'CISCO-REF-001', reason: 'Synthetic comparison fixture' }],
    }));
    const result = run('--compare', baseline, candidate, '--suppressions', suppressions, '--fail-on', 'never');
    expect(result.code).toBe(0);
    expect(result.stdout).not.toContain('CISCO-REF-001');
    expect(result.stderr).toContain('4 findings suppressed');
  });

  test('whole-document absences stay unmatched on both sides', () => {
    const nxos = fixture('nexus.cfg', 'version 10.4(5)\nhostname example\nlogging logfile messages 6\n');
    const result = run('--compare', nxos, nxos, '-v', 'cisco-nxos', '--fail-on', 'warning');
    expect(result.code).toBe(1);
    const { delta } = JSON.parse(result.stdout);
    expect(delta.unmatched.baseline.some((item: { ruleId: string }) => item.ruleId === 'NXOS-LOG-001')).toBe(true);
    expect(delta.unmatched.candidate.some((item: { ruleId: string }) => item.ruleId === 'NXOS-LOG-001')).toBe(true);
    expect(delta.unchanged.some((pair: { candidate: { ruleId: string } }) => pair.candidate.ruleId === 'NXOS-LOG-001')).toBe(false);
  });

  test('changed secret values are not serialized in the comparison', () => {
    const before = fixture('old-secret.cfg', 'version 15.2\nhostname example\nenable password AlphaCanary001\n');
    const after = fixture('new-secret.cfg', 'version 15.2\nhostname example\nenable password BetaCanary002\n');
    const result = run('--compare', before, after, '-v', 'cisco-ios', '--fail-on', 'never');
    expect(result.code).toBe(0);
    expect(result.stdout + result.stderr).not.toMatch(/AlphaCanary001|BetaCanary002/);
    const { delta } = JSON.parse(result.stdout);
    expect(delta.unchanged.some((pair: { candidate: { ruleId: string } }) => pair.candidate.ruleId === 'NET-AAA-003')).toBe(true);
  });

  test('requires exactly two file paths and a supported output format', () => {
    for (const args of [[baseline, candidate, baseline], [baseline, '-'], [baseline, candidate, '-f', 'sarif']]) {
      const runResult = run('--compare', ...args);
      expect(runResult.code).toBe(2);
      expect(runResult.stderr).toContain('--compare');
    }
  });
});
