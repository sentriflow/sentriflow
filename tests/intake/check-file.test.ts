// The maintainer's gitleaks check on an accepted file (gecko#60 Task 11): scripts/intake/check-file.ts
// scans the file laid out as the intake workflow lays out a submission (header line, config,
// separator line, canary), with the workflow's gitleaks flags, and fails when the canary is not
// reported. These tests use a fake gitleaks on PATH; the real binary is not needed.

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { CheckFileError, GITLEAKS_FLAGS, checkReport } from '../../scripts/intake/check-file';
import { CANARY_RULE, SCAN_FILE_HEADER, SCAN_FILE_SEPARATOR } from '../../scripts/intake/scan-issue';
import { ROOT } from './helpers';

const CONFIG = ['hostname sfhost-1', '!', 'interface GigabitEthernet0/1', ' ip address 192.0.2.1 255.255.255.0', '!', 'end'].join('\n');
const canaryAt = (lines: number): { RuleID: string; StartLine: number } => ({ RuleID: CANARY_RULE, StartLine: lines + 3 });

describe('checkReport', () => {
  test('a report with only the canary has no findings', () => {
    expect(checkReport(CONFIG, [canaryAt(6)])).toEqual([]);
  });

  test('findings move to lines of the file; header, separator and canary lines are dropped', () => {
    const report = [
      { RuleID: 'generic-api-key', StartLine: 3, Secret: 'REDACTED' },
      { RuleID: 'generic-api-key', StartLine: 6 },
      { RuleID: 'private-key', StartLine: 1 },
      { RuleID: 'generic-api-key', StartLine: 8 },
      canaryAt(6),
    ];
    expect(checkReport(CONFIG, report)).toEqual([
      { rule: 'generic-api-key', line: 2 },
      { rule: 'generic-api-key', line: 5 },
    ]);
  });

  test('no canary means the scan is incomplete', () => {
    expect(() => checkReport(CONFIG, [])).toThrow(CheckFileError);
    expect(() => checkReport(CONFIG, [{ RuleID: CANARY_RULE, StartLine: 5 }])).toThrow(/scan incomplete/);
  });
});

describe('the gitleaks flags', () => {
  test('are the workflow\'s, in the same order', () => {
    const workflow = readFileSync(join(ROOT, '.github', 'workflows', 'share-config-intake.yml'), 'utf8');
    const line = workflow.split('\n').find((l) => l.includes('gitleaks" dir '));
    expect(line).toBeDefined();
    const flags = /dir "\$RUNNER_TEMP\/config\.txt" (.*) --report-path /.exec(line ?? '')?.[1];
    expect(flags).toBe(GITLEAKS_FLAGS.join(' '));
  });
});

describe('the check-file command', () => {
  let temp = '';
  let bin = '';

  /** A fake gitleaks: records its arguments and the scan file, and writes the report FAKE_MODE asks for. */
  const FAKE = `#!/usr/bin/env bun
import { readFileSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
writeFileSync(process.env.FAKE_ARGS, JSON.stringify(args));
const file = args[1];
const text = readFileSync(file, 'utf8');
writeFileSync(process.env.FAKE_COPY, text);
const lines = text.split('\\n').length - 1;
const report = args[args.indexOf('--report-path') + 1];
const mode = process.env.FAKE_MODE;
const findings = [];
if (mode !== 'nocanary') findings.push({ RuleID: 'aws-access-token', StartLine: lines, Secret: 'REDACTED' });
if (mode === 'finding') findings.push({ RuleID: 'generic-api-key', StartLine: 3, Secret: 'REDACTED' });
if (mode !== 'noreport') writeFileSync(report, JSON.stringify(findings));
`;

  beforeEach(() => {
    temp = mkdtempSync(join(tmpdir(), 'sf-check-file-'));
    bin = join(temp, 'bin');
    mkdirSync(bin);
    writeFileSync(join(bin, 'gitleaks'), FAKE);
    chmodSync(join(bin, 'gitleaks'), 0o755);
    writeFileSync(join(temp, 'config.cfg'), `${CONFIG}\n`);
  });
  afterEach(() => rmSync(temp, { recursive: true, force: true }));

  const run = (mode: string, path = join(bin, '')): { code: number; out: string } => {
    const proc = Bun.spawnSync(['bun', join(ROOT, 'scripts', 'intake', 'check-file.ts'), join(temp, 'config.cfg')], {
      env: { ...process.env, PATH: `${path}${delimiter}${process.env['PATH'] ?? ''}`, FAKE_MODE: mode, FAKE_ARGS: join(temp, 'args.json'), FAKE_COPY: join(temp, 'copy.txt') },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    return { code: proc.exitCode ?? -1, out: `${proc.stdout.toString()}${proc.stderr.toString()}` };
  };

  test('scans the workflow layout with the workflow flags; clean exits 0', () => {
    const { code, out } = run('clean');
    expect({ code, out: out.trim() }).toEqual({ code: 0, out: 'gitleaks: no findings (scan complete).' });
    const args = JSON.parse(readFileSync(join(temp, 'args.json'), 'utf8')) as string[];
    expect(args[0]).toBe('dir');
    expect(args.slice(2, 2 + GITLEAKS_FLAGS.length)).toEqual([...GITLEAKS_FLAGS]);
    expect(args[2 + GITLEAKS_FLAGS.length]).toBe('--report-path');
    const scanned = readFileSync(join(temp, 'copy.txt'), 'utf8').split('\n');
    expect(scanned[0]).toBe(SCAN_FILE_HEADER);
    expect(scanned.slice(1, 7).join('\n')).toBe(CONFIG);
    expect(scanned[7]).toBe(SCAN_FILE_SEPARATOR);
    expect(scanned[8]).toMatch(/^AKIA[A-Z2-7]{16}$/);
    // the temporary scan file is gone
    expect(existsSync(args[1] ?? '')).toBe(false);
  });

  test('findings exit 1 with rule ids and lines only', () => {
    const { code, out } = run('finding');
    expect(code).toBe(1);
    expect(out).toContain('gitleaks: 1 finding');
    expect(out).toContain('generic-api-key: line 2');
    for (const line of CONFIG.split('\n').filter((l) => l.trim().length >= 6)) expect(out).not.toContain(line.trim());
  });

  test('no canary in the report exits 1: scan incomplete', () => {
    const { code, out } = run('nocanary');
    expect(code).toBe(1);
    expect(out).toContain('scan incomplete');
  });

  test('no report exits 1', () => {
    const { code, out } = run('noreport');
    expect(code).toBe(1);
    expect(out).toContain('could not finish');
  });

  test('a file with a NUL byte is refused', () => {
    writeFileSync(join(temp, 'config.cfg'), 'hostname a\u0000\n');
    const { code } = run('clean');
    expect(code).toBe(1);
  });
});
