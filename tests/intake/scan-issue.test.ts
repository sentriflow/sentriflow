// The share-config intake scan (gecko#60 Task 10): the engine's sanitiser and a gitleaks report over
// the pasted config. The result holds category names, counts, rule ids and line numbers only.
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import { GitleaksReportError, scanSubmission, vendorIdFor } from '../../scripts/intake/scan-issue';
import type { ScanResult } from '../../scripts/intake/scan-issue';

const ROOT = join(import.meta.dir, '..', '..');
const FIXTURES = join(ROOT, 'tests', 'fixtures', 'intake');
const SCRIPT = join(ROOT, 'scripts', 'intake', 'scan-issue.ts');
const fixturePath = (name: string): string => join(FIXTURES, `${name}.json`);
const fixtureBody = (name: string): string => {
  const event = JSON.parse(readFileSync(fixturePath(name), 'utf8')) as { issue: { body: string | null } };
  return event.issue.body ?? '';
};

const formBody = (config: string, platform = 'Cisco IOS / IOS-XE'): string =>
  ['### Platform', '', platform, '', '### Software version', '', '17.9.4', '', '### Sanitised config', '', '```text', config, '```', '', '### Notes', '', '_No response_', '', '### Confirm', '', '- [X] ok'].join('\n');

const RAW = [
  'hostname example-core-sw1',
  '!',
  'enable secret 5 $1$exAm$ExampleHashValue0123456',
  'username example-admin privilege 15 password 0 ExamplePassw0rd',
  'ip domain name corp-example-internal.com',
  '!',
  'interface Vlan10',
  ' description Example uplink to building 4',
  ' ip address 81.2.69.142 255.255.255.0',
  '!',
  'snmp-server community ExampleCommunity9 RO',
  'end',
].join('\n');

describe('scanSubmission', () => {
  test('a config that went through the sanitiser is clean, with nothing residual', () => {
    const sanitised = sanitizeConfig(RAW, { vendorId: 'cisco-ios' }).text;
    expect(sanitised).not.toBe(RAW);
    const result = scanSubmission(formBody(sanitised), []);
    expect(result).toEqual({ status: 'clean', residual: {}, gitleaks: [] });
  });

  test('a password and a public address give needs-sanitising with 1-based lines', () => {
    const config = ['hostname sfhost-1', '!', 'enable password Hunter2xyz', '!', 'interface GigabitEthernet0/0', ' ip address 5.6.7.8 255.255.255.0', 'end'].join('\n');
    const result = scanSubmission(formBody(config), []);
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual.secret).toEqual({ count: 1, lines: [3] });
    expect(result.residual.ipv4).toEqual({ count: 1, lines: [6] });
    expect(Object.keys(result.residual).sort()).toEqual(['ipv4', 'secret']);
    expect(result.gitleaks).toEqual([]);
  });

  test('gitleaks findings alone make it needs-sanitising; only RuleID and StartLine are kept', () => {
    const config = ['hostname sfhost-1', 'end'].join('\n');
    const report = [
      { RuleID: 'generic-api-key', StartLine: 2, Match: 'api_token=PLANTED', Secret: 'PLANTED', File: '/tmp/config.txt', Fingerprint: 'x' },
      { RuleID: 'generic-api-key', StartLine: 2, Match: 'REDACTED', Secret: 'REDACTED' },
      { RuleID: 'private-key', StartLine: 1 },
    ];
    const result = scanSubmission(formBody(config), report);
    expect(result).toEqual({
      status: 'needs-sanitising',
      residual: {},
      gitleaks: [
        { rule: 'generic-api-key', line: 2 },
        { rule: 'private-key', line: 1 },
      ],
    });
    expect(JSON.stringify(result)).not.toContain('PLANTED');
  });

  test('a malformed gitleaks report throws GitleaksReportError', () => {
    const body = formBody('hostname sfhost-1');
    for (const bad of [null, {}, 'x', [1], [{ RuleID: 'x' }], [{ StartLine: 1 }], [{ RuleID: 'a', StartLine: 0 }], [{ RuleID: 'a', StartLine: 1.5 }], [{ RuleID: 'Bad Rule', StartLine: 1 }], [{ RuleID: 'a`b', StartLine: 1 }], [{ RuleID: 'a\nb', StartLine: 1 }]]) {
      expect(() => scanSubmission(body, bad)).toThrow(GitleaksReportError);
    }
  });

  test('a form that cannot be read is manual, whatever the report', () => {
    expect(scanSubmission(fixtureBody('attached'), undefined)).toEqual({ status: 'manual', reason: 'attached', residual: {}, gitleaks: [] });
    expect(scanSubmission(fixtureBody('not-form'), null)).toEqual({ status: 'manual', reason: 'no-form', residual: {}, gitleaks: [] });
    expect(scanSubmission(fixtureBody('empty-config'), [])).toEqual({ status: 'manual', reason: 'no-config', residual: {}, gitleaks: [] });
  });

  test('a config holding a fence and form headings is scanned to its end', () => {
    const result = scanSubmission(fixtureBody('fence-and-headings-crlf'), []);
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual.secret).toEqual({ count: 1, lines: [10] });
    expect(result.residual.ipv4).toEqual({ count: 1, lines: [13] });
  });

  test('the fixture payloads', () => {
    expect(scanSubmission(fixtureBody('clean-cisco-ios'), [])).toEqual({ status: 'clean', residual: {}, gitleaks: [] });
    expect(scanSubmission(fixtureBody('clean-fortios-pem'), [])).toEqual({ status: 'clean', residual: {}, gitleaks: [] });
    const needs = scanSubmission(fixtureBody('needs-sanitising'), [{ RuleID: 'generic-api-key', StartLine: 8 }]);
    expect(needs.status).toBe('needs-sanitising');
    expect(needs.residual.secret).toEqual({ count: 1, lines: [3] });
    expect(needs.residual.ipv4).toEqual({ count: 1, lines: [6] });
    expect(needs.gitleaks).toEqual([{ rule: 'generic-api-key', line: 8 }]);
  });
});

describe('vendorIdFor (ruling A18)', () => {
  test('every form platform name maps to its vendors.yaml id; "Other or not sure" is auto', () => {
    const vendors = Bun.YAML.parse(readFileSync(join(ROOT, 'packages', 'rules-default', 'content', 'vendors.yaml'), 'utf8')) as Array<{ id: string; name: string }>;
    expect(vendors.length).toBe(16);
    for (const v of vendors) expect(vendorIdFor(v.name)).toBe(v.id);
    expect(vendorIdFor('Other or not sure')).toBe('auto');
    expect(vendorIdFor('')).toBe('auto');
    expect(vendorIdFor('Something else')).toBe('auto');
    expect(vendorIdFor('  Cisco NX-OS  ')).toBe('cisco-nxos');
  });

  test('the chosen platform is the one scanned with', () => {
    // A FortiOS config sanitised as FortiOS is clean when the form names FortiOS.
    const fortigate = 'config system global\n    set hostname "example-fw-7"\nend\n';
    const sanitised = sanitizeConfig(fortigate, { vendorId: 'fortinet-fortigate' }).text;
    expect(scanSubmission(formBody(sanitised, 'Fortinet FortiOS'), []).status).toBe('clean');
    // The same unsanitised text, named FortiOS or left to detection, is not.
    expect(scanSubmission(formBody(fortigate, 'Fortinet FortiOS'), []).residual.name).toEqual({ count: 1, lines: [2] });
    expect(scanSubmission(formBody(fortigate, 'Other or not sure'), []).status).toBe('needs-sanitising');
  });
});

describe('scan-issue.ts as the workflow runs it', () => {
  const run = (args: string[], env: Record<string, string>): { code: number; out: string } => {
    const p = Bun.spawnSync(['bun', SCRIPT, ...args], { env: { ...process.env, ...env }, stdout: 'pipe', stderr: 'pipe' });
    return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
  };

  const configLines = (name: string): string[] =>
    fixtureBody(name)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length >= 6);

  for (const name of ['clean-cisco-ios', 'clean-fortios-pem', 'needs-sanitising', 'fence-and-headings-crlf', 'attached', 'not-form', 'empty-config', 'no-body']) {
    test(`${name}: extract, then scan; prints nothing from the issue`, () => {
      const dir = mkdtempSync(join(tmpdir(), 'intake-'));
      try {
        const env = { GITHUB_EVENT_PATH: fixturePath(name), RUNNER_TEMP: dir };
        const extract = run(['extract'], env);
        expect(extract.code).toBe(0);
        const hasConfig = existsSync(join(dir, 'config.txt'));
        expect(hasConfig).toBe(!['attached', 'not-form', 'empty-config', 'no-body'].includes(name));
        if (hasConfig) writeFileSync(join(dir, 'gitleaks.json'), '[]\n');
        const scan = run(['scan'], env);
        expect(scan.code).toBe(0);
        const result = JSON.parse(readFileSync(join(dir, 'result.json'), 'utf8')) as ScanResult;
        expect(['clean', 'needs-sanitising', 'manual']).toContain(result.status);
        for (const line of configLines(name)) {
          expect(extract.out).not.toContain(line);
          expect(scan.out).not.toContain(line);
        }
        expect(scan.out).not.toContain('Hunter2xyz');
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  test('a missing gitleaks report fails with a fixed sentence and the error class, and writes no result', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      const env = { GITHUB_EVENT_PATH: fixturePath('needs-sanitising'), RUNNER_TEMP: dir };
      expect(run(['extract'], env).code).toBe(0);
      const scan = run(['scan'], env);
      expect(scan.code).not.toBe(0);
      expect(scan.out.trim()).toBe('The scan could not finish (GitleaksReportError).');
      expect(existsSync(join(dir, 'result.json'))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an unreadable event file fails the same way', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      writeFileSync(join(dir, 'event.json'), '{"issue": {"body": 7}}');
      const extract = run(['extract'], { GITHUB_EVENT_PATH: join(dir, 'event.json'), RUNNER_TEMP: dir });
      expect(extract.code).not.toBe(0);
      expect(extract.out.trim()).toBe('The scan could not finish (IntakeEventError).');
      const bad = run(['nonsense'], { GITHUB_EVENT_PATH: join(dir, 'event.json'), RUNNER_TEMP: dir });
      expect(bad.code).not.toBe(0);
      expect(bad.out.trim()).toBe('The scan could not finish (IntakeUsageError).');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
