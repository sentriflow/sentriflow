// The share-config intake scan (gecko#60 Task 10): the engine's sanitiser and a gitleaks report over
// the pasted config. The result holds category names, counts, rule ids and line numbers only.
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import {
  CANARY_RULE,
  GitleaksReportError,
  SCAN_FILE_HEADER,
  SCAN_FILE_SEPARATOR,
  makeCanary,
  scanFileText,
  scanSubmission,
  vendorIdFor,
} from '../../scripts/intake/scan-issue';
import type { ScanResult } from '../../scripts/intake/scan-issue';
import { ROOT, fileReport, fixtureBody, fixturePath, formBody } from './helpers';

const SCRIPT = join(ROOT, 'scripts', 'intake', 'scan-issue.ts');
const CLEAN: ScanResult = { status: 'clean', residual: {}, gitleaks: [] };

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

/** Scans a body with a report holding only the canary (gitleaks found nothing else). */
const scanClean = (body: string): ScanResult => scanSubmission(body, fileReport(body));

describe('scanSubmission', () => {
  test('a config that went through the sanitiser is clean, with nothing residual', () => {
    const sanitised = sanitizeConfig(RAW, { vendorId: 'cisco-ios' }).text;
    expect(sanitised).not.toBe(RAW);
    expect(scanClean(formBody(sanitised))).toEqual(CLEAN);
  });

  test('a password and a public address give needs-sanitising with 1-based lines', () => {
    const config = ['hostname sfhost-1', '!', 'enable password Hunter2xyz', '!', 'interface GigabitEthernet0/0', ' ip address 5.6.7.8 255.255.255.0', 'end'].join('\n');
    const result = scanClean(formBody(config));
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual.secret).toEqual({ count: 1, lines: [3] });
    expect(result.residual.ipv4).toEqual({ count: 1, lines: [6] });
    expect(Object.keys(result.residual).sort()).toEqual(['ipv4', 'secret']);
    expect(result.gitleaks).toEqual([]);
  });

  test('gitleaks findings alone make it needs-sanitising; only RuleID and StartLine are kept', () => {
    const body = formBody(['hostname sfhost-1', 'end'].join('\n'));
    const report = fileReport(body, [
      { RuleID: 'generic-api-key', StartLine: 2, Match: 'api_token=PLANTED', Secret: 'PLANTED', File: '/tmp/config.txt', Fingerprint: 'x' },
      { RuleID: 'generic-api-key', StartLine: 2, Match: 'REDACTED', Secret: 'REDACTED' },
      { RuleID: 'private-key', StartLine: 1 },
    ]);
    const result = scanSubmission(body, report);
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
    expect(scanSubmission(fixtureBody('attached'), undefined)).toEqual({ status: 'manual', reason: 'not-pasted', residual: {}, gitleaks: [] });
    expect(scanSubmission(fixtureBody('not-form'), null)).toEqual({ status: 'manual', reason: 'no-form', residual: {}, gitleaks: [] });
    expect(scanSubmission(fixtureBody('empty-config'), [])).toEqual({ status: 'manual', reason: 'no-config', residual: {}, gitleaks: [] });
  });

  test('the title, the version and the notes are scanned too: a residual names the field, never the value', () => {
    const sanitised = sanitizeConfig(RAW, { vendorId: 'cisco-ios' }).text;
    const body = formBody(sanitised);
    // a clean config under a clean title is clean, and the result has no `fields`
    expect(scanSubmission(body, fileReport(body), 'Config: Cisco IOS XE 17.9.4 on an ISR4331')).toEqual(CLEAN);
    // a public address in the title
    const title = scanSubmission(body, fileReport(body), 'Config: edge router at 81.2.69.142');
    expect(title).toEqual({ status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['title'] });
    // a host name and a password in the notes
    const notes = body.replace('_No response_', 'From hostname example-core-sw1, the old enable password was ExamplePassw0rd');
    const noted = scanSubmission(notes, fileReport(notes), 'Config: example');
    expect(noted).toEqual({ status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['notes'] });
    // a domain name in the version answer
    const versioned = body.replace('17.9.4', '17.9.4 from core.corp-example-internal.com');
    const all = scanSubmission(versioned.replace('_No response_', 'mail me at ops@corp-example-internal.com'), fileReport(versioned), 'Config: 81.2.69.142');
    expect(all.status).toBe('needs-sanitising');
    expect(all.fields).toEqual(['title', 'version', 'notes']);
    for (const r of [title, noted, all]) {
      const text = JSON.stringify(r);
      for (const value of ['81.2.69.142', 'example-core-sw1', 'ExamplePassw0rd', 'corp-example-internal']) expect(text).not.toContain(value);
    }
    // residuals of the config and of a field are reported together
    const both = formBody(['hostname sfhost-1', 'enable password Hunter2xyz', 'end'].join('\n'));
    const mixed = scanSubmission(both, fileReport(both), 'Config: 81.2.69.142');
    expect(mixed.residual.secret).toEqual({ count: 1, lines: [2] });
    expect(mixed.fields).toEqual(['title']);
  });

  test('a config holding a fence and form headings is scanned to its end', () => {
    const result = scanClean(fixtureBody('fence-and-headings-crlf'));
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual.secret).toEqual({ count: 1, lines: [10] });
    expect(result.residual.ipv4).toEqual({ count: 1, lines: [13] });
  });

  test('the fixture payloads', () => {
    expect(scanClean(fixtureBody('clean-cisco-ios'))).toEqual(CLEAN);
    expect(scanClean(fixtureBody('clean-fortios-pem'))).toEqual(CLEAN);
    const body = fixtureBody('needs-sanitising');
    const needs = scanSubmission(body, fileReport(body, [{ RuleID: 'generic-api-key', StartLine: 8 }]));
    expect(needs.status).toBe('needs-sanitising');
    expect(needs.residual.secret).toEqual({ count: 1, lines: [3] });
    expect(needs.residual.ipv4).toEqual({ count: 1, lines: [6] });
    expect(needs.gitleaks).toEqual([{ rule: 'generic-api-key', line: 8 }]);
  });
});

describe('the scan file and its canary (gitleaks skips a file it sniffs as binary)', () => {
  test('makeCanary gives a fresh AWS-key-shaped value that the default aws-access-token rule flags', () => {
    const a = makeCanary();
    const b = makeCanary();
    expect(a).not.toBe(b);
    for (const c of [a, b]) {
      expect(c).toMatch(/^AKIA[A-Z2-7]{16}$/);
      expect(c.endsWith('EXAMPLE')).toBe(false);
      const counts = new Map<string, number>();
      for (const ch of c) counts.set(ch, (counts.get(ch) ?? 0) + 1);
      let entropy = 0;
      for (const n of counts.values()) entropy -= (n / c.length) * Math.log2(n / c.length);
      expect(entropy).toBeGreaterThanOrEqual(3.5);
    }
    expect(CANARY_RULE).toBe('aws-access-token');
  });

  test('the scan file is a fixed header line, the pasted config, a fixed separator line, and the canary', () => {
    const config = ['MZ', 'hostname sfhost-1'].join('\n');
    const canary = makeCanary();
    const lines = scanFileText(config, canary).split('\n');
    expect(lines).toEqual([SCAN_FILE_HEADER, 'MZ', 'hostname sfhost-1', SCAN_FILE_SEPARATOR, canary, '']);
    expect(SCAN_FILE_HEADER).toMatch(/^# [a-z -]+$/);
    // starts with no word character, so a dangling `key=` on the config's last line cannot take it as a value
    expect(SCAN_FILE_SEPARATOR).toMatch(/^# [a-z -]+$/);
  });

  test('a dangling assignment on the last line stays clean; a real key there is still reported', () => {
    const body = formBody(['hostname sfhost-1', 'aws_secret='].join('\n'));
    // gitleaks on the scan file: the separator stops generic-api-key at the end of the config
    expect(scanSubmission(body, fileReport(body))).toEqual(CLEAN);
    const key = formBody(['hostname sfhost-1', `aws_secret=${makeCanary()}`].join('\n'));
    expect(scanSubmission(key, fileReport(key, [{ RuleID: 'aws-access-token', StartLine: 2 }])).gitleaks).toEqual([{ rule: 'aws-access-token', line: 2 }]);
  });

  test('an MZ first line with an AWS-style key is reported, on its line of the pasted config', () => {
    const key = makeCanary();
    const body = formBody(['MZ', `aws_access_key_id ${key}`].join('\n'));
    // as gitleaks reports the scan file: the header keeps the file text, so both keys are found
    const result = scanSubmission(body, fileReport(body, [{ RuleID: 'aws-access-token', StartLine: 2 }]));
    expect(result.status).toBe('needs-sanitising');
    expect(result.gitleaks).toEqual([{ rule: 'aws-access-token', line: 2 }]);
  });

  test('a report without the canary is manual (scan-incomplete): gitleaks did not read the file', () => {
    for (const name of ['clean-cisco-ios', 'needs-sanitising']) {
      const body = fixtureBody(name);
      expect(scanSubmission(body, [])).toEqual({ status: 'manual', reason: 'scan-incomplete', residual: {}, gitleaks: [] });
      expect(scanSubmission(body, fileReport(body, [{ RuleID: 'generic-api-key', StartLine: 8 }], false))).toEqual({
        status: 'manual',
        reason: 'scan-incomplete',
        residual: {},
        gitleaks: [],
      });
    }
  });

  test('the canary must be the aws-access-token finding on the line after the separator', () => {
    const body = formBody('hostname sfhost-1');
    expect(scanSubmission(body, [{ RuleID: 'aws-access-token', StartLine: 2 }]).reason).toBe('scan-incomplete');
    expect(scanSubmission(body, [{ RuleID: 'aws-access-token', StartLine: 3 }]).reason).toBe('scan-incomplete');
    expect(scanSubmission(body, [{ RuleID: 'generic-api-key', StartLine: 4 }]).reason).toBe('scan-incomplete');
    expect(scanSubmission(body, [{ RuleID: 'aws-access-token', StartLine: 4 }])).toEqual(CLEAN);
  });

  test('findings on the header, separator and canary lines are dropped', () => {
    const body = formBody('hostname sfhost-1');
    const report = [
      { RuleID: 'generic-api-key', StartLine: 1 },
      { RuleID: 'generic-api-key', StartLine: 3 },
      { RuleID: 'generic-api-key', StartLine: 4 },
      { RuleID: 'aws-access-token', StartLine: 4 },
    ];
    expect(scanSubmission(body, report)).toEqual(CLEAN);
  });
});

describe('vendorIdFor and the platform scanned with (ruling A18, amended)', () => {
  test('every form platform name maps to its vendors.yaml id; "Other or not sure" is auto', () => {
    const vendors = Bun.YAML.parse(readFileSync(join(ROOT, 'packages', 'rules-default', 'content', 'vendors.yaml'), 'utf8')) as Array<{ id: string; name: string }>;
    expect(vendors.length).toBe(16);
    for (const v of vendors) expect(vendorIdFor(v.name)).toBe(v.id);
    expect(vendorIdFor('Other or not sure')).toBe('auto');
    expect(vendorIdFor('')).toBe('auto');
    expect(vendorIdFor('Something else')).toBe('auto');
    expect(vendorIdFor('  Cisco NX-OS  ')).toBe('cisco-nxos');
  });

  test('a platform that matches the config is scanned as itself', () => {
    const fortigate = 'config system global\n    set hostname "example-fw-7"\nend\n';
    const sanitised = sanitizeConfig(fortigate, { vendorId: 'fortinet-fortigate' }).text;
    expect(scanClean(formBody(sanitised, 'Fortinet FortiOS'))).toEqual(CLEAN);
    expect(scanClean(formBody(fortigate, 'Fortinet FortiOS')).residual).toEqual({ name: { count: 1, lines: [2] } });
    expect(scanClean(formBody(fortigate, 'Other or not sure')).status).toBe('needs-sanitising');
  });

  test('a RouterOS SNMP community under "Cisco IOS / IOS-XE" is still found', () => {
    const config = ['/snmp community', 'set [ find default=yes ] name=MyCommunity9'].join('\n');
    const result = scanClean(formBody(config, 'Cisco IOS / IOS-XE'));
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual['snmp-community']).toEqual({ count: 1, lines: [2] });
    expect(scanClean(formBody(config, 'MikroTik RouterOS')).residual['snmp-community']).toEqual({ count: 1, lines: [2] });
  });

  test('a FortiOS SNMP community block under "Juniper Junos" is still found', () => {
    const config = ['config system snmp community', '    edit 1', '        set name "MyCommunity9"', '    next', 'end'].join('\n');
    const result = scanClean(formBody(config, 'Juniper Junos'));
    expect(result.status).toBe('needs-sanitising');
    expect(result.residual['snmp-community']).toEqual({ count: 1, lines: [3] });
  });

  test('the union keeps the larger count of a category and every line', () => {
    const config = ['config system admin', '    edit "admin"', '        set password Hunter2xyz', '    next', 'end', 'config system snmp community', '    edit 1', '        set name "MyCommunity9"', '    next', 'end'].join('\n');
    const named = scanClean(formBody(config, 'Fortinet FortiOS'));
    const mismatched = scanClean(formBody(config, 'Juniper Junos'));
    expect(mismatched).toEqual(named);
    expect(named.residual.secret).toEqual({ count: 1, lines: [3] });
    expect(named.residual['snmp-community']).toEqual({ count: 1, lines: [8] });
  });

  test('a sanitised config is clean whichever platform is named', () => {
    const vendors = Bun.YAML.parse(readFileSync(join(ROOT, 'packages', 'rules-default', 'content', 'vendors.yaml'), 'utf8')) as Array<{ id: string; name: string }>;
    for (const fixture of ['clean-cisco-ios', 'clean-fortios-pem']) {
      const body = fixtureBody(fixture);
      const platform = fixture === 'clean-cisco-ios' ? 'Cisco IOS / IOS-XE' : 'Fortinet FortiOS';
      for (const name of [...vendors.map((v) => v.name), 'Other or not sure']) {
        expect({ name, result: scanClean(body.replace(`### Platform\n\n${platform}\n`, `### Platform\n\n${name}\n`)) }).toEqual({ name, result: CLEAN });
      }
    }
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
        const file = join(dir, 'config.txt');
        const hasConfig = existsSync(file);
        expect(hasConfig).toBe(!['attached', 'not-form', 'empty-config', 'no-body'].includes(name));
        if (hasConfig) {
          // the file gitleaks reads: header, config, canary; the report holds the canary only
          const lines = readFileSync(file, 'utf8').split('\n');
          expect(lines[0]).toBe(SCAN_FILE_HEADER);
          expect(lines[lines.length - 3]).toBe(SCAN_FILE_SEPARATOR);
          expect(lines[lines.length - 2]).toMatch(/^AKIA[A-Z2-7]{16}$/);
          expect(lines[lines.length - 1]).toBe('');
          writeFileSync(join(dir, 'gitleaks.json'), JSON.stringify([{ RuleID: CANARY_RULE, StartLine: lines.length - 1 }]));
        }
        const scan = run(['scan'], env);
        expect(scan.code).toBe(0);
        const result = JSON.parse(readFileSync(join(dir, 'result.json'), 'utf8')) as ScanResult;
        expect(['clean', 'needs-sanitising', 'manual']).toContain(result.status);
        if (name.startsWith('clean-')) expect(result).toEqual(CLEAN);
        for (const line of configLines(name)) {
          expect(extract.out).not.toContain(line);
          expect(scan.out).not.toContain(line);
        }
        expect(scan.out).not.toContain('Hunter2xyz');
        expect(scan.out).not.toContain('AKIA');
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  test('the issue title is read from the event file and scanned', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      const event = JSON.parse(readFileSync(fixturePath('clean-cisco-ios'), 'utf8')) as { issue: { title: string } };
      event.issue.title = 'Config: core switch 81.2.69.142';
      const eventFile = join(dir, 'event.json');
      writeFileSync(eventFile, JSON.stringify(event));
      const env = { GITHUB_EVENT_PATH: eventFile, RUNNER_TEMP: dir };
      expect(run(['extract'], env).code).toBe(0);
      const lines = readFileSync(join(dir, 'config.txt'), 'utf8').split('\n');
      writeFileSync(join(dir, 'gitleaks.json'), JSON.stringify([{ RuleID: CANARY_RULE, StartLine: lines.length - 1 }]));
      const scan = run(['scan'], env);
      expect(scan.code).toBe(0);
      expect(scan.out).not.toContain('81.2.69.142');
      expect(JSON.parse(readFileSync(join(dir, 'result.json'), 'utf8'))).toEqual({ status: 'needs-sanitising', residual: {}, gitleaks: [], fields: ['title'] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an empty gitleaks report (the file was skipped) gives manual', () => {
    const dir = mkdtempSync(join(tmpdir(), 'intake-'));
    try {
      const env = { GITHUB_EVENT_PATH: fixturePath('clean-cisco-ios'), RUNNER_TEMP: dir };
      expect(run(['extract'], env).code).toBe(0);
      writeFileSync(join(dir, 'gitleaks.json'), '[]\n');
      expect(run(['scan'], env).code).toBe(0);
      expect(JSON.parse(readFileSync(join(dir, 'result.json'), 'utf8'))).toEqual({ status: 'manual', reason: 'scan-incomplete', residual: {}, gitleaks: [] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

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
