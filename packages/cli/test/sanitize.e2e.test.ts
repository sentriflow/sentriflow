// packages/cli/test/sanitize.e2e.test.ts
//
// `sentriflow sanitize` prints the sanitised config on stdout, byte for byte what the core function
// returns, and a report by category on stderr (gecko#60). The report holds counts and notices only.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { sanitizeConfig } from '@sentriflow/core';

const entry = resolve(import.meta.dir, '../index.ts');
const dir = mkdtempSync(join(tmpdir(), 'sanitize-e2e-'));

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const SECRET = 'Zq7Xv9Kw2Jm4';
const COMMUNITY = 'zebra-community-81';
const HOST = 'edge-router-77';
const USER = 'jsmith77';

const CONFIG = [
  `hostname ${HOST}`,
  `username ${USER} secret 9 ${SECRET}`,
  `snmp-server community ${COMMUNITY} RO`,
  'ntp server 0.pool.ntp.org',
  'interface GigabitEthernet0/0',
  ' ip address 203.0.113.9 255.255.255.0',
  ' description uplink to Example Corp',
  '!',
  '',
].join('\n');

const VALUES = [SECRET, COMMUNITY, HOST, USER, 'Example Corp'];

const run = (args: string[], input?: string, cwd?: string) => {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    stdout: 'pipe',
    stderr: 'pipe',
    ...(input === undefined ? {} : { stdin: Buffer.from(input) }),
    ...(cwd ? { cwd } : {}),
  });
  return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
};

const write = (name: string, text: string): string => {
  const file = join(dir, name);
  writeFileSync(file, text);
  return file;
};

describe('sentriflow sanitize', () => {
  const file = write('edge.cfg', CONFIG);
  const expected = sanitizeConfig(CONFIG, { vendorId: 'cisco-ios' });

  test('stdout is the sanitised text byte for byte; stderr holds the report and no replaced value', () => {
    const r = run(['sanitize', file, '-v', 'cisco-ios', '--allow-external']);
    expect(r.code).toBe(0);
    expect(r.out).toBe(expected.text);
    expect(r.err).toContain('Sanitised edge.cfg (Cisco IOS/IOS-XE):');
    expect(r.err).toContain(`${expected.report.replacedLines} of ${expected.report.lines} lines changed`);
    expect(r.err).toMatch(/^ {2}secret {2,}1 value {2,}1 place$/m);
    expect(r.err).toMatch(/^ {2}snmp-community {2,}1 value {2,}1 place$/m);
    expect(r.err).toContain('Kept: private, loopback, link-local and documentation addresses');
    expect(r.err).toContain('A sanitiser can miss a secret it does not know. Read the output before you share it.');
    // categories in SANITIZE_CATEGORIES order: secret before snmp-community before account before ipv4 before name
    const order = ['secret', 'snmp-community', 'account', 'name'].map((c) => r.err.indexOf(`\n  ${c} `));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(r.err).not.toMatch(/^ {2}ipv6 /m);
    for (const v of VALUES) {
      expect(r.out).not.toContain(v);
      expect(r.err).not.toContain(v);
    }
  });

  test('--quiet suppresses the report', () => {
    const r = run(['sanitize', file, '-v', 'cisco-ios', '--allow-external', '--quiet']);
    expect(r.code).toBe(0);
    expect(r.out).toBe(expected.text);
    expect(r.err).toBe('');
  });

  test('--keep-text keeps descriptions', () => {
    const r = run(['sanitize', file, '-v', 'cisco-ios', '--allow-external', '--keep-text', '-q']);
    expect(r.out).toBe(sanitizeConfig(CONFIG, { vendorId: 'cisco-ios', keepText: true }).text);
    expect(r.out).toContain('uplink to Example Corp');
  });

  test('"-" reads stdin', () => {
    const r = run(['sanitize', '-', '-v', 'cisco-ios'], CONFIG);
    expect(r.code).toBe(0);
    expect(r.out).toBe(expected.text);
    expect(r.err).toContain('Sanitised <stdin>');
  });

  test('-v is honoured before or after the command', () => {
    const before = run(['-v', 'cisco-ios', 'sanitize', file, '--allow-external', '-q']);
    const after = run(['sanitize', file, '--allow-external', '-q', '-v', 'cisco-ios']);
    expect(before.out).toBe(expected.text);
    expect(after.out).toBe(expected.text);
  });

  test('an invalid vendor exits 2 with nothing on stdout', () => {
    const r = run(['sanitize', file, '-v', 'nope', '--allow-external']);
    expect(r.code).toBe(2);
    expect(r.out).toBe('');
    expect(r.err).toContain("Unknown vendor 'nope'");
  });

  test('a missing file exits 2 with nothing on stdout', () => {
    const r = run(['sanitize', join(dir, 'missing.cfg'), '--allow-external']);
    expect(r.code).toBe(2);
    expect(r.out).toBe('');
    expect(r.err).not.toBe('');
  });

  test('a file outside the working directory needs --allow-external', () => {
    const blocked = run(['sanitize', file], undefined, import.meta.dir);
    expect(blocked.code).toBe(2);
    expect(blocked.out).toBe('');
    const ok = run(['sanitize', file, '-q', '-v', 'cisco-ios', '--allow-external'], undefined, import.meta.dir);
    expect(ok.code).toBe(0);
  });

  test('CRLF input stays CRLF', () => {
    const crlf = CONFIG.replaceAll('\n', '\r\n');
    const r = run(['sanitize', '-', '-v', 'cisco-ios', '-q'], crlf);
    expect(r.out).toBe(sanitizeConfig(crlf, { vendorId: 'cisco-ios' }).text);
    expect(r.out.split('\r\n').length).toBe(crlf.split('\r\n').length);
    expect(r.out.replaceAll('\r\n', '')).not.toContain('\n');
  });

  test('an undetected platform prints the vendor-unknown notice', () => {
    const r = run(['sanitize', '-'], `username ${USER} secret 9 ${SECRET}\n`);
    expect(r.code).toBe(0);
    expect(r.err).toContain('The platform was not detected, so every platform\'s statements were checked. Pass -v <vendor> for a closer result.');
    expect(r.err).not.toContain(SECRET);
  });

  test('--quiet keeps the notices but prints no report and no input value', () => {
    const r = run(['sanitize', '-', '-q'], `username ${USER} secret 9 ${SECRET}\n`);
    expect(r.code).toBe(0);
    expect(r.err.trim().split('\n')).toEqual([
      "The platform was not detected, so every platform's statements were checked. Pass -v <vendor> for a closer result.",
    ]);
    expect(r.err).not.toContain('Sanitised');
    expect(r.err).not.toContain(USER);
    expect(r.err).not.toContain(SECRET);
  });

  test('a scan of a file still works', () => {
    const r = run([file, '-v', 'cisco-ios', '--allow-external', '-f', 'json']);
    expect(r.out).toContain('"ruleId"');
    expect(r.err).not.toContain('Sanitised');
  });

  test('a file named sanitize is scanned as ./sanitize', () => {
    write('sanitize', CONFIG);
    const r = run(['./sanitize', '-v', 'cisco-ios', '-f', 'json'], undefined, dir);
    expect(r.out).toContain('"ruleId"');
  });
});
