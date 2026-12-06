// packages/cli/test/inline-unknown-ids.e2e.test.ts
//
// The CLI warns about inline directives naming a rule id that none of the
// rules it can load has (every built-in rule of every vendor, and the rules of
// every pack and rules file given), in every scan mode. The warning does not
// change the exit code.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
// the CLI names a scanned file by its real path (macOS reaches the temporary folder through a link)
const root = realpathSync(mkdtempSync(join(tmpdir(), 'inline-ids-')));
afterAll(() => rmSync(root, { recursive: true, force: true }));

// Fails NET-AAA-003 (`no ip source-route` keeps NET-SVC-002 quiet).
const CONFIG = 'hostname r1\nenable password cisco\nno ip source-route\n';
const warningFor = (path: string, id: string, kind = 'disable', line = 1): string =>
  `Warning: ${path} line ${line}: unknown rule ID "${id}" in sentriflow-${kind}`;

function project(name: string, files: Record<string, string>): string {
  const dir = join(root, name);
  for (const [rel, text] of Object.entries(files)) {
    const p = join(dir, rel);
    mkdirSync(join(p, '..'), { recursive: true });
    writeFileSync(p, text);
  }
  return dir;
}

function run(cwd: string, args: string[], stdin?: string): { code: number; stdout: string; stderr: string } {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    cwd,
    stdout: 'pipe',
    stderr: 'pipe',
    ...(stdin !== undefined && { stdin: new TextEncoder().encode(stdin) }),
  });
  return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

const unknownWarnings = (stderr: string): string[] => stderr.split('\n').filter((l) => l.includes('unknown rule ID'));

describe('unknown rule ids in inline directives (CLI)', () => {
  const dir = project('single', {
    'r1.cfg': `! sentriflow-disable NOPE-001\n${CONFIG}`,
    'plain.cfg': CONFIG,
  });

  test('a single file: one warning on stderr, exit code as without the directive', () => {
    const r = run(dir, ['r1.cfg']);
    expect(unknownWarnings(r.stderr)).toEqual([warningFor(join(dir, 'r1.cfg'), 'NOPE-001')]);
    expect(r.code).toBe(run(dir, ['plain.cfg']).code);
    expect(r.code).toBe(1);
    // the finding is still reported: an unknown id suppresses nothing
    expect(r.stdout).toContain('NET-AAA-003');
  });

  test('stdin and several files', () => {
    const stdin = run(dir, ['-', '-v', 'cisco-ios'], `! sentriflow-disable NOPE-001\n${CONFIG}`);
    expect(unknownWarnings(stdin.stderr)).toEqual([warningFor('<stdin>', 'NOPE-001')]);
    const multi = run(dir, ['r1.cfg', 'plain.cfg']);
    expect(unknownWarnings(multi.stderr)).toEqual([warningFor(join(dir, 'r1.cfg'), 'NOPE-001')]);
  });

  test('directory scans, serial and in scan workers, warn alike', () => {
    const scan = project('dir', {
      'a/r1.cfg': `! sentriflow-disable-next-line NOPE-002\n${CONFIG}`,
      'b/r2.cfg': `! sentriflow-disable-file NOPE-003\n${CONFIG}`,
      'c/r3.cfg': CONFIG,
    });
    const serial = run(scan, ['-D', '.', '-R', '--jobs', '1']);
    const workers = run(scan, ['-D', '.', '-R', '--jobs', '2']);
    const expected = [
      warningFor(join(scan, 'a', 'r1.cfg'), 'NOPE-002', 'disable-next-line'),
      warningFor(join(scan, 'b', 'r2.cfg'), 'NOPE-003', 'disable-file'),
    ];
    expect(unknownWarnings(serial.stderr)).toEqual(expected);
    expect(unknownWarnings(workers.stderr)).toEqual(expected);
    expect(workers.stderr).toBe(serial.stderr);
    expect(workers.code).toBe(serial.code);
  });

  test('no warning for a rule of another vendor, a disabled rule, or a rule from a rules file', () => {
    const quiet = project('known', {
      'r1.cfg': [
        '! sentriflow-disable-next-line JUN-SNMP-001 -- other vendor',
        '! sentriflow-disable-next-line NET-SNMP-002 -- disabled in the config file',
        '! sentriflow-disable-next-line NET-DOC-001 -- disabled with -d',
        '! sentriflow-disable-next-line TEST-CUSTOM-001 TEST-JS-001 -- custom rules',
        CONFIG,
      ].join('\n'),
      'sentriflow.config.js': "export default { disable: ['NET-SNMP-002'] };\n",
      'custom.json': JSON.stringify({
        version: '1.0',
        rules: [
          {
            id: 'TEST-CUSTOM-001',
            selector: 'interface',
            metadata: { level: 'info', obu: 'tests', owner: 'tests' },
            check: { type: 'child_exists', selector: 'description' },
            failureMessage: 'interface without description',
          },
        ],
      }),
      'custom.mjs': `export default [{
  id: 'TEST-JS-001', selector: 'hostname', vendor: 'juniper-junos',
  metadata: { level: 'info', obu: 'tests', owner: 'tests' },
  check: (node) => ({ passed: true, message: 'ok', ruleId: 'TEST-JS-001', nodeId: node.id, level: 'info', loc: node.loc }),
}];
`,
    });
    const r = run(quiet, ['r1.cfg', '-d', 'NET-DOC-001', '--json-rules', 'custom.json', '--rules', 'custom.mjs']);
    expect(r.stderr).toContain('Using config:');
    expect(unknownWarnings(r.stderr)).toEqual([]);
    // without the rules files their ids are unknown
    const bare = run(quiet, ['r1.cfg', '-d', 'NET-DOC-001']);
    expect(unknownWarnings(bare.stderr)).toEqual([
      warningFor(join(quiet, 'r1.cfg'), 'TEST-CUSTOM-001', 'disable-next-line', 4),
      warningFor(join(quiet, 'r1.cfg'), 'TEST-JS-001', 'disable-next-line', 4),
    ]);
  });

  test('--no-suppressions reads no directives, so it warns about none', () => {
    expect(unknownWarnings(run(dir, ['r1.cfg', '--no-suppressions']).stderr)).toEqual([]);
  });
});
