// packages/cli/test/scan-paths.e2e.test.ts
//
// Every scan path of the CLI (stdin, one file, several files, and several
// files in worker threads) calls the same pipeline, so the same text gives
// the same findings whichever path scans it.

import { afterAll, describe, expect, test } from 'bun:test';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const fixtures = resolve(import.meta.dir, '../../core/test/fixtures');
const dir = mkdtempSync(join(tmpdir(), 'scan-paths-'));

afterAll(() => rmSync(dir, { recursive: true, force: true }));

copyFileSync(join(fixtures, 'cisco-ios', 'security-hardening.txt'), join(dir, 'ios.txt'));
copyFileSync(join(fixtures, 'juniper-junos', 'bgp-config.txt'), join(dir, 'junos.txt'));
// An inline suppression, so the suppressed list is compared too
writeFileSync(
  join(dir, 'r1.cfg'),
  'hostname r1\n! sentriflow-disable-next-line NET-AAA-003 -- lab only\nenable password cisco\nsnmp-server community Xy7-monitoring RO\n'
);
const names = ['ios.txt', 'junos.txt', 'r1.cfg'];
const conflictingText = 'frr version 9.1\r\n/interface ethernet\r\n';
writeFileSync(join(dir, 'conflicting.cfg'), conflictingText);
// A set-format line the parser cannot structure: a parse warning on stderr
writeFileSync(
  join(dir, 'junos-set.conf'),
  'set system host-name r1\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\ndeactivate protocols ospf\n'
);

interface FileOut {
  results: unknown[];
  suppressed?: unknown[];
}

function cli(args: string[], stdin?: string): string {
  return run(args, stdin).stdout;
}

function run(args: string[], stdin?: string, format = 'json') {
  const p = Bun.spawnSync(['bun', entry, ...args, '--no-config', '-f', format], {
    cwd: dir,
    stdin: stdin === undefined ? 'ignore' : Buffer.from(stdin),
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' },
  });
  return { code: p.exitCode, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

const findings = (f: FileOut) => ({ results: f.results, suppressed: f.suppressed ?? [] });

describe('scan paths', () => {
  test('stdin, one file, two files and --jobs 2 report the same findings for the same text', () => {
    const stdin = names.map((n) => findings(JSON.parse(cli(['-'], readFileSync(join(dir, n), 'utf-8'))) as FileOut));
    const one = names.map((n) => findings(JSON.parse(cli([n])) as FileOut));
    const many = (jobs: string) =>
      (JSON.parse(cli([...names, '--jobs', jobs])) as { files: FileOut[] }).files.map(findings);

    for (const f of stdin) expect(f.results.length).toBeGreaterThan(0);
    expect(stdin.some((f) => f.suppressed.length > 0)).toBe(true);
    expect(one).toEqual(stdin);
    expect(many('1')).toEqual(stdin);
    expect(many('2')).toEqual(stdin);
  }, 60_000);

  test('every path prints the parse warnings with the file name', () => {
    const text = readFileSync(join(dir, 'junos-set.conf'), 'utf-8');
    const warning = (label: string) =>
      new RegExp(`^Warning: ${label}: set-format detected; 1 line\\(s\\) could not be structured.*\\(line 3\\)$`, 'm');
    expect(run(['-'], text).stderr).toMatch(warning('<stdin>'));
    const file = warning('\\S*junos-set\\.conf');
    expect(run(['junos-set.conf']).stderr).toMatch(file);
    for (const jobs of ['1', '2']) {
      const { stderr } = run(['junos-set.conf', 'ios.txt', '--jobs', jobs]);
      expect(stderr.match(new RegExp(file.source, 'gm'))?.length).toBe(1);
    }
  }, 60_000);
});

describe('--gate-rule', () => {
  const unresolved = 'hostname pilot\ninterface GigabitEthernet0/1\n ip access-group EDGE-IN in\n';
  const resolved =
    'enable password example\nip access-list extended EDGE-IN\n permit tcp any any eq 443\n!\n' + unresolved;
  const gate = ['--vendor', 'cisco-ios', '--gate-rule', 'cisco-ref-001'];

  test('preserves advisory findings and gates only the selected rule', () => {
    const ordinary = run(['-', '--vendor', 'cisco-ios'], resolved);
    const restricted = run(['-', ...gate], resolved);
    expect(ordinary.code).toBe(1);
    expect(JSON.parse(ordinary.stdout).results).toContainEqual(
      expect.objectContaining({ ruleId: 'NET-AAA-003', passed: false })
    );
    expect(restricted.stdout).toBe(ordinary.stdout);
    expect(restricted.code).toBe(0);
  });

  test('combines repeated IDs and honors the severity setting', () => {
    writeFileSync(join(dir, 'pilot.cfg'), unresolved);
    const args = ['pilot.cfg', ...gate, '--gate-rule', 'NET-MGMT-001'];
    const blocked = run(args);
    const reportOnly = run([...args, '--fail-on', 'never']);
    expect(blocked.code).toBe(1);
    expect(reportOnly.code).toBe(0);
    expect(reportOnly.stdout).toBe(blocked.stdout);
  });

  test('applies the same gate in multi-file and directory scans', () => {
    const batch = join(dir, 'gate-batch');
    mkdirSync(batch);
    writeFileSync(join(batch, 'router.cfg'), resolved);
    writeFileSync(join(batch, 'other.cfg'), 'hostname test-router\n');
    for (const inputs of [['gate-batch/router.cfg', 'gate-batch/other.cfg'], ['-D', 'gate-batch']]) {
      const result = run([...inputs, ...gate]);
      expect(result.code).toBe(0);
      const report = JSON.parse(result.stdout);
      expect(report.summary.filesScanned).toBe(2);
      expect(report.summary.failures).toBeGreaterThan(0);
    }
  });

  test('rejects an absent explicit vendor and every inactive ID', () => {
    for (const [args, reason] of [
      [['--gate-rule', 'CISCO-REF-001'], 'explicit supported --vendor'],
      [[...gate, '--gate-rule', 'MISSING-TEST-001'], 'MISSING-TEST-001'],
      [[...gate, '--disable', 'CISCO-REF-001'], 'CISCO-REF-001'],
      [['--vendor', 'juniper-junos', '--gate-rule', 'CISCO-REF-001'], 'CISCO-REF-001'],
    ] as const) {
      const result = run(['-', ...args], unresolved);
      expect(result.code).toBe(2);
      expect(result.stderr).toContain('--gate-rule');
      expect(result.stderr).toContain(reason);
      expect(result.stdout).toBe('');
    }
  });

  test('incomplete input still exits 2 in report-only mode', () => {
    const result = run(
      ['-', '--vendor', 'cumulus-linux', '--gate-rule', 'CUM-SEC-001', '--fail-on', 'never'],
      '- set:\n    system:\n      hostname: example-switch\n'
    );
    expect(result.code).toBe(2);
    expect(JSON.parse(result.stdout)).toMatchObject({ skipped: true, results: [] });
  });
});

describe('--explain-vendor', () => {
  test.each(['json', 'sarif'])('keeps %s and the exit code exact for stdin and a single file', (format) => {
    for (const { args, input, label } of [
      { args: ['conflicting.cfg'], input: undefined, label: 'conflicting.cfg' },
      { args: ['-'], input: conflictingText, label: '<stdin>' },
    ]) {
      const ordinary = run([...args, '--quiet'], input, format);
      expect(ordinary.code).not.toBe(2);
      expect(ordinary.stdout.trim().startsWith('{')).toBe(true);
      const explained = run([...args, '--quiet', '--explain-vendor'], input, format);
      expect(explained.code).toBe(ordinary.code);
      expect(explained.stdout).toBe(ordinary.stdout);
      expect(explained.stderr).toContain(`Vendor detection for ${label}: NVIDIA Cumulus Linux (cumulus-linux)`);
      expect(explained.stderr).toContain('Advisory runner-up: MikroTik RouterOS (mikrotik-routeros)');
      expect(explained.stderr).toContain('cumulus-linux/frr-config) [line 1]');
      expect(explained.stderr).toContain('mikrotik-routeros/interface-path) [line 2]');
      expect(explained.stderr).not.toContain('Detected vendor:');
      expect(explained.stderr).not.toContain('frr version 9.1');
      expect(explained.stderr).not.toContain('/interface ethernet');
    }
  }, 60_000);

  test('keeps forced and unknown vendor behavior', () => {
    const forced = ['conflicting.cfg', '--vendor', 'cumulus-linux'];
    expect(run([...forced, '--explain-vendor'])).toEqual(run(forced));

    const ordinary = run(['-', '--quiet'], 'ordinary text\n');
    const explained = run(['-', '--quiet', '--explain-vendor'], 'ordinary text\n');
    expect(ordinary.code).toBe(2);
    expect(explained.code).toBe(2);
    expect(explained.stdout).toBe(ordinary.stdout);
    expect(explained.stderr.startsWith(ordinary.stderr)).toBe(true);
    expect(explained.stderr).toContain('Vendor detection for <stdin>: No vendor-specific syntax recognised');
  }, 60_000);

  test('covers directory AST and repeated paths', () => {
    mkdirSync(join(dir, 'ast-configs'));
    writeFileSync(join(dir, 'ast-configs', 'conflicting.cfg'), conflictingText);
    const ast = ['--directory', 'ast-configs', '--ast', '--quiet'];
    const ordinaryAst = run(ast);
    const explainedAst = run([...ast, '--explain-vendor']);
    expect(ordinaryAst.code).toBe(0);
    expect(explainedAst.code).toBe(ordinaryAst.code);
    expect(explainedAst.stdout).toBe(ordinaryAst.stdout);
    expect(explainedAst.stderr).toMatch(/Vendor detection for .*ast-configs[/\\]conflicting\.cfg: NVIDIA Cumulus Linux/);

    const paths = ['conflicting.cfg', 'conflicting.cfg', '--jobs', '2', '--quiet'];
    const ordinaryPaths = run(paths);
    const explainedPaths = run([...paths, '--explain-vendor']);
    expect(explainedPaths.code).toBe(ordinaryPaths.code);
    expect(explainedPaths.stdout).toBe(ordinaryPaths.stdout);
    expect(explainedPaths.stderr.match(/^Vendor detection for .*conflicting\.cfg: NVIDIA Cumulus Linux/gm)).toHaveLength(2);
  }, 60_000);
});

describe('unsupported Cumulus exports', () => {
  const yaml = '- set:\n    system:\n      hostname: sample-switch\n';
  const recovery = 'nv config show -o commands';
  const nested = join(dir, 'unsupported');
  mkdirSync(nested);
  writeFileSync(join(nested, 'startup.cfg'), yaml);
  const file = 'unsupported/startup.cfg';
  // Workers start only when there are at least eight inputs.
  const valid = Array.from({ length: 7 }, (_, i) => {
    const name = `valid-${i}.cfg`;
    writeFileSync(join(nested, name), `nv set system hostname example-${i}\n`);
    return `unsupported/${name}`;
  });
  const flags = ['-v', 'cumulus-linux', '--fail-on', 'never', '--relative-paths'];

  for (const [mode, args] of [
    ['stdin', ['-']], ['single', [file]], ['serial', [file, ...valid, '--jobs', '1']],
    ['parallel', [file, ...valid, '--jobs', '2']], ['directory', ['-D', 'unsupported', '--progress']],
  ] as const) {
    test(mode + ' reports the export as skipped and exits 2', () => {
      for (const format of ['json', 'human', 'sarif']) {
        const { stdout, stderr, code } = run([...args, ...flags, '--include-passed'], mode === 'stdin' ? yaml : undefined, format);
        expect(code).toBe(2);
        expect(stderr).toContain(recovery);
        if (format === 'human') {
          expect(stdout).toContain('Not analyzed');
          expect(stdout).toContain(recovery);
          expect(stdout + stderr).not.toMatch(/No problems found|Scan complete/);
        } else if (format === 'sarif') {
          const report = JSON.parse(stdout).runs[0];
          expect(report.invocations).toMatchObject([{ executionSuccessful: false,
            toolExecutionNotifications: [{ descriptor: { id: 'UNSUPPORTED_FORMAT' },
              locations: [{ physicalLocation: { artifactLocation: { uri: mode === 'stdin' ? '<stdin>' : file } } }],
            }],
          }]);
          for (const result of report.results) {
            expect(result.locations?.[0]?.physicalLocation?.artifactLocation?.uri).not.toBe(file);
          }
          if (mode === 'stdin' || mode === 'single') expect(report.results).toEqual([]);
        } else {
          const report = JSON.parse(stdout);
          const affected = report.files?.find((f: { file: string }) => f.file.endsWith('startup.cfg')) ?? report;
          expect(affected).toMatchObject({ skipped: true, results: [], warnings: [{ code: 'UNSUPPORTED_FORMAT' }] });
          expect(affected.skipReason).toContain(recovery);
          if (report.files) {
            expect(report.summary).toMatchObject({ filesScanned: valid.length, filesSkipped: 1 });
            expect(report.files).toHaveLength(valid.length + 1);
          }
        }
      }
    }, 60_000);
  }
});

describe('inputs with no configuration statements', () => {
  const flags = ['-v', 'cisco-ios', '--fail-on', 'never', '-q'];
  const nested = join(dir, 'no-statements');
  mkdirSync(nested);
  writeFileSync(join(nested, 'empty.cfg'), '');
  writeFileSync(join(nested, 'comments.cfg'), '! export header\n! exported from a lab\n');
  const names = Array.from({ length: 6 }, (_, i) => {
    const name = `valid-${i}.cfg`;
    writeFileSync(join(nested, name), `hostname example-${i}\n`);
    return `no-statements/${name}`;
  });

  test('stdin with whitespace or comments exits 2, even with an explicit vendor', () => {
    for (const input of [' \n\t\n', '! export header\n!\n']) {
      const result = run(['-', ...flags], input);
      expect(result.code).toBe(2);
      expect(JSON.parse(result.stdout)).toMatchObject({ skipped: true, skipCode: 'NO_STATEMENTS', results: [] });
      expect(result.stderr).toContain('No configuration statements were parsed');
    }
  });

  test('an empty file has a skipped result in all three formats', () => {
    const args = ['no-statements/empty.cfg', ...flags, '--provenance'];
    const json = run(args);
    expect(json.code).toBe(2);
    const report = JSON.parse(json.stdout);
    expect(report).toMatchObject({ skipped: true, skipCode: 'NO_STATEMENTS', results: [], provenance: { vendor: 'cisco-ios' } });
    expect(report.provenance.ruleSelection.count).toBeGreaterThan(0);
    const human = run(args, undefined, 'human');
    expect(human.code).toBe(2);
    expect(human.stdout).toContain('Not analyzed');
    expect(human.stdout).toContain(report.provenance.ruleSelection.sha256);
    expect(human.stdout).not.toContain('No problems found');
    const sarif = run(args, undefined, 'sarif');
    expect(sarif.code).toBe(2);
    expect(JSON.parse(sarif.stdout).runs[0]).toMatchObject({
      results: [], invocations: [{ executionSuccessful: false, toolExecutionNotifications: [{ descriptor: { id: 'NO_STATEMENTS' } }] }],
      properties: { provenance: report.provenance },
    });
  });

  test('serial and worker scans keep counts for valid files and distinguish skipped inputs', () => {
    const batch = ['no-statements/comments.cfg', 'no-statements/empty.cfg', ...names, ...flags];
    const serial = run([...batch, '--jobs', '1']);
    const parallel = run([...batch, '--jobs', '2']);
    expect(parallel).toEqual(serial);
    for (const result of [serial, run(['-D', 'no-statements', '--jobs', '2', ...flags])]) {
      expect(result.code).toBe(2);
      const report = JSON.parse(result.stdout);
      expect(report.summary).toMatchObject({ filesScanned: 6, filesSkipped: 2, failures: 0 });
      expect(report.files.filter((file: { skipped?: boolean }) => file.skipped).map((file: { skipCode: string }) => file.skipCode))
        .toEqual(['NO_STATEMENTS', 'NO_STATEMENTS']);
    }
    const clean = run(['-', ...flags], 'hostname clean\n');
    expect(clean.code).toBe(0);
    expect(JSON.parse(clean.stdout)).toMatchObject({ results: [] });
  }, 60_000);
});

describe('partial Junos inheritance', () => {
  const partial = '# first line\nset apply-groups GROUP_CANARY\n';
  const flags = ['--vendor', 'juniper-junos', '--quiet', '--fail-on', 'never', '--relative-paths'];
  const code = 'JUNOS_INHERITANCE_UNRESOLVED';
  const nested = join(dir, 'partial');
  mkdirSync(nested);
  writeFileSync(join(nested, 'partial.cfg'), partial);
  writeFileSync(join(nested, 'clean.cfg'), 'set protocols lldp interface all\n');
  const file = 'partial/partial.cfg';
  const clean = 'partial/clean.cfg';

  for (const [mode, args] of [
    ['stdin', ['-']], ['single', [file]], ['serial', [file, clean, '--jobs', '1']],
    ['parallel', [file, clean, '--jobs', '2']], ['directory', ['-D', 'partial', '--progress']],
  ] as const) {
    test(mode + ' warns and exits 2 despite zero findings', () => {
      for (const format of ['json', 'human', 'sarif']) {
        const { stdout, stderr, code: status } = run([...args, ...flags], mode === 'stdin' ? partial : undefined, format);
        expect(stderr.match(/Partial Junos inheritance/g)).toHaveLength(1);
        expect(stderr).toContain('display inheritance');
        expect(stdout + stderr).not.toContain('GROUP_CANARY');
        expect(status).toBe(2);
        if (format === 'human') {
          expect(stdout).toContain('Partial scan');
          expect(stdout + stderr).not.toMatch(/No problems found|Scan complete/);
        } else if (format === 'sarif') {
          const report = JSON.parse(stdout).runs[0];
          expect(report.results).toEqual([]);
          expect(report.invocations).toMatchObject([{ executionSuccessful: false,
            toolExecutionNotifications: [{ descriptor: { id: code }, level: 'warning',
              locations: [{ physicalLocation: {
                artifactLocation: { uri: mode === 'stdin' ? '<stdin>' : file }, region: { startLine: 2 },
              } }],
            }],
          }]);
        } else {
          const report = JSON.parse(stdout);
          const affected = report.files?.find((f: { partial?: boolean }) => f.partial) ?? report;
          expect(affected).toMatchObject({ partial: true, warnings: [{ code, lines: [1] }], results: [] });
          if (report.files) {
            expect(report.summary.partial).toBe(true);
            expect(report.files.filter((f: { partial?: boolean }) => f.partial)).toHaveLength(1);
          }
        }
      }
    }, 60_000);
  }

  test('keeps findings and prioritizes incomplete analysis over a failed-rule exit', () => {
    const input = partial + 'set system services telnet\n';
    const result = run(['-', '-v', 'juniper-junos', '--fail-on', 'info', '-q'], input);
    expect(result.code).toBe(2);
    expect(JSON.parse(result.stdout).results.length).toBeGreaterThan(0);
    expect(result.stdout + result.stderr).not.toContain('GROUP_CANARY');
  });
});

test('partial Junos reports keep an applied RADIUS secret and missing group name out of every output', () => {
  const marker = 'Synthetic' + 'CliValue';
  const config = [
    'set groups A system radius-server 192.0.2.1 secret ' + marker,
    'set apply-groups [ A UNRESOLVED_CANARY ]',
  ].join('\n');
  for (const format of ['json', 'human', 'sarif']) {
    const { code, stdout, stderr } = run(['-', '-v', 'juniper-junos', '--include-passed'], config, format);
    expect(code).toBe(2);
    expect(stderr).toContain('display inheritance');
    expect(stdout + stderr).not.toContain(marker);
    expect(stdout + stderr).not.toContain('UNRESOLVED_CANARY');
  }
});

test('directory discovery includes XML and an explicit glob overrides extensions', () => {
  mkdirSync(join(dir, 'xml-inputs'));
  const source = join(fixtures, 'paloalto-panos', 'basic-config.xml');
  copyFileSync(source, join(dir, 'xml-inputs', 'firewall.xml'));
  copyFileSync(source, join(dir, 'xml-inputs', 'firewall.bak'));
  for (const args of [[], ['--glob', '*.xml', '--extensions', 'cfg'], ['--glob', '*.bak']]) {
    const result = run(['-D', 'xml-inputs', ...args, '--fail-on', 'never']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(args.includes('*.bak') ? 'firewall.bak' : 'firewall.xml');
  }
  const empty = run(['-D', 'xml-inputs', '--glob', '*.missing']);
  expect(empty.code).toBe(2);
  expect(empty.stderr).toContain('Glob pattern: *.missing');
  expect(empty.stderr).not.toContain('Searched extensions:');
}, 30_000);

test.skipIf(process.platform === 'win32')('POSIX scan paths accept relative Windows separators and explain host drives', () => {
  mkdirSync(join(dir, 'windows-inputs'));
  copyFileSync(join(dir, 'ios.txt'), join(dir, 'windows-inputs', 'edge.cfg'));
  expect(run(['windows-inputs\\edge.cfg']).stdout).toBe(run(['windows-inputs/edge.cfg']).stdout);
  expect(run(['-D', '.\\windows-inputs']).stdout).toBe(run(['-D', 'windows-inputs']).stdout);
  const drive = 'C:\\Users\\test\\edge.cfg';
  for (const args of [[drive], ['-D', drive]]) {
    const result = run(args);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain(drive);
    expect(result.stderr).toContain('/work/...');
  }
  const missing = run(['.\\missing.cfg']);
  expect(missing.code).toBe(2);
  expect(missing.stderr).toContain('File not found: .\\missing.cfg');

  copyFileSync(join(dir, 'junos.txt'), join(dir, 'windows-inputs\\edge.cfg'));
  expect(findings(JSON.parse(run(['windows-inputs\\edge.cfg']).stdout))).toEqual(
    findings(JSON.parse(run(['junos.txt']).stdout)),
  );
}, 30_000);

describe('partial parser recovery', () => {
  test('unbalanced Junos braces keep findings but make stdin analysis partial', () => {
    const input = 'system {\n  services { telnet; }\n';
    const result = run(['-', '-v', 'juniper-junos', '--fail-on', 'never', '-q'], input);
    expect(result.code).toBe(2);
    const report = JSON.parse(result.stdout);
    expect(report).toMatchObject({ partial: true, warnings: [{ code: 'UNBALANCED_BRACES', lines: [0] }] });
    expect(report.results.length).toBeGreaterThan(0);
    const human = run(['-', '-v', 'juniper-junos', '--fail-on', 'never'], input, 'human');
    expect(human.code).toBe(2);
    expect(human.stdout).toContain('Partial scan');
    expect(human.stdout).not.toContain('inheritance');
  });

  test('malformed PAN-OS XML produces an unsuccessful SARIF invocation', () => {
    writeFileSync(join(dir, 'malformed.xml'), '<config><devices></config>');
    const result = run(['malformed.xml', '-v', 'paloalto-panos', '--fail-on', 'never'], undefined, 'sarif');
    expect(result.code).toBe(2);
    expect(JSON.parse(result.stdout).runs[0]).toMatchObject({
      invocations: [{ executionSuccessful: false, toolExecutionNotifications: [{ descriptor: { id: 'XML_MALFORMED' } }] }],
    });
  });

  test('an ignored DOCTYPE declaration is advisory on otherwise well-formed XML', () => {
    const input = '<!DOCTYPE config><config><devices><entry name="localhost.localdomain"><deviceconfig><system>' +
      '<hostname>lab</hostname></system></deviceconfig></entry></devices></config>\n';
    const result = run(['-', '-v', 'paloalto-panos', '--fail-on', 'never'], input);
    expect(result.code).toBe(0);
    expect(result.stderr).toContain('DOCTYPE declaration ignored');
    expect(JSON.parse(result.stdout)).not.toHaveProperty('partial');
  });
});
