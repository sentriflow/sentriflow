// packages/cli/test/parallel.e2e.test.ts
//
// --jobs: a scan in worker threads prints exactly what a serial
// scan prints (stdout, stderr and exit code) in every output format,
// including suppressions, vendor warnings, per-file errors and plugins.

import { afterAll, describe, expect, test } from 'bun:test';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const fixtures = resolve(import.meta.dir, '../../core/test/fixtures');
const fakePlugin = resolve(import.meta.dir, 'fixtures/plugin/fake-plugin.mjs');
const root = mkdtempSync(join(tmpdir(), 'parallel-'));

afterAll(() => rmSync(root, { recursive: true, force: true }));

interface Run {
  code: number;
  stdout: string;
  stderr: string;
}

function run(cwd: string, args: string[], env: Record<string, string> = {}): Run {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    cwd,
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1', ...env },
  });
  return { code: p.exitCode ?? -1, stdout: p.stdout.toString(), stderr: p.stderr.toString() };
}

/** Two files of each vendor directory, plus edge cases, under <project>/cfg. */
function makeProject(name: string): string {
  const dir = join(root, name);
  const cfg = join(dir, 'cfg');
  mkdirSync(join(cfg, 'sub'), { recursive: true });
  const vendors = [
    'arista-eos',
    'cisco-ios',
    'cisco-nxos',
    'fortinet-fortigate',
    'huawei-vrp',
    'juniper-junos',
    'mikrotik-routeros',
    'paloalto-panos',
  ];
  for (const vendor of vendors) {
    const names = readdirSync(join(fixtures, vendor))
      .filter((f) => f.endsWith('.txt'))
      .sort()
      .slice(0, 2);
    for (const f of names) copyFileSync(join(fixtures, vendor, f), join(cfg, `${vendor}-${f}`));
  }
  copyFileSync(join(fixtures, 'cisco-ios', 'basic-interface.txt'), join(cfg, 'sub', 'ios-copy.txt'));
  // Suppressed by the suppression file
  writeFileSync(join(cfg, 'sub', 'r3.cfg'), 'hostname r3\nenable password cisco\n');
  // Vendor cannot be detected: warning on stderr, exit 2
  writeFileSync(join(cfg, 'zz-unknown.txt'), 'hello world\nthis is not a config\n');
  // Inline suppression, and a low-confidence detection warning
  writeFileSync(
    join(cfg, 'r1.cfg'),
    'hostname r1\n! sentriflow-disable-next-line NET-AAA-003 -- lab only\nenable password cisco\nsnmp-server community Xy7-monitoring RO\n'
  );
  // Malformed inline directive: a warning from the suppressor
  writeFileSync(
    join(cfg, 'r2.cfg'),
    'hostname r2\n! sentriflow-enable NET-AAA-003\nenable password cisco\n'
  );
  writeFileSync(
    join(dir, '.sentriflow-suppressions.json'),
    JSON.stringify({
      version: 1,
      suppressions: [
        { ruleId: 'NET-AAA-003', file: 'cfg/sub/*', reason: 'lab copy' },
      ],
    })
  );
  return dir;
}

function expectSameRuns(cwd: string, args: string[], env: Record<string, string> = {}): Run {
  const serial = run(cwd, [...args, '--jobs', '1'], env);
  const parallel = run(cwd, [...args, '--jobs', '4'], env);
  expect(parallel.stdout).toBe(serial.stdout);
  expect(parallel.stderr).toBe(serial.stderr);
  expect(parallel.code).toBe(serial.code);
  return serial;
}

/**
 * Files the run reports as scanned: JSON `summary.filesScanned`, the SARIF
 * artifacts, the progress summary, or the human output file headings
 * (files with findings or a skip reason).
 */
function scanned(r: Run): number {
  const complete = r.stderr.match(/(?:Scan complete|Incomplete scan): (\d+) files/);
  if (complete?.[1]) return Number(complete[1]);
  if (r.stdout.trimStart().startsWith('{')) {
    const out = JSON.parse(r.stdout) as { summary?: { filesScanned?: number }; runs?: Array<{ artifacts?: unknown[] }> };
    if (out.summary?.filesScanned !== undefined) return out.summary.filesScanned;
    return out.runs?.[0]?.artifacts?.length ?? -1;
  }
  return r.stdout.split('\n').filter((line) => /^\S.*\.(?:txt|cfg)$/.test(line)).length;
}

/** Files under `dir`, at any depth. */
function fileCount(dir: string): number {
  return readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).length;
}

// Each parity test runs two scans in new processes: a 60 s budget, as the
// 5 s default was exceeded on a loaded machine. The number of files each run
// reports as scanned is pinned, so that the budget cannot hide a shorter run.
const PROJECT_FILES = 21;
/** Human output names the files with findings and the skipped file. */
const HUMAN_FILES = 19;

describe('--jobs 4 output is byte-identical to --jobs 1', () => {
  const dir = makeProject('mixed');

  test.each(['json', 'sarif', 'human'])('directory scan, -f %s', (format) => {
    expect(fileCount(join(dir, 'cfg'))).toBe(PROJECT_FILES);
    const r = expectSameRuns(dir, ['-D', 'cfg', '-R', '--no-config', '-f', format]);
    const reportedFiles = { human: HUMAN_FILES, json: PROJECT_FILES - 1, sarif: PROJECT_FILES };
    expect(scanned(r)).toBe(reportedFiles[format]);
    // The scenario covers what it should
    expect(r.code).toBe(2); // zz-unknown.txt
    expect(r.stderr).toContain('could not auto-detect vendor');
    expect(r.stderr).toContain('low-confidence vendor detection');
    expect(r.stderr).toContain('2 findings suppressed (1 by inline comments, 1 by suppression file)');
    expect(r.stderr).toContain('has no matching sentriflow-disable');
    expect(r.stdout.length).toBeGreaterThan(1000);
    // Workers mask secrets like the main thread
    expect(r.stdout).not.toContain('Xy7-monitoring');
  }, 60_000);

  test('directory scan with -q --progress and --fail-on warning', () => {
    expect(fileCount(join(dir, 'cfg'))).toBe(PROJECT_FILES);
    const r = expectSameRuns(dir, [
      '-D', 'cfg', '-R', '--no-config', '-q', '--progress', '--fail-on', 'warning', '-f', 'json',
    ]);
    expect(scanned(r)).toBe(PROJECT_FILES - 1);
    expect(r.stderr).toContain('Scanning: zz-unknown.txt');
  }, 60_000);

  test('human and SARIF output with --progress: passed counts survive the transfer', () => {
    expect(fileCount(join(dir, 'cfg'))).toBe(PROJECT_FILES);
    let runs = 0;
    for (const format of ['human', 'sarif']) {
      const r = expectSameRuns(dir, ['-D', 'cfg', '-R', '--no-config', '--progress', '-f', format]);
      expect(scanned(r)).toBe(PROJECT_FILES - 1);
      expect(r.stderr).toMatch(/Incomplete scan: \d+ files, \d+ failures, [1-9]\d* passed/);
      runs++;
    }
    expect(runs).toBe(2);
  }, 60_000);

  test('SARIF with --include-passed', () => {
    expect(fileCount(join(dir, 'cfg'))).toBe(PROJECT_FILES);
    const r = expectSameRuns(dir, ['-D', 'cfg', '-R', '--no-config', '-f', 'sarif', '--include-passed']);
    expect(scanned(r)).toBe(PROJECT_FILES);
    expect(r.stdout).toContain('"kind": "pass"');
  }, 60_000);

  test('forced vendor without suppressions, -f sarif --relative-paths', () => {
    expect(fileCount(join(dir, 'cfg'))).toBe(PROJECT_FILES);
    const r = expectSameRuns(dir, [
      '-D', 'cfg', '-R', '--no-config', '-v', 'cisco-ios', '--no-suppressions', '-f', 'sarif',
      '--relative-paths',
    ]);
    expect(scanned(r)).toBe(PROJECT_FILES);
    expect(r.code).toBe(1);
  }, 60_000);

  test('multi-file scan with a missing file', () => {
    const files = readdirSync(join(dir, 'cfg'))
      .filter((f) => f.endsWith('.txt') || f.endsWith('.cfg'))
      .sort()
      .map((f) => `cfg/${f}`);
    expect(files.length).toBe(PROJECT_FILES - 2); // the two files of cfg/sub are not listed
    const args = [...files, 'cfg/missing.cfg', '--no-config', '--fail-on', 'never', '--relative-paths'];
    for (const format of ['json', 'human', 'sarif']) {
      const r = expectSameRuns(dir, [...args, '-f', format]);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain('Error processing cfg/missing.cfg');
      if (format === 'json') {
        const report = JSON.parse(r.stdout);
        expect(report.summary).toMatchObject({ filesScanned: files.length - 1, filesSkipped: 2 });
        expect(report.files).toContainEqual(expect.objectContaining({
          file: 'cfg/missing.cfg', skipped: true, skipCode: 'INPUT_UNAVAILABLE', results: [],
        }));
      } else if (format === 'human') {
        expect(r.stdout).toContain('cfg/missing.cfg');
        expect(r.stdout).toContain('Not analyzed');
        expect(r.stdout).not.toContain('No problems found');
      } else {
        const invocations = JSON.parse(r.stdout).runs[0].invocations;
        expect(invocations).toMatchObject([{ executionSuccessful: false }]);
        const notifications = invocations[0].toolExecutionNotifications;
        expect(notifications).toContainEqual(expect.objectContaining({
          descriptor: { id: 'INPUT_UNAVAILABLE' },
          message: { text: expect.stringContaining('cfg/missing.cfg') },
        }));
        const unavailable = notifications.find((n: { descriptor?: { id?: string } }) => n.descriptor?.id === 'INPUT_UNAVAILABLE');
        expect(unavailable.message.text).not.toContain('--vendor');
      }
    }
  }, 60_000);
});

test('--explain-vendor preserves directory output and explanation order with four workers', () => {
  const dir = join(root, 'vendor-explanations');
  mkdirSync(join(dir, 'cfg'), { recursive: true });
  const inputs = [
    ['a-conflicting.cfg', 'frr version 9.1\r\n/interface ethernet\r\n'],
    ['b-low.cfg', 'hostname example\n'],
    ['c-vyos.cfg', 'set interfaces ethernet eth0 address dhcp\n'],
    ['d-junos.cfg', 'set system host-name example\nset version 23.4R1\n'],
    ['e-ios.cfg', 'hostname example-e\n'],
    ['f-ios.cfg', 'hostname example-f\n'],
    ['g-ios.cfg', 'hostname example-g\n'],
    ['z-unknown.cfg', 'ordinary text\n'],
  ] as const;
  for (const [name, content] of inputs) writeFileSync(join(dir, 'cfg', name), content);
  const args = ['-D', 'cfg', '--no-config', '--quiet', '-f', 'json'];
  const ordinary = run(dir, [...args, '--jobs', '1']);
  expect(ordinary.code).toBe(2);
  expect(scanned(ordinary)).toBe(inputs.length - 1);

  const explained = expectSameRuns(dir, [...args, '--explain-vendor']);
  expect(explained.code).toBe(ordinary.code);
  expect(explained.stdout).toBe(ordinary.stdout);
  expect(explained.stderr).not.toContain('parallel scanning is unavailable');
  const files = [...explained.stderr.matchAll(/^Vendor detection for (.+\.cfg): /gm)]
    .map((match) => match[1]?.split(/[/\\]/).at(-1));
  expect(files).toEqual(inputs.map(([name]) => name));
  expect(explained.stderr).toContain('Advisory runner-up: MikroTik RouterOS (mikrotik-routeros)');
}, 60_000);

describe('workers load the same rule sources as the main process', () => {
  const dir = makeProject('sources');
  const threadLog = join(dir, 'threads.log');
  // A JS pack that records which thread loaded it, and one rule.
  writeFileSync(
    join(dir, 'pack.mjs'),
    `import { appendFileSync } from 'node:fs';
import { threadId } from 'node:worker_threads';
if (process.env.THREAD_LOG) appendFileSync(process.env.THREAD_LOG, threadId + '\\n');
export default {
  name: 'thread-pack', version: '1.0.0', publisher: 'tests', priority: 0,
  rules: [{
    id: 'TEST-PAR-001', selector: 'hostname',
    metadata: { level: 'warning', obu: 'tests', owner: 'tests', description: 'hostname seen' },
    check: (node) => ({ passed: false, message: 'saw ' + node.id, ruleId: 'TEST-PAR-001', nodeId: node.id, level: 'warning', loc: node.loc }),
  }],
};
`
  );
  writeFileSync(join(dir, 'flag.fakepack'), 'hostname');
  writeFileSync(
    join(dir, 'rules.json'),
    JSON.stringify({
      version: '1.0',
      rules: [
        {
          id: 'TEST-PAR-002',
          selector: 'interface',
          metadata: { level: 'info', obu: 'tests', owner: 'tests' },
          check: { type: 'child_exists', selector: 'description' },
          failureMessage: 'interface without description',
        },
      ],
    })
  );

  function threadsSeen(): Set<string> {
    const ids = readFileSync(threadLog, 'utf-8').split('\n').filter((l) => l.length > 0);
    rmSync(threadLog, { force: true });
    return new Set(ids);
  }

  test('JS pack, JSON rules and a plugin pack loader with a plugin option', () => {
    const args = [
      '-D', 'cfg', '-R', '--no-config', '-f', 'json',
      '--pack', 'pack.mjs', 'flag.fakepack', '--fake-token', 'abc', '--json-rules', 'rules.json',
    ];
    const env = { SENTRIFLOW_PLUGINS: fakePlugin, THREAD_LOG: threadLog };
    const serial = run(dir, [...args, '--jobs', '1'], env);
    expect(threadsSeen()).toEqual(new Set(['0']));
    const parallel = run(dir, [...args, '--jobs', '4'], env);
    // Main thread plus four workers each loaded the pack
    expect(threadsSeen().size).toBe(5);

    expect(parallel.stdout).toBe(serial.stdout);
    expect(parallel.stderr).toBe(serial.stderr);
    expect(parallel.code).toBe(serial.code);
    for (const id of ['TEST-PAR-001', 'TEST-PAR-002', 'FAKE-001']) expect(serial.stdout).toContain(id);
    expect(serial.stdout).toContain('token=abc');
  });

  // 0.10.0 review M2: console output of objects was formatted differently in
  // workers under Bun, and process.stdout/stderr.write from a rule was not
  // captured, so it arrived out of file order.
  test('a pack that prints objects and writes to process.stdout/stderr directly', () => {
    writeFileSync(
      join(dir, 'noisy.mjs'),
      `export default {
  name: 'noisy', version: '1.0.0', publisher: 'tests', priority: 0,
  rules: [{
    id: 'TEST-NOISY-001', selector: 'hostname',
    metadata: { level: 'info', obu: 'tests', owner: 'tests' },
    check: (node) => {
      const host = node.params[1] ?? '?';
      console.warn({ host, list: [1, 2, { deep: 'x' }] });
      console.log('%s seen at line %d', host, node.loc.startLine);
      process.stderr.write('raw-err ' + host + '\\n');
      process.stderr.write('partial-');
      process.stderr.write(new TextEncoder().encode('bytes ' + host + '\\n'));
      process.stdout.write('raw-out ' + host + '\\n', () => {});
      return { passed: true, message: 'ok', ruleId: 'TEST-NOISY-001', nodeId: node.id, level: 'info' };
    },
  }],
};
`
    );
    const args = ['-D', 'cfg', '-R', '--no-config', '--pack', 'noisy.mjs', '-f', 'json'];
    const serial = run(dir, [...args, '--jobs', '1']);
    const parallel = run(dir, [...args, '--jobs', '4']);
    expect(parallel.stdout).toBe(serial.stdout);
    expect(parallel.stderr).toBe(serial.stderr);
    expect(parallel.code).toBe(serial.code);
    expect(serial.stderr).toContain("{ host: 'r1', list: [ 1, 2, { deep: 'x' } ] }");
    expect(serial.stderr).toContain('raw-err r1\npartial-bytes r1\n');
    expect(serial.stdout).toContain('raw-out r1\n');
  });

  test('small scans do not start workers', () => {
    const r = run(dir, ['cfg/r1.cfg', 'cfg/r2.cfg', '--no-config', '--pack', 'pack.mjs', '--jobs', '4'], {
      THREAD_LOG: threadLog,
    });
    expect(r.stdout).toContain('TEST-PAR-001');
    expect(threadsSeen()).toEqual(new Set(['0']));
  });

  test('a plugin that fails to load exits 2 the same way', () => {
    writeFileSync(join(dir, 'broken-plugin.mjs'), "throw new Error('plugin is broken');\n");
    const r = expectSameRuns(dir, ['-D', 'cfg', '-R', '--no-config'], {
      SENTRIFLOW_PLUGINS: './broken-plugin.mjs',
    });
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("Failed to load plugin './broken-plugin.mjs'");
  });
});

describe('worker problems', () => {
  const dir = makeProject('problems');

  function pack(name: string, body: string): string {
    writeFileSync(
      join(dir, name),
      `import { isMainThread } from 'node:worker_threads';
const rule = (id) => ({
  id, selector: 'hostname',
  metadata: { level: 'warning', obu: 'tests', owner: 'tests' },
  check: (node) => ({ passed: true, message: 'ok', ruleId: id, nodeId: node.id, level: 'warning' }),
});
${body}
`
    );
    return name;
  }

  test('a worker that loads a different rule set: serial scan with a notice', () => {
    const p = pack(
      'drift.mjs',
      "export default { name: 'drift', version: '1', publisher: 't', priority: 0, rules: isMainThread ? [rule('DRIFT-1')] : [rule('DRIFT-1'), rule('DRIFT-2')] };"
    );
    const args = ['-D', 'cfg', '-R', '--no-config', '--pack', p, '-f', 'json'];
    const serial = run(dir, [...args, '--jobs', '1']);
    const parallel = run(dir, [...args, '--jobs', '4']);
    expect(parallel.stdout).toBe(serial.stdout);
    expect(parallel.code).toBe(serial.code);
    expect(parallel.stderr).toBe(
      serial.stderr.replace(
        /(Using suppressions: .*\n)/,
        '$1Note: parallel scanning is unavailable (a worker loaded a different rule set than the main process); scanning with --jobs 1.\n'
      )
    );
  });

  test('a worker that fails to load the rules: serial scan with a notice', () => {
    const p = pack(
      'noworker.mjs',
      "if (!isMainThread) throw new Error('not in a worker');\nexport default { name: 'noworker', version: '1', publisher: 't', priority: 0, rules: [rule('NOW-1')] };"
    );
    const args = ['-D', 'cfg', '-R', '--no-config', '--pack', p, '-f', 'sarif'];
    const serial = run(dir, [...args, '--jobs', '1']);
    const parallel = run(dir, [...args, '--jobs', '4']);
    expect(parallel.stdout).toBe(serial.stdout);
    expect(parallel.code).toBe(serial.code);
    expect(parallel.stderr).toContain('Note: parallel scanning is unavailable (');
    expect(parallel.stderr).toContain("Failed to load pack 'noworker.mjs'");
  });

  test('a worker that crashes mid-scan fails closed (exit 2)', () => {
    const p = pack(
      'crash.mjs',
      `const crash = { ...rule('CRASH-1'), check: (node) => {
  if (!isMainThread) setTimeout(() => { throw new Error('worker blew up'); }, 0);
  return { passed: true, message: 'ok', ruleId: 'CRASH-1', nodeId: node.id, level: 'warning' };
} };
export default { name: 'crash', version: '1', publisher: 't', priority: 0, rules: [crash] };`
    );
    const r = run(dir, ['-D', 'cfg', '-R', '--no-config', '--pack', p, '--jobs', '4']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('Error: parallel scan failed:');
    expect(r.stderr).toContain('Re-run with --jobs 1');
  });
});

describe('--jobs validation', () => {
  const dir = join(root, 'validation');
  mkdirSync(dir, { recursive: true });

  test.each(['0', '-1', '1.5', 'many', '65'])('--jobs %s exits 2', (value) => {
    const r = run(dir, ['x.cfg', `--jobs=${value}`]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(`Invalid --jobs value '${value}'`);
  });

  test('--jobs auto is accepted', () => {
    // `no ip source-route` keeps NET-SVC-002 quiet, so the exit code reflects only --jobs.
    writeFileSync(join(dir, 'r.cfg'), 'hostname r\nno ip source-route\n');
    const r = run(dir, ['r.cfg', '--no-config', '-v', 'cisco-ios', '--jobs', 'auto']);
    expect(r.code).toBe(0);
  });
});
