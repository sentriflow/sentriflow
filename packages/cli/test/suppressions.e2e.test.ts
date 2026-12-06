// packages/cli/test/suppressions.e2e.test.ts
//
// Inline + file-based suppressions honoured by the CLI.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve, sep } from 'path';

const entry = resolve(import.meta.dir, '../index.ts');
const WINDOWS_REJECTS_NAMES = process.platform === 'win32'; // Windows file names cannot hold * ? \
const root = mkdtempSync(join(tmpdir(), 'suppress-'));

// r1.cfg fails NET-AAA-003 (error) on line 2 ("enable password cisco"), and no other error rule
// (`no ip source-route` keeps NET-SVC-002 from reporting the IOS default).
const CONFIG = 'hostname r1\nenable password cisco\nsnmp-server community Xy7-monitoring RO\nno ip source-route\n';

interface Run {
  code: number;
  stdout: string;
  stderr: string;
}

function makeProject(name: string, files: Record<string, string>): string {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    const p = join(dir, rel);
    mkdirSync(resolve(p, '..'), { recursive: true });
    writeFileSync(p, text);
  }
  return dir;
}

function run(cwd: string, args: string[], stdin?: string): Run {
  const p = Bun.spawnSync(['bun', entry, ...args], {
    cwd,
    stdout: 'pipe',
    stderr: 'pipe',
    ...(stdin !== undefined && { stdin: new TextEncoder().encode(stdin) }),
  });
  return {
    code: p.exitCode ?? -1,
    stdout: p.stdout.toString(),
    stderr: p.stderr.toString(),
  };
}

function suppressionFile(entries: unknown[]): string {
  return JSON.stringify({ version: 1, suppressions: entries }, null, 2);
}

const fileEntry = {
  ruleId: 'NET-AAA-003',
  file: 'configs/*.cfg',
  match: 'enable password',
  reason: 'lab router, no AAA server',
};

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('baseline', () => {
  test('without suppressions the finding fails the run', () => {
    const dir = makeProject('baseline', { 'r1.cfg': CONFIG });
    expect(run(dir, ['r1.cfg', '-q']).code).toBe(1);
  });
});

describe('inline directives', () => {
  const dir = makeProject('inline', {
    'r1.cfg': CONFIG.replace(
      'enable password',
      '! sentriflow-disable-next-line NET-AAA-003 -- lab only\nenable password'
    ),
  });

  test('suppressed finding does not fail the run and is listed in JSON', () => {
    const r = run(dir, ['r1.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.results.map((x: { ruleId: string }) => x.ruleId)).not.toContain('NET-AAA-003');
    expect(out.suppressed).toHaveLength(1);
    expect(out.suppressed[0].ruleId).toBe('NET-AAA-003');
    expect(out.suppressed[0].suppression).toMatchObject({
      kind: 'inSource',
      justification: 'lab only',
    });
  });

  test('human output omits suppressed findings but reports how many', () => {
    const r = run(dir, ['r1.cfg', '-q', '-f', 'human']);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain('NET-AAA-003');
    // The summary goes to stderr, so stdout stays clean.
    expect(r.stdout).not.toContain('uppressed');
    expect(r.stderr).toContain(
      'SentriFlow: 1 finding suppressed (1 by inline comments, 0 by suppression file); run with --no-suppressions to see all'
    );
  });

  test('SARIF marks suppressed findings with an inSource suppression', () => {
    const r = run(dir, ['r1.cfg', '-q', '-f', 'sarif']);
    expect(r.code).toBe(0);
    const results = JSON.parse(r.stdout).runs[0].results;
    const hit = results.find((x: { ruleId: string }) => x.ruleId === 'NET-AAA-003');
    expect(hit.suppressions).toEqual([
      { kind: 'inSource', status: 'accepted', justification: 'lab only' },
    ]);
    expect(hit.locations[0].physicalLocation.region.startLine).toBe(3);
  });

  test('--no-suppressions ignores directives', () => {
    expect(run(dir, ['r1.cfg', '-q', '--no-suppressions']).code).toBe(1);
  });

  test('malformed directives are reported on stderr and suppress nothing', () => {
    const bad = makeProject('inline-bad', {
      'r1.cfg': CONFIG.replace('enable password', '! sentriflow-disable-nextline NET-AAA-003\nenable password'),
    });
    const r = run(bad, ['r1.cfg', '-q']);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('unknown directive');
  });

  test('stdin honours inline directives', () => {
    const text = CONFIG.replace(
      'enable password',
      '! sentriflow-disable-next-line NET-AAA-003\nenable password'
    );
    expect(run(dir, ['-', '-q', '-v', 'cisco-ios'], text).code).toBe(0);
  });
});

describe('suppression file', () => {
  const dir = makeProject('file', {
    '.sentriflow-suppressions.json': suppressionFile([fileEntry]),
    'configs/r1.cfg': CONFIG,
    'configs/r2.cfg': CONFIG,
  });

  test('auto-discovered from CWD with a stderr notice; single file', () => {
    const r = run(dir, ['configs/r1.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(0);
    expect(r.stderr).toContain('Using suppressions: ');
    expect(r.stderr).toContain('.sentriflow-suppressions.json (1 entry)');
    const out = JSON.parse(r.stdout);
    expect(out.suppressed[0].suppression).toMatchObject({
      kind: 'external',
      justification: fileEntry.reason,
    });
  });

  test('not discovered from a parent directory (like the config file, ADR 0008)', () => {
    const r = run(join(dir, 'configs'), ['r1.cfg', '-q']);
    expect(r.code).toBe(1);
    expect(r.stderr).not.toContain('Using suppressions');
    // An explicit path is the way to use it from a subdirectory.
    expect(
      run(join(dir, 'configs'), [
        'r1.cfg',
        '-q',
        '--allow-external',
        '--suppressions',
        '../.sentriflow-suppressions.json',
      ]).code
    ).toBe(0);
  });

  test('not looked up relative to the scanned path', () => {
    const elsewhere = makeProject('elsewhere-cwd', {});
    expect(run(elsewhere, [join(dir, 'configs', 'r1.cfg'), '-q', '--allow-external']).code).toBe(1);
  });

  test('multi-file mode', () => {
    const r = run(dir, ['configs/r1.cfg', 'configs/r2.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.summary.suppressed).toBe(2);
    expect(out.files.every((f: { suppressed: unknown[] }) => f.suppressed.length === 1)).toBe(true);
  });

  test('directory mode', () => {
    const r = run(dir, ['-D', 'configs', '-q', '-f', 'json']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.files).toHaveLength(2);
    expect(out.files[0].suppressed).toHaveLength(1);
  });

  test('directory mode SARIF marks findings as external suppressions', () => {
    const r = run(dir, ['-D', 'configs', '-q', '-f', 'sarif']);
    expect(r.code).toBe(0);
    const results = JSON.parse(r.stdout).runs[0].results;
    const hits = results.filter((x: { ruleId: string }) => x.ruleId === 'NET-AAA-003');
    expect(hits).toHaveLength(2);
    for (const h of hits) {
      expect(h.suppressions).toEqual([
        { kind: 'external', status: 'accepted', justification: fileEntry.reason },
      ]);
    }
  });

  test('--no-suppressions ignores the file', () => {
    expect(run(dir, ['configs/r1.cfg', '-q', '--no-suppressions']).code).toBe(1);
  });

  test('entries for other files do not apply', () => {
    const other = makeProject('other', {
      '.sentriflow-suppressions.json': suppressionFile([{ ...fileEntry, file: 'elsewhere/*.cfg' }]),
      'configs/r1.cfg': CONFIG,
    });
    expect(run(other, ['configs/r1.cfg', '-q']).code).toBe(1);
  });
});

describe('--suppressions <path>', () => {
  test('explicit path; file paths are relative to that file', () => {
    const entries = suppressionFile([{ ...fileEntry, file: 'configs/r1.cfg' }]);
    const dir = makeProject('explicit', {
      'accepted.json': entries,
      'policy/accepted.json': entries,
      'configs/r1.cfg': CONFIG,
    });
    expect(run(dir, ['configs/r1.cfg', '-q', '--suppressions', 'accepted.json']).code).toBe(0);
    // Paths in policy/accepted.json resolve against policy/, and configs/r1.cfg
    // lies outside that directory, so the entry does not apply.
    expect(
      run(dir, ['configs/r1.cfg', '-q', '--suppressions', 'policy/accepted.json']).code
    ).toBe(1);
  });

  test('missing explicit file exits 2', () => {
    const dir = makeProject('missing', { 'r1.cfg': CONFIG });
    expect(run(dir, ['r1.cfg', '-q', '--suppressions', 'nope.json']).code).toBe(2);
  });
});

describe('invalid and expired entries', () => {
  test('entry without reason exits 2 with a clear error', () => {
    const { reason: _omit, ...noReason } = fileEntry;
    const dir = makeProject('invalid', {
      '.sentriflow-suppressions.json': suppressionFile([noReason]),
      'configs/r1.cfg': CONFIG,
    });
    const r = run(dir, ['configs/r1.cfg', '-q']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('reason');
  });

  test('expired entry is ignored with a warning', () => {
    const dir = makeProject('expired', {
      '.sentriflow-suppressions.json': suppressionFile([{ ...fileEntry, expires: '2020-01-01' }]),
      'configs/r1.cfg': CONFIG,
    });
    const r = run(dir, ['configs/r1.cfg', '-q']);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('expired');
  });
});

describe('--fail-on and set-format input', () => {
  // JunOS set-format: JUN-FW-001 (warning: the last term accepts everything)
  // is reported on the original "set firewall ... filter" line;
  // the other findings sit on line 1.
  const SET = [
    '# sentriflow-disable-file JUN-SYS-001, JUN-SYS-003, JUN-SYS-004, JUN-MGMT-003, JUN-MGMT-004, JUN-MGMT-008, JUN-MGMT-009, JUN-DATA-003, JSON-JUNOS-001, JSON-JUNOS-003, JSON-JUNOS-005, JUN-CTRL-004 -- lab',
    'set system host-name edge-01',
    'set system services ssh',
    '# sentriflow-disable-next-line JUN-FW-001 -- filter applied upstream',
    'set firewall family inet filter PROTECT-RE term ALLOW-SSH from protocol tcp',
    'set firewall family inet filter PROTECT-RE term ALLOW-SSH then accept',
    'set firewall family inet filter PROTECT-RE term REST then accept',
    '',
  ].join('\n');
  const dir = makeProject('set-format', {
    'edge.conf': SET,
    'edge-unsuppressed.conf': SET.replace(/^# sentriflow-disable-next-line.*\n/m, ''),
  });

  test('suppressed warnings do not count towards --fail-on warning', () => {
    const r = run(dir, ['edge.conf', '-q', '-f', 'json', '--fail-on', 'warning']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.vendor.id).toBe('juniper-junos');
    expect(out.results).toEqual([]);
    const fw = out.suppressed.find((x: { ruleId: string }) => x.ruleId === 'JUN-FW-001');
    expect(fw.loc.startLine).toBe(4); // 0-based: the set line after the directive
    expect(fw.suppression.justification).toBe('filter applied upstream');
  });

  test('the same finding fails --fail-on warning when not suppressed', () => {
    const r = run(dir, ['edge-unsuppressed.conf', '-q', '-f', 'json', '--fail-on', 'warning']);
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(out.results.map((x: { ruleId: string }) => x.ruleId)).toEqual(['JUN-FW-001']);
  });
});

describe('directives inside banners (review)', () => {
  test('a directive in banner text is ignored and reported', () => {
    const dir = makeProject('banner', {
      'r1.cfg': CONFIG.replace(
        'hostname r1\n',
        'hostname r1\nbanner motd ^C\nAuthorized access only\n! sentriflow-disable-file NET-AAA-003\n^C\n'
      ),
    });
    const r = run(dir, ['r1.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(1);
    expect(JSON.parse(r.stdout).suppressed).toEqual([]);
    expect(r.stderr).toContain('directive inside a banner or other free-text block is ignored');
  });
});

describe('suppression summary on stderr (review)', () => {
  const dir = makeProject('summary', {
    '.sentriflow-suppressions.json': suppressionFile([
      { ruleId: 'NET-AAA-003', file: 'r2.cfg', match: 'enable password', reason: 'lab' },
    ]),
    'r1.cfg': CONFIG.replace(
      'enable password',
      '! sentriflow-disable-next-line NET-AAA-003 -- lab only\nenable password'
    ),
    'r2.cfg': CONFIG,
    'clean.cfg': 'hostname r1\n',
  });

  for (const format of ['json', 'sarif', 'human']) {
    test(`printed for -f ${format} with inline and file counts`, () => {
      const r = run(dir, ['r1.cfg', 'r2.cfg', '-q', '-f', format]);
      expect(r.code).toBe(0);
      expect(r.stderr).toContain(
        'SentriFlow: 2 findings suppressed (1 by inline comments, 1 by suppression file); run with --no-suppressions to see all'
      );
    });
  }

  test('directory mode and stdin print it too', () => {
    expect(run(dir, ['-D', '.', '-q', '-f', 'json']).stderr).toContain('SentriFlow: 2 findings suppressed');
    const stdin = run(dir, ['-', '-q', '-v', 'cisco-ios', '-f', 'json'], CONFIG.replace(
      'enable password',
      '! sentriflow-disable-next-line NET-AAA-003\nenable password'
    ));
    expect(stdin.stderr).toContain('SentriFlow: 1 finding suppressed (1 by inline comments, 0 by suppression file)');
  });

  test('nothing is printed when nothing was suppressed', () => {
    expect(run(dir, ['clean.cfg', '-q']).stderr).not.toContain('suppressed');
  });
});

// PAN-SEC-002 reports each allow rule without profiles separately,
// so suppressing one leaves the other finding in place.
describe('several findings of one rule (PAN-OS)', () => {
  const policy = (name: string, prefix = '') => `${prefix}            ${name} {
                description "${name}";
                source 10.0.0.0/8;
                destination 192.0.2.53;
                application dns;
                service application-default;
                action allow;
                log-end yes;
            }
`;
  const fw = (second: string) =>
    `rulebase {\n    security {\n        rules {\n${policy('allow-dns')}${second}        }\n    }\n}\n`;
  const directive = '            # sentriflow-disable-next-line PAN-SEC-002 -- profiles applied upstream\n';
  const dir = makeProject('pan-multi', {
    'both.cfg': fw(policy('allow-ntp')),
    'one.cfg': fw(policy('allow-ntp', directive)),
  });
  const withFile = makeProject('pan-multi-file', {
    'one.cfg': fw(policy('allow-ntp', directive)),
    '.sentriflow-suppressions.json': suppressionFile([
      { ruleId: 'PAN-SEC-002', file: 'one.cfg', match: 'allow-dns', reason: 'profiles applied upstream' },
    ]),
  });
  type Finding = { ruleId: string; nodeId: string; loc: { startLine: number } };
  const pan002 = (rs: Finding[]) => rs.filter((x) => x.ruleId === 'PAN-SEC-002');

  test('each offending policy is its own finding', () => {
    const r = run(dir, ['both.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(1);
    const found = pan002(JSON.parse(r.stdout).results);
    expect(found.map((x) => x.nodeId)).toEqual(['allow-dns', 'allow-ntp']);
    expect(found.map((x) => x.loc.startLine)).toEqual([3, 12]);
  });

  test('an inline directive suppresses one finding, the other still fails the run', () => {
    const r = run(dir, ['one.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout);
    expect(pan002(out.results).map((x) => x.nodeId)).toEqual(['allow-dns']);
    expect(pan002(out.suppressed).map((x) => x.nodeId)).toEqual(['allow-ntp']);
  });

  test('inline plus file entry suppress both findings; SARIF keeps one result per finding', () => {
    const r = run(withFile, ['one.cfg', '-q', '-f', 'json']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(pan002(out.results)).toEqual([]);
    expect(pan002(out.suppressed).map((x) => x.nodeId).sort()).toEqual(['allow-dns', 'allow-ntp']);

    const sarif = JSON.parse(run(withFile, ['one.cfg', '-q', '-f', 'sarif']).stdout).runs[0].results;
    const kinds = sarif
      .filter((x: { ruleId: string }) => x.ruleId === 'PAN-SEC-002')
      .map((x: { suppressions: Array<{ kind: string }> }) => x.suppressions[0]?.kind)
      .sort();
    expect(kinds).toEqual(['external', 'inSource']);
  });
});

describe('ruleId "*" (every rule)', () => {
  // Fails several rules: enable password, SNMP community "public", HTTP server, Telnet on the VTY lines.
  const MANY = 'hostname r1\nenable password cisco\nsnmp-server community public RO\nip http server\nline vty 0 4\n transport input telnet\n';
  const failed = (out: { results: { passed: boolean }[] }): unknown[] => out.results.filter((x) => !x.passed);

  test('baseline: the configuration fails at least two rules', () => {
    const dir = makeProject('star-baseline', { 'lab/r1.cfg': MANY });
    const r = run(dir, ['lab/r1.cfg', '-f', 'json']);
    expect(r.code).toBe(1);
    const ids = new Set((failed(JSON.parse(r.stdout)) as { ruleId: string }[]).map((x) => x.ruleId));
    expect(ids.size).toBeGreaterThanOrEqual(2);
  });

  const dir = makeProject('star', {
    '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: '**', reason: 'lab' }]),
    'lab/r1.cfg': MANY,
  });

  test('a * entry for ** hides every finding and the run passes', () => {
    const r = run(dir, ['lab/r1.cfg', '-f', 'json']);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(failed(out)).toEqual([]);
    expect(out.suppressed.length).toBeGreaterThanOrEqual(2);
    expect(new Set(out.suppressed.map((x: { ruleId: string }) => x.ruleId)).size).toBeGreaterThanOrEqual(2);
  });

  test('SARIF marks every result with the entry as an external suppression', () => {
    const r = run(dir, ['-D', 'lab', '-f', 'sarif']);
    expect(r.code).toBe(0);
    const results = JSON.parse(r.stdout).runs[0].results as { suppressions?: unknown[] }[];
    expect(results.length).toBeGreaterThanOrEqual(2);
    for (const x of results) {
      expect(x.suppressions).toEqual([{ kind: 'external', status: 'accepted', justification: 'lab' }]);
    }
  });

  test('a * entry for a folder applies only under that folder', () => {
    const scoped = makeProject('star-folder', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: 'lab/**', reason: 'lab' }]),
      'lab/r1.cfg': MANY,
      'prod/r1.cfg': MANY,
    });
    expect(run(scoped, ['lab/r1.cfg', '-q']).code).toBe(0);
    expect(run(scoped, ['prod/r1.cfg', '-q']).code).toBe(1);
  });

  test('an expired * entry is ignored with a warning', () => {
    const dir = makeProject('star-expired', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: '**', reason: 'lab', expires: '2020-01-01' }]),
      'lab/r1.cfg': MANY,
    });
    const r = run(dir, ['lab/r1.cfg', '-q']);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain('expired');
  });

  test('a * entry without a reason exits 2', () => {
    const bad = makeProject('star-no-reason', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: '**' }]),
      'lab/r1.cfg': MANY,
    });
    const r = run(bad, ['lab/r1.cfg', '-q']);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('reason');
  });
});

describe('names with glob characters (escaped entries)', () => {
  const MANY = 'hostname r1\nenable password cisco\nsnmp-server community public RO\nip http server\nline vty 0 4\n transport input telnet\n';
  /** Failed results per scanned file, from a -D . -R scan. */
  function failedByFile(dir: string): Record<string, number> {
    const r = run(dir, ['-D', '.', '-R', '-f', 'json']);
    const out = JSON.parse(r.stdout) as { files: { file: string; results: { passed: boolean }[] }[] };
    const counts: Record<string, number> = {};
    for (const f of out.files) {
      counts[f.file.slice(dir.length + 1).split(sep).join('/')] = f.results.filter((x) => !x.passed).length;
    }
    return counts;
  }

  test.skipIf(WINDOWS_REJECTS_NAMES)('escaped folder and file names hide findings at that path only', () => {
    const dir = makeProject('globnames', {
      '.sentriflow-suppressions.json': suppressionFile([
        { ruleId: '*', file: 'a\\?/**', reason: 'lab' },
        { ruleId: '*', file: '\\*/**', reason: 'lab' },
        { ruleId: '*', file: '\\[x\\]/**', reason: 'lab' },
        { ruleId: '*', file: 'r\\*.cfg', reason: 'lab' },
      ]),
      'a?/y.cfg': MANY,
      'ab/y.cfg': MANY,
      '*/y.cfg': MANY,
      'prod/y.cfg': MANY,
      '[x]/y.cfg': MANY,
      'x/y.cfg': MANY,
      'r*.cfg': MANY,
      'r1.cfg': MANY,
    });
    const counts = failedByFile(dir);
    for (const hidden of ['a?/y.cfg', '*/y.cfg', '[x]/y.cfg', 'r*.cfg']) expect({ hidden, failed: counts[hidden] }).toEqual({ hidden, failed: 0 });
    for (const kept of ['ab/y.cfg', 'prod/y.cfg', 'x/y.cfg', 'r1.cfg']) {
      expect({ kept, failed: (counts[kept] ?? 0) > 1 }).toEqual({ kept, failed: true });
    }
  });

  test.skipIf(WINDOWS_REJECTS_NAMES)('an unescaped hand-written entry behaves as before (? and * are wildcards)', () => {
    const dir = makeProject('globnames-raw', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: 'a?/**', reason: 'lab' }]),
      'a?/y.cfg': MANY,
      'ab/y.cfg': MANY,
      'abc/y.cfg': MANY,
    });
    const counts = failedByFile(dir);
    expect(counts['a?/y.cfg']).toBe(0);
    expect(counts['ab/y.cfg']).toBe(0);
    expect((counts['abc/y.cfg'] ?? 0) > 1).toBe(true);
  });

  test.skipIf(WINDOWS_REJECTS_NAMES)('on POSIX a backslash in a file name is part of the name', () => {
    const files = { 'a\\b.cfg': MANY, 'a/x.cfg': MANY };
    // a folder entry for a/ does not reach the root file named a\b.cfg
    const folder = makeProject('backslash-folder', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: 'a/**', reason: 'lab' }]),
      ...files,
    });
    const byFolder = failedByFile(folder);
    expect(byFolder['a/x.cfg']).toBe(0);
    expect((byFolder['a\\b.cfg'] ?? 0) > 1).toBe(true);
    // the escaped name reaches it, and only it
    const named = makeProject('backslash-name', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: 'a\\\\b.cfg', reason: 'lab' }]),
      ...files,
    });
    const byName = failedByFile(named);
    expect(byName['a\\b.cfg']).toBe(0);
    expect((byName['a/x.cfg'] ?? 0) > 1).toBe(true);
  });

  test('a folder whose name starts with two dots is inside the suppression file directory', () => {
    const dir = makeProject('dotdot', {
      '.sentriflow-suppressions.json': suppressionFile([{ ruleId: '*', file: '..lab/**', reason: 'lab' }]),
      '..lab/x.cfg': MANY,
      'lab/x.cfg': MANY,
    });
    const counts = failedByFile(dir);
    expect(counts['..lab/x.cfg']).toBe(0);
    expect((counts['lab/x.cfg'] ?? 0) > 1).toBe(true);
  });
});
