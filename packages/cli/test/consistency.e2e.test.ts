import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ConsistencyReport } from '@sentriflow/core';

const entry = resolve(import.meta.dir, '../index.ts');
const root = mkdtempSync(join(tmpdir(), 'sf-peers-'));
const folder = join(root, 'switches');
mkdirSync(folder);
afterAll(() => rmSync(root, { recursive: true, force: true }));

const configuration = (id: string, server: string) => [
  'version 17.9', 'hostname ' + id,
  'ntp server 192.0.2.' + server, 'ip name-server 192.0.2.53',
  'logging host 192.0.2.50', 'radius server AUTH', ' address ipv4 192.0.2.10 auth-port 1812 acct-port 1813',
  ' key 7 synthetic-not-a-real-key', '!', 'line vty 0 4', ' transport input ssh', 'line vty 5 15', ' access-class 20 in', '!', 'end', '',
].join('\n');
for (const [id, server] of [['a', '1'], ['b', '1'], ['c', '2'], ['d', '3']] as const) {
  writeFileSync(join(folder, id + '.cfg'), configuration(id, server));
}
// The CLI deliberately stays serial below eight files. The extra captures
// exercise worker transfer and must not vote in the inventory peer group.
for (const id of ['e', 'f', 'g', 'h']) {
  writeFileSync(join(folder, id + '.cfg'), configuration(id, '2'));
}
const inventory = {
  devices: [
    ...['a', 'b', 'c'].map((deviceId) => ({
      deviceId, path: deviceId + '.cfg', peerGroup: ' campus/access ', capturedAt: '2026-01-01T00:00:00Z',
    })),
    { deviceId: 'd', path: 'd.cfg', capturedAt: '2026-01-01T00:00:00Z' },
    { deviceId: 'missing', path: 'missing.cfg', peerGroup: 'campus/access' },
  ],
};
writeFileSync(join(root, 'inventory.json'), JSON.stringify(inventory));
writeFileSync(join(root, 'invalid.json'), JSON.stringify({ devices: [{ deviceId: 'bad', path: 'a.cfg', peerGroup: ' ' }] }));
// Freeze the child process too so that inventory age tests never depend on the host clock.
const clock = join(root, 'clock.ts');
writeFileSync(clock, "import { setSystemTime } from 'bun:test'; setSystemTime(new Date('2026-01-01T00:30:00Z'));");
const cli = (...args: string[]) => {
  const child = Bun.spawnSync([process.execPath, '--preload', clock, entry, '-v', 'cisco-ios', '--fail-on', 'never', ...args], {
    cwd: root, stdout: 'pipe', stderr: 'pipe',
  });
  return { exit: child.exitCode, stdout: child.stdout.toString(), stderr: child.stderr.toString() };
};
const args = ['-D', 'switches', '--inventory', 'inventory.json'];
const command = [...args, '--consistency'];

test('opt-in report uses peer groups with the same gates, counts and evidence for serial and worker scans', () => {
  const normal = cli(...args);
  expect(normal.exit).toBe(0);
  expect(JSON.parse(normal.stdout)).not.toHaveProperty('consistency');
  const result = cli(...command);
  expect(result.exit).toBe(0);
  const output = JSON.parse(result.stdout);
  const { consistency, coverage, peerGrouping, ...ordinary } = output;
  expect(peerGrouping).toMatchObject({ suggestion: 'platform', comparisons: expect.arrayContaining([
    { by: 'platform', groups: 1, comparable: 4, insufficient: 0, excluded: 1 },
    { by: 'inventory', groups: 1, comparable: 3, insufficient: 0, excluded: 2 },
  ]) });
  const { coverage: previousCoverage, ...previous } = JSON.parse(normal.stdout);
  expect(ordinary).toEqual(previous);
  expect(previousCoverage.devices[0]).not.toHaveProperty('peerGroup');
  expect(coverage.devices[0].peerGroup).toBe('campus/access');
  expect(output.files[0]).not.toHaveProperty('consistencyProfile');
  expect(JSON.stringify(consistency)).not.toContain('synthetic-not-a-real-key');
  const report: ConsistencyReport = consistency;
  expect(report.groups).toHaveLength(1);
  expect(report.groups[0]!.group).toBe('campus/access');
  expect(report.groups[0]!.checks[0]).toEqual({
    dimension: 'ntp', status: 'outliers', compared: 3, unknown: [], agreement: 'Weak',
    majority: { count: 2, values: ['192.0.2.1'] },
    outliers: [{ deviceId: 'c', values: ['192.0.2.2'], lines: [3] }],
    variants: [
      { values: ['192.0.2.1'], devices: [{ deviceId: 'a', lines: [3] }, { deviceId: 'b', lines: [3] }] },
      { values: ['192.0.2.2'], devices: [{ deviceId: 'c', lines: [3] }] },
    ],
    frequencies: [{ value: '192.0.2.1', count: 2 }, { value: '192.0.2.2', count: 1 }],
    unassessed: [],
  });
  const acl = report.groups[0]!.checks.find(check => check.dimension === 'managementAcl');
  expect(acl?.majority).toEqual({ count: 3, values: ['vty 5-15 ipv4 20'] });
  expect(acl?.vtyIssues).toHaveLength(6);
  expect(acl?.vtyIssues?.slice(0, 2)).toMatchObject([
    { deviceId: 'a', kind: 'missing', range: '0-4', lines: [10] },
    { deviceId: 'a', kind: 'undefined', range: '5-15', lines: [13], family: 'ipv4', acl: '20' },
  ]);
  expect(report.excluded.map(({ deviceId }) => deviceId)).toEqual(['d', 'missing']);
  const parallel = cli(...command, '--jobs', '2');
  expect(parallel.exit).toBe(0);
  expect(parallel.stderr).not.toMatch(/fall(?:ing)? back|could not start/i);
  expect(JSON.parse(parallel.stdout)).toMatchObject({ consistency, peerGrouping });
  const human = cli(...command, '-f', 'human', '--quiet');
  expect(human.exit).toBe(0);
  expect(human.stdout).toContain('2/3 agree');
  expect(human.stdout).toContain('Weak agreement · 3/3 comparable');
  expect(human.stdout).toContain('Peer grouping suggestion · platform');
  expect(human.stdout).toContain('inventory · 1 group · 3 comparable · 0 in groups below three · 2 excluded');
  expect(human.stdout).toContain('Missing inbound ACL — 3 devices');
  expect(human.stdout).toContain('Undefined ACL in capture — 3 devices');
  expect(human.stdout).toContain('"c" (line 3)');
}, 30000);

test('unselected files cannot supply a vote, and stale data never establishes a majority', () => {
  const devices = inventory.devices.slice(0, 3).map((device, i) => ({
    ...device, capturedAt: i === 0 ? '2000-01-01T00:00:00Z' : device.capturedAt,
  }));
  writeFileSync(join(root, 'coverage.json'), JSON.stringify({ devices }));
  const result = cli('-D', 'switches', '--consistency', '--inventory', 'coverage.json', '--inventory-max-age-hours', '1');
  expect(result.exit).toBe(0);
  const { consistency, coverage } = JSON.parse(result.stdout);
  expect(consistency.groups[0].checks[0]).toMatchObject({ compared: 2, status: 'insufficient' });
  expect(consistency.excluded).toEqual([{ deviceId: 'a', reason: 'capture time stale' }]);
  expect(coverage.unexpected[0].path).toBe('d.cfg');
});

test('one vote per canonical path without inventory, even if a symlink would break a tie', () => {
  mkdirSync(join(root, 'aliases'));
  for (const id of ['a', 'b', 'c', 'd']) {
    writeFileSync(join(root, 'aliases', id + '.cfg'), configuration(id, id < 'c' ? '1' : '2'));
  }
  symlinkSync('a.cfg', join(root, 'aliases', 'also-a.cfg'));
  const result = cli('-D', 'aliases', '--consistency');
  expect(result.exit).toBe(0);
  const { consistency } = JSON.parse(result.stdout);
  expect(consistency.groups[0].checks[0]).toMatchObject({ compared: 4, status: 'no-majority' });
});

test('refuse invalid grouping and incompatible inputs before scanning', () => {
  expect(cli('-D', 'switches', '--inventory', 'invalid.json').exit).toBe(0);
  for (const badArgs of [
    ['switches/a.cfg'], ['-D', 'switches', '-f', 'sarif'], ['-D', 'switches', '--ast'],
    ['-D', 'switches', '--changed-only'], ['-D', 'switches', '--inventory', 'invalid.json'],
  ]) {
    const result = cli('--consistency', ...badArgs);
    expect(result.exit).toBe(2);
    expect(result.stderr).toMatch(/--consistency|peerGroup/);
  }
}, 20000);

test('damaged and binary captures cannot vote even under a forced vendor', () => {
  const path = join(root, 'damaged');
  mkdirSync(path);
  writeFileSync(join(path, 'valid.cfg'), configuration('valid', '3'));
  for (const byte of [0, 255]) {
    writeFileSync(join(path, byte + '.cfg'), Buffer.concat([Buffer.from(configuration('bad', '1')), Buffer.from([byte])]));
  }
  const ordinary = cli('-D', 'damaged');
  const result = cli('-D', 'damaged', '--consistency');
  expect(result.exit).toBe(ordinary.exit);
  const { consistency, peerGrouping: _peerGrouping, ...scan } = JSON.parse(result.stdout);
  expect(scan).toEqual(JSON.parse(ordinary.stdout));
  expect(consistency.groups[0].checks[0]).toMatchObject({ compared: 1, status: 'insufficient' });
  expect(consistency.excluded).toHaveLength(2);
  expect(consistency.excluded[0].reason).toContain('UTF-8');
});

const policyArgs = ['--consistency-policy', 'policy.json'];
writeFileSync(join(root, 'policy.json'), JSON.stringify({
  version: 1, vendor: 'cisco-ios', expected: { ntp: ['192.0.2.1'] },
}));
writeFileSync(join(root, 'absence.json'), JSON.stringify({
  version: 1, vendor: 'cisco-ios', expected: { ntp: [] },
}));

test('enforces an explicit set for one capture and preserves the ordinary rule gate', () => {
  const selected = ['-D', 'switches', '--glob', 'a.cfg'];
  const match = cli(...selected, ...policyArgs);
  expect(match.exit).toBe(0);
  const output = JSON.parse(match.stdout);
  expect(output.consistency.groups[0].checks[0]).toMatchObject({ dimension: 'ntp', status: 'insufficient' });
  expect(output.consistencyPolicy).toMatchObject({ status: 'pass', mismatches: [], unassessed: [] });
  expect(output.policyImpact).toEqual({
    status: 'pass', exitCode: 0, devices: 1, matched: 1, mismatched: 0, unassessed: 0, untargeted: 0, gaps: [],
    rows: [{ vendor: 'cisco-ios', group: 'selection', dimension: 'ntp', matched: 1, mismatched: 0, unassessed: 0 }],
  });
  expect(cli(...selected, ...policyArgs, '--fail-on', 'warning').exit).toBe(1);

  const mismatch = cli('-D', 'switches', '--glob', 'c.cfg', '--consistency-policy=policy.json');
  expect(mismatch.exit).toBe(1);
  expect(JSON.parse(mismatch.stdout).consistencyPolicy).toMatchObject({
    status: 'mismatch',
    mismatches: [{ deviceId: 'c.cfg', expected: ['192.0.2.1'], actual: ['192.0.2.2'], lines: [3] }],
  });
  const human = cli('-D', 'switches', '--glob', 'c.cfg', ...policyArgs, '-f', 'human');
  expect(human.exit).toBe(1);
  expect(human.stdout).toContain('Configuration consistency policy · mismatch');
  expect(human.stdout).toContain('Policy impact · mismatch · policy exit code 1');
  expect(human.stdout).toContain('Targeted devices · 1 total · 0 matched · 1 mismatched · 0 unassessed');
  expect(human.stdout).toContain('"c.cfg" (line 3)');
});

test('enforces explicit absence and distinguishes it from unknown syntax', () => {
  const path = join(root, 'absence');
  mkdirSync(path);
  writeFileSync(join(path, 'absent.cfg'), configuration('absent', '1').replace(/^ntp server .*\n/m, ''));
  writeFileSync(join(path, 'unknown.cfg'), configuration('unknown', '1').replace(/^ntp server (.*)$/m, 'ntp server $1 unhandled-option'));
  const flags = ['-D', 'absence', '--consistency-policy', 'absence.json'];
  const absent = cli(...flags, '--glob', 'absent.cfg');
  expect(absent.exit).toBe(0);
  expect(JSON.parse(absent.stdout).consistencyPolicy.status).toBe('pass');
  const mismatch = cli('-D', 'switches', '--glob', 'a.cfg', '--consistency-policy', 'absence.json');
  expect(mismatch.exit).toBe(1);
  expect(JSON.parse(mismatch.stdout).consistencyPolicy.mismatches[0].expected).toEqual([]);
  const unknown = cli(...flags, '--glob', 'unknown.cfg');
  expect(unknown.exit).toBe(2);
  expect(JSON.parse(unknown.stdout).consistencyPolicy).toMatchObject({
    status: 'incomplete', mismatches: [], unassessed: [{ deviceId: 'unknown.cfg', dimension: 'ntp', lines: [3] }],
  });
  const empty = cli(...flags, '--glob', 'does-not-exist.cfg');
  expect(empty.exit).toBe(2);
  expect(JSON.parse(empty.stdout).consistencyPolicy.status).toBe('incomplete');
});

test('enforces policy in each peer group with serial and worker parity', () => {
  const devices = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map((deviceId) => ({
    deviceId, path: deviceId + '.cfg', peerGroup: deviceId < 'd' ? 'core' : 'access',
  }));
  writeFileSync(join(root, 'all.json'), JSON.stringify({ devices }));
  const scoped = ['-D', 'switches', '--inventory', 'all.json', ...policyArgs];
  const serial = cli(...scoped);
  expect(serial.exit).toBe(1);
  const result = JSON.parse(serial.stdout).consistencyPolicy;
  expect(result.mismatches).toHaveLength(6);
  expect(result.mismatches).toContainEqual(expect.objectContaining({ group: 'core', deviceId: 'c', lines: [3] }));
  expect(result.mismatches).toContainEqual(expect.objectContaining({ group: 'access', deviceId: 'h', lines: [3] }));
  const parallel = cli(...scoped, '--jobs', '2');
  expect(parallel.exit).toBe(1);
  expect(parallel.stderr).not.toMatch(/fall(?:ing)? back|could not start/i);
  expect(JSON.parse(parallel.stdout).consistencyPolicy).toEqual(result);
}, 30000);

test('fails closed on incomplete inventory while preserving known mismatches', () => {
  const incomplete = cli(...args, ...policyArgs);
  expect(incomplete.exit).toBe(2);
  const { consistencyPolicy: result, policyImpact } = JSON.parse(incomplete.stdout);
  expect(result.status).toBe('incomplete');
  expect(policyImpact).toMatchObject({
    exitCode: 2, status: 'incomplete', devices: 3, matched: 2, mismatched: 1,
    gaps: expect.arrayContaining([{ deviceId: 'missing', reason: 'missing', lines: [] }]),
  });
  expect(result.mismatches).toContainEqual(expect.objectContaining({ deviceId: 'c', lines: [3] }));
  expect(result.unassessed).toContainEqual({ deviceId: 'missing', reason: 'missing', lines: [] });
  expect(result.unassessed).toContainEqual({
    deviceId: 'e.cfg', reason: 'capture is not listed in the inventory', lines: [],
  });
});

test('refuses malformed policies and invalid scan scopes before scanning', () => {
  const invalid = [
    ['-D', 'switches', '--consistency-policy', 'missing-policy.json'],
    ['-D', 'switches', '--consistency-policy', 'script.json'],
    ['-D', 'switches', '--consistency-policy'],
    ['-D', 'switches', '--consistency-policy', '--quiet'],
    ['-D', 'switches', '--consistency-policy='],
    ['-D', 'switches', ...policyArgs, '--consistency-policy=absence.json'],
    ['-D', 'switches', '--exclude', '--consistency-policy=policy.json'],
    ['--exclude', '--consistency-policy=missing.json', '--list-vendors'],
    ['--exclude', '--consistency-policy=missing.json', 'version'],
    ['switches/a.cfg', ...policyArgs],
    ['-D', 'switches', '-f', 'sarif', ...policyArgs],
  ];
  writeFileSync(join(root, 'script.json'), JSON.stringify({ script: 'synthetic-should-not-echo' }));
  for (const flags of invalid) {
    const result = cli(...flags);
    expect(result.exit).toBe(2);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('--consistency-policy');
    expect(result.stderr).not.toContain('synthetic-should-not-echo');
  }
});

test('reports discovery failures as incomplete without altering the ordinary scan gate', () => {
  const path = join(root, 'discovery');
  mkdirSync(path);
  writeFileSync(join(path, 'valid.cfg'), configuration('valid', '1'));
  symlinkSync('missing.cfg', join(path, 'broken.cfg'));
  expect(cli('-D', 'discovery').exit).toBe(0);
  const enforced = cli('-D', 'discovery', ...policyArgs);
  expect(enforced.exit).toBe(2);
  expect(JSON.parse(enforced.stdout).consistencyPolicy).toMatchObject({
    status: 'incomplete',
    unassessed: [{ deviceId: 'broken.cfg', reason: 'capture discovery failed', lines: [] }],
  });
});

const privateKeyCanary = 'PRIVATE-TACACS-KEY-CANARY';
const legacyKeyCanary = 'LEGACY-TACACS-KEY-CANARY';
const tacacsCapture = (hostname: string, privateServer: string) => [
  'version 17.9', 'hostname ' + hostname, 'aaa new-model',
  'aaa group server tacacs+ CAMPUS-ADMIN',
  privateServer,
  '!',
  'tacacs-server host 192.0.2.1 key 7 ' + legacyKeyCanary,
  'end', '',
].join('\n');
const tacacsPolicy = ['--consistency-policy', 'tacacs-policy.json'];
writeFileSync(join(root, 'tacacs-policy.json'), JSON.stringify({
  version: 1, vendor: 'cisco-ios', expected: { aaa: ['tacacs+ 192.0.2.1'] },
}));

test('compares mixed IOS TACACS+ syntax and masks both keys in CLI and combined reports', () => {
  mkdirSync(join(root, 'tacacs'));
  const ids = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
  for (const id of ids) {
    writeFileSync(join(root, 'tacacs', id + '.cfg'), tacacsCapture(id,
      ' server-private 192.0.2.1 key 7 ' + privateKeyCanary));
  }
  const flags = ['-D', 'tacacs', ...tacacsPolicy];
  const serial = cli(...flags, '--jobs', '1');
  const parallel = cli(...flags, '--jobs', '2', '--report', 'tacacs-report', '--report-format', 'html,xlsx');
  expect(parallel.stderr).not.toMatch(/fall(?:ing)? back|could not start|parallel scanning is unavailable/i);
  const html = readFileSync(join(root, 'tacacs-report', 'assessment.html'), 'utf8');
  const workbook = readFileSync(join(root, 'tacacs-report', 'assessment.xlsx'));
  const { unzipSync } = createRequire(resolve(import.meta.dir, '../../reports/package.json'))('fflate') as {
    unzipSync: (bytes: Uint8Array) => Record<string, Uint8Array>;
  };
  const xml = Object.values(unzipSync(workbook)).map((part) => Buffer.from(part).toString('utf8')).join('\n');
  for (const output of [serial.stdout, parallel.stdout, html, xml]) {
    expect(output).toContain('CISCO-SEC-001');
    expect(output).toContain('AAA server-private key');
    expect(output).toContain('TACACS+ key');
    expect(output).not.toContain(privateKeyCanary);
    expect(output).not.toContain(legacyKeyCanary);
  }
  for (const result of [serial, parallel]) {
    expect(result.stderr).not.toContain(privateKeyCanary);
    expect(result.stderr).not.toContain(legacyKeyCanary);
    expect(result.exit).toBe(0);
  }
  const serialOutput = JSON.parse(serial.stdout);
  const parallelOutput = JSON.parse(parallel.stdout);
  expect(parallelOutput.consistency).toEqual(serialOutput.consistency);
  expect(parallelOutput.consistencyPolicy).toEqual(serialOutput.consistencyPolicy);
  expect(serialOutput.consistencyPolicy).toMatchObject({ status: 'pass', mismatches: [], unassessed: [] });
  const report: ConsistencyReport = serialOutput.consistency;
  const aaa = report.groups[0]!.checks.find((check) => check.dimension === 'aaa');
  expect(aaa).toMatchObject({
    status: 'consistent', compared: ids.length, unknown: [], unassessed: [],
    variants: [{ values: ['tacacs+ 192.0.2.1'], devices: ids.map((id) => ({ deviceId: id + '.cfg', lines: [5, 7] })) }],
    frequencies: [{ value: 'tacacs+ 192.0.2.1', count: ids.length }],
  });
  expect(html).toContain('tacacs+ 192.0.2.1');
  expect(xml).toContain('tacacs+ 192.0.2.1');
}, 30000);

test('keeps malformed IOS server-private syntax unassessed alongside a valid legacy TACACS+ declaration', () => {
  mkdirSync(join(root, 'tacacs-malformed'));
  writeFileSync(join(root, 'tacacs-malformed', 'edge.cfg'),
    tacacsCapture('edge', ' server-private 192.0.2.1 port 99999 key 7 ' + privateKeyCanary));
  const result = cli('-D', 'tacacs-malformed', ...tacacsPolicy);
  expect(result.exit).toBe(2);
  const { consistency, consistencyPolicy } = JSON.parse(result.stdout);
  expect(consistencyPolicy).toMatchObject({
    status: 'incomplete', mismatches: [],
    unassessed: [{ deviceId: 'edge.cfg', dimension: 'aaa', lines: [5] }],
  });
  const aaa = (consistency as ConsistencyReport).groups[0]!.checks.find((check) => check.dimension === 'aaa');
  expect(aaa).toMatchObject({
    compared: 0, unknown: ['edge.cfg'], variants: [],
    unassessed: [{ deviceId: 'edge.cfg', lines: [5] }],
  });
});

const groupingFolder = join(root, 'grouping');
mkdirSync(groupingFolder);
const groupingDevices = [
  ...['01', '02', '03', '04'].map((suffix) => ({
    hostname: 'north-access-' + suffix, site: 'North', role: 'Access', peerGroup: 'campus/a',
    path: 'first/' + suffix + '.cfg', deviceId: 'asset-alpha-' + suffix, ntp: '1',
  })),
  ...['01', '02', '03', '04'].map((suffix) => ({
    hostname: 'south-edge-' + suffix, site: 'South', role: 'Edge', peerGroup: 'campus/b',
    path: 'second/' + suffix + '.cfg', deviceId: 'asset-beta-' + suffix, ntp: '2',
  })),
];
mkdirSync(join(groupingFolder, 'first'));
mkdirSync(join(groupingFolder, 'second'));
for (const device of groupingDevices) {
  writeFileSync(join(groupingFolder, device.path), configuration(device.hostname, device.ntp));
}
const groupingInventory = groupingDevices.map(({ deviceId, path, site, role, peerGroup }) => ({
  deviceId, path, site, role, peerGroup, capturedAt: '2026-01-01T00:00:00Z',
}));
writeFileSync(join(root, 'grouping.json'), JSON.stringify({ devices: groupingInventory }));
const groupingArgs = ['-D', 'grouping', '-R', '--inventory', 'grouping.json', '--quiet'];

test.each([
  ['platform', ['selection']],
  ['directory', ['first', 'second']],
  ['hostname', ['north-access', 'south-edge']],
  ['site', ['North', 'South']],
  ['role', ['Access', 'Edge']],
  ['site-role', ['North · Access', 'South · Edge']],
  ['inventory', ['campus/a', 'campus/b']],
] as const)('groups advisory peers by %s with one vote per inventory device', (method, expectedGroups) => {
  const result = cli(...groupingArgs, '--peer-group-by', method);
  expect(result.exit).toBe(0);
  const { consistency, consistencyPolicy, peerGrouping } = JSON.parse(result.stdout);
  expect(consistencyPolicy).toBeUndefined();
  expect(peerGrouping).toMatchObject({ suggestion: 'inventory', comparisons: expect.arrayContaining([
    { by: 'site', groups: 2, comparable: 8, insufficient: 0, excluded: 0 },
  ]) });
  expect(consistency.excluded).toEqual([]);
  expect(consistency.groups.map(({ group }: { group: string }) => group)).toEqual([...expectedGroups]);
  expect(consistency.groups.map(({ devices }: { devices: number }) => devices)).toEqual(method === 'platform' ? [8] : [4, 4]);
});

const peerPolicy = {
  version: 2,
  grouping: { by: 'site' },
  platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.1'] }, groups: { South: { ntp: ['192.0.2.2'] } } } },
};
writeFileSync(join(root, 'peer-policy.json'), JSON.stringify(peerPolicy));
const peerGateArgs = [...groupingArgs, '--consistency-policy', 'peer-policy.json'];

test('enforces group overrides and preserves worker parity with explicit compatible grouping', () => {
  const serial = cli(...peerGateArgs, '--jobs', '1');
  expect(serial.exit).toBe(0);
  const { consistency, consistencyPolicy, policyImpact } = JSON.parse(serial.stdout);
  expect(consistencyPolicy).toEqual({ ...peerPolicy, status: 'pass', mismatches: [], unassessed: [] });
  expect(policyImpact).toMatchObject({
    status: 'pass', exitCode: 0, devices: 8, matched: 8, mismatched: 0, unassessed: 0, gaps: [],
    rows: [
      { vendor: 'cisco-ios', group: 'North', dimension: 'ntp', matched: 4 },
      { vendor: 'cisco-ios', group: 'South', dimension: 'ntp', matched: 4 },
    ],
  });
  const parallel = cli(...peerGateArgs, '--peer-group-by=site', '--jobs', '2');
  expect(parallel.exit).toBe(0);
  expect(parallel.stderr).not.toMatch(/fall(?:ing)? back|could not start/i);
  expect(JSON.parse(parallel.stdout)).toMatchObject({ consistency, consistencyPolicy, policyImpact });
}, 30000);

test('reports group-specific mismatches and uncovered policy scope', () => {
  const mismatch = {
    ...peerPolicy, platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.1'] }, groups: { South: { ntp: [] } } } },
  };
  writeFileSync(join(root, 'peer-mismatch.json'), JSON.stringify(mismatch));
  const result = cli(...groupingArgs, '--consistency-policy', 'peer-mismatch.json');
  expect(result.exit).toBe(1);
  const { consistencyPolicy } = JSON.parse(result.stdout);
  expect(consistencyPolicy).toMatchObject({ status: 'mismatch', unassessed: [] });
  expect(consistencyPolicy.mismatches).toHaveLength(4);
  expect(consistencyPolicy.mismatches[0]).toMatchObject({
    vendor: 'cisco-ios', group: 'South', deviceId: 'asset-beta-01', dimension: 'ntp', expected: [],
    actual: ['192.0.2.2'], lines: [3],
  });
  const human = cli(...groupingArgs, '--consistency-policy', 'peer-mismatch.json', '-f', 'human');
  expect(human.exit).toBe(1);
  expect(human.stdout).toContain('grouping by site');
  expect(human.stdout).toContain('South override');
  expect(human.stdout).toContain('asset-beta-01');
  const absent = {
    ...mismatch, platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.1'] }, groups: {
      South: { ntp: [] }, West: { ntp: ['192.0.2.3'] },
    } } },
  };
  writeFileSync(join(root, 'peer-absent.json'), JSON.stringify(absent));
  const incomplete = cli(...groupingArgs, '--consistency-policy', 'peer-absent.json');
  expect(incomplete.exit).toBe(2);
  const { consistencyPolicy: incompletePolicy, policyImpact } = JSON.parse(incomplete.stdout);
  expect(incompletePolicy).toMatchObject({
    status: 'incomplete', mismatches: consistencyPolicy.mismatches,
    unassessed: [{ vendor: 'cisco-ios', group: 'West', reason: expect.stringContaining('no eligible captures') }],
  });
  expect(policyImpact).toMatchObject({
    exitCode: 2, status: 'incomplete', devices: 8, matched: 4, mismatched: 4,
    gaps: [{ vendor: 'cisco-ios', group: 'West', reason: expect.stringContaining('no eligible captures'), lines: [] }],
  });
}, 30000);

test('version 2 preserves freshness and excludes conflicting inventory metadata', () => {
  const stale = cli(...peerGateArgs, '--inventory-max-age-hours', '0');
  expect(stale.exit).toBe(2);
  expect(JSON.parse(stale.stdout).consistency.excluded).toHaveLength(8);

  const devices = groupingInventory.map(entry => {
    const { path, site, role, peerGroup } = entry;
    return { path, site: path === 'first/01.cfg' ? 'West' : site, role, peerGroup };
  });
  writeFileSync(join(root, 'peer-conflicting.json'), JSON.stringify({
    ...peerPolicy, grouping: { by: 'site', members: devices },
  }));
  const conflicting = cli(...groupingArgs, '--consistency-policy', 'peer-conflicting.json');
  expect(conflicting.exit).toBe(2);
  expect(JSON.parse(conflicting.stdout).consistencyPolicy).toMatchObject({
    status: 'incomplete', mismatches: [],
    unassessed: [{ deviceId: 'asset-alpha-01', reason: expect.stringContaining('unique peer group') }],
  });
}, 30000);

test.each([
  [['-D', 'grouping', '--peer-group-by', 'directory', '--peer-group-by', 'site'], 'only once'],
  [['-D', 'grouping', '--peer-group-by', 'unknown'], 'one of platform'],
  [['-D', 'grouping', '--peer-group-by', 'inventory'], 'requires --inventory'],
  [[...peerGateArgs, '--peer-group-by', 'hostname'], 'conflicts'],
  [['--peer-group-by', 'site'], 'requires a directory scan'],
] as const)('rejects invalid peer grouping arguments %j', (args, error) => {
  const result = cli(...args);
  expect(result.exit).toBe(2);
  expect(result.stderr).toContain(error);
  expect(result.stdout).toBe('');
});

test('applies version 1 expectations to an explicit advisory grouping', () => {
  const policy = { version: 1, vendor: 'cisco-ios', expected: { ntp: ['192.0.2.1'] } };
  writeFileSync(join(root, 'v1-explicit-group.json'), JSON.stringify(policy));
  const result = cli(...groupingArgs, '--peer-group-by', 'role', '--consistency-policy', 'v1-explicit-group.json');
  expect(result.exit).toBe(1);
  const { consistency, consistencyPolicy } = JSON.parse(result.stdout);
  expect(consistency.groups.map(({ group }: { group: string }) => group)).toEqual(['Access', 'Edge']);
  expect(consistencyPolicy).toMatchObject({ ...policy, status: 'mismatch', unassessed: [] });
  expect(consistencyPolicy.mismatches).toHaveLength(4);
  expect(consistencyPolicy.mismatches.every(({ group }: { group: string }) => group === 'Edge')).toBe(true);
});


test('advisory grouping uses valid inventory metadata without exposing it in ordinary coverage', () => {
  const devices = groupingInventory.map(({ peerGroup: _peerGroup, ...entry }, index) => ({
    ...entry,
    site: index === 0 ? null : index % 2 ? 'east' : 'west',
    role: index === 0 ? '' : index % 4 < 2 ? 'core' : 'edge',
  }));
  writeFileSync(join(root, 'optional-grouping.json'), JSON.stringify({ devices }));
  const args = ['-D', 'grouping', '-R', '--inventory', 'optional-grouping.json', '--quiet'];
  for (const options of [['--consistency'], policyArgs]) {
    const result = cli(...args, ...options);
    expect(result.exit).toBe(options === policyArgs ? 1 : 0);
    const { coverage, peerGrouping } = JSON.parse(result.stdout);
    expect(peerGrouping.comparisons).toContainEqual({ by: 'site', groups: 3, comparable: 7, insufficient: 1, excluded: 0 });
    for (const device of coverage.devices) {
      expect(device).not.toHaveProperty('site');
      expect(device).not.toHaveProperty('role');
    }
  }
  for (const options of [['--peer-group-by', 'site'], ['--consistency-policy', 'peer-policy.json']]) {
    const result = cli(...args, ...options);
    expect(result.exit).toBe(2);
    expect(result.stderr).toContain('site must be a non-empty string');
  }
});
