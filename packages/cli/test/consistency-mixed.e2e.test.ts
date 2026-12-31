import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { consistencyDimensions, isEndpointDimension, parseConsistencyPolicy, type ConsistencyPolicy, type ConsistencyReport } from '@sentriflow/core';

const root = mkdtempSync(join(tmpdir(), 'sf-platforms-'));
const fleet = join(root, 'mixed');
mkdirSync(fleet);
afterAll(() => rmSync(root, { recursive: true, force: true }));

const captures = {
  'cisco-ios': [
    'version 17.9', 'hostname campus-I', 'ip name-server 192.0.2.53', 'ntp server 192.0.2.1',
    'logging host 192.0.2.20', 'radius server AUTH', ' address ipv4 192.0.2.30', '!', 'end',
  ],
  'cisco-nxos': [
    '!Command: show running-config', 'version 10.4(4)', 'hostname nexus-I', 'feature interface-vlan', 'feature bgp',
    'ip name-server 192.0.2.53', 'ntp server 192.0.2.1', 'logging server 192.0.2.20 6', 'radius-server host 192.0.2.30',
  ],
  'arista-eos': [
    '! device: leaf-I (cEOSLab, EOS-4.32.2F)', 'hostname leaf-I', 'service routing protocols model multi-agent',
    'ip name-server 192.0.2.53', 'ntp server 192.0.2.1', 'logging host 192.0.2.20', 'radius-server host 192.0.2.30',
  ],
  'juniper-junos': [
    'set system host-name edge-I', 'set system services ssh', 'set system name-server 192.0.2.53',
    'set system ntp server 192.0.2.1', 'set system syslog host 192.0.2.20 any notice', 'set system radius-server 192.0.2.30 port 1812',
  ],
  'fortinet-fortigate': [
    'config system global', '    set hostname firewall-I', 'end', 'config system dns', '    set primary 192.0.2.53', 'end',
    'config system ntp', '    set ntpsync enable', '    set type custom', '    config ntpserver', '        edit 1',
    '            set server 192.0.2.1', '        next', '    end', 'end', 'config log syslogd setting', '    set status enable',
    '    set server 192.0.2.20', 'end', 'config user radius', '    edit CORP', '        set server 192.0.2.30', '    next', 'end',
  ],
  'mikrotik-routeros': [
    '# RouterOS 7.20', '/system identity', 'set name=branch-I', '/ip dns', 'set servers=192.0.2.53',
    '/system ntp client', 'set enabled=yes', '/system ntp client servers', 'add address=192.0.2.1',
    '/system logging action', 'add name=central target=remote remote=192.0.2.20', '/radius', 'add address=192.0.2.30 service=login',
  ],
};

for (const [vendor, lines] of Object.entries(captures)) {
  for (const id of [1, 2, 3]) {
    const text = lines.join('\n').replaceAll('-I', '-' + id).replace('192.0.2.1', id === 3 ? '192.0.2.9' : '192.0.2.1');
    writeFileSync(join(fleet, vendor + '-' + id + (vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg')), text + '\n');
  }
}
const entry = resolve(import.meta.dir, '../index.ts');
const policy = { version: 1, vendor: 'juniper-junos', expected: { ntp: ['192.0.2.1'] } };
writeFileSync(join(root, 'policy.json'), JSON.stringify(policy));

function run(jobs: string, path = 'policy.json') {
  const child = Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, '--fail-on', 'never',
    '--consistency-policy', path, '--quiet', '-f', 'json', '--jobs', jobs], {
    cwd: root, stdout: 'pipe', stderr: 'pipe',
  });
  expect(child.exitCode).toBe(1);
  return JSON.parse(child.stdout.toString()) as { consistency: ConsistencyReport; consistencyPolicy: unknown };
}

test('auto-detects six independent fleets and applies a v1 policy only to the selected platform', () => {
  const { consistency, consistencyPolicy } = run('1');
  expect(consistency.excluded).toEqual([]);
  expect(consistency.groups.map(g => g.vendor)).toEqual(Object.keys(captures).sort());
  for (const { vendor, devices, checks } of consistency.groups) {
    expect(devices).toBe(3);
    const dimensions = consistencyDimensions(vendor);
    expect(checks.map(c => c.dimension)).toEqual(dimensions);
    expect(checks[0]).toMatchObject({ status: 'outliers', majority: { count: 2, values: ['192.0.2.1'] } });
    expect(checks[0]?.outliers[0]?.values).toEqual(['192.0.2.9']);
    const expected: ConsistencyPolicy['expected'] = {};
    for (const check of checks) {
      expect(check.compared).toBe(3);
      if (isEndpointDimension(check.dimension)) {
        expect(check.majority?.values).toHaveLength(1);
        expect(check.variants[0]?.devices[0]?.lines.length).toBeGreaterThan(0);
      }
      expected[check.dimension] = check.majority!.values;
    }
    const exported = { version: 1, vendor, expected };
    const parsed = parseConsistencyPolicy(JSON.stringify(exported));
    expect(parsed.vendor).toBe(vendor as ConsistencyPolicy['vendor']);
    expect(parsed.expected).toEqual(expected);
  }
  expect(consistencyPolicy).toMatchObject({ ...policy, status: 'mismatch', unassessed: [],
    mismatches: [{ deviceId: expect.stringContaining('juniper-junos-3.cfg'), dimension: 'ntp', lines: [4] }] });
  const parallel = run('4');
  expect(parallel.consistency).toEqual(consistency);
  expect(parallel.consistencyPolicy).toEqual(consistencyPolicy);
}, 60000);

test('evaluates independent version 2 overrides on multiple platforms in the same peer group', () => {
  const document = {
    version: 2, grouping: { by: 'platform' },
    platforms: {
      'juniper-junos': { expected: { ntp: ['192.0.2.1'] } },
      'cisco-ios': { expected: { ntp: [] }, groups: { selection: { ntp: ['192.0.2.9'] } } },
    },
  };
  writeFileSync(join(root, 'peer-policy.json'), JSON.stringify(document));
  const serial = run('1', 'peer-policy.json');
  expect(serial.consistency.groups).toHaveLength(6);
  expect(serial.consistencyPolicy).toMatchObject({
    version: 2, status: 'mismatch', unassessed: [],
    mismatches: [
      { vendor: 'cisco-ios', group: 'selection', deviceId: 'cisco-ios-1.cfg', expected: ['192.0.2.9'] },
      { vendor: 'cisco-ios', group: 'selection', deviceId: 'cisco-ios-2.cfg', expected: ['192.0.2.9'] },
      { vendor: 'juniper-junos', group: 'selection', deviceId: 'juniper-junos-3.cfg', expected: ['192.0.2.1'] },
    ],
  });
  expect(run('4', 'peer-policy.json')).toEqual(serial);
}, 60000);

test('a mapped role spans sites on all six platforms, with historical backups excluded before parsing', () => {
  const tree = join(root, 'repository');
  for (const [vendor, lines] of Object.entries(captures)) {
    for (const id of [1, 2, 3]) {
      const folder = join(tree, 'site-' + id, vendor, 'access', 'campus');
      mkdirSync(join(folder, 'history', 'old'), { recursive: true });
      const extension = vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg';
      writeFileSync(join(folder, 'device' + extension), lines.join('\n').replaceAll('-I', '-' + id) + '\n');
      writeFileSync(join(folder, 'history', 'old', 'backup' + extension), 'UNREADABLE CAPTURE\n');
    }
  }
  writeFileSync(join(tree, '.sentriflow-layout.json'), JSON.stringify({
    version: 1, patterns: ['{site}/*/{role}/{deviceType}/{device}.*'],
    groupBy: ['role', 'deviceType'], exclude: ['**/history/**'],
  }));
  function scan(jobs: string) {
    const child = Bun.spawnSync([process.execPath, entry, '-D', tree, '-R', '--fail-on', 'never',
      '--consistency', '--quiet', '-f', 'json', '--jobs', jobs], { cwd: root, stdout: 'pipe', stderr: 'pipe' });
    expect(child.stderr.toString()).toContain('Paths skipped: 18');
    expect(child.exitCode).toBe(0);
    return JSON.parse(child.stdout.toString()) as { consistency: ConsistencyReport };
  }
  const result = scan('1');
  expect(result).toMatchObject({
    summary: { filesScanned: 18 },
    layout: { applied: 'peers', counts: { mapped: 18, excluded: 18, ambiguous: 0, unmatched: 0, incomplete: 0 } },
  });
  expect(result.consistency.excluded).toEqual([]);
  expect(result.consistency.groups.map(group => group.vendor)).toEqual(Object.keys(captures).sort());
  for (const group of result.consistency.groups) {
    expect(group).toMatchObject({ group: 'access · campus', devices: 3 });
    expect(group.checks[0]?.majority).toMatchObject({ count: 3, values: ['192.0.2.1'] });
  }
  expect(scan('3')).toEqual(result);
}, 60000);
