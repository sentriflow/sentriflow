import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  analyzePeerPolicy, compileHierarchy, evaluatePeerPolicy, parsePolicyDocument,
  type ConsistencyReport, type ConsistencyVendor, type PolicyImpact,
  type HierarchyMember, type HierarchyRule,
} from '@sentriflow/core';
import { formatDirectoryPeerPolicy, serializePolicyResult } from '../src/consistency';
import { previewPolicy } from '../../vscode/src/consistency/policyPreview';

const root = mkdtempSync(join(tmpdir(), 'sf-policy-parity-'));
const fleet = join(root, 'fleet');
const entry = resolve(import.meta.dir, '../index.ts');
afterAll(() => rmSync(root, { recursive: true, force: true }));

const captures = {
  'cisco-ios': ['version 17.9', 'hostname campus-I', 'ntp server ADDRESS', '!', 'end'],
  'cisco-nxos': ['!Command: show running-config', 'version 10.4(4)', 'hostname nexus-I',
    'feature interface-vlan', 'feature bgp', 'ntp server ADDRESS'],
  'arista-eos': ['! device: leaf-I (cEOSLab, EOS-4.32.2F)', 'hostname leaf-I',
    'service routing protocols model multi-agent', 'ntp server ADDRESS'],
  'juniper-junos': ['set system host-name edge-I', 'set system services ssh', 'set system ntp server ADDRESS'],
  'fortinet-fortigate': ['config system global', '    set hostname firewall-I', 'end', 'config system ntp',
    '    set ntpsync enable', '    set type custom', '    config ntpserver', '        edit 1',
    '            set server ADDRESS', '        next', '    end', 'end'],
  'mikrotik-routeros': ['# RouterOS 7.20', '/system identity', 'set name=branch-I', '/system ntp client',
    'set enabled=yes', '/system ntp client servers', 'add address=ADDRESS'],
};
const vendors = Object.keys(captures) as ConsistencyVendor[];
const baseline = '192.0.2.1';
const branch = '192.0.2.2';

for (const [index, group] of ['campus', 'branch'].entries()) {
  const directory = join(fleet, group);
  mkdirSync(directory, { recursive: true });
  for (const vendor of vendors) {
    const extension = vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg';
    const capture = captures[vendor].join('\n').replaceAll('-I', '-' + index)
      .replace('ADDRESS', group === 'campus' ? baseline : branch);
    writeFileSync(join(directory, vendor + extension), capture + '\n');
  }
}

function run(...args: string[]) {
  const child = Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, '-R', '--fail-on', 'never',
    '--quiet', '-f', 'json', '--jobs', '1', ...args], { cwd: root, stdout: 'pipe', stderr: 'pipe' });
  if (!child.stdout.length) throw new Error(child.stderr.toString());
  const data = JSON.parse(child.stdout.toString()) as {
    consistency: ConsistencyReport;
    consistencyPolicy?: ReturnType<typeof serializePolicyResult>;
    policyImpact?: PolicyImpact;
  };
  return { exitCode: child.exitCode, ...data };
}

function setting(report: ConsistencyReport, vendor: ConsistencyVendor, group: string): string[] {
  const check = report.groups.find(entry => entry.vendor === vendor && entry.group === group)
    ?.checks.find(entry => entry.dimension === 'ntp');
  expect(check?.variants).toHaveLength(1);
  expect(check?.variants[0]?.devices[0]?.lines.length).toBeGreaterThan(0);
  return check!.variants[0]!.values;
}

function checkPolicy(report: ConsistencyReport, policy: object, exitCode: 0 | 1 | 2, mode: 'selected' | 'merged' = 'selected') {
  const { document, result, preview } = previewPolicy(report, parsePolicyDocument(JSON.stringify(policy)), mode);
  writeFileSync(join(root, 'policy.json'), JSON.stringify(document, null, 2));
  const cli = run('--consistency-policy', 'policy.json');
  expect(cli.consistency).toEqual(report);
  expect(cli.consistencyPolicy).toEqual(serializePolicyResult(result));
  const { rows, ...impact } = preview.impact;
  expect(cli.policyImpact).toEqual({ ...impact, rows: rows.map(({ source: _source, ...row }) => row) });
  expect(cli.exitCode).toBe(exitCode);
  expect(impact.exitCode).toBe(exitCode);
  return preview.impact;
}

test('the exported policy document and CLI gate agree across all six platforms, including group overrides and gaps', () => {
  const { consistency } = run('--peer-group-by', 'directory', '--consistency');
  expect(consistency.groups).toHaveLength(12);
  const platforms = Object.fromEntries(vendors.map(vendor => {
    const campusNtp = setting(consistency, vendor, 'campus');
    const branchNtp = setting(consistency, vendor, 'branch');
    expect(campusNtp).toEqual([baseline]);
    expect(branchNtp).toEqual([branch]);
    return [vendor, { expected: { ntp: campusNtp }, groups: { branch: { ntp: branchNtp } } }];
  }));
  const document = { version: 2, grouping: { by: 'directory' }, platforms };
  const pass = checkPolicy(consistency, document, 0);
  expect(pass).toMatchObject({ status: 'pass', devices: 12, matched: 12, mismatched: 0, unassessed: 0, untargeted: 0, gaps: [] });
  expect(pass.rows).toHaveLength(12);

  const ios = platforms['cisco-ios']!;
  const mismatch = checkPolicy(consistency, {
    ...document, platforms: { ...platforms, 'cisco-ios': { ...ios, groups: {} } },
  }, 1);
  expect(mismatch).toMatchObject({ status: 'mismatch', matched: 11, mismatched: 1, unassessed: 0, gaps: [] });

  const incomplete = checkPolicy(consistency, {
    ...document, platforms: { ...platforms, 'cisco-ios': { ...ios, groups: { missing: { ntp: [branch] } } } },
  }, 2);
  expect(incomplete).toMatchObject({
    status: 'incomplete', matched: 11, mismatched: 1, unassessed: 0,
    gaps: [{ vendor: 'cisco-ios', group: 'missing', reason: 'no eligible captures for the expected peer group' }],
  });

  const v1 = checkPolicy(run('--consistency').consistency, {
    version: 1, vendor: 'mikrotik-routeros', expected: { ntp: setting(consistency, 'mikrotik-routeros', 'campus') },
  }, 1);
  expect(v1).toMatchObject({ status: 'mismatch', devices: 2, matched: 1, mismatched: 1, unassessed: 0, untargeted: 10, gaps: [] });
}, 60000);

test('hierarchy enforcement reports the winning scope across six platforms in serial and parallel', () => {
  const members: HierarchyMember[] = ['campus', 'branch'].flatMap(site => vendors.map(vendor => ({
    vendor, site, role: 'access', path: site + '/' + vendor + (vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg'),
  })));
  const campusIos = members.find(member => member.vendor === 'cisco-ios' && member.site === 'campus')!;
  const branchIos = members.find(member => member.vendor === 'cisco-ios' && member.site === 'branch')!;
  const { vendor, site, role, path } = campusIos;
  const rules: HierarchyRule[] = [
    { expected: { ntp: [baseline] } },
    { vendor, expected: { ntp: [branch] } },
    { vendor, site, expected: { ntp: [baseline] } },
    { vendor, site, role, expected: { dns: [] } },
    { vendor, site, role, path, expected: { syslog: [] } },
    ...vendors.filter(other => other !== vendor).map(other => ({
      vendor: other, site: 'branch', expected: { ntp: [branch] },
    })),
  ];
  function writeHierarchy(overrides: { members?: HierarchyMember[]; rules?: HierarchyRule[] } = {}) {
    writeFileSync(join(root, 'hierarchy.json'), JSON.stringify({ version: 3, members, rules, ...overrides }));
  }

  writeHierarchy();
  const gate = ['--consistency-policy', 'hierarchy.json'];
  const serial = run(...gate);
  const parallel = run(...gate, '--jobs', '3');
  for (const key of ['consistency', 'consistencyPolicy', 'policyImpact'] as const) expect(parallel[key]).toEqual(serial[key]);
  expect(serial.exitCode).toBe(0);
  expect(parallel.exitCode).toBe(0);
  expect(serial.policyImpact).toMatchObject({ status: 'pass', devices: 12, matched: 12 });
  const policy = serial.consistencyPolicy;
  if (!policy || policy.version !== 3) throw new Error('Missing hierarchy policy');
  expect(policy).not.toHaveProperty('platforms');
  expect(policy).not.toHaveProperty('grouping');
  expect(policy.checks).toEqual(expect.arrayContaining([
    { vendor, path, dimension: 'ntp', expected: [baseline], hierarchyScope: 'site' },
    { vendor, path, dimension: 'dns', expected: [], hierarchyScope: 'role' },
    { vendor, path, dimension: 'syslog', expected: [], hierarchyScope: 'device' },
    { vendor, path: branchIos.path, dimension: 'ntp', expected: [branch], hierarchyScope: 'vendor' },
    { vendor: 'arista-eos', path: 'campus/arista-eos.cfg', dimension: 'ntp', expected: [baseline], hierarchyScope: 'global' },
  ]));
  const humanGate = () => Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, '-R', '--fail-on', 'never',
    '-f', 'human', ...gate], { cwd: root });
  const complete = humanGate();
  expect(complete.exitCode).toBe(0);
  expect(complete.stdout.toString()).toContain('Peer comparison by platform · independent of policy membership');
  expect(complete.stdout.toString()).toContain('12 of 12 policy members targeted · 0 unchecked (no requirements)');
  writeHierarchy({ rules: [{ ...campusIos, expected: { ntp: [baseline] } }] });
  const partial = humanGate();
  expect(partial.exitCode).toBe(0);
  expect(partial.stdout.toString()).toContain('Targeted checks match');
  expect(partial.stdout.toString()).toContain('1 of 12 policy members targeted · 11 unchecked (no requirements)');
  expect(run(...gate).policyImpact).toMatchObject({ devices: 1, matched: 1, untargeted: 11, status: 'pass' });
  writeHierarchy({ rules: [] });
  const empty = humanGate();
  expect(empty.exitCode).toBe(0);
  expect(empty.stdout.toString()).toContain('Warning · No eligible device has a setting requirement');
  expect(empty.stdout.toString()).not.toMatch(/policy · pass|Policy impact · pass/);
  expect(run(...gate).policyImpact).toMatchObject({ devices: 0, matched: 0, untargeted: 12, status: 'pass' });
  writeHierarchy();
  const devices = members.map(({ path: name, site, role }, index) => ({ path: name, site, role, deviceId: 'id-' + index }));
  writeFileSync(join(root, 'hierarchy-inventory.json'), JSON.stringify({ devices }));
  const inventory = ['--inventory', 'hierarchy-inventory.json'];
  expect(run(...gate, ...inventory).exitCode).toBe(0);
  writeFileSync(join(root, 'hierarchy-inventory.json'), JSON.stringify({ devices: devices.map((device, index) =>
    index === 0 ? { ...device, site: 'incorrect' } : device) }));
  const invalidInventory = Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, ...gate, ...inventory], { cwd: root });
  expect(invalidInventory.exitCode).toBe(2);
  expect(invalidInventory.stderr.toString()).toContain('--inventory must match version 3 policy');

  writeHierarchy({ rules: rules.map(rule => rule.role && !rule.path ? { ...rule, expected: { dns: ['192.0.2.3'] } } : rule) });
  const mismatch = run(...gate);
  expect(mismatch.exitCode).toBe(1);
  expect(mismatch.consistencyPolicy?.mismatches).toEqual([expect.objectContaining({ vendor, group: path, dimension: 'dns', hierarchyScope: 'role' })]);
  const human = humanGate();
  expect(human.stdout.toString()).toContain('Global → Vendor → Site → Role → Device');
  expect(human.stdout.toString()).toContain('Role expectation (campus / access)');

  writeHierarchy({ members: members.map(member => member.path === 'campus/arista-eos.cfg'
    ? { ...member, vendor: 'juniper-junos' } : member) });
  const wrongDevice = run(...gate);
  expect(wrongDevice.exitCode).toBe(2);
  expect(wrongDevice.consistencyPolicy?.unassessed).toEqual(expect.arrayContaining([
    expect.objectContaining({ deviceId: 'campus/arista-eos.cfg', reason: expect.stringMatching(/vendor|platform/i) }),
  ]));

  writeHierarchy({ members: members.map(member => member.path === 'campus/arista-eos.cfg'
    ? { ...member, path: 'campus/absent.cfg' } : member) });
  const missingMember = run(...gate);
  expect(missingMember.exitCode).toBe(2);
  expect(missingMember.consistencyPolicy?.unassessed).toEqual(expect.arrayContaining([
    expect.objectContaining({ deviceId: 'campus/arista-eos.cfg', reason: expect.stringContaining('unique configured hierarchy member') }),
    expect.objectContaining({ deviceId: 'campus/absent.cfg', reason: expect.stringContaining('missing') }),
  ]));
}, 60_000);

test('individual mismatch and unassessed lines identify the enforcing level', () => {
  const member = { vendor: 'cisco-ios' as const, path: 'sw.cfg', site: 'Sydney', role: 'access' };
  const policy = compileHierarchy({
    version: 3, members: [member], rules: [
      { expected: { syslog: ['1.1.1.1'], aaa: [] }, enforced: ['syslog', 'aaa'] },
      { ...member, expected: { syslog: [] } },
    ],
  });
  const absent = { values: [], lines: [] };
  const report = analyzePeerPolicy([{
    ...member, deviceId: member.path, profile: { ntp: absent, dns: absent, syslog: absent, aaa: null, managementAcl: null },
  }], policy);
  const lines = formatDirectoryPeerPolicy(evaluatePeerPolicy(report, policy)).split('\n');
  expect(lines.find(line => line.includes('Mismatch ·'))).toContain('expected 1.1.1.1 (Global · Enforced)');
  expect(lines.find(line => line.includes('Unassessed ·'))).toContain('Global expectation · Enforced');
});

test('site precedence and enforcement explain the effective check across all six platforms', () => {
  const members = ['campus', 'branch'].flatMap(site => vendors.map(vendor => ({
    vendor, site, role: 'access', path: site + '/' + vendor + (vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg'),
  })));
  const rules = members.flatMap(({ vendor, site, role, path }) => [
    { vendor, site, role, expected: { ntp: ['192.0.2.99'] } },
    { vendor, site, expected: { ntp: [site === 'campus' ? baseline : branch] }, ...(site === 'campus' && { enforced: ['ntp'] }) },
    ...(site === 'campus' ? [{ vendor, site, role, path, expected: { ntp: [] } }] : []),
  ]);
  const gate = ['--consistency-policy', 'priority.json'];
  const save = (precedence?: string) => writeFileSync(join(root, 'priority.json'), JSON.stringify({ version: 3, members, rules, precedence }));
  save('site-wins');
  const { consistencyPolicy: policy, exitCode, policyImpact } = run(...gate);
  if (policy?.version !== 3) throw new Error('Missing hierarchy policy');
  expect(exitCode).toBe(0);
  expect(policyImpact).toMatchObject({ matched: 12, mismatched: 0 });
  expect(policy.precedence).toBe('site-wins');
  expect(policy.hierarchyOrder).toEqual(['global', 'vendor', 'role', 'site', 'device']);
  expect(policy.checks).toHaveLength(members.length);
  for (const { vendor, site, path } of members) {
    const locked = site === 'campus';
    expect(policy.checks.find(check => check.path === path)).toEqual({
      vendor, path, dimension: 'ntp', expected: [locked ? baseline : branch], hierarchyScope: 'site',
      enforced: locked, overriddenScopes: ['role'], blockedScopes: locked ? ['device'] : [],
    });
  }
  expect(run(...gate, '--jobs', '2').consistencyPolicy).toEqual(policy);
  const human = Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, '-R', '--fail-on', 'never',
    '-f', 'human', ...gate], { cwd: root });
  expect(human.exitCode).toBe(0);
  expect(human.stdout.toString()).toContain('Global → Vendor → Role → Site → Device');
  expect(human.stdout.toString()).toContain('Site expectation (campus) · Enforced · Overrides Role · Blocks Device');

  save();
  const fallback = run(...gate);
  expect(fallback.exitCode).toBe(1);
  expect(fallback.policyImpact).toMatchObject({ matched: 6, mismatched: 6 });
  expect(fallback.consistencyPolicy).toMatchObject({ precedence: 'role-wins' });
  if (fallback.consistencyPolicy?.version !== 3) throw new Error('Missing hierarchy policy');
  expect(fallback.consistencyPolicy.checks.find(check => check.path === 'campus/cisco-ios.cfg')).toMatchObject({
    hierarchyScope: 'site', enforced: true, blockedScopes: ['role', 'device'], overriddenScopes: [],
  });
}, 60_000);

test('autofill only proposes unset majorities and the saved weak selections match the CLI', () => {
  for (const [vendor, config] of Object.entries(captures)) {
    const ext = vendor === 'mikrotik-routeros' ? '.rsc' : '.cfg';
    for (const n of [2, 3]) {
      const data = config.join('\n').replaceAll('-I', '-' + n).replace('ADDRESS', n === 2 ? baseline : branch);
      writeFileSync(join(fleet, 'campus', vendor + '-' + n + ext), data + '\n');
    }
  }
  const report = run('--peer-group-by', 'directory').consistency;
  const grouped = { version: 2 as const, grouping: { by: 'directory' as const }, platforms: {} };
  const proposal = previewPolicy(report, grouped, 'merged');
  expect(proposal.preview.weakCount).toBe(6);
  expect(proposal.preview.rows.filter(row => row.dimension === 'ntp')).toHaveLength(6);
  expect(grouped.platforms).toEqual({});
  expect(checkPolicy(report, grouped, 1, 'merged')).toMatchObject({
    devices: 18, matched: 12, mismatched: 6, untargeted: 6, unassessed: 0,
  });
  const v1 = { version: 1, vendor: 'cisco-ios', expected: { ntp: [branch] } };
  const single = checkPolicy(run('--consistency').consistency, v1, 1, 'merged');
  expect(single.rows.find(row => row.dimension === 'ntp')).toMatchObject({ source: 'platform', matched: 2, mismatched: 2 });
}, 60000);
