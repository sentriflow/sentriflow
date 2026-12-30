import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  parsePolicyDocument,
  type ConsistencyPolicyResult, type ConsistencyReport, type ConsistencyVendor, type PeerPolicyResult, type PolicyImpact,
} from '@sentriflow/core';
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
    consistencyPolicy?: ConsistencyPolicyResult | PeerPolicyResult;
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
  expect(cli.consistencyPolicy).toEqual(result);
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
