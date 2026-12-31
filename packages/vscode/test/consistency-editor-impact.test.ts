import { expect, test } from 'bun:test';
import {
  analyzeConsistency, analyzePeerPolicy, compileHierarchy, consistencyDimensions, consistencyVendors, noticeKeysFor,
  type ConsistencyDevice, type ConsistencyPolicy, type ConsistencyProfile, type ConsistencyVendor, type PeerPolicy,
} from '@sentriflow/core';
import { editPolicy, editorImpact, editorReport } from '../src/consistency/editorModel';
import type { EditorTarget } from '../src/consistency/editorTypes';

const vendor = 'cisco-ios';
const target: EditorTarget = { vendor, group: 'campus', scope: 'group', dimension: 'dns' };
const empty = { values: [], lines: [] };
const profile = (entries: Partial<ConsistencyProfile> = {}): ConsistencyProfile =>
  ({ ntp: empty, dns: empty, syslog: empty, aaa: empty, managementAcl: empty, ...entries });
const address = (ip: string, line: number) => ({ values: [ip], lines: [line] });

test('550 switches distinguish a new site requirement from a replacement that leaves all 405 mismatches in place', () => {
  const members = Array.from({length:550}, (_, index) => {
    const site = index < 405 ? 'campus' : 'branch';
    return {vendor, site, role:'access', path:site + '/access/sw-' + index + '.cfg'} as const;
  });
  const devices: ConsistencyDevice[] = members.map(({path}) => ({vendor, path, deviceId:path, profile:profile({syslog:address('192.0.2.1', 12)})}));
  const site: EditorTarget = {...target, dimension:'syslog', group:members[0]!.path, hierarchyScope:'site'};
  const blank = compileHierarchy({version:3, members, rules:[]});
  const report = analyzePeerPolicy(devices, blank);
  const draft = editPolicy(blank, site, {mode:'exact', text:'1.1.1.1\n2.2.2.2'});
  const added = editorImpact(report, blank, draft, 'syslog', site, devices);
  expect(added.settingBefore).toMatchObject({mismatched:0, untargeted:550});
  expect(added.rows.filter(row => row.requirementChanged)).toHaveLength(405);
  expect(added.settingAfter).toMatchObject({mismatched:405, untargeted:145});
  expect(added.before).toEqual(added.settingBefore);
  expect(added.after).toEqual(added.settingAfter);
  const existing = editPolicy(blank, site, {mode:'exact', text:'192.0.2.10'});
  const changed = editorImpact(report, existing, draft, 'syslog', site, devices);
  expect(changed.before).toEqual(changed.after);
  expect(changed.settingBefore).toEqual(changed.settingAfter);
  expect(changed.rows.filter(row => row.requirementChanged)).toHaveLength(405);
  expect(changed.rows.find(row => row.deviceId === site.group)).toMatchObject({
    prior:{expected:['192.0.2.10']}, expected:['1.1.1.1', '2.2.2.2'], settingBefore:'mismatched', settingAfter:'mismatched',
  });
  expect(changed.rows.some(row => row.deviceId.startsWith('branch/') && row.requirementChanged)).toBe(false);
  expect(editorImpact(report, draft, draft, 'syslog', site, devices).rows.some(row => row.requirementChanged)).toBe(false);
});

test('404 switches can resolve 40 DNS discrepancies without changing a single whole-policy result', () => {
  const devices: ConsistencyDevice[] = Array.from({ length: 404 }, (_, i) => ({
    deviceId: 'sw-' + i, vendor, group: i < 40 ? 'campus' : 'branch',
    profile: profile({ ntp: address(i < 40 ? 'time.old' : 'time.valid', 9), dns: address(i < 40 ? '192.0.2.53' : '192.0.2.54', 4) }),
  }));
  const baseline: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {
    [vendor]: { expected: { ntp: ['time.valid'], dns: ['192.0.2.54'] }, groups: {} },
  } };
  const draft = structuredClone(baseline);
  draft.platforms[vendor]!.groups.campus = { dns: ['192.0.2.53'] };
  const report = analyzeConsistency(devices);
  const result = editorImpact(report, baseline, draft, 'dns', target);
  expect(result.before).toEqual(result.after);
  expect(result.after).toMatchObject({ matched: 364, mismatched: 40, exitCode: 1 });
  expect(result.settingBefore).toMatchObject({ matched: 364, mismatched: 40, exitCode: 1 });
  expect(result.settingAfter).toMatchObject({ matched: 404, mismatched: 0, exitCode: 0 });
  expect(result.rows.filter(row => row.settingBefore === 'mismatched' && row.settingAfter === 'matched')).toHaveLength(40);
  expect(result.rows.find(row => row.deviceId === 'sw-0')).toMatchObject({
    before: 'mismatched', after: 'mismatched', settingBefore: 'mismatched', settingAfter: 'matched',
    settingLines: [4], lines: [9], issueSetting: 'NTP servers',
  });
  expect(result.overview.find(row => row.dimension === 'dns')).toEqual({
    dimension: 'dns', source: 'group', values: ['192.0.2.53'], matched: 40, mismatched: 0, unassessed: 0, total: 40,
  });
  const branch = editorImpact(report, baseline, draft, 'dns', { ...target, group: 'branch' });
  expect(branch.overview.find(row => row.dimension === 'dns')).toMatchObject({
    source: 'platform', values: ['192.0.2.54'], total: 364, matched: 364,
  });
});

test('distinguishes lost coverage, absent requirements and incomplete observations within one group', () => {
  const devices: ConsistencyDevice[] = [
    { deviceId: 'absent', vendor, group: 'campus', profile: profile() },
    { deviceId: 'unknown', vendor, group: 'campus', profile: profile({
      dns: null, issues: { dns: { reason: 'Unknown DNS syntax.', lines: [6] } },
    }) },
    { deviceId: 'unavailable', excluded: 'Missing file.' },
  ];
  const policy: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {
    [vendor]: { expected: { ntp: [] }, groups: { campus: { dns: [] } } },
  } };
  const cleared = structuredClone(policy);
  delete cleared.platforms[vendor]!.groups.campus;
  const report = analyzeConsistency(devices);
  const added = editorImpact(report, cleared, policy, 'dns', target);
  expect(added.rows.every(row => row.requirementChanged)).toBe(true);
  expect(added.settingAfter).toEqual({ matched: 1, mismatched: 0, unassessed: 1, untargeted: 0, gaps: 1, exitCode: 2 });
  expect(added.overview.find(row => row.dimension === 'dns')).toMatchObject({
    values: [], source: 'group', matched: 1, unassessed: 1, total: 2,
  });
  expect(added.rows.find(row => row.deviceId === 'unknown')).toMatchObject({
    settingAfter: 'unassessed', settingReason: 'Unknown DNS syntax.', settingLines: [6],
  });
  const removed = editorImpact(report, policy, cleared, 'dns', target);
  expect(removed.rows.every(row => row.requirementChanged)).toBe(true);
  expect(removed.settingAfter.untargeted).toBe(2);
  expect(removed.after.untargeted).toBe(0);
  expect(removed.rows.every(row => row.after === 'matched' && row.settingAfter === 'unchecked')).toBe(true);
  expect(removed.overview.find(row => row.dimension === 'dns')).toMatchObject({ source: 'unchecked', total: 2 });
});

test('overview includes all supported requirements and omits unsupported checks on all six platforms', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  const devices = vendors.map(vendor => ({ vendor, deviceId: vendor, group: 'campus', profile: profile({
    aaaAuthentication: empty, aaaAuthorization: empty, snmpSecurity: empty,
  }) }));
  const report = analyzeConsistency(devices);
  const policy: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {} };
  for (const vendor of vendors) {
    policy.platforms[vendor] = { expected: { aaaAuthentication: [], snmpSecurity: [] }, groups: { campus: { aaaAuthorization: [] } } };
  }
  for (const vendor of vendors) {
    const { overview } = editorImpact(report, policy, policy, 'dns', { ...target, vendor });
    expect(overview.map(row => row.dimension)).toEqual(consistencyDimensions(vendor));
    expect(overview.find(row => row.dimension === 'aaaAuthentication')).toMatchObject({ source: 'platform', matched: 1 });
    expect(overview.find(row => row.dimension === 'aaaAuthorization')).toMatchObject({ source: 'group', matched: 1 });
    expect(overview.find(row => row.dimension === 'snmpSecurity')).toMatchObject({ source: 'platform', matched: 1 });
  }
  const impact = editorImpact(report, policy, policy, 'managementAcl', { ...target, dimension: 'managementAcl' });
  expect(impact.settingAfter.untargeted).toBe(1);
  expect(impact.after.matched).toBe(6);
  expect(impact.rows).toHaveLength(6);
});

test('a matching VTY binding can separately have missing and undefined ACL evidence', () => {
  const requirement = ['vty 5-15 ipv4 20'];
  const policy: ConsistencyPolicy = { version: 1, vendor, expected: { managementAcl: requirement } };
  const report = analyzeConsistency([{ deviceId: 'access-01', vendor, profile: profile({
    managementAcl: { values: requirement, lines: [15] },
    vtyIssues: [
      { kind: 'missing', range: '0-4', reason: 'No binding.', lines: [8] },
      { kind: 'undefined', range: '5-15', reason: 'Undefined ACL.', family: 'ipv4', acl: '20', lines: [15] },
    ],
  }) }]);
  const { rows } = editorImpact(report, policy, policy, 'managementAcl');
  expect(rows[0]).toMatchObject({
    settingAfter: 'matched', settingLines: [15], vtyIssues: [
      { kind: 'missing', range: '0-4', lines: [8] },
      { kind: 'undefined', range: '5-15', lines: [15], acl: '20' },
    ],
  });
  expect(editorImpact(report, policy, policy, 'dns').rows[0]?.vtyIssues).toBeUndefined();
});

const noticeDevice = (hostname: string, group: string): ConsistencyDevice => {
  const noticeKeys = noticeKeysFor('Restricted access to ' + hostname + '\nSite: ' + group, hostname);
  return { deviceId: hostname, vendor, path: group + '/' + hostname + '.cfg',
    profile: profile({ hostname, loginBanner: { values: [noticeKeys.exact], lines: [7], noticeKeys } }) };
};

test('v1 recomputes comparison keys locally and reports unavailable keys as unassessed', () => {
  const devices = [noticeDevice('edge-1', 'admin'), noticeDevice('edge-2', 'admin')];
  const keys = devices[0]!.profile!.loginBanner!.noticeKeys!;
  const baseline: ConsistencyPolicy = { version: 1, vendor, expected: { loginBanner: [keys.exact!] } };
  const draft: ConsistencyPolicy = { version: 1, vendor, expected: { loginBanner: [keys.hostname!] } };
  const report = analyzeConsistency(devices);
  const result = editorImpact(report, baseline, draft, 'loginBanner', undefined, devices);
  expect(result.settingBefore).toMatchObject({ matched: 1, mismatched: 1 });
  expect(result.settingAfter).toMatchObject({ matched: 2, unassessed: 0, exitCode: 0 });
  expect(result.after).toEqual(result.settingAfter);
  expect(result.rows[1]).toMatchObject({ observed: [keys.hostname], expected: [keys.hostname], settingLines: [7] });
  expect(JSON.stringify(result)).not.toContain('Restricted access');
  expect(editorImpact(report, baseline, draft, 'loginBanner').after).toMatchObject({ unassessed: 2, exitCode: 2 });
  expect(editorReport(report, baseline, devices)).toBe(report);
  delete devices[1]!.profile!.loginBanner!.noticeKeys;
  expect(editorImpact(report, baseline, draft, 'loginBanner', undefined, devices).rows[1]).toMatchObject({
    settingAfter: 'unassessed', settingLines: [7], settingReason: 'The selected notice comparison is unavailable.',
  });
});

test('v2 uses per-group notice overrides even after moving the editor to another setting', () => {
  const devices = [noticeDevice('a', 'campus'), noticeDevice('b', 'campus'), noticeDevice('c', 'branch')];
  const keys = devices[0]!.profile!.loginBanner!.noticeKeys!;
  const baseline: PeerPolicy = { version: 2, grouping: { by: 'directory' }, platforms: {
    [vendor]: { expected: { loginBanner: [keys.exact!], dns: [] }, groups: {} },
  } };
  const draft = structuredClone(baseline);
  draft.platforms[vendor]!.groups.campus = { loginBanner: [keys['hostname+fields']!] };
  const report = analyzePeerPolicy(devices, baseline);
  expect(editorReport(report, draft, devices)).toEqual(analyzePeerPolicy(devices, draft));
  const result = editorImpact(report, baseline, draft, 'dns', target, devices);
  expect(result.before).toMatchObject({ matched: 1, mismatched: 2 });
  expect(result.after).toMatchObject({ matched: 2, mismatched: 1, exitCode: 1 });
  expect(result.settingAfter).toMatchObject({ matched: 3, mismatched: 0, exitCode: 0 });
  expect(result.overview.find(row => row.dimension === 'loginBanner')).toMatchObject({
    matched: 2, source: 'group', values: [keys['hostname+fields']],
  });
  expect(report.groups[1]?.checks.find(check => check.dimension === 'loginBanner')?.noticeMode).toBe('exact');
});
