import { expect, test } from 'bun:test';
import { strFromU8, unzipSync } from 'fflate/browser';
import { noticeKeysFor } from '../../core/src/consistency/notices';
import { analyzePeerPolicy, parsePeerPolicy } from '../../core/src/consistency/peer-policy';
import { renderFleetHtml } from '../src/fleet-html';
import { renderFleetXlsx } from '../src/xlsx';
import { analyzeConsistency } from '../../core/src/consistency/analyze';
import { compareConsistencyCheck, evaluateConsistencyPolicy } from '../../core/src/consistency/policy';
import type { ConsistencyDevice, ConsistencyProfile } from '../../core/src/consistency/types';
import { buildFleetReport } from '../src/fleet';

function peer(id: string, primary: boolean, group = 'Confidential peers'): ConsistencyDevice {
  const profile: ConsistencyProfile = {
    ntp: { values: [primary ? '192.0.2.11' : '192.0.2.22'], lines: [12] },
    dns: { values: [], lines: [] },
    syslog: { values: ['192.0.2.3'], lines: [2] },
    aaa: primary ? { values: ['tacacs+ 192.0.2.7'], lines: [6] } : null,
    managementAcl: { values: ['vty 5-15 ipv4 SENSITIVE'], lines: [15] },
    issues: { aaa: { lines: [7], reason: 'Private diagnostic' } },
    vtyIssues: [
      { kind: 'missing', range: '0-4', reason: 'Missing ACL on VTY 0–4.', lines: [9] },
      { kind: 'undefined', range: '5-15', family: 'ipv4', acl: 'SENSITIVE', reason: 'Undefined ACL SENSITIVE.', lines: [15] },
    ],
  };
  return { deviceId: id, group, vendor: 'cisco-ios', profile };
}

const report = analyzeConsistency([peer('alpha', true), peer('beta', true), peer('gamma', false)]);
const expected = { ntp: ['192.0.2.22'], dns: [], managementAcl: ['vty 5-15 ipv4 SENSITIVE'] };

test('fleet review separates exceptions from drift, absence and gaps on a matching binding', () => {
  const previous = JSON.stringify(report);
  const result = buildFleetReport({ report, audience: 'internal', expected, paths: new Map([['gamma', 'access/site.cfg']]) });
  expect(result).toMatchObject({ devices: 3, groups: 1, outlierDevices: 1, mismatchDevices: 2,
    gapDevices: 3, expectedSettings: 3, policyStatus: 'Mismatch' });
  expect(result.summary[0]).toMatchObject({ status: 'Weak agreement', majorityCount: 2, matches: 1, mismatches: 2, outliers: 1 });
  expect(result.summary[1]).toMatchObject({ majority: 'No explicit setting', expected: 'No explicit setting', matches: 3 });
  expect(result.summary[3]).toMatchObject({ compared: 2, unassessed: 1, status: 'Insufficient evidence' });
  expect(result.summary[4]).toMatchObject({ matches: 3, gapDevices: 3, outliers: 0 });
  expect(result.exceptions).toHaveLength(3);
  expect(result.exceptions[2]).toMatchObject({ device: 'site.cfg', file: 'access/site.cfg', lines: '12',
    observed: '192.0.2.22', majority: '192.0.2.11', peerStatus: 'Outlier', policyStatus: 'Matches' });
  expect(result.gaps.filter(gap => gap.kind === 'Undefined ACL')).toHaveLength(3);
  expect(result.gaps.find(gap => gap.kind === 'Unassessed')).toMatchObject({ lines: '7', reason: 'Private diagnostic' });
  expect(JSON.stringify(report)).toBe(previous);
});

test('one exception per device and setting even if both policy and peer comparison disagree', () => {
  const result = buildFleetReport({ report, audience: 'internal', expected: { ntp: ['192.0.2.11'] } });
  expect(result.exceptions).toHaveLength(1);
  expect(result.exceptions[0]).toMatchObject({ device: 'gamma', peerStatus: 'Outlier', policyStatus: 'Mismatch' });
  expect(result.variants.find(v => v.setting === 'DNS servers')?.policyStatus).toBe('No expectation');
});

test('policy is independent of majority thresholds and incomplete coverage', () => {
  const small = analyzeConsistency([peer('x', true), peer('y', false), peer('z', false, 'Other'),
    { deviceId: 'lost', excluded: 'No capture' }]);
  const result = buildFleetReport({ report: small, audience: 'internal', expected, skipped: 5, discoveryWarnings: 2 });
  expect(result).toMatchObject({ groups: 2, outlierDevices: 0, mismatchDevices: 1, policyStatus: 'Incomplete',
    devices: 3, excluded: 1, skipped: 5, discoveryWarnings: 2 });
  expect(result.gaps.find(gap => gap.device === 'lost')).toMatchObject({ kind: 'Excluded' });
  const empty = buildFleetReport({ report: analyzeConsistency([]), audience: 'internal', expected });
  expect(empty.policyStatus).toBe('Incomplete');
  expect(empty.summary).toHaveLength(3);
  expect(empty.summary[0]).toMatchObject({ expected: '192.0.2.22', compared: 0, status: 'Insufficient evidence' });
  const restricted = buildFleetReport({ report: small, audience: 'anonymised', expected });
  expect(new Set(restricted.summary.filter(row => row.setting === 'NTP servers').map(row => row.expected)).size).toBe(1);
});

test('restricted audiences omit identifiers, diagnostic text and values while keeping policy counts', () => {
  const input = { report: { ...report, excluded: [{ deviceId: 'delta', reason: 'Private reason' }] }, expected,
    paths: new Map([['gamma', 'secret-folder/site.cfg']]), deviceAliases: new Map([['gamma', 'D18']]) };
  for (const audience of ['anonymised', 'executive'] as const) {
    const result = buildFleetReport({ ...input, audience });
    expect(JSON.stringify(result)).not.toMatch(/alpha|beta|gamma|delta|Confidential|Private|secret-folder|site\.cfg|192\.0\.2|SENSITIVE/);
    expect(result.summary[0]).toMatchObject({ matches: 1, mismatches: 2 });
    if (audience === 'executive') {
      expect([result.variants.length, result.exceptions.length, result.gaps.length]).toEqual([0, 0, 0]);
    } else {
      expect(result.exceptions.find(item => item.device === 'D18')).toMatchObject({ lines: '12', policyStatus: 'Matches' });
      expect(result.gaps.some(gap => gap.device === 'D18')).toBe(true);
    }
  }
});

test('absolute source paths never appear in exported fleet data', () => {
  const source = analyzeConsistency([peer('/private/test.cfg', true, 'file:///private/peers'),
    peer('C:\\private\\switch.cfg', false), peer('vscode-remote://private/test.cfg', true),
    peer('router /home/private/data.cfg', true, 'west /home/private/ops'),
    peer('router:C:\\private\\test.cfg', true, 'router:file:///private/secret'),
    peer('router ../private/place', false)]);
  const fleet = buildFleetReport({ report: source, audience: 'internal', expected });
  expect(JSON.stringify(fleet)).not.toContain('private');
  const labels = fleet.variants.flatMap(v => v.members?.map(m => m.device));
  expect(labels).toContain('test.cfg');
  expect(labels).toContain('switch.cfg');
});

test('redacting paths leaves a way to distinguish files with the same hostname', () => {
  const ids = ['/private/east/sw.cfg', '/private/west/sw.cfg'];
  const report = analyzeConsistency(ids.map(id => peer(id, true)));
  const fleet = buildFleetReport({ report, audience: 'internal', hostnames: new Map(ids.map(id => [id, 'Edge'])) });
  const members = fleet.variants.find(v => v.setting === 'NTP servers')?.members ?? [];
  expect(members.map(m => m.device)).toEqual(['Edge', 'Edge']);
  expect(new Set(members.map(m => m.file)).size).toBe(2);
  expect(JSON.stringify(fleet)).not.toContain('private');
});

test('a tied comparison keeps per-variant device membership even with no exceptions', () => {
  const report = analyzeConsistency([peer('one', true), peer('two', true), peer('three', false), peer('four', false)]);
  const fleet = buildFleetReport({ report, audience: 'internal' });
  expect(fleet.exceptions).toHaveLength(0);
  const ntp = fleet.variants.filter(row => row.setting === 'NTP servers');
  expect(ntp.map(row => row.peerStatus)).toEqual(['No majority', 'No majority']);
  expect(ntp[0]?.members).toEqual([
    {device: 'one', file: 'one', lines: '12'}, {device: 'two', file: 'two', lines: '12'},
  ]);
  expect(ntp[1]?.members?.map(member => member.device)).toEqual(['four', 'three']);
});

test('policy evaluation and fleet views agree on exact sets across tied variants and coverage gaps', () => {
  const unknown = peer('unknown', true);
  unknown.profile!.ntp = null;
  unknown.profile!.issues = { ntp: { reason: 'Unsupported setting', lines: [18] } };
  const report = analyzeConsistency([
    peer('one', true), peer('two', true), peer('three', false), peer('four', false), unknown,
    { deviceId: 'excluded', excluded: 'No capture' },
  ]);
  const [ntp, dns, syslog] = report.groups[0]!.checks;
  ntp!.variants[0]!.values = ['192.0.2.11', '192.0.2.10'];
  const expected = { ntp: ['192.0.2.10', '192.0.2.11'], dns: [] };
  const comparison = compareConsistencyCheck(ntp!, expected.ntp);
  expect(comparison).toEqual({ matches: 2, mismatches: 2, variantMatches: [true, false] });
  expect(compareConsistencyCheck(dns!, expected.dns)).toEqual({ matches: 5, mismatches: 0, variantMatches: [true] });
  expect(compareConsistencyCheck(syslog!, undefined)).toBeUndefined();
  const raw = evaluateConsistencyPolicy(report, { version: 1, vendor: 'cisco-ios', expected });
  expect(raw.status).toBe('incomplete');
  expect(raw.mismatches.map(({ deviceId, lines }) => [deviceId, lines])).toEqual([['four', [12]], ['three', [12]]]);
  expect(raw.unassessed.map(({ deviceId }) => deviceId)).toEqual(['excluded', 'unknown']);
  for (const audience of ['internal', 'anonymised'] as const) {
    const fleet = buildFleetReport({ report, expected, audience });
    expect(fleet.policyStatus).toBe('Incomplete');
    expect(fleet.summary[0]).toMatchObject({ status: 'No majority', matches: 2, mismatches: 2, unassessed: 1 });
    expect(fleet.summary[1]).toMatchObject({ matches: 5, mismatches: 0 });
    expect(fleet.summary[2]?.matches).toBeUndefined();
    const policyStatuses = fleet.variants.filter(row => row.setting === 'NTP servers')
      .map(({ policyStatus, count }) => ({ policyStatus, count }));
    expect(policyStatuses).toContainEqual({ policyStatus: 'Matches', count: 2 });
    expect(policyStatuses).toContainEqual({ policyStatus: 'Mismatch', count: 2 });
  }
});

test('internal exports separate hostnames, source paths and inventory identities, even when labels repeat', () => {
  const paths = new Map([['alpha', 'east/first.cfg'], ['beta', 'west/second.cfg'], ['gamma', 'backups\\third.txt']]);
  const hostnames = new Map([['alpha', 'Shared-01'], ['beta', 'Shared-01']]);
  const inventoryIds = new Set(paths.keys());
  const input = { report, expected, paths, hostnames, inventoryIds };
  const fleet = buildFleetReport({ ...input, audience: 'internal' });
  expect(fleet.devices).toBe(3);
  expect(fleet.outlierDevices).toBe(1);
  expect(fleet.mismatchDevices).toBe(2);
  const labels = [
    { device: 'Shared-01', file: 'east/first.cfg', inventoryId: 'alpha' },
    { device: 'Shared-01', file: 'west/second.cfg', inventoryId: 'beta' },
    { device: 'third.txt', file: 'backups\\third.txt', inventoryId: 'gamma' },
  ];
  const members = fleet.variants.filter(v => v.setting === 'NTP servers').flatMap(v => v.members);
  expect(members).toMatchObject(labels);
  expect(fleet.exceptions).toMatchObject(labels);
  expect(fleet.gaps.filter(g => g.kind === 'Undefined ACL')).toMatchObject(labels);
  for (const audience of ['anonymised', 'executive'] as const) {
    const restricted = buildFleetReport({ ...input, audience });
    expect(JSON.stringify(restricted)).not.toMatch(/Shared-01|third\.txt|alpha|beta|gamma|inventoryId|first\.cfg|second\.cfg/);
  }
});

test('exclusions and absent hostnames use the basename without dropping the relative source path', () => {
  const report = analyzeConsistency([peer('east/leaf.cfg', false), peer('west/leaf.cfg', true),
    { deviceId: 'west/unreadable.txt', excluded: 'unreadable' }]);
  const fleet = buildFleetReport({ report, audience: 'internal' });
  expect(fleet.devices).toBe(2);
  expect(fleet.variants.filter(v => v.setting === 'NTP servers').flatMap(v => v.members)).toMatchObject([
    { device: 'leaf.cfg', file: 'west/leaf.cfg' }, { device: 'leaf.cfg', file: 'east/leaf.cfg' },
  ]);
  expect(fleet.gaps.find(row => row.kind === 'Excluded')).toMatchObject({
    device: 'unreadable.txt', file: 'west/unreadable.txt',
  });
});

test('mixed reports keep expectations per platform and account for a missing policy platform', () => {
  const mixed = analyzeConsistency([peer('ios', true), { ...peer('eos', false), vendor: 'arista-eos' }]);
  const expectedByVendor = { 'cisco-ios': { ntp: ['192.0.2.11'] }, 'arista-eos': { ntp: ['192.0.2.22'] } };
  const full = buildFleetReport({ report: mixed, audience: 'internal', expectedByVendor });
  expect(full).toMatchObject({ devices: 2, groups: 2, policyStatus: 'Matches', expectedSettings: 2, mismatchDevices: 0 });
  expect(full.summary).toHaveLength(9);
  expect(full.summary.filter(row => row.matches === 1)).toHaveLength(2);
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const result = buildFleetReport({ report: mixed, audience,
      expectedByVendor: { 'juniper-junos': { dns: ['203.0.113.53'] } } });
    expect(result.policyStatus).toBe('Incomplete');
    expect(result.summary.at(-1)).toMatchObject({ devices: 0, compared: 0, matches: 0, mismatches: 0 });
    expect(result.summary.at(-1)?.expected).toBeTruthy();
    if (audience !== 'internal') expect(JSON.stringify(result)).not.toMatch(/203\.0\.113|juniper|cisco|arista/);
  }
});

test('an unknown group supplied to the reporting API cannot silently pass a platform policy', () => {
  const mixed = analyzeConsistency([peer('ios', true), { ...peer('other', false), vendor: 'unknown-os' }]);
  const result = buildFleetReport({ report: mixed, audience: 'internal',
    expectedByVendor: { 'cisco-ios': { ntp: ['192.0.2.11'] } } });
  expect(result.policyStatus).toBe('Incomplete');
  expect(result.mismatchDevices).toBe(0);
});

test('all-absent access controls stay in the summary without duplicating gaps until required', () => {
  const peers = ['a', 'b', 'c'].map(id => peer(id, true));
  for (const device of peers) device.profile!.loginBanner = { values: [], lines: [] };
  const report = analyzeConsistency(peers);
  const advisory = buildFleetReport({ report, audience: 'internal' });
  expect(advisory.summary.find(item => item.setting === 'Login banner')).toMatchObject({ compared: 3, gapDevices: 0 });
  const enforced = buildFleetReport({ report, audience: 'internal', expected: { loginBanner: ['sha256:' + 'a'.repeat(64)] } });
  expect(enforced.summary.find(item => item.setting === 'Login banner')).toMatchObject({ mismatches: 3, gapDevices: 3 });
  expect(JSON.stringify(enforced)).not.toContain('a'.repeat(64));
});

test('reports effective group expectations and absent scope without leaking restricted evidence', () => {
  const peers = [
    peer('PRIVATE-DEVICE-a', true, 'PRIVATE-EAST'),
    peer('PRIVATE-DEVICE-b', false, 'PRIVATE-WEST'),
    peer('PRIVATE-DEVICE-c', true, 'PRIVATE-WEST'),
    { ...peer('PRIVATE-DEVICE-d', true, 'PRIVATE-WEST'), excluded: 'PRIVATE-STALE-CAPTURE' },
  ];
  const policy = parsePeerPolicy(JSON.stringify({
    version: 2, grouping: { by: 'inventory' },
    platforms: {
      'cisco-ios': {
        expected: { ntp: ['192.0.2.11'], dns: [] },
        groups: {
          'PRIVATE-WEST': { ntp: [] },
          'PRIVATE-ABSENT': { ntp: ['192.0.2.99'] },
        },
      },
    },
  }));
  const report = analyzePeerPolicy(peers, policy);
  const workbookText = (fleet: ReturnType<typeof buildFleetReport>) =>
    Object.entries(unzipSync(renderFleetXlsx(fleet))).filter(([path]) => path.endsWith('.xml'))
      .map(([, xml]) => strFromU8(xml)).join(' ');
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience });
    expect(fleet).toMatchObject({
      groups: 2, grouping: 'Inventory', devices: 3, excluded: 1, expectedSettings: 6,
      policyStatus: 'Incomplete', mismatchDevices: 2,
    });
    const ntp = fleet.summary.filter(row => row.setting === 'NTP servers');
    expect(ntp).toEqual(expect.arrayContaining([
      expect.objectContaining({ matches: 1, mismatches: 0, expectationSource: 'Platform default' }),
      expect.objectContaining({ matches: 0, mismatches: 2, expectationSource: 'Group override', expected: 'No explicit setting' }),
      expect.objectContaining({ devices: 0, compared: 0, expectationSource: 'Group override', status: 'Insufficient evidence' }),
    ]));
    const html = renderFleetHtml(fleet);
    const xml = workbookText(fleet);
    for (const artifact of [html, xml]) {
      expect(artifact).toContain('Grouped by');
      expect(artifact).toContain('Group override');
      expect(artifact).toContain('Incomplete');
      if (audience === 'internal') {
        expect(artifact).toContain('PRIVATE-ABSENT');
        expect(artifact).toContain('192.0.2.99');
      } else {
        expect(artifact).not.toMatch(/PRIVATE-|192\.0\.2|SENSITIVE/);
        expect(artifact).toContain('No eligible group');
      }
    }
  }
});

test('version 2 treats discovery warnings as incomplete even when observed checks match', () => {
  const policy = parsePeerPolicy(JSON.stringify({
    version: 2, grouping: { by: 'platform' }, platforms: { 'cisco-ios': { expected: { ntp: ['192.0.2.11'] } } },
  }));
  const report = analyzePeerPolicy([peer('a', true), peer('b', true)], policy);
  const fleet = buildFleetReport({ report, peerPolicy: policy, audience: 'internal', discoveryWarnings: 1 });
  expect(fleet).toMatchObject({ policyStatus: 'Incomplete', discoveryWarnings: 1, mismatchDevices: 0 });
  expect(fleet.summary.find(row => row.setting === 'NTP servers')).toMatchObject({ matches: 2, mismatches: 0 });
});

test('shows requested settings when a comparison is unavailable in an eligible group', () => {
  const full = analyzeConsistency([peer('a', true), peer('b', true)]);
  const report = {
    ...full,
    groups: full.groups.map(group => ({ ...group, checks: group.checks.filter(check => check.dimension !== 'ntp') })),
  };
  const fleet = buildFleetReport({ report, audience: 'internal', expected: { ntp: ['192.0.2.11'] } });
  expect(fleet).toMatchObject({ policyStatus: 'Incomplete', gapDevices: 2 });
  expect(fleet.summary.find(row => row.setting === 'NTP servers')).toMatchObject({
    devices: 2, compared: 0, unassessed: 2, status: 'Insufficient evidence', expected: '192.0.2.11', gapDevices: 2,
  });
  expect(fleet.gaps.filter(gap => gap.setting === 'NTP servers').map(gap => gap.kind)).toEqual(['Unassessed', 'Unassessed']);
});

test('version 3 XLSX and HTML show the winning scope for present and absent members', () => {
  const vendor = 'cisco-ios';
  const site = 'PRIVATE-SITE';
  const role = 'PRIVATE-ROLE';
  const path = 'PRIVATE-SITE/capture.cfg';
  const policy = parsePeerPolicy(JSON.stringify({
    version: 3, members: [{ vendor, site, role, path }, { vendor, site, role, path: 'PRIVATE-ABSENT.cfg' }],
    rules: [
      { expected: { ntp: ['192.0.2.11'] } },
      { vendor, expected: { syslog: ['192.0.2.3'] } },
      { vendor, site, expected: { dns: [] } },
      { vendor, site, role, expected: { managementAcl: ['vty 5-15 ipv4 SENSITIVE'] } },
      { vendor, site, role, path, expected: { ntp: [] } },
    ],
  }));
  const report = analyzePeerPolicy([{ ...peer('PRIVATE-HOST', true), path }], policy);
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience });
    expect(fleet).toMatchObject({ grouping: 'Policy members', policyStatus: 'Incomplete' });
    expect(fleet.summary).toEqual(expect.arrayContaining([
      expect.objectContaining({ devices: 1, setting: 'NTP servers', expectationSource: 'Device', expected: 'No explicit setting' }),
      expect.objectContaining({ devices: 1, expectationSource: 'Vendor' }),
      expect.objectContaining({ devices: 1, expectationSource: 'Site' }),
      expect.objectContaining({ devices: 1, expectationSource: 'Role' }),
      expect.objectContaining({ devices: 0, setting: 'NTP servers', expectationSource: 'Global' }),
    ]));
    const workbook = Object.entries(unzipSync(renderFleetXlsx(fleet))).filter(([file]) => file.endsWith('.xml'));
    for (const artifact of [renderFleetHtml(fleet), workbook.map(([, xml]) => strFromU8(xml)).join(' ')]) {
      expect(artifact).toMatch(/policy members/i);
      expect(artifact).toContain('Global');
      if (audience !== 'internal') expect(artifact).not.toMatch(/PRIVATE-|192\.0\.2|SENSITIVE/);
    }
  }
});

test('controlled hierarchy exports show order and enforcement without leaking blocked or superseded values', () => {
  const vendor = 'cisco-ios';
  const site = 'PRIVATE-SITE';
  const role = 'PRIVATE-ROLE';
  const path = 'PRIVATE-SITE/device.cfg';
  const policy = parsePeerPolicy(JSON.stringify({
    version: 3, precedence: 'site-wins', members: [{ vendor, site, role, path }, { vendor, site, role, path: 'PRIVATE-ABSENT.cfg' }],
    rules: [
      { vendor, site, role, expected: { ntp: ['192.0.2.98'], dns: ['192.0.2.97'] } },
      { vendor, site, expected: { ntp: ['192.0.2.11'], dns: [] }, enforced: ['dns'] },
      { vendor, site, role, path, expected: { dns: ['192.0.2.99'] } },
    ],
  }));
  const report = analyzePeerPolicy([{ ...peer('PRIVATE-HOST', true), path }], policy);
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience, layoutExcluded: 7 });
    expect(fleet.mismatchDevices).toBe(0);
    expect(fleet.summary).toEqual(expect.arrayContaining([
      expect.objectContaining({ devices: 1, setting: 'DNS servers', expectationSource: 'Site', enforced: true, matches: 1 }),
      expect.objectContaining({ devices: 0, setting: 'DNS servers', expectationSource: 'Site', enforced: true, matches: 0 }),
      expect.objectContaining({ devices: 1, setting: 'NTP servers', expectationSource: 'Site', matches: 1 }),
    ]));
    const html = renderFleetHtml(fleet);
    const workbook = unzipSync(renderFleetXlsx(fleet));
    const sheet = strFromU8(workbook['xl/worksheets/sheet1.xml']!);
    expect(sheet).toContain('ySplit="12"');
    expect(sheet).toContain('autoFilter ref="A12:');
    expect(sheet).toContain('>Enforced<');
    expect(sheet).toContain('>Yes<');
    expect(sheet).toContain('>No<');
    expect(html).toContain('Site · Enforced');
    for (const artifact of [html, Object.values(workbook).map(item => strFromU8(item)).join(' ')]) {
      expect(artifact).toContain('Global → Vendor → Role → Site → Device');
      expect(artifact).not.toMatch(/192\.0\.2\.9[789]/);
      if (audience !== 'internal') expect(artifact).not.toMatch(/PRIVATE-|192\.0\.2|SENSITIVE/);
    }
  }
});

test('version 3 fleet reports preserve membership coverage without setting expectations', () => {
  const path = 'member.cfg';
  const policy = parsePeerPolicy(JSON.stringify({
    version: 3, members: [{ vendor: 'cisco-ios', site: 'campus', role: 'access', path }], rules: [],
  }));
  const missing = buildFleetReport({
    report: analyzePeerPolicy([], policy), peerPolicy: policy, audience: 'internal', policyStatus: 'incomplete',
  });
  expect(missing).toMatchObject({ expectedSettings: 0, policyStatus: 'Incomplete' });
  expect(renderFleetHtml(missing)).toContain('Some policy member evidence was unavailable.');
  expect(renderFleetHtml(missing)).not.toContain('Peer agreement is advisory.');
  const workbook = Object.values(unzipSync(renderFleetXlsx(missing))).map(xml => strFromU8(xml)).join(' ');
  expect(workbook).toContain('Incomplete');

  const present = buildFleetReport({
    report: analyzePeerPolicy([{ ...peer(path, true), path }], policy), peerPolicy: policy, audience: 'internal',
  });
  expect(present).toMatchObject({
    expectedSettings: 0, policyStatus: 'No requirements',
    coverage: { members: 1, targeted: 0, unchecked: 1, unavailable: 0 },
  });
  expect(renderFleetHtml(present)).toContain('All policy members have eligible captures.');
});

test('hierarchical exports separate unchecked members, unavailable captures and unassessed devices', () => {
  const members = ['PRIVATE-a.cfg', 'PRIVATE-b.cfg', 'PRIVATE-c.cfg', 'PRIVATE-missing.cfg'].map(path => ({
    vendor: 'cisco-ios', site: 'PRIVATE-campus', role: 'access', path,
  }));
  const policy = parsePeerPolicy(JSON.stringify({
    version: 3, members, rules: [
      { ...members[0], expected: { dns: [] } },
      { ...members[1], expected: { ntp: ['192.0.2.11'], aaa: ['tacacs+ 192.0.2.7'] } },
    ],
  }));
  const report = analyzePeerPolicy(members.slice(0, 3).map(({ path }, index) => ({
    ...peer(path, index !== 1), path,
  })), policy);
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience });
    expect(fleet).toMatchObject({
      policyStatus: 'Incomplete', mismatchDevices: 1,
      coverage: { members: 4, targeted: 2, unchecked: 1, unavailable: 1, matched: 1, unassessed: 1, mismatched: 0 },
    });
    expect(fleet.summary[0]).toMatchObject({ mismatches: 1, setting: 'NTP servers' });
    const workbook = Object.values(unzipSync(renderFleetXlsx(fleet))).map(xml => strFromU8(xml)).join(' ');
    for (const artifact of [renderFleetHtml(fleet), workbook]) {
      expect(artifact).toContain('2 of 4 policy members targeted · 1 unchecked (no requirements) · 1 without eligible captures');
      expect(artifact).toContain('Device requirements');
      expect(artifact).not.toMatch(/Peer majority|Peer group results|Insufficient evidence|Compare at least three peers/);
      if (audience !== 'internal') expect(artifact).not.toMatch(/PRIVATE-|192\.0\.2|SENSITIVE/);
    }
  }
});

test('partial passing hierarchies limit match claims to targeted checks', () => {
  const members = ['a.cfg', 'b.cfg'].map(path => ({ vendor: 'cisco-ios', site: 'campus', role: 'access', path }));
  const devices = members.map(({ path }) => ({ ...peer(path, true), path }));
  const requirement = { expected: { ntp: ['192.0.2.11'] } };
  for (const [rules, status] of [
    [[], 'No requirements'],
    [[{ ...members[0], ...requirement }], 'Targeted checks match'],
    [[requirement], 'Matches'],
  ] as const) {
    const policy = parsePeerPolicy(JSON.stringify({ version: 3, members, rules }));
    const report = analyzePeerPolicy(devices, policy);
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience: 'internal' });
    expect(fleet.policyStatus).toBe(status);
    const workbook = Object.values(unzipSync(renderFleetXlsx(fleet))).map(xml => strFromU8(xml)).join(' ');
    for (const artifact of [renderFleetHtml(fleet), workbook]) {
      expect(artifact).toContain(status);
      expect(artifact).toContain('unchecked (no requirements)');
      if (!rules.length) expect(artifact).not.toContain('>Matches<');
    }
  }
});

test('repository exclusions are outside device totals and custom field names remain internal', () => {
  for (const audience of ['executive', 'anonymised', 'internal'] as const) {
    const fleet = buildFleetReport({report, audience, layoutExcluded:91, groupBy:'inventory', layoutGroupBy:['site','privateUnit']});
    expect(fleet).toMatchObject({devices:3, excluded:0, layoutExcluded:91});
    const html = renderFleetHtml(fleet);
    const sheet = strFromU8(unzipSync(renderFleetXlsx(fleet))['xl/worksheets/sheet1.xml']!);
    expect(html).toContain('Paths skipped by repository layout · 91');
    expect(sheet).toContain('Layout exclusions');
    expect(sheet).toContain('ySplit="11"');
    for (const body of [sheet, html]) expect(body.toLowerCase().includes('privateunit')).toBe(audience === 'internal');
  }
});

test('approved template metadata stays out of every fleet model and HTML and Excel audience', () => {
  const hostname = 'PrivateSampleHost';
  const text = 'PrivateSampleText on ' + hostname;
  const fingerprint = noticeKeysFor(text, hostname).hostname;
  const policy = parsePeerPolicy(JSON.stringify({
    version: 2, grouping: { by: 'platform' },
    platforms: { 'cisco-ios': { expected: { loginBanner: [fingerprint] } } },
    noticeTemplates: [{ name: 'PrivateSampleName', text, hostname, fingerprint }],
  }));
  const devices = ['a', 'b', 'c'].map(id => {
    const input = peer(id, true);
    const noticeKeys = noticeKeysFor('Observed notice', id);
    input.profile!.loginBanner = { values: [noticeKeys.exact], noticeKeys, lines: [9] };
    return input;
  });
  const report = analyzePeerPolicy(devices, policy);
  for (const audience of ['internal', 'anonymised', 'executive'] as const) {
    const fleet = buildFleetReport({ report, peerPolicy: policy, audience });
    expect(fleet).toMatchObject({ mismatchDevices: 3, policyStatus: 'Mismatch' });
    const xml = Object.values(unzipSync(renderFleetXlsx(fleet))).map(bytes => strFromU8(bytes)).join(' ');
    for (const artifact of [JSON.stringify(fleet), renderFleetHtml(fleet), xml]) {
      expect(artifact).not.toMatch(/PrivateSample|noticeTemplates|Observed notice/);
      expect(artifact).not.toContain(fingerprint);
    }
  }
});
