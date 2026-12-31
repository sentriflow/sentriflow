import { expect, test } from 'bun:test';
import {
  MAX_REPOSITORY_LAYOUT_BYTES, REPOSITORY_LAYOUT_FILE,
  ConsistencyPolicyError, analyzePeerPolicy, consistencyVendors, groupPeers,
  isLayoutExcluded, layoutMembers, layoutMembersFromMatches, mapLayoutPath, matchLayoutExclusion,
  parsePeerPolicy, parseRepositoryLayout, parseRepositoryLayoutJson,
  type ConsistencyDevice, type ConsistencyVendor, type RepositoryLayout,
} from '../src';

const layout = (input: Partial<RepositoryLayout>) => parseRepositoryLayout({ version: 1, ...input });
const basic = layout({
  patterns: ['{site}/{vendor}/{role}/{device}.*'],
  groupBy: ['site', 'role'],
  exclude: ['**/history/**', '**/*.bak'],
});

test('layout JSON rejects silent overrides and unknown options, permits only versioned documents', () => {
  expect(REPOSITORY_LAYOUT_FILE).toBe('.sentriflow-layout.json');
  expect(parseRepositoryLayoutJson('\uFEFF{"version":1}')).toEqual({ version: 1, patterns: [], groupBy: [], exclude: [] });
  expect(() => parseRepositoryLayoutJson('{')).toThrow('valid JSON');
  expect(() => parseRepositoryLayoutJson('{"version":1,"exclude":["history"],"excl\\u0075de":[]}')).toThrow('unique');
  expect(() => parseRepositoryLayoutJson('{"version":1,"__proto__":{}}')).toThrow(ConsistencyPolicyError);
  expect(() => parseRepositoryLayoutJson('é'.repeat(MAX_REPOSITORY_LAYOUT_BYTES / 2 + 1))).toThrow('256 KiB');
  for (const input of [undefined, null, [], {}, 'text', { version: 2 }, { version: 1, ignores: [] }]) {
    expect(() => parseRepositoryLayout(input)).toThrow(ConsistencyPolicyError);
  }
});

test('bad paths, invalid fields and typos are rejected before scanning', () => {
  const unsafe = ['../up', 'nested/../up', 'A//B', './here', 'C:/drive', '\\server', '', '/root/*',
    'trail/', ' space/*', 'a\n/*', 'a\u202e/*', 'part/'.repeat(64) + 'x'];
  for (const path of unsafe) {
    expect(() => layout({ exclude: [path] })).toThrow(ConsistencyPolicyError);
    expect(() => layout({ patterns: [path] })).toThrow(ConsistencyPolicyError);
  }
  for (const pattern of ['{site}/{site}/*', '{__proto__}/*', '{prototype}/*', '{constructor}/*', '{}/x',
    '{9bad}/*', '{x y}/*', '**/x', '{site?}/*', 'part*/*', '{site}/{file}.c?g', '{field}.{suffix}', '{site}/*.']) {
    expect(() => layout({ patterns: [pattern] })).toThrow(ConsistencyPolicyError);
  }
  expect(() => layout({ groupBy: ['role'] })).toThrow('missing');
  expect(() => layout({ patterns: ['{site}/*'], groupBy: ['Site'] })).toThrow('missing');
  expect(() => layout({ patterns: ['{site}/*'], groupBy: ['site', 'site'] })).toThrow('unique');
  expect(() => layout({ patterns: ['*', '*'] })).toThrow('unique');
  expect(() => layout({ exclude: ['**/history', '**/HISTORY'] })).toThrow('unique');
  expect(() => layout({ exclude: ['**foo'] })).toThrow('whole');
  expect(() => layout({ exclude: Array.from({ length: 129 }, (_, i) => 'file' + i) })).toThrow('128');
  for (const value of [null, false, 4, ['ok', 15], {}]) {
    expect(() => parseRepositoryLayout({ version: 1, patterns: value })).toThrow(ConsistencyPolicyError);
  }
});

test('history never becomes a duplicate peer, including at the root or on Windows', () => {
  for (const path of ['history', 'history/previous.cfg', 'history/device/switch.cfg',
    'Sydney/Cisco/access/history/device/device-20260408.cfg', 'SYD\\ROUTER\\History\\x.cfg', 'Sydney/HISTORY/x.cfg']) {
    expect(isLayoutExcluded(basic, path)).toBe(true);
    expect(mapLayoutPath(basic, path)).toMatchObject({ status: 'excluded', attributes: {}, reason: '**/history/**' });
    expect(layoutMembers(basic, [path])).toEqual([]);
  }
  expect(matchLayoutExclusion(basic, 'Sydney/vendor/access/sw.cfg.BAK')).toBe('**/*.bak');
  for (const path of ['history-lab/site.cfg', 'cloud/SWHISTORY/config', 'history.cfg', 'branches/history-2/one.cfg']) {
    expect(isLayoutExcluded(basic, path)).toBe(false);
  }
});

test('exclusion-only layouts match exact segments, literal punctuation, ? and recursive wildcards', () => {
  const rules = layout({ exclude: ['test', 'sydney/archive/**', '**/old-?/logs/*.cfg', '**/ab*c/old', 'lab.[1]/**'] });
  for (const path of ['test', 'test/some.cfg', 'SYDNEY/archive/device/old.cfg', 'old-1/logs/a.cfg',
    'org/a/b/old-x/logs/sw.cfg', 'abcc/old', 'x/abc/old/one', 'x/a/abbc/old', 'lab.[1]/x.cfg']) {
    expect(isLayoutExcluded(rules, path)).toBe(true);
  }
  for (const path of ['root/test/some.cfg', 'org/sydney/archive/sw', 'old-12/logs/sw.cfg',
    'old-1/logs/two/files.cfg', 'ab/c/old', 'labA1/x.cfg']) {
    expect(mapLayoutPath(rules, path)).toEqual({ path, status: 'mapped', attributes: {} });
  }
});

test('folder labels are independent of detected vendor, preserve case and consume exactly one segment', () => {
  const path = 'Sydney/Cisco/Access/leaf.backup.cfg';
  expect(mapLayoutPath(basic, path.replaceAll('/', '\\'))).toEqual({
    path, status: 'mapped', pattern: basic.patterns[0],
    attributes: { site: 'Sydney', vendor: 'Cisco', role: 'Access', device: 'leaf.backup' },
    peerGroup: 'Sydney · Access',
  });
  expect(mapLayoutPath(basic, 'Sydney/Cisco/Access/leaf.rsc').attributes.device).toBe('leaf');
  for (const bad of ['Sydney/Cisco/Access/leaf', 'Sydney/Cisco/Access/leaf.', 'Sydney/Cisco/Access/.cfg',
    'Sydney/Cisco/leaf.cfg', 'Sydney/Cisco/Access/extra/leaf.cfg', '../Cisco/Access/leaf.cfg']) {
    expect(mapLayoutPath(basic, bad).status).toBe('unmatched');
  }
  const custom = layout({ patterns: ['{site}/*/{device-type}/{device}.cfg'], groupBy: ['device-type', 'site'] });
  expect(mapLayoutPath(custom, 'NYC/ignored/leaf/01.cfg')).toMatchObject({
    attributes: { site: 'NYC', 'device-type': 'leaf', device: '01' }, peerGroup: 'leaf · NYC',
  });
  expect(mapLayoutPath(custom, 'NYC/ignored/leaf/01.CFG').status).toBe('unmatched');
  const multi = layout({ patterns: ['{site}/{device}.running.cfg', 'cfg/{site}/*/{device}'] });
  expect(mapLayoutPath(multi, 'loc/name.running.cfg').attributes.device).toBe('name');
  expect(mapLayoutPath(multi, 'cfg/loc/skip/router').attributes.device).toBe('router');
});

test('multiple layouts can share groups and expose incomplete membership without guessing a role', () => {
  const mixed = layout({
    patterns: ['{org}/sites/{site}/{device}.cfg', '{org}/cloud/{datacentre}/{device}.cfg', '{org}/prod/{site}/*.rsc'],
    groupBy: ['org', 'site'],
  });
  const rows = ['acme/sites/syd/one.cfg', 'acme/cloud/dc1/two.cfg', 'acme/prod/syd/three.rsc', 'acme/Sites/syd/dev.cfg']
    .map(path => mapLayoutPath(mixed, path));
  expect(rows.map(row => row.status)).toEqual(['mapped', 'incomplete', 'mapped', 'unmatched']);
  expect(rows[1]?.reason).toContain('site');
  expect(rows[1]?.attributes).toEqual({ org: 'acme', datacentre: 'dc1', device: 'two' });
  expect(layoutMembersFromMatches(rows)).toEqual([
    { path: 'acme/sites/syd/one.cfg', site: 'syd', peerGroup: 'acme · syd' },
    { path: 'acme/cloud/dc1/two.cfg' },
    { path: 'acme/prod/syd/three.rsc', site: 'syd', peerGroup: 'acme · syd' },
    { path: 'acme/Sites/syd/dev.cfg' },
  ]);
  expect(layoutMembers(layout({ patterns: mixed.patterns }), [rows[0]!.path])).toEqual([{ path: rows[0]!.path, site: 'syd' }]);
});

test('overlapping templates cannot gain precedence through reordering or assign guessed metadata', () => {
  const patterns = ['{site}/{vendor}/{role}/{device}.cfg', '{site}/{role}/{deviceType}/{device}.cfg'];
  const path = 'Sydney/Cisco/core/1.cfg';
  for (const order of [patterns, [...patterns].reverse()]) {
    const ambiguous = layout({ patterns: order, groupBy: ['site', 'role'] });
    expect(mapLayoutPath(ambiguous, path)).toMatchObject({ status: 'ambiguous', attributes: {} });
    expect(layoutMembers(ambiguous, [path])).toEqual([{ path }]);
  }
});

test('composition escapes embedded separators and handles invalid and duplicate paths safely', () => {
  const paths = ['x · y/Cisco/z/a.cfg', 'x/Cisco/y · z/a.cfg'];
  const members = layoutMembers(basic, [...paths, ...paths, 'x\\Cisco\\y · z\\a.cfg', '/root/invalid', '../escape']);
  expect(members).toHaveLength(2);
  expect(members[0]!.peerGroup).not.toBe(members[1]!.peerGroup);
  expect(mapLayoutPath(basic, 'a'.repeat(512) + '/Cisco/x/a.cfg').status).toBe('incomplete');
  const derived = layout({ patterns: ['{site}.cfg'], groupBy: ['site'] });
  expect(mapLayoutPath(derived, 'constructor.cfg').status).toBe('incomplete');
  expect(layoutMembers(derived, ['constructor.cfg'])).toEqual([{ path: 'constructor.cfg' }]);
});

test('exported memberships round-trip through policy v2, preserve platform isolation and deny unmatched votes', () => {
  const devices: ConsistencyDevice[] = (Object.keys(consistencyVendors) as ConsistencyVendor[]).flatMap(vendor =>
    [1, 2, 3].map(n => {
      const id = vendor + n;
      const observation = { values: ['192.0.2.1'], lines: [1] };
      return {
        deviceId: id, vendor, path: `Sydney/Cisco/access/${id}.cfg`,
        profile: { hostname: id, ntp: observation, dns: observation, syslog: observation, aaa: observation, managementAcl: null },
      };
    }));
  devices.push({ ...devices[0]!, deviceId: 'extra', path: 'unknown.cfg' });
  const members = layoutMembers(basic, devices.map(d => d.path!));
  const policy = parsePeerPolicy(JSON.stringify({ version: 2, platforms: {}, grouping: { by: 'inventory', members } }));
  const report = analyzePeerPolicy(devices, policy);
  expect(report.groups).toHaveLength(6);
  for (const group of report.groups) {
    expect(group.group).toBe('Sydney · access');
    expect(group.devices).toBe(3);
  }
  expect(report.excluded.map(item => item.deviceId)).toEqual(['extra']);
  expect(groupPeers([devices[0]!, devices[0]!], { by: 'inventory', members: members.slice(0, 1) })
    .every(item => !!item.excluded)).toBe(true);
});

test('adjacent fields explain the missing folder separator and a valid pattern maps both group labels', () => {
  const groupBy = ['site', 'role'];
  expect(() => layout({patterns:['{site}{role}/{device}.*'], groupBy})).toThrow('{site}/{role}/{device}.*');
  const valid = layout({patterns:['{site}/{role}/{device}.*'], groupBy});
  expect(mapLayoutPath(valid, 'Sydney/access/sw01.cfg')).toMatchObject({
    status:'mapped', attributes:{site:'Sydney',role:'access',device:'sw01'}, peerGroup:'Sydney · access',
  });
});
