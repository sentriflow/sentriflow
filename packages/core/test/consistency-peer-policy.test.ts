import { expect, test } from 'bun:test';
import {
  analyzeConsistency, analyzePeerPolicy, comparePeerGroupings, ConsistencyPolicyError, consistencyVendors, effectivePeerExpected,
  evaluatePeerPolicy, groupPeers, noticeKeysFor, parsePeerGrouping, parsePeerInventory, parsePeerPolicy,
  parsePolicyDocument, suggestPeerGrouping,
  type ConsistencyDevice, type ConsistencyObservation, type ConsistencyPolicy, type ConsistencyVendor, type PeerGrouping,
} from '../src';

function capture(
  hostname: string,
  path = hostname + '.cfg',
  vendor: ConsistencyVendor = 'cisco-ios',
  ntp: ConsistencyObservation | null = { values: ['192.0.2.1'], lines: [7] },
): ConsistencyDevice {
  const absent = { values: [], lines: [] };
  return {
    deviceId: 'display ' + hostname, path, vendor,
    profile: { hostname, ntp, dns: absent, syslog: absent, aaa: absent, managementAcl: absent },
  };
}
const document = (platforms: unknown = {}, grouping: PeerGrouping = { by: 'platform' }) =>
  JSON.stringify({ version: 2, platforms, grouping });

test('groups metadata consistently and preserves display IDs and the input array', () => {
  const peers = [
    { ...capture('LON-CORE-01', 'offices/london/1.cfg'), group: 'inventory-a' },
    capture('SIN-EDGE-02', '2.cfg'),
    { ...capture('OTHER-EDGE-01'), site: 'ny-dc', role: 'edge-core' },
  ];
  const groups = (by: PeerGrouping['by']) => groupPeers(peers, { by }).map(device => device.group);
  expect(groups('platform')).toEqual(['selection', 'selection', 'selection']);
  expect(groups('directory')).toEqual(['offices/london', '.', '.']);
  expect(groups('hostname')).toEqual(['lon-core', 'sin-edge', 'other-edge']);
  expect(groups('site')).toEqual(['lon', 'sin', 'ny-dc']);
  expect(groups('role')).toEqual(['core', 'edge', 'edge-core']);
  expect(groups('site-role')).toEqual(['lon · core', 'sin · edge', 'ny-dc · edge-core']);
  expect(groups('inventory')).toEqual(['inventory-a', undefined, undefined]);
  expect(groupPeers(peers, { by: 'site' }).map(device => device.deviceId)).toEqual(peers.map(device => device.deviceId));
  expect(peers[0]?.group).toBe('inventory-a');
  expect(groupPeers([{ ...peers[0]!, site: 'override' }], { by: 'role' })[0]?.excluded).toBeDefined();
  expect(groupPeers([capture('standalone')], { by: 'hostname' })[0]?.excluded).toBeDefined();
});

test('hostname glob matches are bounded, case-insensitive and must be unambiguous', () => {
  const grouping = parsePeerGrouping({ by: 'hostname', patterns: [
    { pattern: 'LON-CORE-*', group: 'London' },
    { pattern: 'S?N-*', group: 'Singapore' },
    { pattern: '*-EDGE-01', group: 'Edge' },
  ] });
  const grouped = groupPeers(['lon-core-01', 'SIN-edge-02', 'SIN-edge-01', 'unknown'].map(host => capture(host)), grouping);
  expect(grouped.map(device => device.group)).toEqual(['London', 'Singapore', undefined, undefined]);
  expect(grouped.map(device => Boolean(device.excluded))).toEqual([false, false, true, true]);
});

test('inventory matches paths exactly and accounts for missing, conflicting, omitted and duplicate captures', () => {
  const members = parsePeerInventory({ devices: [
    { path: 'ny/one.cfg', peerGroup: 'metro', deviceId: 'ignored', required: true, capturedAt: '2025-05-01' },
    { path: 'ny/two.cfg', peerGroup: 'metro' },
    { path: 'ny/three.cfg' },
    { path: 'ny/four.cfg', peerGroup: 'metro' },
  ] });
  const devices = [
    capture('one', 'ny/one.cfg'),
    { ...capture('two', 'ny/two.cfg'), group: 'conflicting' },
    { ...capture('three', 'ny/three.cfg'), group: 'guessed' },
    { ...capture('four', 'other/four.cfg'), deviceId: 'ny/four.cfg' },
    capture('one-again', 'ny/one.cfg'),
  ];
  expect(members[0]).toEqual({ path: 'ny/one.cfg', peerGroup: 'metro' });
  const grouping: PeerGrouping = { by: 'inventory', members };
  expect(groupPeers(devices.slice(0, 1), grouping)[0]?.group).toBe('metro');
  const grouped = groupPeers(devices, grouping);
  expect(grouped.filter(device => device.excluded)).toHaveLength(6);
  expect(grouped[5]?.path).toBe('ny/four.cfg');
  expect(grouped[5]?.deviceId).not.toBe(devices[3]?.deviceId);
  expect(analyzeConsistency(grouped).excluded).toHaveLength(6);
});

test('conflicting embedded and capture metadata exclude a peer regardless of group method', () => {
  const device = { ...capture('MEL-EDGE-01', 'mel/one.cfg'), group: 'production', site: 'mel', role: 'edge' };
  const members = [{ path: 'mel/one.cfg', peerGroup: 'lab', site: 'mel', role: 'edge' }];
  const methods: PeerGrouping['by'][] = ['platform', 'directory', 'hostname', 'site', 'role', 'site-role', 'inventory'];
  for (const by of methods) {
    expect(groupPeers([device], { by, members })[0]?.excluded).toBeDefined();
  }
});

test('suggests groups from complete metadata with multiple coherent peer cohorts', () => {
  const peers = ['LON-CORE-01', 'LON-CORE-02', 'LON-CORE-03', 'SIN-EDGE-01', 'SIN-EDGE-02', 'SIN-EDGE-03']
    .map(host => capture(host));
  expect(suggestPeerGrouping(peers)).toEqual({ by: 'site-role' });
  expect(suggestPeerGrouping(peers.map(device => ({ ...device, profile: { ...device.profile!, ntp: null } })))).toEqual({ by: 'site-role' });
  expect(suggestPeerGrouping(peers.slice(0, 3))).toEqual({ by: 'platform' });
});

test('recommends site when site-role would leave every device with insufficient peers', () => {
  const peers = ['lon', 'sin'].flatMap(site => ['core', 'edge'].flatMap(role =>
    ['01', '02'].map(index => capture(`${site}-${role}-${index}`))));
  const result = comparePeerGroupings(peers);
  expect(result.suggestion).toBe('site');
  expect(result.comparisons).toContainEqual({ by: 'site', groups: 2, comparable: 8, insufficient: 0, excluded: 0 });
  expect(result.comparisons).toContainEqual({ by: 'site-role', groups: 4, comparable: 0, insufficient: 8, excluded: 0 });
});

test('compares configured groups and hostname patterns within each vendor and retains missing inventory captures', () => {
  const hosts = ['lon-edge-01', 'lon-edge-02', 'lon-edge-03', 'sin-edge-01', 'sin-edge-02', 'sin-edge-03'];
  const peers = [
    ...hosts.map(host => capture(host)),
    capture('lon-core-01', 'lon-core-01.cfg', 'cisco-nxos'),
    capture('unexpected'),
  ];
  const members = peers.slice(0, -1).map(({ path }) => ({ path: path!, peerGroup: path!.slice(0, 3) }));
  members.push({ path: 'missing.cfg', peerGroup: 'lon' });
  const patterns = [{ pattern: 'lon-*', group: 'London' }, { pattern: 'sin-*', group: 'Singapore' }];
  const result = comparePeerGroupings(peers, members, patterns);
  expect(result.suggestion).toBe('inventory');
  expect(suggestPeerGrouping(peers, members)).toEqual({ by: 'inventory', members });
  for (const by of ['inventory', 'hostname'] as const) {
    expect(result.comparisons).toContainEqual({ by, groups: 3, comparable: 6, insufficient: 1, excluded: 2 });
  }
});

test('evaluates separate vendor and group overrides with exact-set replacements', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  const policy = parsePeerPolicy(document(
    Object.fromEntries(vendors.map(vendor => [vendor, {
      expected: { ntp: ['192.0.2.1'], dns: [] }, groups: { 'lon-edge': { ntp: [] } },
    }])),
    { by: 'hostname' },
  ));
  const devices = vendors.flatMap(vendor => [
    capture('lon-edge-01', vendor + '/lon', vendor, { values: [], lines: [] }),
    capture('sin-edge-01', vendor + '/sin', vendor),
  ]).map(device => ({ ...device, deviceId: device.path! }));
  const report = analyzePeerPolicy(devices, policy);
  expect(report.groups).toHaveLength(12);
  expect(report.groups.every(group => group.devices === 1)).toBe(true);
  expect(effectivePeerExpected(policy, 'cisco-ios', 'lon-edge')).toEqual({ ntp: [], dns: [] });
  expect(evaluatePeerPolicy(report, policy).status).toBe('pass');
  devices[0]!.profile!.ntp = { values: ['192.0.2.1'], lines: [9] };
  const mismatched = evaluatePeerPolicy(analyzePeerPolicy(devices, policy), policy);
  expect(mismatched.status).toBe('mismatch');
  expect(mismatched.mismatches).toEqual([{
    vendor: vendors[0]!, group: 'lon-edge', deviceId: vendors[0]! + '/lon',
    dimension: 'ntp', expected: [], actual: ['192.0.2.1'], lines: [9],
  }]);
});

test('policy modes are scoped per group and advisory preferences still work', () => {
  const banner = 'Access lon-edge-01';
  const keys = noticeKeysFor(banner, 'lon-edge-01');
  const peers = ['lon-edge-01', 'sin-edge-01', 'ny-edge-01'].map(host => {
    const device = capture(host);
    device.profile!.loginBanner = { values: [keys.exact!], noticeKeys: keys, lines: [3] };
    return device;
  });
  const policy = parsePeerPolicy(document({
    'cisco-ios': { expected: {}, groups: {
      'lon-edge': { loginBanner: [keys.hostname!] }, 'sin-edge': { loginBanner: [keys.exact!] },
    } },
  }, { by: 'hostname' }));
  const report = analyzePeerPolicy(peers, policy, () => ({ loginBanner: 'fields' }));
  expect(report.groups.map(group => [group.group, group.checks.find(check => check.dimension === 'loginBanner')?.noticeMode]))
    .toEqual([['lon-edge', 'hostname'], ['ny-edge', 'fields'], ['sin-edge', 'exact']]);
  expect(evaluatePeerPolicy(report, policy).status).toBe('pass');
  expect(evaluatePeerPolicy(analyzeConsistency(groupPeers(peers, policy.grouping)), policy).status).toBe('incomplete');
});

test('the policy accounts for excluded devices and all missing or unassessed expectations', () => {
  const policy = parsePeerPolicy(document({
    'cisco-ios': { expected: { ntp: ['192.0.2.1'] }, groups: { 'sin-edge': { dns: [] } } },
    'cisco-nxos': { expected: { ntp: [] } },
  }, { by: 'hostname' }));
  const peers = [capture('lon-edge-01', 'lon.cfg', 'cisco-ios', null), capture('unmatched')];
  const result = evaluatePeerPolicy(analyzePeerPolicy(peers, policy), policy);
  expect(result.status).toBe('incomplete');
  expect(result.unassessed).toEqual([
    { deviceId: 'display unmatched', reason: 'capture does not match a unique peer group', lines: [] },
    { deviceId: 'display lon-edge-01', group: 'lon-edge', vendor: 'cisco-ios', dimension: 'ntp', reason: 'No reliable observation is available.', lines: [] },
    { group: 'sin-edge', vendor: 'cisco-ios', reason: 'no eligible captures for the expected peer group', lines: [] },
    { vendor: 'cisco-nxos', reason: 'no eligible captures for the expected platform', lines: [] },
  ]);
});

test('validates peer policy shape and normalization while preserving the v1 format', () => {
  const v1: ConsistencyPolicy = { version: 1, vendor: 'cisco-ios', expected: { ntp: [] } };
  expect(parsePolicyDocument(JSON.stringify(v1))).toEqual(v1);
  const v2 = parsePeerPolicy(document({ 'cisco-ios': { groups: { a: { ntp: [] } } } }));
  expect(parsePolicyDocument(JSON.stringify(v2))).toEqual(v2);
  expect(parsePeerPolicy(document()).platforms).toEqual({});
  for (const path of ['/root', '../capture', './capture', 'a//b', 'a/../../b', 'a\\b', 'C:/capture', 'a/']) {
    expect(() => parsePeerGrouping({ by: 'inventory', members: [{ path }] })).toThrow(ConsistencyPolicyError);
  }
  for (const invalid of [
    document({ 'cisco-ios': { expected: {} } }),
    document({ 'cisco-ios': { groups: { a: {} } } }),
    document({ 'cisco-ios': { groups: { constructor: { ntp: [] } } } }),
    document({ 'cisco-ios': { groups: { a: { ntp: ['EXAMPLE.INVALID'] } } } }),
    document({ 'cisco-ios': { expected: { sshCrypto: [] } } }),
    document({ 'unexpected-platform': { expected: { ntp: [] } } }),
    '{"version":2,"grouping":{"by":"platform","\\u0062y":"directory"},"platforms":{}}',
    '{"version":2,"grouping":{"by":"platform"},"platforms":{"cisco-ios":{"groups":{"__proto__":{"ntp":[]}}}}}',
    document({}, { by: 'hostname', patterns: [{ pattern: 'a(b|c)+', group: 'x' }] }),
    document({}, { by: 'hostname', patterns: [{ pattern: 'A*', group: 'x' }, { pattern: 'a**', group: 'y' }] }),
    document({}, { by: 'inventory', members: [{ path: 'a' }, { path: 'a' }] }),
  ]) expect(() => parsePeerPolicy(invalid)).toThrow(ConsistencyPolicyError);
});
