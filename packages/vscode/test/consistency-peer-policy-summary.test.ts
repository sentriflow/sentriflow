import { expect, test } from 'bun:test';
import {
  analyzeConsistency, analyzePeerPolicy, compileHierarchy, consistencyDimensions, consistencyVendors, noticeKeysFor,
  type ConsistencyDevice, type ConsistencyVendor, type HierarchyMember, type HierarchyPolicy,
} from '@sentriflow/core';
import { fleetReview } from '../src/consistency/fleetReview';

const vendor = 'cisco-ios';
const site = 'Sydney';
const role = 'access';
const expected = ['1.1.1.1', '2.2.2.2'];
const member = (path: string): HierarchyMember => ({ path, site, vendor, role });
const empty = { values: [], lines: [] };
function capture(entry: HierarchyMember, syslog: string[] | null = []): ConsistencyDevice {
  return {
    ...entry, deviceId: 'id-' + entry.path, group: 'switches',
    profile: { ntp: null, dns: empty, syslog: syslog && { values: syslog, lines: [8] }, aaa: empty, managementAcl: empty },
  };
}

function review(input: HierarchyPolicy, devices: ConsistencyDevice[], comparison = analyzeConsistency(devices)) {
  const policy = compileHierarchy(input);
  const report = analyzePeerPolicy(devices, policy);
  const result = fleetReview({ report, devices, sources: new Map(), scope: [], skipped: 0, generatedAt: '' }, policy, comparison);
  return { ...result, peerPolicy: result.peerPolicy! };
}

test('a site requirement stays visible when both old and new Syslog values disagree with the same 405 of 550 switches', () => {
  const members = Array.from({ length: 550 }, (_, i) => {
    const city = i < 405 ? site : 'Melbourne';
    return { ...member(city + '/access/sw' + i + '.cfg'), site: city };
  });
  const devices = members.map(entry => capture(entry, ['192.0.2.10']));
  const peers = analyzePeerPolicy(devices, { version: 2, grouping: { by: 'site-role' }, platforms: {} });
  const before = review({ version: 3, members, rules: [{ vendor, site, expected: { syslog: ['192.0.2.99'] } }] }, devices, peers);
  const after = review({ version: 3, members, rules: [{ vendor, site, expected: { syslog: expected } }] }, devices, peers);
  expect(before.fleet).toEqual(after.fleet);
  expect(after.fleet).toMatchObject({ mismatched: 405, untargeted: 145 });
  expect(after.peerPolicy.settings.find(s => s.dimension === 'syslog')).toMatchObject({
    mismatched: 405, unchecked: 145, matched: 0, unassessed: 0,
    rules: [{ scope: 'site', vendor, site, expected, mismatched: 405 }],
  });
  const sydney = after.peerPolicy.peers.find(p => p.group === 'Sydney · access')!;
  const melbourne = after.peerPolicy.peers.find(p => p.group === 'Melbourne · access')!;
  expect(sydney.paths).toHaveLength(405);
  const syslog = sydney.settings.find(s => s.dimension === 'syslog')!;
  expect(syslog).toMatchObject({ mismatched: 405, unchecked: 0, rules: [{ expected }] });
  expect(sydney.paths).toContain(syslog.rules[0]!.representative);
  expect(melbourne.settings.find(s => s.dimension === 'syslog')).toMatchObject({ unchecked: 145, rules: [] });
  expect(peers.groups[0]?.checks.find(c => c.dimension === 'syslog')?.majority?.values).toEqual(['192.0.2.10']);
});

test('one peer group separates overlapping declarations, enforced locks and reversed precedence', () => {
  const access = member('a.cfg');
  const core = { ...member('b.cfg'), role: 'core' };
  const members = [access, core, { ...member('c.cfg'), site: 'Melbourne' }];
  const devices = [capture(access, expected), capture(core, null), capture(members[2]!)];
  const input: HierarchyPolicy = { version: 3, members, rules: [
    { expected: { syslog: [] } },
    { vendor, site, expected: { syslog: expected } },
    { vendor, site, role, expected: { syslog: ['192.0.2.11'] }, enforced: ['syslog'] },
    { ...access, expected: { syslog: [] } },
  ] };
  const setting = (policy: HierarchyPolicy) => review(policy, devices).peerPolicy.peers[0]!.settings.find(s => s.dimension === 'syslog')!;
  const first = setting(input);
  expect(first).toMatchObject({ matched: 1, mismatched: 1, unassessed: 1, unchecked: 0 });
  expect(first.rules).toMatchObject([
    { scope: 'global', expected: [], matched: 1, overridden: 2, representative: 'c.cfg' },
    { scope: 'site', expected, unassessed: 1, overridden: 1, representative: 'b.cfg' },
    { scope: 'role', role, mismatched: 1, enforced: true, representative: 'a.cfg' },
    { scope: 'device', path: 'a.cfg', blocked: 1, mismatched: 0, overridden: 0 },
  ]);
  const reversed = setting({ ...input, precedence: 'site-wins' });
  expect(reversed.rules.find(r => r.scope === 'site')).toMatchObject({ blocked: 1, overridden: 0, unassessed: 1 });
  const unlocked = setting({ ...input, precedence: 'site-wins', rules: [
    ...input.rules.slice(0, 2), { vendor, site, role, expected: { syslog: ['192.0.2.11'] } },
  ] });
  expect(unlocked).toMatchObject({ matched: 2, mismatched: 0, unassessed: 1 });
  expect(unlocked.rules.find(r => r.scope === 'role')).toMatchObject({ overridden: 1, mismatched: 0 });
});

test('same-named peer groups on six platforms keep separate paths, selectors and supported checks', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  const members = vendors.map(platform => ({ ...member(platform + '.cfg'), vendor: platform }));
  const devices = members.map(entry => capture(entry, expected));
  const rules = vendors.map(platform => ({ vendor: platform, site, expected: { syslog: expected } }));
  const { peerPolicy } = review({ version: 3, members, rules }, devices);
  expect(peerPolicy.settings.find(s => s.dimension === 'syslog')?.rules).toHaveLength(6);
  expect(peerPolicy.settings.find(s => s.dimension === 'managementAcl')?.unchecked).toBe(1);
  for (const entry of members) {
    const peer = peerPolicy.peers.find(p => p.vendor === entry.vendor)!;
    expect(peer.group).toBe('switches');
    expect(peer.paths).toEqual([entry.path]);
    expect(peer.settings.map(s => s.dimension)).toEqual(consistencyDimensions(entry.vendor));
    expect(peer.settings.find(s => s.dimension === 'syslog')?.rules).toMatchObject([
      { vendor: entry.vendor, site, matched: 1, representative: entry.path },
    ]);
  }
});

test('only eligible paths are offered for editing, even with different exclusions in each projection', () => {
  const members = [member('one.cfg'), member('two.cfg'), member('missing.cfg')];
  const devices = [capture(members[0]!), capture(members[1]!), capture(member('unmapped.cfg'))];
  const comparison = analyzeConsistency([devices[0]!, devices[2]!]);
  const { peerPolicy, fleet } = review({ version: 3, members, rules: [{ expected: { syslog: [] } }] }, devices, comparison);
  expect(fleet.gaps).toHaveLength(2);
  expect(peerPolicy.settings.find(s => s.dimension === 'syslog')).toMatchObject({ matched: 2, unchecked: 0 });
  expect(peerPolicy.peers[0]?.paths).toEqual(['one.cfg']);
  expect(peerPolicy.peers[0]?.settings.find(s => s.dimension === 'syslog')).toMatchObject({ matched: 1, unchecked: 0 });
});

test('notice matching uses the CLI comparison mode without exposing private templates or profiles', () => {
  const entry = member('a.cfg');
  const device = capture(entry);
  const text = 'Restricted access to switch01';
  const noticeKeys = noticeKeysFor(text, 'switch01');
  device.profile!.loginBanner = { values: [noticeKeys.exact], noticeKeys, lines: [5] };
  const result = review({
    version: 3, members: [entry], rules: [{ expected: { loginBanner: [noticeKeys.hostname] } }],
    noticeTemplates: [{ name: 'Private template', text, hostname: 'switch01', fingerprint: noticeKeys.hostname }],
  }, [device]);
  expect(result.comparison.groups[0]?.checks.find(c => c.dimension === 'loginBanner')?.noticeMode).toBe('exact');
  expect(result.peerPolicy.settings.find(s => s.dimension === 'loginBanner')).toMatchObject({
    matched: 1, mismatched: 0, rules: [{ expected: [noticeKeys.hostname] }],
  });
  expect(JSON.stringify(result)).not.toMatch(/switch01|Private template|Restricted access|noticeTemplates|noticeKeys/);
});

test('missing and excluded members keep their configured declarations without adding any eligible outcomes', () => {
  const a = member('a.cfg');
  const b = member('b.cfg');
  const other = { ...member('c.cfg'), site: 'Melbourne' };
  const policy: HierarchyPolicy = { version: 3, members: [a, b, other], rules: [
    { vendor, site, expected: { syslog: expected } },
    { ...b, expected: { syslog: [] } },
  ] };
  const missing = review(policy, [capture(other), { ...capture(b), vendor: 'arista-eos' }]);
  expect(missing.fleet).toMatchObject({ status: 'incomplete', devices: 0, untargeted: 1 });
  expect(missing.fleet.gaps).toHaveLength(2);
  expect(missing.peerPolicy.settings.find(s => s.dimension === 'syslog')).toMatchObject({
    matched: 0, mismatched: 0, unassessed: 0, unchecked: 1, unavailable: 2,
    rules: [
      { scope: 'site', vendor, site, expected, representative: a.path, effectivePaths: [], unavailable: 2 },
      { scope: 'device', expected: [], representative: b.path, effectivePaths: [], unavailable: 1 },
    ],
  });
  expect(missing.peerPolicy.peers.flatMap(p => p.paths)).toEqual([other.path]);
  expect(missing.peerPolicy.peers.flatMap(p => p.settings.flatMap(s => s.rules))).toEqual([]);
  const restored = review(policy, [capture(a, expected), capture(b), capture(other)]);
  expect(restored.peerPolicy.settings.find(s => s.dimension === 'syslog')).toMatchObject({
    matched: 2, mismatched: 0, unassessed: 0, unchecked: 1, unavailable: 0,
    rules: [
      { scope: 'site', effectivePaths: [a.path], unavailable: 0, overridden: 1 },
      { scope: 'device', effectivePaths: [b.path], unavailable: 0 },
    ],
  });
});

test('zero eligible captures retain every policy level including blocked values and explicit absence', () => {
  const entry = member('missing.cfg');
  const { fleet, peerPolicy } = review({ version: 3, members: [entry], rules: [
    { expected: { syslog: expected }, enforced: ['syslog'] },
    { vendor, expected: { syslog: [] } },
    { vendor, site, expected: { syslog: ['192.0.2.2'] } },
    { vendor, site, role, expected: { syslog: ['192.0.2.3'] } },
    { ...entry, expected: { syslog: ['192.0.2.4'] } },
  ] }, []);
  expect(fleet).toMatchObject({ exitCode: 2, matched: 0, unassessed: 0, mismatched: 0, untargeted: 0, rows: [] });
  expect(peerPolicy.peers).toHaveLength(0);
  const setting = peerPolicy.settings.find(s => s.dimension === 'syslog')!;
  expect(setting).toMatchObject({ matched: 0, mismatched: 0, unassessed: 0, unchecked: 0, unavailable: 1 });
  expect(setting.rules.map(r => r.scope)).toEqual(['global', 'vendor', 'site', 'role', 'device']);
  expect(setting.rules[0]).toMatchObject({ expected, enforced: true, representativeVendor: vendor });
  expect(setting.rules[1]?.expected).toEqual([]);
  expect(setting.rules.every(r => r.unavailable === 1 && !r.effectivePaths?.length)).toBe(true);
});

test('fleet rule filters cover exactly the winning eligible paths across vendors, outcomes, overrides and locks', () => {
  const absent = member('missing.cfg');
  const a = member('a.cfg');
  const b = member('b.cfg');
  const c = { ...member('c.cfg'), site: 'Perth' };
  const d = { ...member('d.cfg'), vendor: 'arista-eos' } as const;
  const { peerPolicy } = review({ version: 3, members: [absent, a, b, c, d], rules: [
    { expected: { syslog: expected } },
    { vendor, site, expected: { syslog: [] }, enforced: ['syslog'] },
    { ...b, expected: { syslog: expected } },
    { ...c, expected: { syslog: [] } },
  ] }, [capture(a), capture(b, null), capture(c, expected), capture(d, expected)]);
  const syslog = peerPolicy.settings.find(s => s.dimension === 'syslog')!;
  expect(syslog).toMatchObject({ matched: 2, unassessed: 1, mismatched: 1, unchecked: 0, unavailable: 1 });
  expect(syslog.rules.find(r => r.scope === 'global')).toMatchObject({
    representative: d.path, representativeVendor: d.vendor, effectivePaths: [d.path], unavailable: 1, overridden: 3,
  });
  expect(syslog.rules.find(r => r.scope === 'site')).toMatchObject({
    effectivePaths: [a.path, b.path], unavailable: 1, matched: 1, unassessed: 1,
  });
  expect(syslog.rules.find(r => r.path === b.path)).toMatchObject({ effectivePaths: [], blocked: 1 });
  expect(syslog.rules.find(r => r.path === c.path)).toMatchObject({ effectivePaths: [c.path], mismatched: 1 });
});
