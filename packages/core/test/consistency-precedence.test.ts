import { expect, test } from 'bun:test';
import {
  analyzePeerPolicy, assertValidPolicy, compileHierarchy, consistencyDimensions, consistencyVendors, effectivePeerExpected,
  evaluatePeerPolicy, hierarchyLayers, hierarchyOrder, hierarchySelector, parsePeerPolicy, resolveHierarchySettings,
  serializePolicyDocument, validatePolicy,
  type ConsistencyDevice, type ConsistencyVendor, type HierarchyMember, type HierarchyPolicy, type HierarchyRule,
} from '../src';

const ios: HierarchyMember = { vendor: 'cisco-ios', site: 'Sydney', role: 'Access', path: 'Sydney/Access/sw01.cfg' };
const site = hierarchySelector(ios, 'site');
const role = hierarchySelector(ios, 'role');
const members = [ios];
const version = 3;
const absent = { values: [], lines: [] };
const capture: ConsistencyDevice = {
  ...ios, deviceId: ios.path, profile: { ntp: absent, dns: absent, syslog: absent, aaa: null, managementAcl: null },
};

test('precedence only changes tie breaking, keeps site-local roles, and preserves old version 3 files', () => {
  const other = { ...ios, site: 'Melbourne', path: 'Melbourne/Access/sw02.cfg' };
  const doc: HierarchyPolicy = {
    version, members: [ios, other],
    rules: [
      { ...role, expected: { ntp: [], dns: ['192.0.2.53'], syslog: [] } },
      { ...site, expected: { ntp: [], syslog: ['1.1.1.1'] } },
      { ...ios, expected: { ntp: ['192.0.2.123'] } },
    ],
  };
  const legacy = compileHierarchy(doc);
  expect(serializePolicyDocument(legacy)).toEqual(JSON.stringify(doc));
  expect(hierarchyOrder(legacy)).toEqual(['global', 'vendor', 'site', 'role', 'device']);
  expect(hierarchyLayers(legacy, ios)[3]).toEqual({ scope: 'role', expected: doc.rules[0]!.expected });
  const explicit = compileHierarchy({ ...doc, precedence: 'role-wins' });
  expect(explicit.platforms).toEqual(legacy.platforms);
  expect(parsePeerPolicy(serializePolicyDocument(explicit))).toEqual(explicit);
  expect(effectivePeerExpected(legacy, ios.vendor, ios.path)).toEqual({ dns: ['192.0.2.53'], syslog: [], ntp: ['192.0.2.123'] });

  const changed = compileHierarchy({ ...doc, precedence: 'site-wins' });
  expect(hierarchyOrder(changed)).toEqual(['global', 'vendor', 'role', 'site', 'device']);
  expect(changed.grouping).toEqual(legacy.grouping);
  expect(changed.rules).toEqual(legacy.rules);
  expect(effectivePeerExpected(changed, other.vendor, other.path)).toEqual({});
  expect(effectivePeerExpected(changed, ios.vendor, ios.path)).toEqual({
    dns: ['192.0.2.53'], syslog: ['1.1.1.1'], ntp: ['192.0.2.123'],
  });
  expect(resolveHierarchySettings(hierarchyLayers(changed, ios))).toEqual({
    dns: { scope: 'role', values: ['192.0.2.53'], enforced: false },
    syslog: { scope: 'site', values: ['1.1.1.1'], enforced: false },
    ntp: { scope: 'device', values: ['192.0.2.123'], enforced: false },
  });
  expect(validatePolicy(changed)).toContainEqual(expect.objectContaining({
    vendor: ios.vendor, site: ios.site, role: ios.role, hierarchyScope: 'role', dimension: 'syslog', code: 'fully-overridden',
  }));
});

test('the first enforced scope wins, even for absence, while unlock restores each authored override', () => {
  const rules: HierarchyRule[] = [
    { ...ios, expected: { syslog: ['192.0.2.20'], dns: [] } },
    { ...site, expected: { syslog: ['1.1.1.1'], dns: ['192.0.2.53'] }, enforced: ['syslog'] },
    { ...role, expected: { syslog: [] }, enforced: ['syslog'] },
  ];
  const original = JSON.stringify(rules);
  const locked = compileHierarchy({ version, members, rules });
  const reversed = compileHierarchy({ version, members, rules, precedence: 'site-wins' });
  expect(resolveHierarchySettings(hierarchyLayers(locked, ios)).syslog).toEqual({
    scope: 'site', values: ['1.1.1.1'], enforced: true,
  });
  expect(hierarchyLayers(reversed, ios).slice(-2)).toEqual([
    { scope: 'site', expected: { dns: ['192.0.2.53'] }, blocked: { syslog: ['1.1.1.1'] }, enforced: ['syslog'] },
    { scope: 'device', expected: { dns: [] }, blocked: { syslog: ['192.0.2.20'] } },
  ]);
  expect(resolveHierarchySettings(hierarchyLayers(reversed, ios))).toEqual({
    syslog: { scope: 'role', values: [], enforced: true }, dns: { scope: 'device', values: [], enforced: false },
  });
  expect(evaluatePeerPolicy(analyzePeerPolicy([capture], reversed), reversed).status).toBe('pass');
  expect(parsePeerPolicy(serializePolicyDocument(reversed))).toEqual(reversed);
  expect(JSON.stringify(rules)).toBe(original);
  const unlocked = compileHierarchy({ version, members, rules: rules.map(({ enforced: _enforced, ...rule }) => rule) });
  expect(effectivePeerExpected(unlocked, ios.vendor, ios.path).syslog).toEqual(['192.0.2.20']);
  const result = evaluatePeerPolicy(analyzePeerPolicy([capture], locked), locked);
  expect(result.mismatches).toMatchObject([{ hierarchyScope: 'site', dimension: 'syslog', enforced: true, expected: ['1.1.1.1'] }]);
  const warnings = validatePolicy(locked).filter(d => d.code === 'enforced-override');
  expect(warnings).toMatchObject([
    { hierarchyScope: 'role', role: ios.role, dimension: 'syslog', message: expect.stringContaining('Site enforces') },
    { hierarchyScope: 'device', group: ios.path, dimension: 'syslog' },
  ]);
});

test('per-setting enforcement covers every supported field across all six platforms', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  expect(vendors).toHaveLength(6);
  for (const vendor of vendors) {
    const member = { ...ios, vendor };
    const enforced = consistencyDimensions(vendor);
    const expected = Object.fromEntries(enforced.map(dimension => [dimension, []]));
    const policy = compileHierarchy({ version, members: [member], rules: [
      { vendor, expected, enforced }, { ...member, expected },
    ] });
    const layers = hierarchyLayers(policy, member);
    expect(layers.at(-1)).toEqual({ scope: 'device', expected: {}, blocked: expected });
    const winners = resolveHierarchySettings(layers);
    for (const dimension of enforced) expect(winners[dimension]).toEqual({ scope: 'vendor', values: [], enforced: true });
    expect(validatePolicy(policy).map(d => d.code)).toEqual(enforced.map(() => 'enforced-override'));
    expect(parsePeerPolicy(serializePolicyDocument(policy))).toEqual(policy);
  }
});

test('a global lock attributes unassessed coverage and blocks only the selected setting', () => {
  const policy = compileHierarchy({ version, members, rules: [
    { expected: { aaa: [], dns: ['192.0.2.53'] }, enforced: ['aaa'] },
    { ...ios, expected: { aaa: ['radius 192.0.2.7'], dns: [] } },
  ] });
  const report = analyzePeerPolicy([capture], policy);
  expect(evaluatePeerPolicy(report, policy).unassessed).toMatchObject([{ hierarchyScope: 'global', dimension: 'aaa', enforced: true }]);
  expect(validatePolicy(policy, report)).toContainEqual(expect.objectContaining({
    code: 'unassessed', hierarchyScope: 'global', dimension: 'aaa', count: 1,
  }));
  expect(effectivePeerExpected(policy, ios.vendor, ios.path)).toEqual({ aaa: [], dns: [] });
});

test('a partial lock affects only one role and never makes the whole site redundant or inactive', () => {
  const core = { ...ios, role: 'Core', path: 'Sydney/Core/sw02.cfg' };
  const rules = [
    { ...role, expected: { syslog: [] }, enforced: ['syslog'] },
    { ...site, expected: { syslog: ['1.1.1.1'] } },
  ];
  for (const inventory of [[ios, core], [core, ios]]) {
    const policy = compileHierarchy({ version, members: inventory, precedence: 'site-wins', rules });
    expect(validatePolicy(policy)).toMatchObject([{
      code: 'enforced-override', hierarchyScope: 'site', site: ios.site, dimension: 'syslog',
      message: expect.stringContaining('Role enforces this setting for 1 of 2'),
    }]);
    expect(effectivePeerExpected(policy, core.vendor, core.path)).toEqual({ syslog: ['1.1.1.1'] });
    expect(effectivePeerExpected(policy, ios.vendor, ios.path)).toEqual({ syslog: [] });
    const same = compileHierarchy({ version, members: inventory, precedence: 'site-wins', rules: [
      { ...role, expected: { syslog: [] } }, { ...site, expected: { syslog: [] } },
    ] });
    expect(validatePolicy(same).some(d => d.code === 'redundant-override')).toBe(false);
  }
});

test('site-wins checks RouterOS login against each role and excludes inactive values from effective conflicts', () => {
  const access = { ...ios, vendor: 'mikrotik-routeros' as const };
  const core = { ...access, role: 'Core', path: 'Sydney/Core/mt.cfg' };
  const rules = [
    { ...hierarchySelector(access, 'role'), expected: { aaaAuthentication: ['local'] } },
    { ...hierarchySelector(core, 'role'), expected: { aaaAuthentication: ['local then radius'] } },
    { ...hierarchySelector(core, 'site'), expected: { aaaAuthorization: ['local group'] } },
  ];
  const policy = compileHierarchy({ version, members: [access, core], precedence: 'site-wins', rules });
  expect(validatePolicy(policy)).toMatchObject([{ code: 'conflict', group: core.path, hierarchyScope: 'site' }]);
  const locked = compileHierarchy({ version, members: [access, core], precedence: 'site-wins', rules: [
    { expected: { aaaAuthentication: ['local'] }, enforced: ['aaaAuthentication'] }, ...rules,
  ] });
  expect(() => assertValidPolicy(locked)).not.toThrow();
  const invalid = compileHierarchy({ version, members: [access], rules: [
    { expected: { aaaAuthentication: ['local'] }, enforced: ['aaaAuthentication'] },
    { ...access, expected: { aaaAuthentication: ['local', 'local then radius'] } },
  ] });
  expect(() => assertValidPolicy(invalid)).toThrow(/conflicts/);
});

test('rejects malformed precedence and enforcement declarations before applying any settings', () => {
  const expected = { syslog: [] };
  for (const precedence of [undefined, null, '', [], {}, 'Site', 'device-wins', ['role', 'site']]) {
    expect(() => compileHierarchy({ version, members, rules: [], precedence })).toThrow(/precedence/);
  }
  for (const enforced of [undefined, false, 'syslog', [], ['syslog', 'syslog'], ['dns'], ['constructor'], [null], [{}], [['syslog']]]) {
    expect(() => compileHierarchy({ version, members, rules: [{ expected, enforced }] })).toThrow(/enforced/i);
  }
  expect(() => compileHierarchy({ version, members, rules: [{ ...ios, expected, enforced: ['syslog'] }] })).toThrow(/Device/);
  expect(() => parsePeerPolicy(JSON.stringify({ version: 2, grouping: { by: 'directory' }, platforms: {}, precedence: 'role-wins' }))).toThrow();
  const duplicate = '{"version":3,"members":' + JSON.stringify(members) + ',"rules":[],"precedence":"role-wins","precedence":"site-wins"}';
  expect(() => parsePeerPolicy(duplicate)).toThrow(/unique/);
});
