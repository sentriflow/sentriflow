import { expect, test } from 'bun:test';
import {
  analyzePeerPolicy, assertValidPolicy, buildPolicyImpact, compileHierarchy, consistencyDimensions, consistencyVendors,
  effectivePeerExpected, evaluatePeerPolicy, getPolicyImpactEvidence, hierarchyLayers, hierarchySelector,
  parsePeerPolicy, parsePolicyDocument, serializePolicyDocument, validatePolicy,
  type ConsistencyDevice, type ConsistencyVendor, type HierarchyMember, type HierarchyPolicy,
} from '../src';

const ios: HierarchyMember = { vendor: 'cisco-ios', site: 'Campus', role: 'Core', path: 'campus/one.cfg' };

function capture(member: HierarchyMember, values = ['192.0.2.1']): ConsistencyDevice {
  return {
    ...member,
    deviceId: `capture ${member.path}`,
    group: 'external-inventory-cohort',
    profile: { ntp: { values, lines: [7] }, dns: { values: [], lines: [] }, syslog: null, aaa: null, managementAcl: null },
  };
}

test('resolves all five levels independently per setting and serializes the authored document', () => {
  const document: HierarchyPolicy = {
    version: 3,
    members: [ios],
    rules: [
      { ...hierarchySelector(ios, 'device'), expected: { dns: [] } },
      { expected: { ntp: ['192.0.2.1'], dns: ['192.0.2.2'] } },
      { ...hierarchySelector(ios, 'vendor'), expected: { ntp: ['192.0.2.3'] } },
      { ...hierarchySelector(ios, 'site'), expected: { ntp: ['192.0.2.4'] } },
      { ...hierarchySelector(ios, 'role'), expected: { ntp: ['192.0.2.5'] } },
    ],
  };
  const source = JSON.stringify(document);
  const policy = parsePeerPolicy(source);
  expect(parsePolicyDocument(source)).toEqual(policy);
  expect(policy.grouping).toEqual({
    by: 'inventory', members: [{ path: ios.path, site: ios.site, role: ios.role, peerGroup: ios.path }],
  });
  expect(hierarchyLayers(document, ios).map(({ scope, expected }) => [scope, expected.ntp])).toEqual([
    ['global', ['192.0.2.1']], ['vendor', ['192.0.2.3']], ['site', ['192.0.2.4']], ['role', ['192.0.2.5']], ['device', undefined],
  ]);
  expect(policy.platforms[ios.vendor]?.expected).toEqual({});
  expect(effectivePeerExpected(policy, ios.vendor, ios.path)).toEqual({ ntp: ['192.0.2.5'], dns: [] });
  expect(JSON.parse(serializePolicyDocument(policy, 2))).toEqual(document);

  const report = analyzePeerPolicy([capture(ios)], policy);
  const result = evaluatePeerPolicy(report, policy);
  expect(report.groups.map(group => group.group)).toEqual([ios.path]);
  expect(result.status).toBe('mismatch');
  expect(result.mismatches[0]).toMatchObject({ group: ios.path, hierarchyScope: 'role', dimension: 'ntp', lines: [7] });
  const impact = buildPolicyImpact(report, result);
  expect(impact).toMatchObject({ devices: 1, mismatched: 1, untargeted: 0, exitCode: 1 });
  expect(getPolicyImpactEvidence(report, result, { group: ios.path, vendor: ios.vendor, dimension: 'ntp' }, 'mismatched'))
    .toEqual([{ group: ios.path, vendor: ios.vendor, dimension: 'ntp', deviceId: capture(ios).deviceId, lines: [7] }]);
});

test('applies global requirements across all six consistency platforms and validates against each reader', () => {
  const members = (Object.keys(consistencyVendors) as ConsistencyVendor[]).map(vendor => ({ ...ios, vendor, path: `${vendor}/one.cfg` }));
  const policy = compileHierarchy({ version: 3, members, rules: [{ expected: { ntp: ['192.0.2.1'] } }] });
  expect(policy.members).toHaveLength(6);
  expect(() => compileHierarchy({ version: 3, members: [ios, { ...ios, vendor: 'mikrotik-routeros', path: 'mt.cfg' }],
    rules: [{ expected: { snmpSecurity: ['group v3 auth'] } }] })).toThrow(/MikroTik RouterOS.*Vendor requirements/);
  const conflict = analyzePeerPolicy([{ ...capture(ios), conflictingVendor: 'cisco-nxos' }], compileHierarchy({
    version: 3, members: [ios], rules: [{ expected: { ntp: ['192.0.2.1'] } }],
  }));
  expect(conflict.excluded[0]?.reason).toContain('conflicts');
  const report = analyzePeerPolicy(members.map(member => capture(member)), policy);
  expect(evaluatePeerPolicy(report, policy).status).toBe('pass');
  expect(validatePolicy(policy, report)).toEqual([]);
  expect(() => compileHierarchy({ version: 3, members, rules: [{ expected: { managementAcl: [] } }] })).toThrow(/supported/);
});

test('fails closed for unexpected, missing, wrong-vendor, conflicting metadata and duplicate captures without expectations', () => {
  const members = [ios, ...['missing', 'vendor', 'site', 'role', 'duplicate'].map(path => ({ ...ios, path }))];
  const policy = compileHierarchy({ version: 3, members, rules: [] });
  const devices = [
    capture(ios),
    capture({ ...members[2]!, vendor: 'arista-eos' }),
    capture({ ...members[3]!, site: 'Elsewhere' }),
    capture({ ...members[4]!, role: 'Elsewhere' }),
    capture(members[5]!),
    { ...capture(members[5]!), deviceId: 'duplicate path' },
    { ...capture(ios), deviceId: 'unlisted', path: 'other.cfg' },
    { ...capture(ios), deviceId: 'aliased', path: 'campus/../campus/one.cfg' },
  ];
  const report = analyzePeerPolicy(devices, policy);
  expect(report.groups.map(group => group.group)).toEqual([ios.path]);
  expect(report.excluded).toHaveLength(8);
  const result = evaluatePeerPolicy(report, policy);
  expect(result.unassessed).toHaveLength(8);
  expect(result.status).toBe('incomplete');
  expect(buildPolicyImpact(report, result)).toMatchObject({ devices: 0, untargeted: 1, exitCode: 2 });
  const duplicateIds = analyzePeerPolicy([capture(ios), { ...capture(ios), path: 'other.cfg' }], policy);
  expect(duplicateIds.groups).toEqual([]);
  expect(duplicateIds.excluded).toContainEqual({ deviceId: capture(ios).deviceId, reason: 'duplicate device ID' });
});

test('validates every layer even when shadowed and attributes inherited conflicts and redundant settings', () => {
  const member = { ...ios, vendor: 'mikrotik-routeros' as const };
  const policy = compileHierarchy({ version: 3, members: [member, { ...member, path: 'campus/two.cfg' }], rules: [
    { expected: { aaaAuthentication: ['local then radius'], aaaAuthorization: ['local group', 'radius group'], dns: [] } },
    { ...hierarchySelector(member, 'vendor'), expected: { aaaAuthentication: ['local'] } },
    { ...hierarchySelector(member, 'site'), expected: { aaaAuthorization: ['local group'] } },
    { ...hierarchySelector(member, 'role'), expected: { aaaAuthentication: ['local', 'local then radius'] } },
    { ...hierarchySelector(member, 'device'), expected: { aaaAuthentication: ['local'], dns: [] } },
  ] });
  const diagnostics = validatePolicy(policy);
  expect(diagnostics).toContainEqual(expect.objectContaining({
    vendor: member.vendor, group: member.path, hierarchyScope: 'vendor', dimension: 'aaaAuthentication', code: 'conflict',
  }));
  expect(diagnostics.filter(diagnostic => diagnostic.hierarchyScope === 'vendor' && diagnostic.code === 'conflict')).toHaveLength(1);
  expect(diagnostics).toContainEqual(expect.objectContaining({ hierarchyScope: 'role', code: 'conflict' }));
  expect(diagnostics).toContainEqual(expect.objectContaining({ hierarchyScope: 'device', dimension: 'dns', code: 'redundant-override' }));
  expect(() => assertValidPolicy(policy)).toThrow(/vendor/);
});

test('rejects unsafe and ambiguous structure before compilation', () => {
  const badMembers = [
    { ...ios, path: '/one.cfg' }, { ...ios, path: '../one.cfg' }, { ...ios, path: 'x\\one.cfg' },
    { ...ios, path: 'x//one.cfg' }, { ...ios, path: 'x/constructor' }, { ...ios, site: '\u202eunsafe' },
    { ...ios, role: '__proto__' }, { ...ios, site: ' padded ' }, { ...ios, peerGroup: 'unknown' },
  ];
  for (const member of badMembers) expect(() => compileHierarchy({ version: 3, members: [member], rules: [] })).toThrow();
  expect(() => compileHierarchy({ version: 3, members: [ios, { ...ios, vendor: 'arista-eos' }], rules: [] })).toThrow(/unique/);
  for (const selector of [{ site: ios.site }, { vendor: ios.vendor, role: ios.role }, { vendor: ios.vendor, site: 'wrong' }, { scope: 'global' }]) {
    expect(() => compileHierarchy({ version: 3, members: [ios], rules: [{ ...selector, expected: { ntp: [] } }] })).toThrow();
  }
  expect(() => compileHierarchy({ version: 3, members: [ios], rules: [{ expected: { ntp: [] } }, { expected: { dns: [] } }] })).toThrow(/unique/);
  expect(() => parsePolicyDocument(`{"version":3,"members":[${JSON.stringify(ios)}],"rules":[{"expected":{"ntp":[],"ntp":[]}}]}`))
    .toThrow(/unique/);
});

test('tuple selectors keep delimiter-bearing labels and long nested paths separate', () => {
  const first = { ...ios, site: 'x · y', role: 'z', path: `${'x'.repeat(300)}/${'y'.repeat(300)}/one.cfg` };
  const second = { ...ios, site: 'x', role: 'y · z', path: 'two.cfg' };
  const policy = compileHierarchy({ version: 3, members: [first, second], rules: [
    { ...hierarchySelector(first, 'role'), expected: { ntp: ['192.0.2.1'] } },
    { ...hierarchySelector(second, 'role'), expected: { ntp: ['192.0.2.2'] } },
  ] });
  const report = analyzePeerPolicy([capture(first), capture(second, ['192.0.2.2'])], policy);
  expect(report.groups.map(group => group.group)).toEqual([second.path, first.path]);
  expect(evaluatePeerPolicy(report, policy).status).toBe('pass');
});

test('site syslog is inactive only while every member has a narrower requirement, including explicit absence', () => {
  const other = {...ios, path:'campus/two.cfg'};
  const branch = {...ios, site:'Branch', path:'branch/three.cfg'};
  const members = [ios, other, branch];
  const devices = members.map(member => {
    const device = capture(member);
    device.profile!.syslog = {values:[], lines:[]};
    return device;
  });
  const defaults = {expected:{syslog:[]}};
  const site = {vendor:ios.vendor, site:ios.site, expected:{syslog:['1.1.1.1']}};
  const role = {...site, role:ios.role, expected:{syslog:[]}};
  const check = (rules: HierarchyPolicy['rules']) => {
    const policy = compileHierarchy({version:3, members, rules});
    const report = analyzePeerPolicy(devices, policy);
    const result = evaluatePeerPolicy(report, policy);
    const warnings = validatePolicy(policy).filter(d => d.code === 'fully-overridden');
    return {warnings, result, impact:buildPolicyImpact(report, result)};
  };
  const shadowed = check([defaults, site, role]);
  expect(shadowed.warnings).toMatchObject([{hierarchyScope:'site', site:'Campus', dimension:'syslog', message:expect.stringContaining('0 of 2')}]);
  expect(shadowed.warnings[0]?.group).toBeUndefined();
  expect(shadowed.impact.matched).toBe(3);
  const partial = check([defaults, site, {...ios, expected:{syslog:[]}}]);
  expect(partial.warnings).toEqual([]);
  expect(partial.impact.mismatched).toBe(1);
  const enforced = check([defaults, site]);
  expect(enforced.impact).toMatchObject({matched:1, mismatched:2, exitCode:1});
  expect(enforced.result.mismatches.every(m => m.dimension === 'syslog' && m.hierarchyScope === 'site')).toBe(true);
});

test('the global rule stays effective when another platform inherits it', () => {
  const members = [ios, {...ios, vendor:'arista-eos', path:'campus/other.cfg'}];
  const rules = [{expected:{syslog:['1.1.1.1']}}, {vendor:ios.vendor, expected:{syslog:[]}}];
  expect(validatePolicy(compileHierarchy({version:3, members, rules}))).toEqual([]);
  const all = [...rules, {vendor:'arista-eos', expected:{syslog:[]}}];
  expect(validatePolicy(compileHierarchy({version:3, members, rules:all}))).toMatchObject([
    {hierarchyScope:'global', code:'fully-overridden', message:expect.stringContaining('0 of 2')},
  ]);
});

test('every supported setting can be fully overridden independently on all six platforms', () => {
  for (const vendor of Object.keys(consistencyVendors) as ConsistencyVendor[]) {
    const member = {...ios, vendor};
    const dimensions = consistencyDimensions(vendor);
    const expected = Object.fromEntries(dimensions.map(key => [key, []]));
    const policy = compileHierarchy({version:3, members:[member], rules:[
      {vendor, site:member.site, expected}, {...member, expected},
    ]});
    const hidden = validatePolicy(policy).filter(issue => issue.code === 'fully-overridden');
    expect(hidden.every(issue => issue.site === member.site && issue.vendor === vendor && issue.hierarchyScope === 'site')).toBe(true);
    expect(hidden.map(issue => issue.dimension).sort()).toEqual([...dimensions].sort());
  }
});
