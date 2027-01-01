import { expect, test } from 'bun:test';
import {
  analyzePeerPolicy, compileHierarchy, consistencyVendors, effectivePeerExpected, parsePolicyDocument,
  serializePolicyDocument, type ConsistencyDevice, type ConsistencyVendor, type HierarchyMember, type HierarchyScope,
} from '@sentriflow/core';
import { editHierarchyState, inheritBelow } from '../src/consistency/editorHierarchy';
import { editPolicy, editorImpact, policyChanges, reviewChanges } from '../src/consistency/editorModel';
import { editorHtml } from '../src/consistency/editorView';
import type { EditorInput, EditorTarget } from '../src/consistency/editorTypes';

const members: HierarchyMember[] = [
  {vendor: 'cisco-ios', site: 'campus', role: 'access', path: 'campus/access/a.cfg'},
  {vendor: 'cisco-ios', site: 'campus', role: 'access', path: 'campus/access/b.cfg'},
  {vendor: 'cisco-ios', site: 'campus', role: 'core', path: 'campus/core/c.cfg'},
  {vendor: 'cisco-ios', site: 'branch', role: 'access', path: 'branch/access/d.cfg'},
  {vendor: 'juniper-junos', site: 'campus', role: 'access', path: 'campus/access/e.cfg'},
];
const original = compileHierarchy({version: 3, members, rules: [
  {expected: {ntp: ['global.example']}},
  {vendor: 'cisco-ios', expected: {ntp: ['vendor.example']}},
  {vendor: 'cisco-ios', site: 'campus', expected: {ntp: ['site.example']}},
  {vendor: 'cisco-ios', site: 'campus', role: 'access', expected: {ntp: ['role.example']}},
  {...members[0]!, expected: {ntp: []}},
]});
const exact = (text: string): EditorInput => ({mode: 'exact', text});
const clear: EditorInput = {mode: 'clear', text: ''};
const target = (hierarchyScope: HierarchyScope, member = members[0]!): EditorTarget => ({
  hierarchyScope, scope: 'group', group: member.path, vendor: member.vendor, dimension: 'ntp',
});

test('scope state distinguishes local, inherited, and overriding rules including explicit absence', () => {
  const state = editHierarchyState(original, target('site'));
  expect(state).toMatchObject({source: 'device', declared: ['site.example'], inherited: ['vendor.example'], affected: 1, overridden: 2});
  expect(state?.layers.map(layer => [layer.scope, layer.values])).toEqual([
    ['global', ['global.example']], ['vendor', ['vendor.example']], ['site', ['site.example']], ['role', ['role.example']], ['device', []],
  ]);
  for (const [scope, affected, overridden] of [['global', 1, 4], ['vendor', 1, 3], ['role', 1, 1], ['device', 1, 0]] as const) {
    expect(editHierarchyState(original, target(scope))).toMatchObject({affected, overridden});
  }
  expect(editHierarchyState(original, target('global'))?.settings).not.toContain('managementAcl');
});

test('inheritance removes only the selected setting below the selected site on the selected vendor', () => {
  const policy = compileHierarchy({version:3, members, rules:[
    ...original.rules.slice(0, 2),
    {vendor:'cisco-ios', site:'campus', expected:{ntp:[]}},
    {vendor:'cisco-ios', site:'campus', role:'access', expected:{ntp:['role.example'], syslog:['192.0.2.3']}},
    {...members[0]!, expected:{ntp:['device.example']}},
    {...members[3]!, expected:{ntp:['branch.example']}},
    {...members[4]!, expected:{ntp:['junos.example']}},
  ]});
  const before = serializePolicyDocument(policy);
  const {next, devices, removed, values} = inheritBelow(policy, target('site'));
  expect({devices, removed, values}).toEqual({devices:2, removed:2, values:[]});
  expect(next.rules).toEqual([
    ...policy.rules.slice(0,3),
    {vendor:'cisco-ios', site:'campus', role:'access', expected:{syslog:['192.0.2.3']}},
    ...policy.rules.slice(5),
  ]);
  expect(serializePolicyDocument(policy)).toBe(before);
  expect(editHierarchyState(next, target('site'))).toMatchObject({affected:3, overridden:0, source:'site'});
  expect(() => inheritBelow(next, target('site'))).toThrow(/No narrower/);
  expect(() => inheritBelow(policy, target('role', members[3]))).toThrow(/requirement/);
  expect(() => inheritBelow(policy, target('device'))).toThrow(/requirement/);
  expect(() => inheritBelow(policy, {...target('global'), dimension:'managementAcl'})).toThrow(/supported/);
});

test('inheritance at every parent level counts each affected inventory device once', () => {
  for (const [scope, removed, devices] of [['global',4,4], ['vendor',3,3], ['site',2,2], ['role',1,1]] as const) {
    const plan = inheritBelow(original, target(scope));
    expect(plan).toMatchObject({removed,devices});
    expect(editHierarchyState(plan.next, target(scope))).toMatchObject({source:scope,overridden:0});
    expect(policyChanges(original,plan.next)).toHaveLength(removed);
  }
});

test('draft changes are authored by scope, preserve narrower rules, and round-trip as a hierarchy', () => {
  let draft = editPolicy(original, target('site'), exact('New-Site.Example.'));
  if (draft.version !== 3) throw new Error('Expected hierarchy');
  expect(effectivePeerExpected(draft, 'cisco-ios', members[0]!.path).ntp).toEqual([]);
  expect(effectivePeerExpected(draft, 'cisco-ios', members[2]!.path).ntp).toEqual(['new-site.example']);
  expect(policyChanges(original, draft)).toEqual([expect.objectContaining({
    hierarchyLabel: 'Site · Cisco IOS / IOS XE · campus', dimension: 'ntp', before: ['site.example'], after: ['new-site.example'],
  })]);
  draft = editPolicy(draft, target('device'), clear);
  if (draft.version !== 3) throw new Error('Expected hierarchy');
  expect(editHierarchyState(draft, target('device'))).toMatchObject({
    source: 'role', inherited: ['role.example'],
  });
  expect(policyChanges(original, draft)[1]).toMatchObject({
    before: [], after: undefined, inherited: ['role.example'],
  });
  const json = serializePolicyDocument(draft);
  expect(Object.keys(JSON.parse(json))).toEqual(['version', 'members', 'rules']);
  expect(parsePolicyDocument(json)).toEqual(draft);
  expect(original.rules[4]?.expected.ntp).toEqual([]);
});

test('v3 previews evaluate selected and whole-policy counts across a 404-member six-vendor inventory', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  const inventory = Array.from({length: 404}, (_, index) => ({
    vendor: vendors[index % vendors.length]!, site: index % 2 ? 'branch' : 'campus', role: 'edge', path: 'capture/' + index + '.cfg',
  }));
  const devices: ConsistencyDevice[] = inventory.map(({vendor, path}, index) => ({
    vendor, path, deviceId: 'switch-' + index, profile: {
      ntp: {values: ['time.example'], lines: [20]}, dns: {values: [], lines: []},
      syslog: {values: [], lines: []}, aaa: {values: [], lines: []}, managementAcl: null,
    },
  }));
  const blank = compileHierarchy({version: 3, members: inventory, rules: []});
  const report = analyzePeerPolicy(devices, blank);
  const selected = target('global', inventory[0]);
  const staged = editPolicy(blank, selected, exact('time.example'));
  const draft = editPolicy(staged, target('device', inventory.at(-1)), exact('policy.example'));
  const impact = editorImpact(report, blank, draft, 'ntp', selected, devices);
  expect(impact.settingBefore).toMatchObject({untargeted: 404, matched: 0});
  expect(impact.settingAfter).toMatchObject({matched: 403, mismatched: 1, exitCode: 1});
  expect(impact.after).toEqual(impact.settingAfter);
  expect(impact.rows.find(entry => entry.deviceId === 'switch-403')).toMatchObject({
    expected: ['policy.example'], settingAfter: 'mismatched', settingLines: [20],
  });
  expect(impact.overview.find(entry => entry.dimension === 'ntp')).toMatchObject({hierarchyScope: 'global'});
});

test('hierarchy picker exposes all five scopes and a dedicated device search', () => {
  const html = editorHtml('test');
  for (const scope of ['global', 'vendor', 'site', 'role', 'device']) {
    expect(html).toContain('id="hierarchy-' + scope + '"');
  }
  expect(html).toContain('id="hierarchy-device-search"');
  expect(html).toContain('id="hierarchy-layers"');
});

test('reload retains the hierarchy target and falls back to a device when the target disappears', async () => {
  await import('./fake-vscode');
  const { reloadHierarchyTarget, editorTarget } = await import('../src/consistency/editorContext');
  const snapshot: import('../src/commands/checkConsistency').ConsistencySnapshot = {
    scope: [], sources: new Map(), generatedAt: '', skipped: 0, report: { groups: [], excluded: [] },
  };
  const prior: EditorTarget = {...target('role', members[1]), dimension: 'dns'};
  const preserved = reloadHierarchyTarget(snapshot, original, prior, original);
  expect(preserved.moved).toBe(false);
  expect(editorTarget(snapshot, original, preserved.location)).toEqual(prior);
  const replacement = compileHierarchy({version: 3, members: [members[2]!], rules: []});
  const reassigned = compileHierarchy({version: 3, members: [{...members[1]!, role:'new-role'}], rules: []});
  expect(reloadHierarchyTarget(snapshot, reassigned, prior, original)).toMatchObject({moved:true,location:{hierarchyScope:'device'}});
  expect(reloadHierarchyTarget(snapshot, original, {...prior, hierarchyScope:undefined},
    {version:2,grouping:{by:'platform'},platforms:{}})).toMatchObject({moved:true,location:{hierarchyScope:'device'}});
  const fallback = reloadHierarchyTarget(snapshot, replacement, prior, original);
  expect(fallback.moved).toBe(true);
  expect(editorTarget(snapshot, replacement, fallback.location)).toEqual({...target('device', members[2]), dimension: 'dns'});
});

test('v3 edits keep independent locks and preserve authored declarations through an order change', () => {
  const rules = original.rules.map(rule => rule.site === 'campus' && !rule.role ?
    {...rule, expected:{...rule.expected, dns:[]}, enforced:['ntp','dns']} : rule);
  const policy = compileHierarchy({version:3, members, rules, precedence:'site-wins'});
  const site = target('site');
  const role = target('role');
  expect(editHierarchyState(policy, site)).toMatchObject({
    affected:3, overridden:0, varied:true, enforced:true, source:'site',
  });
  const device = editHierarchyState(policy, target('device'))!;
  expect(device).toMatchObject({blocked:1, overridden:0, affected:0, declared:[], source:'site'});
  expect(device.layers.map(layer => layer.scope)).toEqual(['global','vendor','role','site','device']);
  expect(device.layers.at(-1)).toMatchObject({values:[], blocked:true});
  const unlocked = editPolicy(policy, site, {...exact('site.example'), enforced:false});
  if (unlocked.version !== 3) throw new Error('Expected hierarchy');
  expect(policyChanges(policy, unlocked)).toMatchObject([{dimension:'ntp', beforeEnforced:true}]);
  expect(unlocked.rules[2]?.enforced).toEqual(['dns']);
  expect(unlocked.precedence).toBe('site-wins');
  expect(editHierarchyState(unlocked, site)).toMatchObject({affected:2, overridden:1, source:'device'});
  expect(() => inheritBelow(unlocked, role)).toThrow(/precedence/);
  const removal = inheritBelow(unlocked, site);
  expect(removal.devices).toBe(1);
  expect(removal.next.precedence).toBe('site-wins');
  expect(removal.next.rules[3]).toEqual(original.rules[3]!);
  const cleared = editPolicy(policy, site, clear);
  if (cleared.version !== 3) throw new Error('Expected hierarchy');
  expect(cleared.rules[2]).toMatchObject({expected:{dns:[]}, enforced:['dns']});
  expect(editHierarchyState(cleared, site)).toMatchObject({varied:true, inherited:undefined});
  expect(parsePolicyDocument(serializePolicyDocument(cleared))).toEqual(cleared);
  expect(() => editPolicy(policy, target('device'), {...exact('test.example'), enforced:true})).toThrow(/Enforcement/);
  expect(() => editPolicy(policy, site, {...clear, enforced:true})).toThrow(/Enforcement/);
  expect(() => inheritBelow(policy, target('global'))).toThrow(/enforced/);
});

test('a site with mixed role enforcement has no representative inherited setting and cannot bulk-delete exceptions', () => {
  const rules = original.rules.map(rule => rule.role && !rule.path ? {...rule, enforced:['ntp']} : rule);
  const policy = compileHierarchy({version:3, members, rules, precedence:'site-wins'});
  expect(editHierarchyState(policy, target('site'))).toMatchObject({
    affected:1, blocked:2, blockedBy:'role', varied:true, source:'role', inherited:undefined, canInheritBelow:false,
  });
  const next = editPolicy(policy, target('site'), {mode:'absent', text:'', enforced:true});
  if (next.version !== 3) throw new Error('Expected hierarchy');
  expect(editHierarchyState(next, target('site', members[2]))).toMatchObject({source:'site', affected:1, blocked:2});
  expect(effectivePeerExpected(next, 'cisco-ios', members[0]!.path).ntp).toEqual(['role.example']);
  expect(effectivePeerExpected(next, 'cisco-ios', members[2]!.path).ntp).toEqual([]);
  expect(policyChanges(original, next).some(change => change.precedence?.after === 'site-wins')).toBe(true);
});

test('draft review identifies cross-site paths and counts overrides without merging equal site names', () => {
  let draft = editPolicy(original, target('site'), exact('campus-new.example'));
  draft = editPolicy(draft, target('role', members[3]), exact('branch-new.example'));
  const changes = reviewChanges(original, draft);
  expect(changes).toHaveLength(2);
  expect(changes[0]).toMatchObject({selector:{vendor:'cisco-ios',site:'campus'},coverage:{effective:1,overridden:2}});
  expect(changes[1]).toMatchObject({selector:{vendor:'cisco-ios',site:'branch',role:'access'},coverage:{effective:1,overridden:0}});
});
