import { expect, test } from 'bun:test';
import {
  analyzePeerPolicy, compileHierarchy, consistencyVendors, effectivePeerExpected, parsePolicyDocument,
  serializePolicyDocument, type ConsistencyDevice, type ConsistencyVendor, type HierarchyMember, type HierarchyScope,
} from '@sentriflow/core';
import { editHierarchyState } from '../src/consistency/editorHierarchy';
import { editPolicy, editorImpact, policyChanges } from '../src/consistency/editorModel';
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
