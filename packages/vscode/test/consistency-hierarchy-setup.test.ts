import { expect, test } from 'bun:test';
import {
  analyzePeerPolicy, compileHierarchy, consistencyVendors, effectivePeerExpected, layoutMembers, parsePeerPolicy,
  parseRepositoryLayout, serializePolicyDocument, type ConsistencyVendor, type PeerPolicy,
} from '@sentriflow/core';
import './fake-vscode';
import { previewPolicy } from '../src/consistency/policyPreview';

const { assignHierarchy, migrateExpectations } = await import('../src/consistency/hierarchySetup');

const ios = 'cisco-ios';
const selected = {ntp:['192.0.2.42'], syslog:[]};

function capture(path: string, vendor: ConsistencyVendor = ios) {
  const profile = { ntp:{values:['192.0.2.10'], lines:[1]}, dns:{values:[], lines:[]}, syslog:null, aaa:null, managementAcl:null };
  return {deviceId:path, vendor, path, profile};
}

test('a 550-device majority export imports as inherited roles on all six platforms without changing effective settings', () => {
  const vendors = Object.keys(consistencyVendors) as ConsistencyVendor[];
  const devices = Array.from({length:550}, (_, i) => {
    const site = i % 2 ? 'east' : 'west';
    const vendor = vendors[Math.floor(i / 2) % vendors.length]!;
    return capture(`${site}/${vendor}/access/sw${i}.cfg`, vendor);
  });
  const layout = parseRepositoryLayout({version:1, patterns:['{site}/{vendor}/{role}/{device}.*'], groupBy:['site','role']});
  const inventory = layoutMembers(layout, devices.map(d => d.path));
  const policy: PeerPolicy = {version:2, grouping:{by:'inventory', members:inventory},
    platforms:{[ios]:{expected:{ntp:['192.0.2.20']}, groups:{'east · access':selected}}}};
  const exported = previewPolicy(analyzePeerPolicy(devices, policy), policy, 'merged').document;
  const imported = parsePeerPolicy(serializePolicyDocument(exported));
  const members = assignHierarchy(devices, 'layout', inventory);
  const rules = migrateExpectations(devices, members, imported)!;
  expect(rules.filter(rule => rule.path !== undefined)).toHaveLength(0);
  expect(rules.filter(rule => rule.role !== undefined)).toHaveLength(12);
  expect(rules).toHaveLength(13);
  const draft = compileHierarchy({version:3, members, rules});
  for (const {path, vendor, site, role} of members) {
    const expected = effectivePeerExpected(imported, vendor, site + ' · ' + role);
    expect(expected.dns).toEqual([]);
    expect(effectivePeerExpected(draft, vendor, path)).toEqual(expected);
  }
});

test('only a complete site inherits a site override across roles, even if vendors share group labels', () => {
  const devices = [capture('east/access/1'), capture('east/core/2'), capture('west/access/3'),
    capture('east/access/4','arista-eos'), capture('east/core/5','arista-eos')];
  const members = assignHierarchy(devices, 'folders');
  const policy: PeerPolicy = {version:2, grouping:{by:'site', members:members.map(({path,site}) => ({path,site}))},
    platforms:{[ios]:{expected:{}, groups:{east:selected}}}};
  expect(migrateExpectations(devices, members, policy)).toEqual([{vendor:ios, site:'east', expected:selected}]);
});

test('a group spanning sites uses complete roles and only falls back to devices for partial roles or singletons', () => {
  const devices = ['east/access/1','east/access/2','west/access/3','west/access/4','west/access/5','west/core/6'].map(path => capture(path));
  const members = assignHierarchy(devices, 'folders');
  const inventory = members.map(({path}, i) => ({path, peerGroup: i === 4 ? 'other' : 'custom'}));
  const policy: PeerPolicy = {version:2, grouping:{by:'inventory', members:inventory},
    platforms:{[ios]:{expected:{}, groups:{custom:selected}}}};
  const rules = migrateExpectations(devices, members, policy)!;
  expect(rules).toEqual([
    {vendor:ios, site:'east', role:'access', expected:selected},
    ...[2,3,5].map(i => ({...members[i], expected:selected})),
  ]);
  const draft = compileHierarchy({version:3, members, rules});
  expect(effectivePeerExpected(draft, ios, 'west/access/5')).toEqual({});
  expect(migrateExpectations(devices, members, draft)).toBeUndefined();
});

test('missing or excluded inventory rows block conversion even if their peer group still exists', () => {
  const devices = ['east/access/1','east/access/2','east/access/3'].map(path => capture(path));
  const members = assignHierarchy(devices, 'folders');
  const inventory = members.map(({path}) => ({path,peerGroup:'shared'}));
  const policy: PeerPolicy = {version:2, grouping:{by:'inventory', members:inventory},
    platforms:{[ios]:{expected:{}, groups:{shared:selected}}}};
  const active = devices.slice(0,2);
  expect(migrateExpectations(active, members.slice(0,2), policy)).toBeUndefined();
  expect(migrateExpectations([...active, {...devices[2]!, excluded:'missing'}], members.slice(0,2), policy)).toBeUndefined();
});
