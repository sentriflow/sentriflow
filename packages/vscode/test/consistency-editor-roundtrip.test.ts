import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import {
  analyzeConsistency, analyzePeerPolicy, compileHierarchy, parsePeerPolicy, serializePolicyDocument,
  type ConsistencyDevice, type PeerPolicy,
} from '@sentriflow/core';
import './fake-vscode';
import { editorImpact } from '../src/consistency/editorModel';
import { resultsScript } from '../src/consistency/editorResults';
import { previewPolicy } from '../src/consistency/policyPreview';

const { assignHierarchy, migrateExpectations } = await import('../src/consistency/hierarchySetup');

test('a majority export keeps inherited requirements and separates whole-policy evidence from the active VTY setting', () => {
  const vendor = 'cisco-ios';
  const empty = { values: [], lines: [] };
  const binding = { values: ['vty 5-15 ipv4 20'], lines: [22] };
  const devices: ConsistencyDevice[] = Array.from({ length: 550 }, (_, index) => {
    const site = index < 275 ? 'east' : 'west';
    const path = site + '/access/sw-' + index + '.cfg';
    return { deviceId: path, vendor, path, profile: {
      ntp: index < 54 ? null : empty, dns: index === 0 ? { values: ['192.0.2.53'], lines: [9] } : empty,
      syslog: empty, aaa: empty, managementAcl: binding,
      issues: index < 54 ? { ntp: { reason: 'Ambiguous placement of the setting.', lines: [7] } } : {},
      vtyIssues: index < 51 ? [{ kind: 'missing', range: '0-4', reason: 'VTY 0–4 has no inbound access-class.', lines: [18] }] : [],
    } };
  });
  const inventory = devices.map(({path}) => ({path: path!, site:path!.split('/')[0]!, role:'access'}));
  const blank: PeerPolicy = {version:2, grouping:{by:'site-role', members:inventory}, platforms:{}};
  const {document} = previewPolicy(analyzePeerPolicy(devices, blank), blank, 'merged');
  const imported = parsePeerPolicy(serializePolicyDocument(document));
  const members = assignHierarchy(devices, 'layout', inventory);
  const rules = migrateExpectations(devices, members, imported)!;
  expect(rules.map(rule => [rule.site, rule.role, rule.path])).toEqual([['east','access',undefined],['west','access',undefined]]);
  const hierarchy = compileHierarchy({version:3, members, rules});
  const saved = parsePeerPolicy(serializePolicyDocument(hierarchy));
  const impact = editorImpact(analyzePeerPolicy(devices, saved), imported, saved, 'managementAcl',
    undefined, devices, analyzePeerPolicy(devices, imported));
  expect(impact.before).toEqual(impact.after);
  expect(impact.after).toMatchObject({ matched:496, unassessed:54, mismatched:0, exitCode:2 });
  expect(impact.settingAfter).toMatchObject({matched:550, unassessed:0});
  expect(impact.diagnostics.filter(d => d.code === 'vty-gap')).toHaveLength(51);
  expect(impact.diagnostics.filter(d => d.code === 'unassessed')).toHaveLength(54);
  expect(impact.diagnostics).toHaveLength(105);

  // Simulate the JSON bridge and select both columns in the running webview script.
  const { rows } = new Script(resultsScript + '\n({ rows: (data, setting, side) => { comparisonSide = side; return scopedRows(data, setting); } })')
    .runInNewContext({ byId: () => ({addEventListener() {}}), state: {target:{dimension:'managementAcl'}},
      labels:{capabilities:{[vendor]:['managementAcl']}} });
  const row = impact.rows.find(entry => entry.deviceId === devices[0]!.deviceId)!;
  const data = JSON.parse(JSON.stringify({ rows:[row] }));
  for (const side of ['before','after']) {
    const [whole] = rows(data, false, side);
    expect(whole).toMatchObject({ issueSetting:'NTP servers', expected:[], lines:[7],
      reason:'Ambiguous placement of the setting.', otherIssues:['DNS servers (mismatch)'] });
    expect(whole.observed).toBeUndefined();
    expect(whole.vtyIssues).toBeUndefined();
    const [selected] = rows(data, true, side);
    expect(selected).toMatchObject({after:'matched', observed:binding.values, expected:binding.values, lines:[22],
      vtyIssues:[{kind:'missing', lines:[18]}]});
    expect(selected.reason).toBeUndefined();
    expect(selected.otherIssues).toBeUndefined();
  }
});

test('whole-policy matches do not point to an unrequired setting with malformed input', () => {
  const policy = {version:1 as const, vendor:'cisco-ios' as const, expected:{dns:[]}};
  const empty = {values:[], lines:[]};
  const report = analyzeConsistency([{deviceId:'sw', vendor:policy.vendor, profile:{
    ntp:empty, dns:empty, aaa:empty, syslog:empty, managementAcl:empty, snmpSecurity:null,
    issues:{snmpSecurity:{reason:'Malformed or unsupported management setting.', lines:[7]}},
  }}]);
  const impact = editorImpact(report, policy, policy, 'snmpSecurity');
  const { scopedRows } = new Script(resultsScript + '\n({ scopedRows })').runInNewContext({
    byId: () => ({addEventListener() {}}), state:{target:{dimension:'snmpSecurity'}},
    labels:{capabilities:{'cisco-ios':['snmpSecurity']}},
  });
  const [whole] = scopedRows(impact, false);
  expect(whole.after).toBe('matched');
  expect(whole.reason).toBeUndefined();
  expect(whole.lines).toEqual([]);
  expect(scopedRows(impact, true)[0]).toMatchObject({
    after:'unchecked', lines:[7], reason:'Malformed or unsupported management setting.',
  });
});
