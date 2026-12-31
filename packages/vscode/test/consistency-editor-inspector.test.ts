import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import {
  analyzePeerPolicy, compileHierarchy, consistencyDimensions, consistencyVendors, noticeKeysFor,
  type ConsistencyVendor, type HierarchyMember,
} from '@sentriflow/core';
import { deviceInspector, inspectorScript } from '../src/consistency/editorInspector';
import { editorImpact } from '../src/consistency/editorModel';
import type { EditorTarget } from '../src/consistency/editorTypes';

const vendor = 'cisco-ios';
const member: HierarchyMember = {vendor, site:'Sydney', role:'access', path:'Sydney/access/sw01.cfg'};
const target: EditorTarget = {vendor, group:member.path, hierarchyScope:'site', scope:'group', dimension:'syslog'};

test('the inspector follows effective policy and keeps other devices out of the preview across all six platforms', () => {
  for (const vendor of Object.keys(consistencyVendors) as ConsistencyVendor[]) {
    const first = {...member, vendor};
    const second = {...first, path:'Sydney/access/sw02.cfg'};
    const selected = {...target, vendor};
    for (const precedence of ['role-wins', 'site-wins'] as const) {
      const policy = compileHierarchy({version:3, precedence, members:[first, second], rules:[
        {expected:{syslog:['192.0.2.1']}},
        {vendor, site:first.site, expected:{syslog:['1.1.1.1'], dns:[]}},
        {vendor, site:first.site, role:first.role, expected:{syslog:[]}},
        {...second, expected:{syslog:['192.0.2.99']}},
      ]});
      const report = analyzePeerPolicy([], policy);
      const {overview} = editorImpact(report, policy, policy, 'syslog', selected);
      const inspector = deviceInspector(policy, selected)!;
      expect(overview.map(row => row.dimension)).toEqual(consistencyDimensions(vendor));
      const site = precedence === 'site-wins';
      const scope = site ? 'site' : 'role';
      expect(inspector.order).toEqual(['global','vendor',site ? 'role' : 'site',scope,'device']);
      expect(overview.find(row => row.dimension === 'syslog')).toMatchObject({
        hierarchyScope:scope, values:site ? ['1.1.1.1'] : [], total:0,
      });
      expect(inspector.settings.syslog).toMatchObject({
        scope, enforced:false, other:[
          {scope:'global', values:['192.0.2.1'], blocked:false},
          {scope:site ? 'role' : 'site', values:site ? [] : ['1.1.1.1'], blocked:false},
        ],
      });
      expect(inspector.settings.dns).toMatchObject({scope:'site', other:[]});
      expect(inspector.settings.ntp).toBeUndefined();
      expect(JSON.stringify(inspector)).not.toContain('192.0.2.99');
      expect(deviceInspector(policy, {...selected, group:second.path})?.settings.syslog?.scope).toBe('device');
      expect(deviceInspector(policy, {...selected, group:'unlisted.cfg'})).toBeUndefined();
    }
  }
});

test('the inspector distinguishes overridden values, blocked absence, and inactive enforcement without exposing banner text', () => {
  const text = 'Restricted access to sw01';
  const fingerprint = noticeKeysFor(text, 'sw01').exact;
  const policy = compileHierarchy({version:3, members:[member], rules:[
    {expected:{syslog:['192.0.2.1'], loginBanner:[fingerprint]}},
    {vendor, site:member.site, expected:{syslog:['1.1.1.1'], loginBanner:[]}, enforced:['syslog']},
    {vendor, site:member.site, role:member.role, expected:{syslog:[]}, enforced:['syslog']},
    {...member, expected:{syslog:['192.0.2.2']}},
  ]});
  const inspector = deviceInspector(policy, target)!;
  expect(JSON.stringify(inspector)).not.toContain(text);
  expect(inspector.settings.loginBanner?.other[0]?.values).toEqual([fingerprint]);
  expect(inspector.settings.syslog).toEqual({
    scope:'site', enforced:true, other:[
      {scope:'global', values:['192.0.2.1'], blocked:false, enforced:false},
      {scope:'role', values:[], blocked:true, enforced:true},
      {scope:'device', values:['192.0.2.2'], blocked:true, enforced:false},
    ],
  });
});

test('the effective policy follows the preview and hides the representative member until a device is selected', () => {
  const panel = {hidden:false};
  const state = {hierarchy:{}, target, inspector:{path:member.path, order:['global','site','role'], settings:{syslog:{scope:'role'}}}};
  const preview = {inspector:{path:member.path, order:['global','role','site'], settings:{syslog:{scope:'site'}}}};
  const labels: Record<string,string> = {};
  const script = new Script(inspectorScript + '\nrenderInspector()');
  const render = (shown: boolean, edit?: typeof preview) => script.runInNewContext({
    state, preview:edit, scopeNames:{global:'Global',site:'Site',role:'Role'}, editScope:() => 'site',
    byId:() => panel, showingDevice:() => shown, setText:(id: string, text: string) => { labels[id] = text; },
  });
  expect(render(false)).toBeUndefined();
  expect(panel.hidden).toBe(true);
  expect(render(true)).toEqual(state.inspector.settings);
  expect(panel.hidden).toBe(false);
  expect(render(true, preview)).toEqual(preview.inspector.settings);
  expect(labels['inspector-order']).toContain('Global → Role → Site');
  expect(labels['inspector-help']).toContain('Preview on device');
  preview.inspector.path = 'another/device.cfg';
  expect(render(true, preview)).toBeUndefined();
  expect(panel.hidden).toBe(true);
});
