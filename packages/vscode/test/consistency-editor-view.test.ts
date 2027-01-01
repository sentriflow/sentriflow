import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { editorHtml } from '../src/consistency/editorView';

test('policy editor uses a nonce-protected script and renders host text through DOM nodes', () => {
  const html = editorHtml('nonce " < > &');
  const tags = Array.from(html.matchAll(/<(script|style)\b([^>]*)>/g));
  expect(tags.map(match => [match[1], match[2]])).toEqual([
    ['style', ' nonce="nonce"'],
    ['script', ' nonce="nonce"'],
  ]);
  expect(html).toContain("default-src 'none'; style-src 'nonce-nonce'; script-src 'nonce-nonce'; base-uri 'none'; form-action 'none'");
  const script = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/)?.[1];
  expect(script).toBeDefined();
  expect(() => new Script(script!)).not.toThrow();
  expect(script).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/);
  expect(html).not.toMatch(/\son\w+\s*=\s*['"]/i);
});

test('scope picker distinguishes clearing a device from changing a scope or clearing a preview', async () => {
  const { scopePickerScript } = await import('../src/consistency/editorScopePicker');
  const { editorScopeNames } = await import('../src/consistency/editorHierarchy');
  const anchor = {vendor: 'cisco-ios', site: 'Campus', role: 'Access', group: 'routers/a.cfg', hostname: 'router-01'};
  const target = {hierarchyScope: 'device', group: anchor.group};
  const state = {target, changes: [{dimension: 'dns', after: ['192.0.2.53']}]};
  const stage: Array<() => void> = [];
  const { clearDevice, resetPicker, pathKey, snapshot } = new Script(scopePickerScript + `
    ({ clearDevice, resetPicker, pathKey, snapshot: () => [editScope(), waitingFor, showingDevice(), clearedName] })
  `).runInNewContext({
    byId: () => ({ addEventListener() {}, focus() {} }),
    scopeNames: editorScopeNames, state, currentGroup: () => anchor, post() {},
    stageThen: (fn: () => void) => stage.push(fn), renderState() {},
  });

  clearDevice();
  expect(snapshot()).toEqual(['device', undefined, true, undefined]);
  stage.pop()!(); // The host accepted the preceding edit.
  expect(snapshot()).toEqual(['device', 'device', false, 'router-01']);
  expect(state.changes).toHaveLength(1);
  expect(target.group).toBe(anchor.group);
  resetPicker();
  target.hierarchyScope = 'role';
  clearDevice();
  expect(snapshot()).toEqual(['role', undefined, false, undefined]);
  expect(stage).toHaveLength(0);
  expect(pathKey(anchor, 'role')).not.toBe(pathKey({...anchor, vendor: 'arista-eos'}, 'role'));
  expect(pathKey(anchor, 'role')).not.toBe(pathKey({...anchor, site: 'Branch'}, 'role'));
  expect(pathKey(anchor, 'site')).toEqual(pathKey({...anchor, role: 'Distribution'}, 'site'));
});

test('fleet preview separates unchecked and unassessed devices and prioritizes changed results', async () => {
  const { resultsScript } = await import('../src/consistency/editorResults');
  const { coverageText, order } = new Script(resultsScript + `
    ({ coverageText, order: rows => rows.sort((a,b) => priority(a) - priority(b)).map(row => row.deviceId) })
  `).runInNewContext({
    byId: () => ({ addEventListener() {} }),
    number: String,
    countOf: (n: number) => n + ' devices',
    filters: {
      'newly-failing': ({before, after}: Record<string,string>) => before !== 'mismatched' && after === 'mismatched',
      'no-longer-covered': ({before, after}: Record<string,string>) => before !== 'unchecked' && after === 'unchecked',
      resolved: ({before, after}: Record<string,string>) => before === 'mismatched' && after === 'matched',
    },
  });
  expect(coverageText({matched: 1, mismatched: 0, unassessed: 0, untargeted: 403})).toContain('1 of 404 devices · 403 unchecked');
  expect(coverageText({matched: 0, mismatched: 0, unassessed: 1, untargeted: 403})).toContain('403 unchecked · 1 unassessed');
  expect(coverageText({matched: 0, mismatched: 0, unassessed: 0, untargeted: 404})).toContain('No devices have requirements');
  expect(order([
    {deviceId:'pass',before:'matched',after:'matched'},
    {deviceId:'existing',before:'mismatched',after:'mismatched'},
    {deviceId:'lost',before:'matched',after:'unchecked'},
    {deviceId:'changed',before:'matched',after:'mismatched'},
  ])).toEqual(['changed','lost','existing','pass']);
});

test('hierarchy observed sets follow the selected scope even before it has a requirement', async () => {
  const { resultsScript } = await import('../src/consistency/editorResults');
  const { scopePickerScript } = await import('../src/consistency/editorScopePicker');
  const { editorScopeNames } = await import('../src/consistency/editorHierarchy');
  const { scopeObservations } = new Script(scopePickerScript + resultsScript + '({scopeObservations})').runInNewContext({
    byId: () => ({addEventListener() {}}), scopeNames:editorScopeNames,
  });
  const anchor = {vendor:'cisco-ios', site:'campus', role:'access', group:'campus/access/sw1.cfg'};
  const groups = [anchor, {...anchor, group:'campus/access/sw2.cfg'}, {...anchor, role:'core', group:'campus/core/sw3.cfg'},
    {...anchor, group:'campus/access/unknown.cfg'}, {...anchor, vendor:'juniper-junos', group:'campus/access/sw4.cfg'},
    {...anchor, site:'branch', group:'branch/access/sw5.cfg'}];
  const observations = [['192.0.2.1'], [], ['192.0.2.1'], undefined, ['192.0.2.2'], ['192.0.2.3']];
  const rows = groups.map((group, i) => ({...group, settingAfter:'unchecked', observed:observations[i]}));
  expect(scopeObservations(groups, rows, anchor, 'site')).toEqual({
    variants:[{values:['192.0.2.1'], count:2}, {values:[], count:1}], unassessed:1,
  });
  expect(scopeObservations(groups, rows, anchor, 'role').variants).toEqual([
    {values:['192.0.2.1'], count:1}, {values:[], count:1},
  ]);
  expect(scopeObservations(groups, rows, anchor, 'vendor').variants).toHaveLength(3);
  expect(scopeObservations(groups, rows, anchor, 'global').variants).toHaveLength(4);
});

test('impact distinguishes an applied review from a draft with the same mismatch total', async () => {
  const { resultsScript } = await import('../src/consistency/editorResults');
  const context = {
    byId: () => ({addEventListener() {}}), state:{changes:[] as object[], target:{dimension:'syslog'}},
    settingName: () => 'Syslog destinations', number:String, countOf:(count:number) => count + ' devices',
    preview:undefined as object | undefined,
  };
  const { comparingDraft, requirementDelta } = new Script(resultsScript + '({comparingDraft, requirementDelta})').runInNewContext(context);
  const impact = {rows:Array.from({length:550}, (_, i) => ({
    requirementChanged:i < 405, settingBefore:i < 405 ? 'mismatched' : 'unchecked', settingAfter:i < 405 ? 'mismatched' : 'unchecked',
  }))};
  expect(comparingDraft()).toBe(false);
  context.preview = {impact};
  expect(comparingDraft()).toBe(true);
  expect(requirementDelta(impact)).toContain('Requirement changed for 405 devices · 405 still differ');
  context.preview = undefined;
  context.state.changes.push({dimension:'syslog'});
  expect(comparingDraft()).toBe(true);
  context.state.changes = [];
  expect(comparingDraft()).toBe(false);
  expect(requirementDelta({rows:[{settingBefore:'mismatched', settingAfter:'mismatched'}]})).toBe('');
});
