import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { consistencyLabels, consistencyVendors } from '@sentriflow/core';
import { consistencyHtml } from '../src/consistency/report';
import { fleetRowsScript, fleetScript } from '../src/consistency/reportFleet';

test('the report embeds a single CSP-protected script and exposes policy editing in the toolbar', () => {
  const html = consistencyHtml('pilot "<>');
  expect(html.match(/<(?:script|style)\b[^>]*>/g)).toEqual(['<style nonce="pilot">', '<script nonce="pilot">']);
  expect(html).toContain("default-src 'none'; style-src 'nonce-pilot'; script-src 'nonce-pilot'; base-uri 'none'; form-action 'none'");
  const code = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/)?.[1];
  expect(code).toBeDefined();
  expect(() => new Script(code!)).not.toThrow();
  expect(code).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/);
  expect(html.match(/<header[\s\S]*?<\/header>/)?.[0]).toMatch(/id="import"[\s\S]+id="edit-policy"[\s\S]+id="export"/);
});

const rows = new Script(fleetRowsScript + '\nfleetRows').runInNewContext();
const groups = Object.keys(consistencyVendors).map((vendor, index) => ({
  vendor, group: 'campus/' + index + '.cfg', devices: 1,
  checks: [{ variants: [{ devices: [{deviceId: 'lab/' + index}] }] }],
}));
const model = { report: { groups }, labels: consistencyLabels, hostnames: {'lab/1':'SW1', 'lab/3':'SW3'} };

test('all six platforms remain visible even for a single device rule', () => {
  const visible = rows({ ...model, fleet: {rows: [{ group:'campus/1.cfg', dimension:'dns', matched:1 }]} });
  expect(visible.length).toBe(6);
  expect(visible[0]).toMatchObject({ name:'SW1', bucket:'matched', count:1, dimension:'dns' });
  expect(visible[0].search).toContain('dns servers');
  expect(visible[1]).toMatchObject({ name:'0.cfg', bucket:'unchecked', count:0 });
  expect(visible.filter((row:{bucket:string}) => row.bucket === 'unchecked')).toHaveLength(5);
});

test('a changed issue leads and an unassessed device also lists other mismatches', () => {
  const visible = rows({ ...model, changedDevices:['campus/3.cfg','campus/5.cfg'], fleet:{ rows:[
    { group:'campus/0.cfg', dimension:'dns', mismatched:1 },
    { group:'campus/3.cfg', dimension:'dns', mismatched:1 },
    { group:'campus/3.cfg', dimension:'ntp', unassessed:1 },
    { group:'campus/3.cfg', dimension:'syslog', matched:1 },
  ] } });
  expect(visible[0]).toMatchObject({ name:'SW3', bucket:'unassessed', count:3, dimension:'ntp', delta:true });
  expect(visible[0].issues).toHaveLength(2);
  expect(visible[1]).toMatchObject({ name:'0.cfg', bucket:'mismatched' });
  expect(visible[2]).toMatchObject({ name:'5.cfg', bucket:'unchecked', delta:true });
});

// Exercise the navigation controller separately from the report DOM rendering.
function navigation() {
  const nodes = new Map<string, {value:string; disabled:boolean}>();
  const clicks = new Map<string, () => void>();
  const sent: unknown[] = [];
  const facts: unknown[] = [];
  function byId(id:string) {
    if (!nodes.has(id)) nodes.set(id,{
      value:'', disabled:false, ...{
        focus() {}, addEventListener() {}, replaceChildren() {}, querySelector() {return byId('option');},
        setAttribute() {}, classList:{toggle() {}},
      },
    });
    return nodes.get(id)!;
  }
  const controls = new Script(`
    const pageSize = 30, expanded = new Set(), pages = new Map();
    let state, active, showingExcluded, showUndeclared;
    function render() {}
    function platformName(vendor) { return vendor; }
    function selectDimension(dimension) { active = dimension; }
    ${fleetRowsScript}
    ${fleetScript}
    ({receiveReport, showView, changeComparison, renderFleetDevices, renderFleetControls, current: () => ({view, active, ...state})})
  `).runInNewContext({
    byId, node: () => ({append() {}}), window:{ scrollTo() {} },
    badge() {}, ratio: (a:number, b:number) => a + ' / ' + b,
    plural: (n:number, word:string) => n + ' ' + word + (n === 1 ? '' : 's'),
    addFact: (_container:unknown, value:number, label:string) => facts.push({value, label}),
    button(label:string, click:() => void) { clicks.set(label, click); return {setAttribute() {}}; },
    send: (type:string, message:unknown) => sent.push({type, message}),
  });
  return { ...controls, byId, clicks, sent, facts };
}

test('fleet drilldown preserves comparison filters separately from the pre-Apply view', () => {
  const ui = navigation();
  const previous = { ...model, activeVendor:'cisco-ios', activeGroup:'campus/0.cfg' };
  const applied = { ...previous, fleet:{rows:[]}, comparison:previous.report, canUndoApply:true };
  ui.receiveReport(previous, false);
  ui.byId('query').value = 'peer before apply';
  ui.receiveReport({...applied, showFleet:true, focusDimension:'dns'}, false);
  expect(ui.current().view).toBe('fleet');
  ui.showView('comparison');
  expect(ui.current()).toMatchObject({readOnly:true, view:'comparison', canViewNotices:false, expected:{}});
  expect(ui.byId('query').value).toBe('peer before apply');
  ui.changeComparison('juniper-junos');
  ui.byId('query').value = 'juniper';
  ui.showView('fleet');
  ui.byId('fleet-query').value = 'campus';
  ui.receiveReport({...applied, focusDimension:'dns'}, false);
  expect(ui.current()).toMatchObject({view:'device', active:'dns'});
  ui.showView('comparison');
  expect(ui.current().activeVendor).toBe('juniper-junos');
  expect(ui.byId('query').value).toBe('juniper');
  ui.showView('fleet');
  expect(ui.byId('fleet-query').value).toBe('campus');
  ui.receiveReport({...previous, restoreView:true}, false);
  expect(ui.current().view).toBe('review');
  expect(ui.byId('query').value).toBe('peer before apply');
  ui.receiveReport({...applied, showFleet:true}, true);
  ui.showView('comparison');
  expect(ui.byId('query').value).toBe('');
});

test('undo after inspecting a changed device returns to the original fleet filters', () => {
  const ui = navigation();
  const applied = { ...model, fleet:{rows:[]}, comparison:model.report, canUndoApply:true };
  ui.receiveReport({...applied, showFleet:true}, false);
  ui.byId('fleet-query').value = 'branch';
  ui.receiveReport({...applied, showFleet:true, focusDimension:'ntp'}, false);
  expect(ui.byId('fleet-query').value).toBe('');
  ui.receiveReport({...applied, focusDimension:'dns'}, false);
  ui.receiveReport({...applied, restoreView:true,canUndoApply:false}, false);
  expect(ui.current().view).toBe('fleet');
  expect(ui.byId('fleet-query').value).toBe('branch');
});

test('Any mismatch includes overlapping devices once and opens a known failure while coverage remains disjoint', () => {
  const ui = navigation();
  const payload = {...model, report:{...model.report, excluded:[]}, skipped:0, fleet:{
    devices:3, matched:0, mismatched:1, unassessed:2, untargeted:3, gaps:[], rows:[
      {group:'campus/0.cfg', dimension:'dns', mismatched:1},
      {group:'campus/1.cfg', dimension:'ntp', unassessed:1},
      {group:'campus/3.cfg', dimension:'ntp', unassessed:1},
      {group:'campus/3.cfg', dimension:'dns', mismatched:1},
      {group:'campus/3.cfg', dimension:'syslog', mismatched:1},
    ]}};
  const filter = (status:string) => {
    ui.clicks.clear();
    ui.byId('fleet-status').value = status;
    ui.renderFleetDevices();
    return [...ui.clicks.keys()].sort();
  };
  ui.receiveReport(payload, true);
  ui.renderFleetControls();
  expect(ui.byId('fleet-any-mismatch')).toMatchObject({hidden:false, disabled:false, textContent:'Any mismatch (2)'});
  expect(ui.byId('fleet-info').textContent).toContain('1 device under Unassessed also has a mismatch');
  expect(ui.facts.map(({value}:{value:number}) => value)).toEqual([0,1,2,3]);
  expect(filter('mismatched')).toEqual(['0.cfg']);
  expect(filter('unassessed')).toEqual(['SW1','SW3']);
  ui.clicks.get('SW3')();
  expect(ui.sent.at(-1).message.dimension).toBe('ntp');
  expect(filter('any-mismatch')).toEqual(['0.cfg','SW3']);
  ui.clicks.get('SW3')();
  expect(ui.sent.at(-1)).toMatchObject({type:'inspectDevice', message:{group:'campus/3.cfg', dimension:'dns'}});
  ui.byId('fleet-query').value = 'SW3';
  expect(filter('any-mismatch')).toEqual(['SW3']);
  ui.byId('fleet-vendor').value = groups[0]!.vendor;
  expect(filter('any-mismatch')).toEqual([]);

  const noOverlap = payload.fleet.rows.filter(row => row.group !== 'campus/3.cfg' || row.unassessed);
  ui.receiveReport({...payload, fleet:{...payload.fleet, rows:noOverlap}}, false);
  ui.renderFleetControls();
  expect(ui.byId('fleet-any-mismatch')).toMatchObject({hidden:true,disabled:true});
  expect(ui.byId('fleet-status').value).toBe('all');
  expect(ui.byId('fleet-info').textContent).not.toContain('Any mismatch');
});
