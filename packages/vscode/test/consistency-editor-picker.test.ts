import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { editorScopeNames } from '../src/consistency/editorHierarchy';
import { validationScript } from '../src/consistency/editorValidation';
import { scopePickerScript } from '../src/consistency/editorScopePicker';

const access = {vendor:'ios', site:'Sydney', role:'access', group:'syd/a.cfg'};
const core = {...access, role:'core', group:'syd/c.cfg'};
const other = {...access, site:'Melbourne', group:'mel/a.cfg'};
const duplicate = {...access, vendor:'eos', group:'eos/a.cfg'};
const members = [access, core, other, duplicate];
type Member = typeof access;
const path = (entry: Member, role = false) => JSON.stringify([entry.vendor, entry.site, ...(role ? [entry.role] : [])]);
const target = (entry: Member, hierarchyScope: string, dimension = 'syslog') =>
  ({vendor:entry.vendor, group:entry.group, hierarchyScope, dimension});

class Control {
  value = '';
  hidden = false;
  textContent = '';
  options: {value:string; textContent:string; selected:boolean}[] = [];
  events = new Map<string, () => void>();
  addEventListener(name:string, callback:() => void) { this.events.set(name, callback); }
  emit(name:string, value = '') { this.value = value; this.events.get(name)?.(); }
  replaceChildren(...options: Control['options']) {
    this.options = options;
    this.value = options.find(option => option.selected)?.value ?? '';
  }
  setAttribute() {}
  focus() {}
}

// Run the shipped webview listeners. A host target acknowledgement updates the
// representative member just as it does in the editor.
function picker() {
  const controls = new Map<string,Control>();
  function byId(id: string) {
    const control = controls.get(id) ?? new Control();
    controls.set(id,control);
    return control;
  }
  const state = {version:3, groups:members, target:target(access,'global'), changes:[] as object[]};
  const actions: unknown[] = [];
  const context = {
    state, byId, post() {}, dialog:{open:false}, preview:undefined, input:{mode:'clear'}, scopeNames:editorScopeNames, blocked:() => false, number:String,
    countOf:(n:number, noun:string, plural = noun + 's') => n + ' ' + (n === 1 ? noun : plural),
    node:(_tag:string, textContent:string) => ({textContent}),
    setText:(id:string, text:string) => { byId(id).textContent = text; },
    currentGroup:() => state.groups.find(member => member.group === state.target.group),
    sameTarget:(a:object, b:object) => JSON.stringify(a) === JSON.stringify(b),
    vendorName:(key:string) => key === 'ios' ? 'Cisco IOS' : 'Arista EOS', settingName:String,
    labels:{capabilities:{ios:['syslog','dns'], eos:['dns']}},
    stageThen:(next:() => void) => next(),
    action:(_type:string, body:{target:typeof state.target}) => {
      actions.push(body.target);
      receive(body.target, {}, 'target');
    },
    renderState:() => api.renderPicker(),
  };
  const api = new Script(scopePickerScript + validationScript + `
    ({renderPicker, sync:syncPicker, editIssue})
  `).runInNewContext(context);
  function receive(next:typeof state.target, flags:object, action?:string, groups = state.groups) {
    const message = {...state, target:next, groups, ...flags};
    api.sync(message, action);
    state.groups = groups;
    state.target = next;
    api.renderPicker();
  }
  const get = (part:string) => byId('hierarchy-' + part);
  return {get, byId, state, actions, receive, editIssue:api.editIssue, click:(part:string) => get(part).emit('click'),
    choose:(part:string, value:string) => get(part + '-picker').emit('change', value)};
}

test('an internal representative or optional preview never narrows Role search', () => {
  const {get, choose, click, actions, state} = picker();
  state.target.dimension = 'dns';
  choose('device',other.group);
  click('role');
  expect(get('path-picker').options).toHaveLength(5);
  get('path-search').emit('input', 'sYdney Cisco access');
  expect(get('path-picker').options.map(option => option.textContent)).toEqual(['Choose a role…','Cisco IOS › Sydney › access']);
  expect(get('path-picker').value).toBe('');
  expect(actions).toEqual([target(other,'global','dns')]);
  choose('path',path(access,true));
  expect(get('context').textContent).toContain('Cisco IOS › Sydney');
  expect(state.target).toEqual(target(access,'role','dns'));
});

test('Site restores its own setting and draft across Role and Device, including duplicate sites', () => {
  const {click, choose, get, state, receive} = picker();
  click('site');
  choose('path',path(access));
  state.changes = [{selector:{vendor:'ios',site:'Sydney'}, dimension:'syslog', after:['1.1.1.1','2.2.2.2']}];
  click('role');
  expect(get('path-picker').options.map(option => option.value)).toEqual(['',path(access,true),path(core,true)]);
  expect(get('path-picker').options.map(option => option.textContent)).toEqual(['Choose a role…','access','core']);
  expect(get('path-picker').value).toBe('');
  choose('path',path(core,true));
  receive(target(core,'role','dns'), {}, 'target');
  click('device');
  expect(get('device-picker').options.map(option => option.value)).toEqual(['',access.group,core.group]);
  click('site');
  expect(state.target).toEqual(target(access,'site'));
  expect(get('path-picker').value).toBe(path(access));
  expect(get('site-draft').textContent).toContain('2 addresses');
  click('change-site');
  choose('path',path(other));
  click('role');
  expect(get('path-picker').options.map(option => option.value)).toEqual(['',path(other,true)]);
  expect(get('path-picker').value).toBe('');
  click('all-sites');
  expect(get('path-picker').options).toHaveLength(5);
  expect(get('path-picker').value).toBe('');
});

test('switching to an unsupported setting requires a deliberate replacement', () => {
  const {get, click, choose, actions} = picker();
  click('site');
  choose('path',path(duplicate));
  expect(actions).toEqual([]);
  expect(get('help').textContent).toContain('syslog');
  expect(get('setting-picker').value).toBe('');
  choose('setting','dns');
  expect(actions).toEqual([target(duplicate,'site','dns')]);
});

test('a deliberate jump replaces the visible parent, a refresh cannot adopt its fallback', () => {
  const {get, receive, click} = picker();
  receive(target(access,'role'), {explicitTarget:true});
  expect(get('context').textContent).toContain('Cisco IOS › Sydney');
  receive(target(other,'device'), {explicitTarget:true});
  expect(get('context').textContent).toContain('Cisco IOS › Melbourne');
  receive(target(core,'device'), {inventoryRefresh:true, targetUnavailable:true}, 'reload', [core, duplicate]);
  expect(get('help').textContent).toContain(other.group);
  expect(get('device-picker').value).toBe('');
  click('role');
  expect(get('path-picker').options).toHaveLength(3);
});

test('stage, precedence and reload acknowledgements preserve a paused Role picker and active queries', () => {
  const {click, get, receive} = picker();
  receive(target(access,'site'), {explicitTarget:true});
  click('role');
  get('path-search').emit('input','core');
  receive(target(access,'site'), {explicitTarget:true}, 'precedence');
  expect(get('path-search').value).toBe('core');
  expect(get('path-picker').value).toBe('');
  receive(target(access,'site'), {explicitTarget:true, inventoryRefresh:true}, 'reload');
  expect(get('path-picker').options.map(option => option.value)).toEqual(['',path(core,true)]);
  expect(get('context').textContent).toContain('Sydney');
});

test('a site remains visible at broad scopes and All sites clears only the filter', () => {
  const {click, get, receive, state} = picker();
  receive(target(access,'site','dns'), {explicitTarget:true});
  click('global');
  expect(get('context').textContent).toContain('Sydney');
  expect(get('context').textContent).toContain('Global');
  expect(get('device-picker').options).toHaveLength(3);
  click('all-sites');
  expect(get('device-picker').options).toHaveLength(5);
  expect(state.target.hierarchyScope).toBe('global');
});

test('filtering a selected role retains its path without silently switching the target', () => {
  const {get, receive, actions} = picker();
  receive(target(access,'role'), {explicitTarget:true});
  get('path-search').emit('input','core');
  expect(get('path-picker').value).toBe(path(access,true));
  expect(get('path-picker').options.map(option => option.value)).toEqual(['',path(access,true),path(core,true)]);
  expect(actions).toEqual([]);
});

test('a validation link can deliberately reselect a site after clearing the picker', () => {
  const {get, click, receive, editIssue} = picker();
  receive(target(access,'site'), {explicitTarget:true});
  click('all-sites');
  editIssue(target(access,'site'));
  expect(get('context').textContent).toContain('Cisco IOS › Sydney');
  click('role');
  expect(get('path-picker').options).toHaveLength(3);
});

test('All sites never resumes the previous edit when a Vendor or Global choice is pending', () => {
  const {get, click, receive, choose, state} = picker();
  receive(target(access,'site'), {explicitTarget:true});
  click('vendor');
  click('all-sites');
  expect(get('path-picker').value).toBe('');
  expect(get('help').textContent).toContain('Choose a vendor');
  choose('path',JSON.stringify(['ios']));
  click('site');
  choose('path',path(access));
  click('global');
  click('all-sites');
  expect(get('setting').hidden).toBe(false);
  choose('setting','dns');
  expect(state.target).toEqual(target(access,'global','dns'));
});

test('a selected path remains visible while choosing a supported setting', () => {
  const {get, click, choose} = picker();
  click('site');
  choose('path',path(duplicate));
  expect(get('path-picker').value).toBe(path(duplicate));
  expect(get('setting-picker').value).toBe('');
});

test('a device awaiting a supported setting is visible but cannot be inspected as the old device', () => {
  const {get, byId, click, choose, actions} = picker();
  click('device');
  choose('device',duplicate.group);
  expect(get('device-picker').value).toBe(duplicate.group);
  expect(byId('inspect-current').hidden).toBe(true);
  expect(get('context').textContent).toContain('Arista EOS › Sydney');
  expect(actions).toEqual([]);
});

test('a resumed empty Role choice stays empty and only restores a deliberate site filter', () => {
  const {get, receive} = picker();
  receive(target(access,'site'), {waitingFor:'role',siteGroup:access.group,explicitTarget:true});
  expect(get('path-picker').value).toBe('');
  expect(get('path-picker').options).toHaveLength(3);
  receive(target(access,'site'), {waitingFor:'role',explicitTarget:false});
  expect(get('context').textContent).toBe('All sites');
  expect(get('path-picker').value).toBe('');
  expect(get('path-picker').options).toHaveLength(5);
});

test('resuming a paused Global scope restores its supported setting chooser', () => {
  const fresh = new Script(scopePickerScript + '\nsyncPicker').runInNewContext({
    byId:() => ({addEventListener() {}}), state:undefined, scopeNames:editorScopeNames,
    labels:{capabilities:{ios:['syslog','dns'], eos:['dns']}},
  });
  expect(() => fresh({groups:members, version:3, target:target(access,'site'), waitingFor:'global'})).not.toThrow();
  const {get, receive} = picker();
  receive(target(access,'site','syslog'), {waitingFor:'global',siteGroup:access.group});
  expect(get('setting').hidden).toBe(false);
  expect(get('setting-picker').options.map(item => item.value)).toEqual(['','dns']);
});
