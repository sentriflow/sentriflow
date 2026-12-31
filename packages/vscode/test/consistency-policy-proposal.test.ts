import {expect, test} from 'bun:test';
import {compileHierarchy, type HierarchyRule} from '@sentriflow/core';
import {proposalScopes} from '../src/consistency/policyProposal';

const vendor = 'cisco-ios';
const site = {vendor,site:'A'} as const;
const access = {...site,role:'access'};
const members = [
  {...access,path:'a.cfg'}, {...site,role:'core',path:'b.cfg'},
  {...access,site:'B',path:'c.cfg'}, {...access,vendor:'mikrotik-routeros',path:'d.cfg'},
] as const;
const options = (rules: HierarchyRule[] = [], reverse = false) => proposalScopes(
  compileHierarchy({version:3,members,rules,precedence:reverse ? 'site-wins' : 'role-wins'}),
  vendor,'syslog',['a.cfg'],['192.0.2.11']);

test('only scopes effective on a peer are offered and the picker counts the full inventory', () => {
  const choices = options();
  expect(choices.map(choice => choice.target.hierarchyScope)).toEqual(['site','role','vendor','global','device']);
  expect(choices[0]?.detail).toContain('1 outside this peer group');
  expect(choices[2]?.detail).toContain('2 outside this peer group');
  expect(choices[3]?.detail).toContain('3 outside this peer group');
  expect(choices.every(choice => choice.target.group === 'a.cfg')).toBe(true);
  const rule = {...access,expected:{syslog:[]}};
  expect(options([rule]).map(choice => choice.target.hierarchyScope)).toEqual(['role','device']);
  expect(options([rule],true).map(choice => choice.target.hierarchyScope)).toEqual(['site','role','device']);
  expect(options([{...rule,enforced:['syslog']}]).map(choice => choice.target.hierarchyScope)).toEqual(['role']);
});

test('Global is hidden for platform-specific values and unsupported settings', () => {
  const document = compileHierarchy({version:3,members,rules:[]});
  const choices = proposalScopes(document,vendor,'aaaAuthentication',['a.cfg'],['login default group CAMPUS local']);
  expect(choices.some(choice => choice.target.hierarchyScope === 'global')).toBe(false);
  expect(choices.some(choice => choice.target.hierarchyScope === 'site')).toBe(true);
  expect(proposalScopes(document,vendor,'syslog',[],[])).toEqual([]);
});
