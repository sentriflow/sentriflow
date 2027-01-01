import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import type { PolicyPersistence } from '../src/consistency/editorTypes';
import { persistenceScript } from '../src/consistency/policyStatusView';

function status(state: PolicyPersistence, draft = false) {
  const describe: (value: PolicyPersistence, editing: boolean) => {
    summary: string; save: boolean; remember: boolean; detail: string;
  } = new Script(persistenceScript + '\npolicyStatus').runInNewContext({});
  return describe(state, draft);
}

test('applied file and unsubmitted editor changes are independent', () => {
  const applied = {unsaved:true, file:'original.json'};
  expect(status(applied)).toMatchObject({save:true,remember:false});
  expect(status(applied).summary).toContain('Not saved');
  expect(status(applied, true).save).toBe(false);
  expect(status({unsaved:false, file:'new.json', canRemember:true})).toMatchObject({save:false,remember:true});
  expect(status({unsaved:false, file:'new.json', remembered:true}).remember).toBe(false);
  expect(status({unsaved:false, file:'new.json', remembered:true}).summary).toContain('new.json');
});

test('the UI does not promote a copy, failed write or prior file to a saved policy', () => {
  const value = status({unsaved:true, file:'old.json', message:'Copy saved to other.json'});
  expect(value.summary).toContain('Not saved');
  expect(value.detail).toContain('Copy saved to other.json');
  expect(status({unsaved:true, canSave:false}).save).toBe(false);
  expect(status({unsaved:true, retry:true}).save).toBe(false);
});

test('both panels show a failed verification instead of promising the next scan', () => {
  const state = {unsaved:false, nextScan:'site.json', remembered:false, approvalNeeded:true};
  expect(status(state).detail).toBe('Approval needed · site.json');
  expect(status({...state, approvalNeeded:false}).detail).toBe('Next scan · site.json');
});

test('scope summary distinguishes broad changes and a same-name site on another platform', () => {
  const summarize = new Script(persistenceScript + '\ndraftScopeSummary').runInNewContext({});
  const changes = [
    {selector:{}}, {selector:{vendor:'ios'}}, {precedence:{}},
    {selector:{vendor:'eos',site:'Sydney'}}, {selector:{vendor:'ios',site:'Sydney',role:'access'}},
  ];
  expect(summarize(changes,{vendor:'ios',site:'Sydney'})).toEqual({outside:1, broad:3});
  expect(summarize(changes,undefined)).toEqual({outside:0, broad:3});
});

test('a verified save awaiting application makes Retry apply the direct editor action', () => {
  const primary = new Script(persistenceScript + '\neditorPrimaryAction').runInNewContext({});
  expect(primary(false, true, true)).toEqual({label:'Retry apply', action:'retryApply'});
  expect(primary(true, true, false).label).toBe('Review changes…');
  expect(primary(false, false, true).action).toBe('saveApply');
  expect(primary(false, false, false).action).toBe('saveCopy');
});
