import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { noticeKeysFor, noticeTemplate } from '@sentriflow/core';
import { noticeScript } from '../src/consistency/editorNoticeView';
import { noticeFieldsScript } from '../src/consistency/editorNoticeFields';

const text = 'Use sw01 with care. <i>{{hostname}}</i>\nSite: East';
const fingerprint = noticeKeysFor(text, 'sw01')['hostname+fields'];
const other = noticeKeysFor('Other').exact;
const named = {fingerprint, name:'Access warning', hasText:true};
const state = {
  revision:8, target:{dimension:'loginBanner'},
  notice:{variants:[{fingerprint}, {fingerprint:other}]}, templates:[named], changes:[],
};

test('editor labels use names and scoped variants, preserving former names in review', () => {
  const before = {fingerprint:other, name:'Previous wording', hasText:false};
  const changes = [{template:{before}}, {template:{after:named}}];
  const {noticeTitle, previousTemplates} = new Script(noticeScript + '\n({noticeTitle, previousTemplates})')
    .runInNewContext({state:{...state, changes}, number:String, preview:undefined});
  expect(noticeTitle(fingerprint)).toBe('Access warning');
  expect(noticeTitle(other)).toBe('Variant 2');
  expect(noticeTitle(other, previousTemplates())).toBe('Previous wording');
  expect(noticeTitle(fingerprint, previousTemplates())).toBe('Variant 1');
  const duplicates = [named, {...named, fingerprint:other}];
  expect(noticeTitle(fingerprint, duplicates)).not.toBe(noticeTitle(other, duplicates));
});

test('loading an example is opt-in, revision and edit bound, and cannot silently enable plaintext storage', () => {
  const posted: unknown[] = [];
  const edits: unknown[] = [];
  const {loadNotice, acceptNoticeEdit} = new Script(noticeScript + '\n({loadNotice, acceptNoticeEdit})')
    .runInNewContext({
      state, input:{mode:'exact', text:other}, requestId:7, waitingFor:undefined, blocked:()=>false, dialog:{open:false},
      changeInput:(value:unknown)=>edits.push(value), post:(...message:unknown[])=>posted.push(message),
      byId:()=>({querySelector:()=>null}),
    });
  const sample = {revision:8, requestId:7, dimension:'loginBanner', fingerprint:other, text:'Other', noticeMode:'exact', storeText:false};
  acceptNoticeEdit(sample);
  expect(edits).toHaveLength(0);
  loadNotice(other);
  expect(posted).toEqual([['noticeAction',{action:'edit', fingerprint:other, requestId:7}]]);
  for (const different of [{revision:7},{requestId:6},{dimension:'motdBanner'},{fingerprint}]) {
    acceptNoticeEdit({...sample, ...different});
  }
  expect(edits).toHaveLength(0);
  acceptNoticeEdit(sample);
  acceptNoticeEdit(sample);
  expect(edits).toEqual([{mode:'exact', text:'Other', noticeMode:'exact', noticeText:true, hostname:''}]);
  loadNotice(other,true);
  acceptNoticeEdit(sample);
  expect(edits[1]).toMatchObject({templateName:'',storeText:true});
});

function fieldContext() {
  const shared = {
    hidden:true, childNodes:[] as string[],
    replaceChildren() { this.childNodes = []; },
    append(...values:string[]) { this.childNodes.push(...values); },
  };
  const storage = {hidden:false};
  const input = {noticeMode:'hostname+fields', storeText:undefined as boolean | undefined};
  const preview = {
    hierarchy:{declared:[fingerprint]}, values:[other], noticeTemplate:noticeTemplate(text, 'hostname+fields', 'sw01'),
  };
  const controls = new Script(noticeScript + noticeFieldsScript + '\n({renderSharedTemplate, renderComparedText})')
    .runInNewContext({
      state, input, preview,
      byId:(id:string)=>id === 'banner-storage' ? storage : shared,
      node:(tag:string, value:string)=>tag === 'mark' ? {highlight:value} : value,
      button:(label:string)=>label,
    });
  return {input, preview, shared, storage, ...controls};
}

test('matching the existing shared template never promises fingerprint-only storage when the draft retains approved text', () => {
  const {input, shared, storage, renderSharedTemplate} = fieldContext();
  renderSharedTemplate();
  expect(storage.hidden).toBe(true);
  expect(shared.childNodes[0]).toContain('keeps its existing approved text');
  input.storeText = false;
  renderSharedTemplate();
  expect(storage.hidden).toBe(false);
  expect(shared.childNodes[0]).toContain('removes the approved wording');
});

test('only normalized placeholders are highlighted, keeping literal braces and markup as text', () => {
  const {input, preview, renderComparedText} = fieldContext();
  const contents: unknown[] = [];
  const output = {replaceChildren() { contents.length = 0; }, append:(value:unknown)=>contents.push(value)};
  const box = {querySelector:(selector:string)=>selector === 'pre' ? output : {}};
  renderComparedText(box);
  expect(contents).toEqual(['Use ',{highlight:'{{hostname}}'},' with care. <i>\\{\\{hostname}}</i>\nSite: ',{highlight:'{{field}}'},'']);
  input.noticeMode = 'exact';
  preview.noticeTemplate = text;
  renderComparedText(box);
  expect(contents).toEqual([text]);
});
