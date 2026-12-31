import { expect, test } from 'bun:test';
import { noticeKeysFor, type NoticeTemplate } from '@sentriflow/core';
import { PeerReview } from '../src/consistency/peerReview';
import { editPolicy, policyChanges } from '../src/consistency/editorModel';

const text = 'Reserved for sw1';
const key = noticeKeysFor(text,'sw1').hostname;
const original: NoticeTemplate = {fingerprint:key, name:'Corporate', text, hostname:'sw1'};
const newSample = {...original, text:'Reserved for sw2', hostname:'sw2'};
const expected = {loginBanner:[key]};

test('different wording with the same key triggers a review without revealing the samples', () => {
  const prior = {version:1 as const, vendor:'cisco-ios' as const, expected, noticeTemplates:[original]};
  const next = editPolicy(prior,{vendor:prior.vendor, group:'selection', scope:'platform', dimension:'loginBanner'},
    {mode:'exact', noticeText:true, noticeMode:'hostname', text:newSample.text, hostname:newSample.hostname,
      templateName:newSample.name, storeText:true});
  const changes = policyChanges(prior,next);
  expect(changes).toMatchObject([{dimension:'noticeTemplates', template:{textChanged:true, hostnameChanged:true}}]);
  expect(JSON.stringify(changes)).not.toMatch(/sw1|sw2/);
  expect(next.noticeTemplates).toEqual([newSample]);
  expect(prior.noticeTemplates).toEqual([original]);
});

test('per-platform samples survive undo independently, and conflicting merged wording never wins arbitrarily', () => {
  const review = new PeerReview();
  review.setTemplates('cisco-ios',[original]);
  review.setTemplates('arista-eos',[newSample]);
  const defaults = {'cisco-ios':expected, 'arista-eos':expected};
  review.pruneTemplates(defaults);
  const copy = review.copy(defaults);
  expect(review.templateConflicts(defaults)).toBe(1);
  expect(review.document(defaults).noticeTemplates).toBeUndefined();
  expect(copy.platform('cisco-ios',expected).noticeTemplates).toEqual([original]);
  expect(copy.platform('arista-eos',expected).noticeTemplates).toEqual([newSample]);
  review.setTemplates('arista-eos',[original]);
  expect(review.templateConflicts(defaults)).toBe(0);
  review.apply({by:'directory'});
  review.pruneTemplates(defaults);
  expect(review.document(defaults).noticeTemplates).toEqual([original]);
  review.pruneTemplates({});
  expect(review.document(defaults).noticeTemplates).toBeUndefined();
});
