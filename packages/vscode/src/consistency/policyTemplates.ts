import {
  ConsistencyPolicyError, isNoticeDimension, noticeModeFor, parseNoticeTemplate, referencedNoticeTemplates, type NoticeTemplate,
} from '@sentriflow/core';
import type { EditorChange, EditorInput, EditorPolicy, EditorTarget } from './editorTypes';

/** Retain only wording still referenced by an authored rule, including shadowed rules. */
export function retainTemplates<T extends EditorPolicy>(document: T, candidates = document.noticeTemplates): T {
  const keep = referencedNoticeTemplates(document, candidates);
  const result = {...document};
  if (keep.length) result.noticeTemplates = keep;
  else delete result.noticeTemplates;
  return result;
}

export function editTemplates(
  original: EditorPolicy, draft: EditorPolicy, {dimension}: EditorTarget, input: EditorInput, values?: string[],
): EditorPolicy {
  const previous = original.noticeTemplates ?? [];
  if (input.templateName === undefined && input.storeText === undefined) return retainTemplates(draft, previous);
  const fingerprint = values?.[0];
  if (!isNoticeDimension(dimension) || !fingerprint || typeof input.templateName !== 'string' || typeof input.storeText !== 'boolean') {
    throw new ConsistencyPolicyError('Choose a notice and its storage option.');
  }
  const next = previous.filter(template => template.fingerprint !== fingerprint);
  if (input.templateName || input.storeText) {
    const saved = previous.find(template => template.fingerprint === fingerprint);
    const template: NoticeTemplate = {fingerprint, name:input.templateName};
    if (input.storeText) {
      // Only text explicitly opened or supplied by the engineer may be saved.
      if (!input.noticeText && !saved?.text) throw new ConsistencyPolicyError('Load or enter the approved text before saving it.');
      template.text = input.noticeText ? input.text : saved?.text;
      const host = input.noticeText ? input.hostname?.trim() : saved?.hostname;
      if (host && noticeModeFor(fingerprint)?.includes('hostname')) template.hostname = host;
    }
    next.push(parseNoticeTemplate(template));
  }
  return retainTemplates(draft, next);
}

const summary = (entry: NoticeTemplate) => ({fingerprint:entry.fingerprint, name:entry.name, hasText:entry.text !== undefined});
export function templateSummaries(document: EditorPolicy) {
  return (document.noticeTemplates ?? []).map(summary);
}

export function templateChanges(before: EditorPolicy, after: EditorPolicy): EditorChange[] {
  const index = (document: EditorPolicy) => new Map(document.noticeTemplates?.map(entry => [entry.fingerprint, entry]));
  const from = index(before);
  const to = index(after);
  const changes: EditorChange[] = [];
  for (const key of new Set([...from.keys(), ...to.keys()])) {
    const a = from.get(key);
    const b = to.get(key);
    if (a?.name === b?.name && a?.text === b?.text && a?.hostname === b?.hostname) continue;
    changes.push({vendor:'', dimension:'noticeTemplates', template:{
      before:a && summary(a), after:b && summary(b),
      ...(a?.text && b?.text && {textChanged:a.text !== b.text, hostnameChanged:a.hostname !== b.hostname}),
    }});
  }
  return changes;
}
