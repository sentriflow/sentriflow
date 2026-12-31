/*! @noble/hashes
The MIT License (MIT)

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { isNoticeDimension, noticeModes, type ConsistencyDimension, type NoticeDimension, type NoticeMode, type NoticeModes } from './types';

/** Optional, private policy metadata. A fingerprint alone is sufficient to evaluate a notice. */
export interface NoticeTemplate {
  fingerprint: string;
  name: string;
  text?: string;
  hostname?: string;
}

/** Only a local observer opts into captured text. Profiles and results carry fingerprints. */
export type NoticeObserver = (dimension: NoticeDimension, exact: string, text: string) => void;

export function validNoticeHostname(value: string): boolean {
  return /^[a-z\d](?:[a-z\d._-]{0,61}[a-z\d])?$/i.test(value) && !value.includes('..');
}

export function normaliseNotice(body: string): string | undefined {
  // Reject terminal controls and bidi overrides while permitting tabs and line breaks.
  // eslint-disable-next-line no-control-regex
  if (body.length > 65_536 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Bidi_Control}\p{Cs}]/u.test(body)) return undefined;
  const lines = body.replace(/\r\n?/g, '\n').split('\n').map(line => line.trimEnd());
  let first = 0;
  while (first < lines.length && !lines[first]) first++;
  while (lines.length > first && !lines.at(-1)) lines.pop();
  return lines.slice(first).join('\n') || undefined;
}

/** Replacements are opt-in. No global whitespace folding, user regexes or arbitrary wildcards. */
export function noticeTemplate(text: string, mode: NoticeMode, hostname?: string): string {
  if (mode === 'exact') return text;
  // Escape literal template syntax so a placeholder is distinct from literal text.
  let result = text.replaceAll('\\', '\\\\').replaceAll('{', '\\{');
  if (mode.includes('fields')) {
    // Normalized text cannot contain NUL. Delay expansion until after hostname matching.
    result = result.replace(/^([ \t]*(?:location|site|asset(?:[ -]id)?|device[ -]id)[ \t]*[:=][ \t]*)([a-z0-9][a-z0-9._-]{0,127})$/gim,
      (_, prefix: string) => prefix + '\0');
  }
  if (mode.includes('hostname') && hostname) {
    result = result.replace(/[a-z0-9_.-]+/gi, token =>
      token === hostname ? '{{hostname}}' : token === hostname + '.' ? '{{hostname}}.' : token);
  }
  return result.replaceAll('\0', '{{field}}');
}

/** Compute only the requested mode when verifying stored wording. Pass normalized text. */
export function noticeKeyFor(text: string, mode: NoticeMode, hostname?: string): string {
  const template = noticeTemplate(text, mode, hostname);
  const digest = bytesToHex(sha256(new TextEncoder().encode(template)));
  return (mode === 'exact' ? 'sha256:' : 'sha256+' + mode + ':') + digest;
}

export function noticeKeysFor(text: string, hostname?: string): Record<NoticeMode, string> {
  const keys = {} as Record<NoticeMode, string>;
  for (const mode of noticeModes) keys[mode] = noticeKeyFor(text, mode, hostname);
  return keys;
}

export function noticeModeFor(value: string): NoticeMode | undefined {
  const match = /^sha256(?:\+(hostname\+fields|hostname|fields))?:[a-f0-9]{64}$/.exec(value);
  return match ? (match[1] as NoticeMode | undefined) ?? 'exact' : undefined;
}

export function expectedNoticeModes(expected: Partial<Record<ConsistencyDimension, string[]>>): NoticeModes {
  const modes: NoticeModes = {};
  for (const [dimension, values] of Object.entries(expected)) {
    if (!isNoticeDimension(dimension) || !values?.length) continue;
    const mode = noticeModeFor(values[0]!);
    if (mode) modes[dimension] = mode;
  }
  return modes;
}

/** A compact label for display only. Decisions always use the entire digest. */
export function displayConsistencyValue(dimension: ConsistencyDimension, value: string): string {
  if (!isNoticeDimension(dimension)) return value;
  const mode = noticeModeFor(value);
  return mode ? 'Notice ' + value.slice(-64, -52) + (mode === 'exact' ? '' : ' · ' + mode) : 'Unknown notice';
}
