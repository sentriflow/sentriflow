// Reads a share-config issue-form body (gecko#60 Task 10). The body is untrusted text from anyone
// with a GitHub account. The extractor returns the whole pasted config or says why it cannot; it
// never returns a part of it (review focus 5). Nothing here builds a pattern from the body.
//
// GitHub writes an issue-form body as "### <label>" headings, each followed by the answer; a
// textarea with `render: text` is wrapped in a ```text fence. A config may itself hold a fence line
// or a "### " heading, so the config's block runs from the first "### Sanitised config" heading to
// the LAST "### Notes" heading (the fields after the config are fixed, ruling B15), and within that
// from the opening fence to the last closing fence.

import { FORM_LABEL, formHeading } from './form';

/**
 * `not-pasted`: a file is attached to the issue, or the config field holds a note about one in place
 * of a config. Attachments are not read (a config over GitHub's limit cannot be shared this way yet),
 * so the outcome is the same as for any other form that cannot be read: a manual scan.
 */
export type ExtractFailure = 'no-form' | 'no-config' | 'not-pasted';

export type Extracted = { ok: true; platform: string; version: string; config: string; notes: string } | { ok: false; reason: ExtractFailure };

const NO_RESPONSE = '_No response_';

/** A link to a file attached to an issue: today's user-attachments form and the older repository form. Images are `assets`, not `files`. */
const ATTACHED_FILE = [/https:\/\/github\.com\/user-attachments\/files\//, /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/files\/\d+\//];

/** A short note in the config field that points at an attachment ("attached", "see the attached file") is not a config. */
const ATTACHED_WORD = /\battached\b/i;
const ATTACHED_NOTE_MAX = 200;

const OPENING_FENCE = /^(`{3,})[^`]*$/;

const isHeading = (line: string): boolean => line.startsWith('### ');

/** Whether the line is only a fence of at least `min` backticks (trailing blanks allowed). */
const isClosingFence = (line: string, min: number): boolean => {
  const t = line.trimEnd();
  if (t.length < min) return false;
  for (let i = 0; i < t.length; i++) if (t[i] !== '`') return false;
  return true;
};

/** The answer under a heading that comes before the config: its text up to the next heading, trimmed. */
const fieldBefore = (lines: readonly string[], label: string, end: number): string => {
  const heading = formHeading(label);
  const start = lines.findIndex((l, i) => i < end && l.trimEnd() === heading);
  if (start < 0) return '';
  const answer: string[] = [];
  for (let i = start + 1; i < end; i++) {
    const line = lines[i] ?? '';
    if (isHeading(line)) break;
    answer.push(line);
  }
  const text = answer.join('\n').trim();
  return text === NO_RESPONSE ? '' : text;
};

/** The Notes answer: the text under the notes heading at `heading`, up to the last Confirm heading or the end, trimmed. */
const notesAnswer = (lines: readonly string[], heading: number, confirmHeading: string): string => {
  if (heading >= lines.length) return '';
  let end = lines.length;
  for (let i = lines.length - 1; i > heading; i--) {
    if ((lines[i] ?? '').trimEnd() === confirmHeading) {
      end = i;
      break;
    }
  }
  const text = lines
    .slice(heading + 1, end)
    .join('\n')
    .trim();
  return text === NO_RESPONSE ? '' : text;
};

/** Reads an issue-form body: the text of the fenced block under "### Sanitised config", from the line after the opening fence to the last closing fence before the last "### Notes" heading or the end. */
export function extractSubmission(body: string): Extracted {
  const text = body.replace(/\r\n?/g, '\n');
  if (ATTACHED_FILE.some((p) => p.test(text))) return { ok: false, reason: 'not-pasted' };

  const lines = text.split('\n');
  const configHeading = formHeading(FORM_LABEL.config);
  const notesHeading = formHeading(FORM_LABEL.notes);

  const start = lines.findIndex((l) => l.trimEnd() === configHeading);
  if (start < 0) return { ok: false, reason: 'no-form' };
  let end = lines.length;
  for (let i = lines.length - 1; i > start; i--) {
    if ((lines[i] ?? '').trimEnd() === notesHeading) {
      end = i;
      break;
    }
  }

  // the first line with text under the heading: the opening fence, or GitHub's empty answer
  let open = start + 1;
  while (open < end && (lines[open] ?? '').trim() === '') open++;
  const first = (lines[open] ?? '').trimEnd();
  if (open >= end || first === NO_RESPONSE) return { ok: false, reason: 'no-config' };
  const fence = OPENING_FENCE.exec(first);
  const ticks = fence?.[1];
  if (!ticks) return { ok: false, reason: 'no-form' };

  let close = -1;
  for (let i = end - 1; i > open; i--) {
    if (isClosingFence(lines[i] ?? '', ticks.length)) {
      close = i;
      break;
    }
  }
  if (close < 0) return { ok: false, reason: 'no-form' };
  // anything after the closing fence would not be scanned: the form was changed
  for (let i = close + 1; i < end; i++) if ((lines[i] ?? '').trim() !== '') return { ok: false, reason: 'no-form' };

  const config = lines.slice(open + 1, close).join('\n');
  const trimmed = config.trim();
  if (trimmed === '') return { ok: false, reason: 'no-config' };
  if (trimmed.length <= ATTACHED_NOTE_MAX && ATTACHED_WORD.test(trimmed)) return { ok: false, reason: 'not-pasted' };

  return {
    ok: true,
    platform: fieldBefore(lines, FORM_LABEL.platform, start),
    version: fieldBefore(lines, FORM_LABEL.version, start),
    config,
    notes: notesAnswer(lines, end, formHeading(FORM_LABEL.confirm)),
  };
}
