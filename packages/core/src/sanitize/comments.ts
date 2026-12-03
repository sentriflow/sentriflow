// Comment lines of the config sanitiser (gecko#60, design D3 rule 4 and D8): kept machine-written
// headers and their identity fields, inline directives, and free-text comments. Static patterns only,
// all anchored and linear; nothing here builds a RegExp from config text.

import { parseDirectiveBody } from '../suppressions/inline';
import type { FoundValue, Span } from './found';
import { trimSpan, value } from './found';

/**
 * Machine-written comment headers that vendor detection and readers rely on (D3 rule 4): every
 * comment-anchored pattern of `parser/vendors/index.ts` and the header shapes seen in the corpus.
 * Their host, user, id and serial fields are still identity (D8).
 */
export const KEPT_COMMENT: readonly RegExp[] = [
  /^\s*!\s*Command:/, // `! Command:` and `!Command:` (NX-OS, IOS)
  /^\s*!\s*device:\s+\S+\s+\(/, // Arista `! device: <host> (<model>, <version>)`
  /^\s*##\s*Last (?:commit|changed)\b/, // Junos
  /^\s*##\s*SECRET-DATA\s*$/, // Junos
  /^\s*(?:\/\/|\/\*)\s*(?:===\s*)?(?:vyos|vyatta)-config-version:/, // VyOS, Vyatta and EdgeOS footer
  /^\s*#config-version=/, // FortiGate
  // `# <date> <time> by RouterOS <version>` and `# by RouterOS <version>`: the two words before `by`
  // must have the shape of a date (`mar/03/2026`, `2026-03-03`) and a time, and the version that of a
  // version (`6.49.10`, `7.16beta3`), so no other words are kept for standing in their place
  /^\s*#\s*(?:(?:[A-Za-z]{3}\/\d{2}\/\d{4}|\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}:\d{2}\s+)?by RouterOS\s+\d{1,3}(?:\.\d{1,4}){0,3}(?:(?:rc|beta|alpha)\d{1,4})?\s*$/,
  /^\s*#\s*software id\s*=/, // RouterOS
  /^\s*#\s*model\s*=/, // RouterOS
  /^\s*#\s*serial number\s*=/, // RouterOS
  /^\s*#\s*display\s+current-configuration/, // Huawei
  /^\s*[!#]\s*RANCID-CONTENT-TYPE:/i,
  /^\s*#\s*TiMOS-/, // Nokia SR OS
  /^\s*#\s*Configuration format version\b/, // Nokia SR OS MD-CLI
  /^\s*!Version\s+ArubaOS-CX/, // AOS-CX
  /^\s*;\s*[A-Z]{1,2}\d\w*\s+Configuration\s+Editor/, // AOS-Switch (`J9729A`, and `JL322A` from the corpus)
  /^\s*!\s*Software\s+image\s+version:\s+\d+\.\d+\.\d+/, // Arista
  /^\s*#\s*(?:HuaWei|huawei|Huawei)/, // Huawei
  /^\s*!!\s*IOS\s+XR/, // IOS-XR
  /^\s*!!\s*Last configuration change\b/, // IOS-XR
];

const LEADERS: readonly string[] = ['/*', '//', '!', '#', ';'];

/** The body of a comment line: after its leader (repeated) and blanks, before a closing `*` `/`. */
const commentBody = (line: string): Span | undefined => {
  let i = 0;
  while (i < line.length && (line[i] === ' ' || line[i] === '\t')) i++;
  const leader = LEADERS.find((l) => line.startsWith(l, i));
  if (leader === undefined) return undefined;
  const repeat = leader === '/*' ? '*' : leader === '//' ? '/' : leader;
  i += leader.length;
  while (i < line.length && line[i] === repeat) i++;
  let body = trimSpan(line, { start: i, end: line.length });
  if (leader === '/*') {
    // the body ends where the comment closes, also when a `;` follows the close (Junos `/* ... */;`).
    // A statement after the close is read by the analyser, which passes the comment alone.
    const close = line.lastIndexOf('*/');
    let after = close < 0 ? line.length : close + 2;
    while (after < line.length && (line[after] === ';' || line[after] === ' ' || line[after] === '\t')) after++;
    if (close >= body.start && after === line.length) body = trimSpan(line, { start: body.start, end: close });
  }
  return body;
};

const hasLetterOrDigit = (s: string): boolean => {
  for (const c of s) if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
  return false;
};

/** First whitespace-delimited word of a span. */
const firstWord = (line: string, s: Span): Span => {
  let end = s.start;
  while (end < s.end && line[end] !== ' ' && line[end] !== '\t') end++;
  return { start: s.start, end };
};

/**
 * `<label> : <value>` and `<label> = <value>` header fields (AOS-CX, RouterOS; Arista `device:` in a
 * kept header only, since Huawei writes `# Device: <model>`). Contact and location fields are free
 * text: the whole comment is text unless keepText.
 */
const labelField = (line: string, body: Span, kept: boolean): FoundValue[] => {
  let start = body.start;
  while (start < body.end && (line[start] === ':' || line[start] === ' ' || line[start] === '\t')) start++;
  let sep = -1;
  for (let i = start; i < body.end; i++) {
    if (line[i] === ':' || line[i] === '=') {
      sep = i;
      break;
    }
  }
  if (sep < 0) return [];
  const label = line
    .slice(start, sep)
    .toLowerCase()
    .split(/[ \t]+/)
    .filter((w) => w !== '')
    .join(' ')
    .replace(/\.$/, '');
  const rest = trimSpan(line, { start: sep + 1, end: body.end });
  if (rest.start >= rest.end) return [];
  if (label.includes('serial') || label === 'software id') return [value(firstWord(line, rest), 'serial')];
  if (label === 'hostname' || label === 'host name' || label === 'system name' || (kept && label === 'device')) return [value(firstWord(line, rest), 'host')];
  if (label.includes('mac address')) return [value(firstWord(line, rest), 'mac')];
  return [];
};

/** The words of a span with their offsets. */
const wordsOf = (line: string, s: Span): Span[] => {
  const out: Span[] = [];
  let i = s.start;
  while (i < s.end) {
    while (i < s.end && (line[i] === ' ' || line[i] === '\t')) i++;
    const from = i;
    while (i < s.end && line[i] !== ' ' && line[i] !== '\t') i++;
    if (i > from) out.push({ start: from, end: i });
  }
  return out;
};

/** Fields of a kept header: labelled fields, a closing `by <user>`, FortiGate's `:user=<user>`. */
const headerFields = (line: string, body: Span): FoundValue[] => {
  const out = labelField(line, body, true);
  const words = wordsOf(line, body);
  const by = words[words.length - 2];
  const user = words[words.length - 1];
  if (by && user && line.slice(by.start, by.end).toLowerCase() === 'by' && line.slice(user.start, user.end).toLowerCase() !== 'routeros') {
    out.push(value(user, 'user'));
  }
  const text = line.slice(body.start, body.end);
  if (text.startsWith('config-version=')) {
    const at = text.indexOf(':user=');
    if (at >= 0) {
      const from = body.start + at + 6;
      const colon = line.indexOf(':', from);
      out.push(value({ start: from, end: colon < 0 || colon > body.end ? body.end : colon }, 'user'));
    }
  }
  return out;
};

/** True for a comment line that the engine reads as an inline `sentriflow-` directive. */
export const isDirectiveComment = (line: string): boolean => {
  const body = commentBody(line);
  return body !== undefined && parseDirectiveBody(line.slice(body.start, body.end)).ok;
};

/** Values of a comment line, or undefined when the line has no comment leader. */
export const commentValues = (line: string): FoundValue[] | undefined => {
  const body = commentBody(line);
  if (!body) return undefined;
  const text = line.slice(body.start, body.end);
  if (!hasLetterOrDigit(text)) return []; // only its marker
  const directive = parseDirectiveBody(text);
  if (directive.ok) {
    // a real inline directive is kept; its `-- reason` is free text. The reason is the body's tail with
    // only whitespace after it, so its last occurrence is the reason itself.
    const reason = directive.reason ?? '';
    const at = reason === '' ? -1 : text.lastIndexOf(reason);
    return at < 0 ? [] : [value({ start: body.start + at, end: body.start + at + reason.length }, 'text')];
  }
  if (KEPT_COMMENT.some((re) => re.test(line))) return headerFields(line, body);
  // any other comment is free text; with keepText its labelled fields are still identity
  return [value(body, 'text'), ...labelField(line, body, false)];
};
