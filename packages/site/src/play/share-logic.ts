/**
 * The "Sanitise to share" panel's text and HTML (gecko#60 Task 8), pure so it is
 * tested without a browser. src/play/share.ts puts it in the page.
 *
 * Config text reaches the page only through `previewHtml`, escaped: no element is
 * ever made from it (review focus 4). The summary and the notices hold category
 * names and counts only, never a replaced value.
 */
import type { SanitizeCategory, SanitizeNotice, SanitizeOutcome, SanitizeReport } from '../lib/types';

export const PREVIEW_MAX_LINES = 5000;
/** The error `run` gives for a config over the playground's 5 MB limit: refused before the engine sees it. */
export const TOO_LARGE = 'too large';

/** Where the panel's links go: the issue form ('' while SHARE_CONFIG is off: no contribute link) and the guide page. */
export interface ShareLinks {
  issueForm: string;
  guide: string;
}

/** Core's category order (`SANITIZE_CATEGORIES`), each with its words for the summary. */
const LABELS: ReadonlyArray<readonly [SanitizeCategory, string, string]> = [
  ['secret', 'secret', 'secrets'],
  ['snmp-community', 'SNMP community', 'SNMP communities'],
  ['account', 'account name', 'account names'],
  ['ipv4', 'public IPv4 address', 'public IPv4 addresses'],
  ['ipv6', 'public IPv6 address', 'public IPv6 addresses'],
  ['mac', 'MAC address', 'MAC addresses'],
  ['serial', 'serial number', 'serial numbers'],
  ['name', 'host or domain name', 'host or domain names'],
  ['text', 'description or comment', 'descriptions or comments'],
  ['token', 'key-like token', 'key-like tokens'],
];
const KNOWN: ReadonlySet<string> = new Set(LABELS.map((l) => l[0]));

/** The CLI's notices (packages/cli/src/sanitize.ts), with the platform list in place of its `-v` hint. */
const NOTICES: Record<SanitizeNotice, string> = {
  'vendor-unknown': "The platform was not detected, so every platform's statements were checked. Choose the platform above for a closer result.",
  'parse-failed': 'The config could not be parsed; it was sanitised line by line.',
  'ipv4-slots-exhausted': 'More than 515 public networks: some now share a documentation network.',
};

const esc = (s: string): string => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const count = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const NEW_TAB = '<span class="sr"> (opens in a new tab)</span>';
const HEADING = '<h2 id="share-h" tabindex="-1">Sanitised copy</h2>';

/** One output line with its spans marked: in order of start; an overlapping span is skipped, one past the end clipped. */
function lineHtml(text: string, spans: ReadonlyArray<{ start: number; end: number; category: string }>): string {
  let html = '';
  let at = 0;
  for (const s of [...spans].sort((a, b) => a.start - b.start)) {
    const start = s.start;
    const end = Math.min(s.end, text.length);
    if (start < at || end <= start) continue; // overlaps the previous span, or past the line's end
    html += `${esc(text.slice(at, start))}<mark class="san${KNOWN.has(s.category) ? ` san-${s.category}` : ''}">${esc(text.slice(start, end))}</mark>`;
    at = end;
  }
  return html + esc(text.slice(at));
}

/** The sanitiser's lines: each of \r\n, \r and \n ends one, so a final newline adds no line. */
function outputLines(text: string): string[] {
  const lines = text.split(/\r\n|\r|\n/);
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

/**
 * HTML for the preview: escaped text with <mark class="san san-<category>"> around each span.
 * Over PREVIEW_MAX_LINES, only the changed lines, each with its 1-based number.
 */
export function previewHtml(outcome: SanitizeOutcome): string {
  const lines = outputLines(outcome.text);
  const byLine = new Map<number, SanitizeOutcome['spans']>();
  for (const s of outcome.spans) byLine.set(s.line, [...(byLine.get(s.line) ?? []), s]);
  if (lines.length <= PREVIEW_MAX_LINES) return lines.map((l, i) => lineHtml(l, byLine.get(i) ?? [])).join('\n');
  const out: string[] = [];
  for (const [i, spans] of [...byLine].sort((a, b) => a[0] - b[0])) {
    const line = lines[i];
    if (line !== undefined) out.push(`<span class="san-ln">${i + 1}</span>${lineHtml(line, spans)}`);
  }
  return out.join('\n');
}

/** "Replaced 10 values on 9 of 16 lines: 1 secret, 1 SNMP community, …": distinct values per category. */
export function replacedSummary(report: SanitizeReport): string {
  const parts: string[] = [];
  let total = 0;
  for (const [category, one, many] of LABELS) {
    const n = report.counts[category]?.values ?? 0;
    if (n === 0) continue;
    total += n;
    parts.push(count(n, one, many));
  }
  if (total === 0) return `Nothing was replaced in ${count(report.lines, 'line', 'lines')}.`;
  return `Replaced ${count(total, 'value', 'values')} on ${report.replacedLines} of ${count(report.lines, 'line', 'lines')}: ${parts.join(', ')}.`;
}

/**
 * The panel after a sanitise: summary, notices, the checkbox, the preview, the warning, Copy and
 * (with an issue form) Contribute. A copy that keeps descriptions and comments is not one to
 * contribute (the intake scan labels it `needs-sanitising`), so while the box is ticked the
 * contribute link and its sentence give way to one sentence that says to untick it.
 */
export function panelHtml(outcome: SanitizeOutcome, keepText: boolean, links: ShareLinks): string {
  const big = outputLines(outcome.text).length > PREVIEW_MAX_LINES;
  const guide = `<a href="${esc(links.guide)}" target="_blank">What happens to a shared config${NEW_TAB}</a>`;
  const contribute =
    links.issueForm && !keepText
      ? `<a class="btn btn-quiet" href="${esc(links.issueForm)}" rel="noopener noreferrer" target="_blank">Contribute this config${NEW_TAB}</a>`
      : '';
  const how = !links.issueForm
    ? ''
    : keepText
      ? `<p class="share-how">To contribute this config, untick "Keep descriptions and comments": a shared config has them replaced. ${guide}</p>`
      : `<p class="share-how">Opens a GitHub issue form. Nothing is sent from this page: you paste the copy there yourself. ${guide}</p>`;
  return (
    HEADING +
    `<p>${esc(replacedSummary(outcome.report))}</p>` +
    outcome.report.notices
      .filter((n) => Object.hasOwn(NOTICES, n))
      .map((n) => `<p class="share-note">${esc(NOTICES[n])}</p>`)
      .join('') +
    `<label class="share-keep"><input type="checkbox" id="share-keep"${keepText ? ' checked' : ''}> Keep descriptions and comments</label>` +
    (big ? `<p class="share-note" id="share-big">This config has more than 5,000 lines, so only the changed lines are shown, with their numbers. The copy holds every line.</p>` : '') +
    `<pre class="share-pre" id="share-pre" tabindex="0">${previewHtml(outcome)}</pre>` +
    '<p class="share-warn">Read it before you share it. A sanitiser can miss a secret it does not know. AS numbers and the names of interfaces, VLANs and policies are kept.</p>' +
    `<div class="share-acts"><button class="btn btn-primary" id="share-copy" type="button">Copy sanitised config</button>${contribute}</div>` +
    how
  );
}

/** While the first sanitise runs (the sanitiser module may still be downloading). */
export function busyHtml(): string {
  return `${HEADING}<p>Sanitising the config…</p>`;
}

/** A time-out, an engine error or a module that did not load; `TOO_LARGE` for a config over 5 MB. */
export function failedHtml(error?: string): string {
  const what = error === TOO_LARGE ? 'That is more than 5 MB.' : 'The config could not be sanitised.';
  return `${HEADING}<p class="share-fail" role="alert">${what} Nothing was copied. Use the CLI instead: <code>sentriflow sanitize &#60;file&#62;</code>.</p>`;
}
