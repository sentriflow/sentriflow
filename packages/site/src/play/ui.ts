/**
 * The playground page script (site design 3.2; plan 1b Task 7), bundled by
 * scripts/build-playground.ts into public/play/play.<hash8>.js. It is the only
 * script on /play/ (ruling C1): it starts the engine as a module Web Worker
 * after first paint, from the URL in `#play-data` (with the sanitiser module's
 * URL as its `sanitize` parameter when there is one), and drives every state in
 * the design's table. It also binds the Copy button (ruling C2: /play/ loads
 * no /copy.js).
 *
 * On the homepage, a fixed same-origin illustration loads when it scrolls into view.
 * Nothing is stored anywhere: no localStorage, no cookies. The only code requests it
 * can make are `import()` of /play/examples/<RULE-ID>.js for `?rule=` and of the
 * "Sanitise to share" panel (/play/share.<hash8>.js) on that button's
 * first click, which the page's script-src allows; connect-src is 'none'. (The
 * worker, not this script, imports the same-origin sanitiser module on a sanitise
 * request.) The button shows only when the engine has the sanitiser.
 */
import { isPartialScanWarning } from '../../../core/src/parser/partialScanWarning';
import type { PlayData, ScanOutcome } from '../lib/types';
import {
  bannersFor,
  engineWorkerUrl,
  findingsByLine,
  lineDescription,
  lineNote,
  lineRange,
  markLabel,
  outcomeDefaults,
  parserWarningText,
  suppressedNote,
  precheck,
  skippedLines,
  stateFor,
  summary,
  testedOn,
  type Banner,
  type CheckState,
  type Level,
  type UiFinding,
} from './logic';
import { findingMessage } from '../lib/finding-message';
import { EngineRunner, type CheckResult, type SanitizeCheck } from './runner';
import type openShare from './share';
import { TOO_LARGE, failedHtml } from './share-logic';

/** How a check was started: from the button or Ctrl/Cmd+Enter (focus moves to the results), a select, or the page itself. */
type Mode = 'key' | 'select' | 'quiet';

const $ = <T extends HTMLElement = HTMLElement>(selector: string): T => {
  const el = document.querySelector<T>(selector);
  if (!el) throw new Error(`playground: ${selector} is missing`);
  return el;
};

const data = JSON.parse($('#play-data').textContent ?? '') as PlayData;
const sampleSel = $<HTMLSelectElement>('#sample');
const vendorSel = $<HTMLSelectElement>('#vendor');
const vendorErr = $('#vendor-err');
const btn = $<HTMLButtonElement>('#check');
const ta = $<HTMLTextAreaElement>('#cfg');
const useOwn = $<HTMLButtonElement>('#use-own-config');
let loadedText = ta.value;
const editor = $('.editor');
const gutter = $('.gutter');
const tip = $('#gtip');
const play = $('.play');
const meta = $('#play-meta');
const status = $('#play-status');
const warnBox = $<HTMLDetailsElement>('#play-warn');
const dirWarnBox = $<HTMLDetailsElement>('#play-dir-warn');
const results = $('.results');
const heading = $('#res-h');
const filterGroup = $('.filters');
const filters = [...filterGroup.querySelectorAll<HTMLInputElement>('input')];
const live = $('#play-live');
const msgs = $('#play-msgs');
const list = $('#findings');
const chip = $('#linef');
const chipText = $('#linef-t');
const showAll = $('#linef-all');
const auto = vendorSel.options[0];
const sanitiseBtn = $<HTMLButtonElement>('#sanitise');
const share = $('#share');
/** Bumped by an edit or a platform change: a "Sanitise to share" click from before it opens no panel. */
let shareGen = 0;

const GUTTER: Record<Level, string> = { error: 'e', warning: 'w', info: 'n' };
const CLI = '<code>npm install -g @sentriflow/cli</code>';

const esc = (s: string): string => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const glyph = (name: string): string => `<svg class="i" aria-hidden="true" focusable="false"><use href="#i-${name}"/></svg>`;
const ext = (href: string, text: string): string => `<a class="ext" href="${esc(href)}">${text}</a>`;
const msg = (icon: string, kind: string, html: string, alert = false): string =>
  `<div class="play-msg play-msg-${kind}"${alert ? ' role="alert"' : ''}>${glyph(icon)}<div>${html}</div></div>`;
const lineCount = (text: string): number => text.split('\n').length;
const lines = (n: number): string => `${n} ${n === 1 ? 'line' : 'lines'}`;

let runner: EngineRunner | undefined;
let ready = false;
/** The engine did not load or died (also when `new Worker` itself threw, leaving no runner). */
let down = false;
let busy = false;
/** The check asked for while the engine loads or another check runs; only the latest is kept. */
let queued: Mode | undefined;
/** Bumped by every request, so a result that arrives after a newer request is dropped. */
let gen = 0;
let statusText = status.textContent ?? '';

const engineDown = (): boolean => down || runner?.failed === true;

// ---------- the button ----------

function paintButton(): void {
  const failed = engineDown();
  btn.innerHTML = busy ? 'Checking…' : ready || failed ? 'Check config <kbd>Ctrl/⌘+Enter</kbd>' : 'Loading engine…';
  const off = (!ready && !failed) || busy || ta.value.trim() === '';
  if (off) btn.setAttribute('aria-disabled', 'true');
  else btn.removeAttribute('aria-disabled');
  // "Sanitise to share" is shown only once the engine is ready; like Check it is off on an empty editor.
  if (ta.value.trim() === '') sanitiseBtn.setAttribute('aria-disabled', 'true');
  else sanitiseBtn.removeAttribute('aria-disabled');
}

// ---------- the editor ----------

/**
 * The line numbers stay hidden from assistive technology; a marked line's icon is a
 * button named by its counts ("Line 12: 1 error. Show findings") and described by its
 * line's findings in full (a hidden text of its own, so never by another line's). The marks are one tab stop (a roving tabindex: the last mark used,
 * else the first), in a group the arrow keys move through. A repaint closes the
 * popup and ends the line filter.
 */
function paintGutter(n: number, findings: readonly UiFinding[] = []): void {
  hideTip();
  marked = findingsByLine(findings);
  const keep = rove <= n && marked.has(rove) ? rove : 0;
  rove = 0;
  let html = '';
  for (let i = 1; i <= n; i++) {
    const on = marked.get(i);
    const level = on?.[0]?.level;
    if (on && level) rove ||= keep || i;
    html +=
      on && level
        ? `<span class="${GUTTER[level]}"><span aria-hidden="true">${i}</span><button type="button" tabindex="${i === rove ? 0 : -1}" data-mark="${i}" aria-label="${markLabel(i, on)}" aria-describedby="gd${i}"></button><span id="gd${i}" hidden>${esc(lineDescription(on))}</span></span>`
        : `<span aria-hidden="true">${i}</span>`;
  }
  gutter.innerHTML = html;
  gutter.scrollTop = ta.scrollTop;
  if (rove) {
    gutter.setAttribute('role', 'group');
    gutter.setAttribute('aria-label', 'Lines with findings, use arrow keys');
  } else {
    gutter.removeAttribute('role');
    gutter.removeAttribute('aria-label');
  }
  if (onlyLine) {
    onlyLine = 0;
    applyFilters();
  }
}

// ---------- the gutter popup and the line filter ----------

/** The findings of each marked line (none after an edit). */
let marked = new Map<number, UiFinding[]>();
/** The marked line whose mark is the gutter's tab stop; 0 when nothing is marked. */
let rove = 0;
/** The line the findings list is narrowed to; 0 for none. */
let onlyLine = 0;
/** The mark whose popup is open, and whether the popup is below its line (else above). */
let tipFor: HTMLButtonElement | undefined;
let under = true;
let tipTimer: ReturnType<typeof setTimeout> | undefined;
/** The input last used, and the one that opened the popup (its note's words): a key, a mouse or a touch. */
let how: 'key' | 'mouse' | 'touch' = 'key';
let tipHow: 'key' | 'mouse' | 'touch' = how;
/** Whether the press that opened the gesture landed on the mark whose popup was open: a tap opens, the next one goes to the list. */
let wasOpen = false;
/** A press inside the popup (to select its text): the focus it takes from the mark comes back on release. */
let pressing = false;
let held: HTMLButtonElement | undefined;
/** Alternates a trailing no-break space, so a repeated announcement is still a change. */
let flip = false;

const markOf = (t: EventTarget | null): HTMLButtonElement | null =>
  t instanceof Element ? t.closest<HTMLButtonElement>('.gutter button') : null;
const shownLevels = (): Set<string> => new Set(filters.filter((f) => f.checked).map((f) => f.value));
const say = (text: string): void => {
  flip = !flip;
  live.textContent = text + (flip ? '\u00a0' : '');
};
const rowOf = (b: HTMLButtonElement): Element => b.parentElement ?? b;

/** The first `k` findings, worst first, then (with `note`) how many more there are and how to see them all, in the words of the input used. */
function tipHtml(all: readonly UiFinding[], k: number, note: boolean): string {
  const on = shownLevels();
  const more = all.length - k;
  const items = all
    .slice(0, k)
    .map(
      (f) =>
        `<li><span class="sev sev-${f.level}">${glyph(f.level)}${f.level}</span> <span class="gtip-id">${esc(f.ruleId)}</span>${on.has(f.level) ? '' : ' <em>hidden by the severity filter</em>'}<p>${esc(f.message)}</p></li>`,
    )
    .join('');
  const act = tipHow === 'touch' ? 'tap again' : tipHow === 'mouse' ? 'click the icon' : 'press Enter';
  const says = !note ? '' : more ? `and ${more} more on this line — ${act} to see all in the list` : tipHow === 'touch' ? 'Tap again to show in the list.' : '';
  return `<ul>${items}</ul>${says ? `<p class="gtip-note">${says}</p>` : ''}`;
}

/**
 * Puts the popup by its line: right of the gutter (so it never covers a mark), below the line, or
 * above it when only that side has room; never over it. It is outside the editor, so no scroll
 * container clips it. With `pick`, chooses the side; otherwise keeps it (a scroll). True when the
 * whole popup is in the viewport.
 */
function place(pick: boolean): boolean {
  if (!tipFor) return false;
  // The line as far as it is visible in the editor and the viewport: the popup sits by that part.
  const r = rowOf(tipFor).getBoundingClientRect();
  const ed = editor.getBoundingClientRect();
  const vh = document.documentElement.clientHeight;
  const row = { top: Math.max(r.top, ed.top), bottom: Math.min(r.bottom, ed.bottom) };
  const h = tip.offsetHeight;
  const below = row.bottom + 4 + h <= vh - 8;
  const above = row.top - 4 - h >= 8;
  if (pick) under = below || !above;
  const box = play.getBoundingClientRect();
  tip.style.left = `${gutter.getBoundingClientRect().right + 4 - box.left}px`;
  tip.style.top = `${(under ? row.bottom + 4 : row.top - 4 - h) - box.top}px`;
  return under ? below : above;
}

/**
 * Opens the popup, fully on screen beside the visible part of its line or not at all. It tries, until
 * one fits: up to 3 findings with the note, fewer, then the first one with a short note ("+5 more in
 * the list", "Full text in the list") when something is left out, its message clamped from 5 lines
 * down to 1. When none fits, no popup opens (the mark's own description has the findings). Only the
 * keyboard scrolls: a line it focuses that is not wholly in view is first scrolled in, so the
 * browser's own focus scroll does not move it afterwards; a hover or a tap never scrolls. True when shown.
 */
function showTip(b: HTMLButtonElement, still = false): boolean {
  stay();
  tipFor = b;
  const line = rowOf(b);
  if (!still && how === 'key' && !inView(line, true)) line.scrollIntoView({ block: 'nearest', behavior: 'instant' });
  const all = marked.get(Number(b.dataset['mark'])) ?? [];
  tip.style.maxWidth = `${Math.min(448, document.documentElement.clientWidth - gutter.getBoundingClientRect().right - 12)}px`;
  // Its input is set when it opens, not when it is fitted again: opened by the pointer alone, it lets clicks
  // through to what is under it (and stays while the pointer is over it) until its mark is focused or tapped.
  if (!still) {
    tipHow = how;
    tip.classList.toggle('hover', how === 'mouse' && document.activeElement !== b);
  }
  tip.hidden = false;
  // [findings, long note, clamp, a line of its own for the short note]: the notes go first, then the clamp.
  const tries: [number, boolean, number, boolean][] = [];
  for (let k = Math.min(3, all.length); k > 0; k--) tries.push([k, true, 5, true]);
  tries.push([1, false, 5, true]);
  for (let lines = 5; lines > 0; lines--) tries.push([1, false, lines, false]);
  for (const [k, note, lines, own] of tries) {
    tip.style.setProperty('--clamp', String(lines));
    tip.innerHTML = tipHtml(all, k, note);
    // What is left out is said at the end of the finding's last line, over the part a clamp cuts off
    // ("… Full text in the list", "… +5 more in the list"): unlike the note, it costs no line. When an uncut
    // last line has no room for "+5 more in the list", it takes a line of its own, and is the first to go.
    const more = note ? 0 : all.length - k;
    tip.querySelectorAll('li').forEach((li, i) => {
      const p = li.querySelector('p');
      if (!p) return;
      const cut = p.scrollHeight > p.clientHeight + 1;
      const says = i ? '' : more ? `+${more} more` : '';
      if (!cut && !says) return;
      p.insertAdjacentHTML('afterend', `<span class="gtip-more">${cut ? '… ' : ''}${says || 'Full text'} in the list</span>`);
      const label = li.lastElementChild;
      const range = document.createRange();
      range.selectNodeContents(p);
      const last = [...range.getClientRects()].pop();
      if (label && !cut && last && last.right + 8 > label.getBoundingClientRect().left) {
        if (own) label.classList.add('own');
        else label.remove();
      }
    });
    if (place(true)) return true;
  }
  hideTip();
  return false;
}

/** Whether a gutter line is in the visible part of the editor (`whole`: all of it). */
function inView(line: Element, whole = false): boolean {
  const row = line.getBoundingClientRect();
  const ed = editor.getBoundingClientRect();
  const top = Math.max(ed.top, 0);
  const bottom = Math.min(ed.bottom, document.documentElement.clientHeight);
  return whole ? row.top >= top && row.bottom <= bottom : row.bottom > top && row.top < bottom;
}

/** After a scroll (the page, the editor or the gutter following the textarea): the popup follows its line, fits again or closes when it no longer fits, and closes when the line leaves the view. */
function track(): void {
  if (!tipFor) return;
  if (!inView(rowOf(tipFor))) return hideTip();
  if (!place(false)) showTip(tipFor, true);
  hovered(); // the popup may have moved away from a still pointer
}

/** The pointer's last position, for a popup that lets the pointer through: it stays while the pointer is over it or its mark. */
let px = -1;
let py = -1;
function hovered(): void {
  if (!tipFor || !tip.classList.contains('hover')) return;
  const r = tip.getBoundingClientRect();
  if ((px >= r.left && px <= r.right && py >= r.top && py <= r.bottom) || markOf(document.elementFromPoint(px, py)) === tipFor) stay();
  else leave();
}

/** Closes the popup; its content stays, as the description of the mark that had it. */
function hideTip(): void {
  stay();
  tipFor = undefined;
  pressing = false;
  tip.hidden = true;
}

/** The pointer left the mark or the popup: close unless it moved onto the other, or the mark has focus. */
function leave(): void {
  if (tipTimer) return;
  tipTimer = setTimeout(() => {
    tipTimer = undefined;
    if (tipFor && document.activeElement !== tipFor) hideTip();
  }, 150);
}

/** The pointer is on the mark or the popup again: it stays. */
function stay(): void {
  clearTimeout(tipTimer);
  tipTimer = undefined;
}

/** Makes `b` the gutter's tab stop. */
function setRove(b: HTMLButtonElement): void {
  gutter.querySelector('[tabindex="0"]')?.setAttribute('tabindex', '-1');
  b.tabIndex = 0;
  rove = Number(b.dataset['mark']);
}

/**
 * A mark's click, tap, Enter or Space: the list shows only that line's findings (the severity
 * filters still apply), the results scrolled to their top, with focus on the first. When the filters hide them
 * all, focus stays on the mark and the popup says which are hidden. Announced every time.
 */
function showLine(b: HTMLButtonElement): void {
  setRove(b);
  onlyLine = rove;
  applyFilters();
  say(`Showing only line ${onlyLine}: ${lineNote(...lineCounts())}`);
  const first = list.querySelector<HTMLElement>('.f:not([hidden])');
  if (!first) return void showTip(b);
  hideTip();
  const top = results.getBoundingClientRect().top;
  if (top < 0 || top > innerHeight / 2) results.scrollIntoView({ block: 'start' });
  focusItem(first);
}

function focusItem(li: HTMLElement): void {
  li.tabIndex = -1;
  li.focus({ preventScroll: true });
}

/** How many findings the list has on the filtered line, and how many of them it shows. */
function lineCounts(): [number, number] {
  const items = [...list.querySelectorAll<HTMLElement>(`.f[data-line="${onlyLine}"]`)];
  return [items.length, items.filter((li) => !li.hidden).length];
}

/** After any change to the text: line numbers, size, the "N lines" note and a plain "Auto-detect" (the old guess no longer applies). */
function edited(): void {
  const n = lineCount(ta.value);
  ta.rows = Math.max(8, n + 1);
  share.hidden = true; // the sanitised copy no longer matches the editor
  shareGen++;
  // A check still running (or waiting for the engine) answers for text that is gone: drop it.
  // There is no run on typing, so the edit simply leaves the gutter unmarked until the next check.
  gen++;
  queued = undefined;
  results.removeAttribute('aria-busy');
  show({ kind: ta.value.trim() === '' ? 'empty' : 'unscanned' }, 'quiet');
  paintButton();
}

function setText(text: string): void {
  ta.value = text;
  loadedText = ta.value;
  edited();
}

// ---------- checks ----------

function request(mode: Mode): void {
  gen++;
  const pre = precheck(ta.value);
  if (pre) {
    queued = undefined;
    show(pre, mode);
    return;
  }
  if (engineDown()) {
    queued = undefined;
    show({ kind: 'engine-failed' }, mode);
    return;
  }
  queued = mode;
  results.setAttribute('aria-busy', 'true');
  pump();
}

function pump(): void {
  if (!ready || busy || queued === undefined) return;
  const mode = queued;
  queued = undefined;
  void run(mode);
}

async function run(mode: Mode): Promise<void> {
  const mine = gen;
  busy = true;
  paintButton();
  const slow = setTimeout(() => btn.classList.add('slow'), 300);
  const text = ta.value;
  const vendorId = vendorSel.value;
  let r: CheckResult;
  try {
    await runner?.ready; // a new promise after a time-out restart
    r = runner ? await runner.check(text, vendorId || undefined) : { error: 'No engine' };
  } catch (e) {
    r = { error: e instanceof Error ? e.message : String(e) };
  }
  clearTimeout(slow);
  btn.classList.remove('slow');
  busy = false;
  if (mine === gen) render(r, text, vendorId, mode);
  paintButton();
  pump();
}

function render(r: CheckResult, text: string, vendorId: string, mode: Mode): void {
  if ('timedOut' in r) return show({ kind: 'timed-out' }, mode);
  if ('error' in r) return show(engineDown() ? { kind: 'engine-failed' } : { kind: 'crash', error: r.error }, mode);
  const o = r.outcome;
  const site = o.vendor ? data.vendors.find((v) => v.id === o.vendor?.id) : undefined;
  const name = site?.name ?? o.vendor?.name ?? '';
  show(stateFor(o, name), mode, { o, text, vendorId, name, tier: site?.tier ?? 'tier1', deviceFiles: site?.deviceFiles });
}

interface Checked {
  o: ScanOutcome;
  text: string;
  vendorId: string;
  name: string;
  tier: 'tier1' | 'experimental';
  deviceFiles: number | undefined;
}

function banner(b: Banner, c: Checked): string {
  if (b === 'experimental') {
    return `<div class="banner banner-exp"><span class="tag tag-exp">Experimental</span><p><strong>${esc(c.name)} support is Experimental.</strong> ${testedOn(c.deviceFiles)} Expect gaps and false positives. If a finding is wrong, ${ext(data.report.falseResult, 'report it')}.</p></div>`;
  }
  if (b === 'uncertain') {
    return `<div class="banner">${glyph('warning')}<p><strong>Not sure this is ${esc(c.name)}.</strong> The config is short or has few platform-specific lines. If it is something else, choose the platform: <a href="#vendor" data-pick>Choose platform</a></p></div>`;
  }
  return `<div class="banner">${glyph('warning')}<p><strong>This looks like part of a config.</strong> Rules that check for something missing (no NTP server, an ACL that is not defined) will fire on a fragment. Use a complete export to confirm findings that depend on other sections.</p></div>`;
}

function item(f: UiFinding): string {
  const line =
    f.line > 0
      ? `<button type="button" class="f-line" data-goto="${f.line}" aria-label="Go to line ${f.line} in the editor">line ${f.line}</button>`
      : '<span class="f-line">file</span>';
  const id = esc(f.ruleId);
  return `<li class="f" data-rule="${id}" data-level="${f.level}" data-line="${f.line}"><span class="sev sev-${f.level}">${glyph(f.level)}${f.level}</span>${line}<p class="f-msg">${esc(f.message)}</p><a class="f-rule" href="/rules/${id}/" target="_blank">${id}<span aria-hidden="true"> ↗</span><span class="sr"> (opens in a new tab)</span></a></li>`;
}

/** The message that takes the list's place in every state but results (site design 3.2, states). */
function message(s: CheckState): string {
  switch (s.kind) {
    case 'empty':
      return '<p>Nothing checked yet. Paste a config and press Check config, or pick a sample.</p>';
    case 'unscanned':
      return '<p>Run Check config to see findings for the current text.</p>';
    case 'no-findings':
      return msg('pass', 'pass', `<p>No findings. 0 errors, 0 warnings, 0 info from the rules for ${esc(s.platformName)}.</p><p>That means none of these rules matched. It is not a statement that the config is secure.</p>`);
    case 'unknown-vendor':
      return msg('error', 'err', `<p><strong>Could not tell which platform this is.</strong> ${esc(s.reason)}. Choose a supported platform above, or check the <a href="/vendors/">platform and export guide</a>.</p>`, true);
    case 'unsupported-format':
      return msg('error', 'err', `<p><strong>This configuration format could not be analyzed.</strong> ${esc(s.reason)}</p><p>See <a href="/vendors/">supported platforms and configuration formats</a>.</p>`, true);
    case 'no-statements':
      return msg('error', 'err', '<p><strong>No configuration statements were parsed.</strong> Paste a configuration export for the selected platform and check again.</p>', true);
    case 'engine-failed':
      return msg('error', 'err', `<p><strong>The engine did not load.</strong> Check your connection and reload the page. The CLI works offline: ${CLI}.</p><p><button type="button" class="btn btn-quiet" data-reload>Reload</button></p>`, true);
    case 'timed-out':
      return msg('error', 'err', `<p><strong>Stopped after 5 seconds.</strong> The config may be too large for the browser, or a rule is stuck on it. Try the CLI, and please ${ext(data.report.bug, 'report it')} (do not attach a real config).</p>`, true);
    case 'too-large':
      return msg('error', 'err', '<p><strong>That is more than 5 MB.</strong> The playground is for single device configs. Use the CLI for large files and directories.</p>', true);
    case 'crash':
      return msg('error', 'err', `<p><strong>Something went wrong while checking.</strong> This is a bug in SentriFlow, not in your config. ${ext(data.report.bug, 'Report it')}</p><details><summary>Error details</summary><pre>${esc(s.error)}</pre></details>`, true);
    case 'results':
      return '';
  }
}

function show(s: CheckState, mode: Mode, c?: Checked): void {
  results.removeAttribute('aria-busy');
  const findings = s.kind === 'results' ? s.findings : [];
  const notAnalyzed = s.kind === 'unsupported-format' || s.kind === 'no-statements';
  const ran = c !== undefined && c.o.vendor !== null && !notAnalyzed;

  // Platform select: invalid only when the platform could not be detected.
  const unknown = s.kind === 'unknown-vendor';
  vendorErr.hidden = !unknown;
  if (unknown) {
    vendorSel.setAttribute('aria-invalid', 'true');
    vendorSel.setAttribute('aria-describedby', 'vendor-err');
  } else {
    vendorSel.removeAttribute('aria-invalid');
    vendorSel.removeAttribute('aria-describedby');
  }

  // Editor: gutter marks, "N lines · Platform (detected)", the status line, parser warnings.
  const n = lineCount(ta.value);
  paintGutter(n, findings);
  const warnings = ran && c ? outcomeDefaults(c.o).parserWarnings : [];
  const partial = warnings.some(({ code }) => isPartialScanWarning(code));
  const inheritance = warnings.some(({ code }) => code === 'JUNOS_INHERITANCE_UNRESOLVED');
  const warningSummary = inheritance
    ? 'Junos inheritance and parser warnings'
    : `Parser warnings on ${lines(skippedLines(warnings))}`;
  warnBox.hidden = warnings.length === 0;
  warnBox.innerHTML = warnings.length
    ? `<summary>${warningSummary}</summary><ul>${warnings
        .map((w) => `<li><code>${esc(w.code)}</code>: ${esc(parserWarningText(w))}</li>`)
        .join('')}</ul>`
    : '';
  const dirWarnings = ran && c ? outcomeDefaults(c.o).directiveWarnings : [];
  dirWarnBox.hidden = dirWarnings.length === 0;
  dirWarnBox.innerHTML = dirWarnings.length
    ? `<summary>${dirWarnings.length} ${dirWarnings.length === 1 ? 'warning' : 'warnings'} about inline comments</summary><ul>${dirWarnings
        .map((w) => `<li>${w.lines.length ? `Line ${w.lines.join(', ')}: ` : ''}${esc(w.message)}</li>`)
        .join('')}</ul>`
    : '';
  if (ran && c) {
    meta.textContent = `${lines(n)} · ${c.name} (${c.vendorId ? 'chosen' : 'detected'})`;
    if (auto) auto.text = c.vendorId ? 'Auto-detect' : `Auto-detect: ${c.name}`;
    const note = suppressedNote(outcomeDefaults(c.o).suppressed);
    const action = partial ? 'Partial analysis of' : 'Checked';
    statusText = `${action} ${lines(lineCount(c.text))}${note ? ` · ${note}` : ''}`;
  } else if (s.kind !== 'engine-failed') {
    meta.textContent = lines(ta.value === '' ? 0 : n);
    if (auto) auto.text = 'Auto-detect';
    statusText = s.kind === 'unscanned' ? 'Ready to check' : notAnalyzed ? 'Not analyzed' : '';
  }
  if (ready || engineDown()) status.textContent = statusText;

  // Findings panel: banners (Experimental, uncertain, partial), then the state message or the list.
  const recovery = inheritance
    ? '<p>Some Junos group settings could not be resolved. Run <code>show configuration | display inheritance</code> on the device and check the expanded configuration.</p>'
    : '<p>The parser recovered from configuration problems. Review the parser warnings and check a complete export.</p>';
  const notice = partial ? msg('warning', 'partial', recovery) : message(s);
  msgs.innerHTML = (ran && c ? bannersFor(c.o, c.tier, c.text).map((b) => banner(b, c)).join('') : '') + notice;
  list.innerHTML = findings.map(item).join('');
  filterGroup.hidden = s.kind !== 'results';
  for (const input of filters) {
    const level = input.value as Level;
    const label = input.nextElementSibling?.lastChild;
    if (label) label.textContent = `${level} (${findings.filter((f) => f.level === level).length})`;
  }
  applyFilters();
  const titles = { 'no-findings': 'No findings', unscanned: 'Config not checked', 'unsupported-format': 'Not analyzed', 'no-statements': 'Not analyzed' };
  const title = s.kind === 'results' ? summary(findings) : s.kind in titles ? titles[s.kind as keyof typeof titles] : 'Findings';
  heading.textContent = partial ? `Partial analysis · ${title}` : title;
  live.textContent = s.kind === 'no-findings' && !partial
    ? (msgs.querySelector('.play-msg p')?.textContent ?? '')
    : ran || s.kind === 'unscanned' ? heading.textContent : '';

  if (mode === 'quiet') return;
  const narrow = matchMedia('(max-width: 61.99rem)').matches;
  if (mode === 'key') heading.focus({ preventScroll: narrow });
  if (narrow) heading.scrollIntoView({ block: 'start' });
}

/** The severity filters, and the line filter of a gutter mark (its chip names the line and what is hidden). */
function applyFilters(): number {
  const on = shownLevels();
  let shown = 0;
  for (const li of list.querySelectorAll<HTMLElement>('.f')) {
    li.hidden = !on.has(li.dataset['level'] ?? '') || (onlyLine > 0 && li.dataset['line'] !== String(onlyLine));
    if (!li.hidden) shown++;
  }
  chip.hidden = !onlyLine;
  if (onlyLine) chipText.textContent = `Line ${onlyLine} · ${lineNote(...lineCounts())}`;
  return shown;
}

// ---------- events ----------

btn.addEventListener('click', () => {
  if (ta.value.trim() !== '' && !busy) request('key');
});
ta.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || !(e.ctrlKey || e.metaKey)) return;
  e.preventDefault();
  if (ta.value.trim() !== '') request('key');
});
ta.addEventListener('input', () => {
  // Once the text is no longer the selected sample, "None" must not wipe a paste.
  const sample = data.samples.find((s) => s.name === sampleSel.value);
  if (sample && ta.value !== sample.text.replace(/\r?\n$/, '')) sampleSel.value = '';
  edited();
});
ta.addEventListener('scroll', () => {
  gutter.scrollTop = ta.scrollTop; // the gutter's own scroll event then moves an open popup (track)
});

// The gutter marks: hover or focus opens the popup; a click, Enter or Space filters the list to the line.
// On touch a tap opens the popup and a second tap filters. Up, Down, Home and End move between the marks.
gutter.addEventListener('pointerover', (e) => {
  const b = markOf(e.target);
  if (!b || e.pointerType === 'touch') return;
  how = 'mouse';
  if (b === tipFor) stay();
  else showTip(b);
});
gutter.addEventListener('pointerout', (e) => {
  if (markOf(e.target) && !tip.contains(e.relatedTarget as Node | null)) leave();
});
tip.addEventListener('pointerover', stay);
tip.addEventListener('pointerleave', leave);
// A popup that lets the pointer through gets no pointer events: whether the pointer is over it comes from its box.
window.addEventListener('pointermove', (e) => {
  px = e.clientX;
  py = e.clientY;
  hovered();
});
// The pointer left the window.
document.addEventListener('pointerout', (e) => {
  if (!e.relatedTarget && tip.classList.contains('hover')) leave();
});
// A press inside the popup (to select its text) keeps it open, and gives the focus back to its mark when it
// ends. A touch's mouse events (after its release) must not move the focus: they would close the popup.
tip.addEventListener('pointerdown', () => {
  pressing = true;
  held = document.activeElement === tipFor ? tipFor : undefined;
});
tip.addEventListener('mousedown', (e) => {
  if (how === 'touch') e.preventDefault();
});
addEventListener('pointerup', () => {
  if (pressing) held?.focus({ preventScroll: true });
  pressing = false;
});
// A tap on the popup over a control (its text aside, the popup is in the way): the popup closes, so the next tap reaches it.
tip.addEventListener('click', (e) => {
  if (how === 'touch' && document.elementsFromPoint(e.clientX, e.clientY).some((el) => !tip.contains(el) && el.matches('button, a, input, select, summary, label'))) hideTip();
});
// Every other way a press ends.
for (const type of ['pointercancel', 'lostpointercapture', 'blur']) addEventListener(type, () => (pressing = false));
gutter.addEventListener('focusin', (e) => {
  const b = markOf(e.target);
  if (!b) return;
  setRove(b);
  if (b !== tipFor) showTip(b);
  else tip.classList.remove('hover');
});
gutter.addEventListener('focusout', (e) => {
  if (markOf(e.target) === tipFor && !pressing) hideTip();
});
gutter.addEventListener('click', (e) => {
  const b = markOf(e.target);
  if (!b) return;
  // A tap opens the popup; when none fits beside the line, it filters the list at once.
  if (!(e.detail && how === 'touch' && !wasOpen && showTip(b))) showLine(b);
});
gutter.addEventListener('keydown', (e) => {
  const b = markOf(e.target);
  const to = ({ ArrowUp: -1, ArrowDown: 1, Home: -Infinity, End: Infinity } as Record<string, number>)[e.key];
  if (!b || to === undefined) return;
  e.preventDefault();
  const all = [...gutter.querySelectorAll<HTMLButtonElement>('button')];
  all[Math.max(0, Math.min(all.length - 1, all.indexOf(b) + to))]?.focus();
});
document.addEventListener('pointerdown', (e) => {
  how = e.pointerType === 'touch' ? 'touch' : 'mouse';
  const b = markOf(e.target);
  wasOpen = b !== null && b === tipFor;
  if (tipFor && !b && !tip.contains(e.target as Node)) hideTip();
});
// Capture: the input is known before a key moves the focus and opens a popup.
document.addEventListener(
  'keydown',
  (e) => {
    how = 'key';
    if (e.key === 'Escape' && tipFor) hideTip();
  },
  true,
);
addEventListener('scroll', track, { capture: true, passive: true });
addEventListener('resize', () => {
  if (!tipFor) return;
  if (inView(rowOf(tipFor))) showTip(tipFor, true);
  else hideTip();
});
// "Show all" leaves the reader at the line's findings, now in the whole list.
showAll.addEventListener('click', () => {
  const line = onlyLine;
  onlyLine = 0;
  say(`Showing ${applyFilters()} of ${list.children.length} findings`);
  const first = list.querySelector<HTMLElement>(`.f[data-line="${line}"]:not([hidden])`);
  // The severity filters hide all of the line's findings: the focus goes to the findings heading.
  if (!first) return heading.focus();
  first.scrollIntoView({ block: 'nearest' });
  focusItem(first);
});

useOwn.addEventListener('click', () => {
  if (loadedText !== '' && ta.value === loadedText) {
    sampleSel.value = '';
    vendorSel.value = '';
    setText('');
  }
  ta.focus();
});

sampleSel.addEventListener('change', () => {
  if (ta.value.trim() !== '' && ta.value !== loadedText && !window.confirm('Replace your current configuration?')) {
    sampleSel.value = '';
    return;
  }
  const sample = data.samples.find((s) => s.name === sampleSel.value);
  vendorSel.value = '';
  setText(sample ? sample.text.replace(/\r?\n$/, '') : '');
  if (sample) request('select');
});
vendorSel.addEventListener('change', () => {
  edited();
  if (ta.value.trim() !== '') request('select');
});

// "Sanitise to share": the panel module is imported once, on the first click.
let shareModule: Promise<{ default: typeof openShare }> | undefined;
sanitiseBtn.addEventListener('click', () => {
  const text = ta.value;
  const vendorId = vendorSel.value || undefined;
  const r = runner;
  if (text.trim() === '' || !r) return;
  const mine = shareGen;
  // Over 5 MB the panel reports it at once rather than after the time limit.
  const run = (keepText: boolean): Promise<SanitizeCheck> =>
    precheck(text) ? Promise.resolve({ error: TOO_LARGE }) : r.ready.catch(() => undefined).then(() => r.sanitize(text, vendorId, keepText));
  shareModule ??= import(data.shareUrl) as Promise<{ default: typeof openShare }>;
  shareModule.then(
    (m) => {
      // The text or the platform changed while the module downloaded: this click no longer applies.
      if (mine === shareGen) m.default(share, run, { issueForm: data.shareConfigUrl, guide: '/community/share-config/' });
    },
    () => {
      shareModule = undefined;
      if (mine !== shareGen) return;
      share.hidden = false;
      share.innerHTML = failedHtml();
    },
  );
});

for (const input of filters) {
  input.addEventListener('change', () => {
    const shown = applyFilters();
    live.textContent = onlyLine ? `Showing only line ${onlyLine}: ${lineNote(...lineCounts())}` : `Showing ${shown} of ${list.children.length} findings`;
  });
}

list.addEventListener('click', (e) => {
  const goto = (e.target as Element).closest<HTMLElement>('[data-goto]');
  if (!goto) return;
  const line = Number(goto.dataset['goto']);
  const [start, end] = lineRange(ta.value, line);
  ta.focus({ preventScroll: true });
  ta.setSelectionRange(start, end);
  gutter.scrollTop = ta.scrollTop;
  gutter.children[line - 1]?.scrollIntoView({ block: 'nearest' });
});

msgs.addEventListener('click', (e) => {
  const target = e.target as Element;
  if (target.closest('[data-reload]')) location.reload();
  if (target.closest('[data-pick]')) {
    e.preventDefault();
    vendorSel.focus();
  }
});

// The command chip's Copy button (ruling C2), as /copy.js does elsewhere.
for (const b of document.querySelectorAll<HTMLButtonElement>('button[data-copy]')) {
  if (!navigator.clipboard) break;
  b.hidden = false;
  b.addEventListener('click', () => {
    void navigator.clipboard.writeText(b.dataset['copy'] ?? '').then(() => {
      b.textContent = 'Copied';
      setTimeout(() => (b.textContent = 'Copy'), 2000);
    });
  });
}

// ---------- start ----------

const keys = document.createElement('span');
keys.id = 'cfg-keys';
keys.className = 'sr';
keys.textContent = 'Press Ctrl+Enter or Cmd+Enter to check the config.';
ta.after(keys);
ta.setAttribute('aria-describedby', 'privacy cfg-keys');
// The prerendered gutter is aria-hidden as a whole; from here each line number is, and each mark is a button.
gutter.removeAttribute('aria-hidden');
const prerendered = data.samples.find((s) => s.name === data.defaultSample);
const sampleFindings = prerendered && ta.value === prerendered.text.replace(/\r?\n$/, '')
  ? prerendered.findings.map((f) => ({ ...f, message: findingMessage(f.ruleId, f.message) }))
  : [];
paintGutter(lineCount(ta.value), sampleFindings);

paintButton();
btn.hidden = false;
useOwn.hidden = false;
status.textContent = 'Loading the local engine…';

/** Share links (site design 3.2): `?rule=<ID>` loads that rule's failing example, `?sample=<name>` a sample, `?vendor=<id>` (ruling C3) its sample or, for an Experimental platform, the platform with an empty editor. */
function fromUrl(): void {
  const q = new URLSearchParams(location.search);
  const rule = q.get('rule');
  if (rule !== null) {
    sampleSel.value = '';
    if (!/^[A-Z0-9][A-Z0-9_-]*$/.test(rule)) return setText('');
    setText('');
    const mine = gen;
    const url = `/play/examples/${rule}.js`;
    import(url).then(
      (m: { default: { vendor: string; text: string } }) => {
        if (mine !== gen) return;
        vendorSel.value = m.default.vendor;
        if (vendorSel.value !== m.default.vendor) vendorSel.value = '';
        setText(m.default.text);
        request('quiet');
      },
      () => { if (mine === gen) setText(''); },
    );
    return;
  }
  const vendor = data.vendors.find((v) => v.id === q.get('vendor'));
  if (vendor?.tier === 'experimental') {
    sampleSel.value = '';
    vendorSel.value = vendor.id;
    return setText('');
  }
  const name = q.get('sample') ?? data.samples.find((s) => s.vendorId === vendor?.id)?.name;
  const sample = data.samples.find((s) => s.name === name);
  if (!sample || sample.name === data.defaultSample) return; // the default is already in the page
  sampleSel.value = sample.name;
  setText(sample.text.replace(/\r?\n$/, ''));
  request('quiet');
}
fromUrl();

// Native lazy loading can finish a single-play GIF before it reaches the viewport.
const preview = document.querySelector<HTMLTemplateElement>('#vscode-preview');
if (preview?.parentElement) {
  const show = () => preview.replaceWith(preview.content);
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(([entry]) => {
      if (entry && entry.intersectionRatio >= 0.5) {
        observer.disconnect();
        show();
      }
    }, { threshold: 0.5 });
    observer.observe(preview.parentElement);
  } else {
    show();
  }
}

function engineFailed(): void {
  down = true;
  ready = false;
  queued = undefined;
  show({ kind: 'engine-failed' }, 'quiet');
  status.textContent = '';
  paintButton();
}

// After first paint (ruling C1): the page is usable while the engine loads.
requestAnimationFrame(() =>
  setTimeout(() => {
    try {
      runner = new EngineRunner(() => new Worker(engineWorkerUrl(data.engineUrl, data.sanitizeUrl), { type: 'module' }), {
        set: setTimeout.bind(globalThis) as typeof setTimeout,
        clear: clearTimeout.bind(globalThis) as typeof clearTimeout,
      });
    } catch {
      return engineFailed();
    }
    runner.ready.then(() => {
      ready = true;
      sanitiseBtn.hidden = runner?.canSanitize !== true;
      status.textContent = statusText;
      paintButton();
      pump();
    }, engineFailed);
  }, 0),
);
