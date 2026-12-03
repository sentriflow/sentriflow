/**
 * The playground page script (site design 3.2; plan 1b Task 7), bundled by
 * scripts/build-playground.ts into public/play/play.<hash8>.js. It is the only
 * script on /play/ (ruling C1): it starts the engine as a module Web Worker
 * after first paint, from the URL in `#play-data` (with the sanitiser module's
 * URL as its `sanitize` parameter when there is one), and drives every state in
 * the design's table. It also binds the Copy button (ruling C2: /play/ loads
 * no /copy.js).
 *
 * Nothing is stored anywhere: no localStorage, no cookies. The only requests it
 * can make are `import()` of /play/examples/<RULE-ID>.js for `?rule=` and of the
 * "Sanitise to share" panel (/play/share.<hash8>.js, gecko#60) on that button's
 * first click, which the page's script-src allows; connect-src is 'none'. (The
 * worker, not this script, imports the same-origin sanitiser module on a sanitise
 * request.) The button shows only when the engine has the sanitiser.
 */
import type { PlayData, ScanOutcome } from '../lib/types';
import {
  bannersFor,
  engineWorkerUrl,
  gutterMarks,
  lineRange,
  outcomeDefaults,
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
const gutter = $('.gutter');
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
  btn.innerHTML = busy ? 'Checking…' : ready || failed ? 'Check config <kbd>Ctrl+Enter</kbd>' : 'Loading engine…';
  const off = (!ready && !failed) || busy || ta.value.trim() === '';
  if (off) btn.setAttribute('aria-disabled', 'true');
  else btn.removeAttribute('aria-disabled');
  // "Sanitise to share" is shown only once the engine is ready; like Check it is off on an empty editor.
  if (ta.value.trim() === '') sanitiseBtn.setAttribute('aria-disabled', 'true');
  else sanitiseBtn.removeAttribute('aria-disabled');
}

// ---------- the editor ----------

function paintGutter(n: number, marks?: Map<number, Level>): void {
  let html = '';
  for (let i = 1; i <= n; i++) {
    const level = marks?.get(i);
    html += level ? `<span class="${GUTTER[level]}">${i}</span>` : `<span>${i}</span>`;
  }
  gutter.innerHTML = html;
  gutter.scrollTop = ta.scrollTop;
}

/** After any change to the text: line numbers, size, the "N lines" note and a plain "Auto-detect" (the old guess no longer applies). */
function edited(): void {
  const n = lineCount(ta.value);
  paintGutter(n);
  ta.rows = n + 1;
  meta.textContent = lines(n);
  if (auto) auto.text = 'Auto-detect';
  share.hidden = true; // the sanitised copy no longer matches the editor
  shareGen++;
  // A check still running (or waiting for the engine) answers for text that is gone: drop it.
  // There is no run on typing, so the edit simply leaves the gutter unmarked until the next check.
  gen++;
  queued = undefined;
  results.removeAttribute('aria-busy');
  if (ta.value.trim() === '') show({ kind: 'empty' }, 'quiet');
  paintButton();
}

function setText(text: string): void {
  ta.value = text;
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
  return `<div class="banner">${glyph('warning')}<p><strong>This looks like part of a config.</strong> Rules that check for something missing (no NTP server, an ACL that is not defined) will fire on a fragment. Findings about lines that are present still hold.</p></div>`;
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
    case 'no-findings':
      return msg('pass', 'pass', `<p>No findings. 0 errors, 0 warnings, 0 info from the rules for ${esc(s.platformName)}.</p><p>That means none of these rules matched. It is not a statement that the config is secure.</p>`);
    case 'unknown-vendor':
      return msg('error', 'err', '<p><strong>Could not tell which platform this is.</strong> Choose it in the Platform list above. Cisco ASA and IOS-XR are not supported yet.</p>', true);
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
  const ran = c !== undefined && c.o.vendor !== null;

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
  paintGutter(n, gutterMarks(findings));
  const warnings = ran && c ? outcomeDefaults(c.o).parserWarnings : [];
  warnBox.hidden = warnings.length === 0;
  warnBox.innerHTML = warnings.length
    ? `<summary>The parser skipped or could not place ${lines(skippedLines(warnings))}</summary><ul>${warnings
        .map((w) => `<li><code>${esc(w.code)}</code>: ${w.lines.length === 1 ? 'line' : 'lines'} ${w.lines.join(', ')}</li>`)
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
    statusText = `Checked ${lines(lineCount(c.text))}${note ? ` · ${note}` : ''}`;
  } else if (s.kind !== 'engine-failed') {
    statusText = '';
  }
  if (ready || engineDown()) status.textContent = statusText;

  // Findings panel: banners (Experimental, uncertain, partial), then the state message or the list.
  msgs.innerHTML = (ran && c ? bannersFor(c.o, c.tier, c.text).map((b) => banner(b, c)).join('') : '') + message(s);
  list.innerHTML = findings.map(item).join('');
  filterGroup.hidden = s.kind !== 'results';
  for (const input of filters) {
    const level = input.value as Level;
    const label = input.nextElementSibling?.lastChild;
    if (label) label.textContent = `${level} (${findings.filter((f) => f.level === level).length})`;
  }
  applyFilters();
  heading.textContent = s.kind === 'results' ? summary(findings) : s.kind === 'no-findings' ? 'No findings' : 'Findings';
  live.textContent =
    s.kind === 'results' ? summary(findings) : s.kind === 'no-findings' ? (msgs.querySelector('.play-msg p')?.textContent ?? '') : '';

  if (mode === 'quiet') return;
  const narrow = matchMedia('(max-width: 61.99rem)').matches;
  if (mode === 'key') heading.focus({ preventScroll: narrow });
  if (narrow) heading.scrollIntoView({ block: 'start' });
}

function applyFilters(): number {
  const on = new Set(filters.filter((f) => f.checked).map((f) => f.value));
  let shown = 0;
  for (const li of list.querySelectorAll<HTMLElement>('.f')) {
    li.hidden = !on.has(li.dataset['level'] ?? '');
    if (!li.hidden) shown++;
  }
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
  gutter.scrollTop = ta.scrollTop;
});

sampleSel.addEventListener('change', () => {
  const sample = data.samples.find((s) => s.name === sampleSel.value);
  vendorSel.value = '';
  setText(sample ? sample.text.replace(/\r?\n$/, '') : '');
  if (sample) request('select');
});
vendorSel.addEventListener('change', () => {
  share.hidden = true;
  shareGen++;
  if (ta.value.trim() !== '') request('select');
});

// "Sanitise to share" (gecko#60): the panel module is imported once, on the first click.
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
    live.textContent = `Showing ${applyFilters()} of ${list.children.length} findings`;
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

paintButton();
btn.hidden = false;
status.textContent = 'Loading the engine (about 180 KB, once)';

/** Share links (site design 3.2): `?rule=<ID>` loads that rule's failing example, `?sample=<name>` a sample, `?vendor=<id>` (ruling C3) its sample or, for an Experimental platform, the platform with an empty editor. */
function fromUrl(): void {
  const q = new URLSearchParams(location.search);
  const rule = q.get('rule');
  if (rule !== null) {
    sampleSel.value = '';
    if (!/^[A-Z0-9][A-Z0-9_-]*$/.test(rule)) return setText('');
    const url = `/play/examples/${rule}.js`;
    import(url).then(
      (m: { default: { vendor: string; text: string } }) => {
        vendorSel.value = m.default.vendor;
        if (vendorSel.value !== m.default.vendor) vendorSel.value = '';
        setText(m.default.text);
        request('quiet');
      },
      () => setText(''),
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
