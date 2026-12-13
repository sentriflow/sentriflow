import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import {
  MAX_BYTES,
  banners,
  engineWorkerUrl,
  bannersFor,
  outcomeDefaults,
  parserWarningText,
  suppressedNote,
  skippedLines,
  testedOn,
  findingsByLine,
  lineDescription,
  lineNote,
  markLabel,
  lineRange,
  looksPartial,
  precheck,
  stateFor,
  summary,
  toUiFindings,
  type UiFinding,
} from '../src/play/logic';
import { EngineRunner } from '../src/play/runner';
import type { SanitizeOutcome, ScanOutcome, SiteData } from '../src/lib/types';

const f = (level: UiFinding['level'], line = 1, ruleId = 'X-1'): UiFinding => ({ ruleId, level, message: 'm', line });

test('lineRange is CRLF-aware and 1-based', () => {
  expect(lineRange('a\r\nbb\r\nc', 2)).toEqual([3, 5]);
  expect(lineRange('a\nbb\nc', 2)).toEqual([2, 4]);
  expect(lineRange('a\nbb\nc', 3)).toEqual([5, 6]);
  expect(lineRange('a\nb\n', 2)).toEqual([2, 3]);
});

test('a trailing newline does not add a line', () => {
  expect(lineRange('a\nb\n', 3)).toEqual([4, 4]);
  expect(lineRange('a\nb\n', 9)).toEqual([4, 4]);
  expect(lineRange('a\nb', 0)).toEqual([0, 0]);
});

test('summary wording and plurals', () => {
  expect(summary([])).toBe('No findings.');
  expect(summary([f('error')])).toBe('1 finding: 1 error');
  expect(summary([f('error'), f('error'), f('warning'), f('info')])).toBe('4 findings: 2 errors, 1 warning, 1 info');
  const many = [...Array(7).fill(f('error')), ...Array(11).fill(f('warning')), f('info')];
  expect(summary(many)).toBe('19 findings: 7 errors, 11 warnings, 1 info');
  expect(summary([f('warning'), f('warning')])).toBe('2 findings: 2 warnings');
  expect(summary([f('info'), f('info')])).toBe('2 findings: 2 info');
});

test('toUiFindings converts to 1-based, missing loc to 0, and sorts', () => {
  const outcome: ScanOutcome = {
    vendor: { id: 'cisco-ios', name: 'Cisco IOS' },
    findings: [
      { ruleId: 'A', level: 'info', message: 'i', loc: { startLine: 0, endLine: 0 } },
      { ruleId: 'B', level: 'error', message: 'e2', loc: { startLine: 9, endLine: 9 } },
      { ruleId: 'C', level: 'warning', message: 'w', loc: { startLine: 4, endLine: 4 } },
      { ruleId: 'D', level: 'error', message: 'e1', loc: { startLine: 2, endLine: 2 } },
      { ruleId: 'E', level: 'error', message: 'noloc' },
    ],
  };
  const ui = toUiFindings(outcome);
  expect(ui.map((x) => [x.ruleId, x.line])).toEqual([
    ['E', 0],
    ['D', 3],
    ['B', 10],
    ['C', 5],
    ['A', 1],
  ]);
});

test('findingsByLine groups by line, worst level first, keeping ties in order; line 0 is left out', () => {
  const m = findingsByLine([f('info', 3, 'I'), f('warning', 3, 'W1'), f('error', 3, 'E'), f('warning', 5), f('warning', 3, 'W2'), f('info', 0)]);
  expect([...m.keys()].sort()).toEqual([3, 5]);
  expect(m.get(3)?.map((x) => x.ruleId)).toEqual(['E', 'W1', 'W2', 'I']);
  // The first finding gives the line's gutter mark: the worst level.
  expect(m.get(3)?.[0]?.level).toBe('error');
  expect(m.get(5)?.[0]?.level).toBe('warning');
  expect(m.has(0)).toBe(false);
  expect(findingsByLine([]).size).toBe(0);
});

test('lineNote counts a line\'s findings and says how many the severity filter hides', () => {
  expect(lineNote(1, 1)).toBe('1 finding');
  expect(lineNote(6, 6)).toBe('6 findings');
  expect(lineNote(2, 1)).toBe('2 findings, 1 hidden by the severity filter');
  expect(lineNote(6, 2)).toBe('6 findings, 4 hidden by the severity filter');
  expect(lineNote(1, 0)).toBe('1 finding, hidden by the severity filter');
  expect(lineNote(3, 0)).toBe('3 findings, all hidden by the severity filter');
});

test('lineDescription lists every finding of a line in full, in order', () => {
  expect(lineDescription([{ ruleId: 'A-1', level: 'error', message: 'Use "x <y>".', line: 3 }, { ruleId: 'B-2', level: 'info', message: 'm', line: 3 }])).toBe(
    'error A-1: Use "x <y>". info B-2: m',
  );
  expect(lineDescription([])).toBe('');
});

test('markLabel names the line and its counts per level', () => {
  expect(markLabel(12, [f('error', 12), f('warning', 12)])).toBe('Line 12: 1 error, 1 warning. Show findings');
  expect(markLabel(3, [f('warning', 3), f('warning', 3), f('info', 3), f('info', 3)])).toBe('Line 3: 2 warnings, 2 info. Show findings');
  expect(markLabel(1, [f('error'), f('error'), f('error')])).toBe('Line 1: 3 errors. Show findings');
});

test('looksPartial', () => {
  const full = ['hostname r1', ...Array(25).fill('interface x')].join('\n');
  expect(looksPartial(full, 'cisco-ios')).toBe(false);
  expect(looksPartial(['hostname r1', ...Array(5).fill('x')].join('\n'), 'cisco-ios')).toBe(true);
  expect(looksPartial(Array(30).fill('interface x').join('\n'), 'cisco-ios')).toBe(true);
  expect(looksPartial(['  host-name r1;', ...Array(25).fill('x'), '', ''].join('\n'), 'juniper-junos')).toBe(false);
  expect(looksPartial(['system name r1', ...Array(25).fill('x')].join('\r\n'), 'x')).toBe(false);
  expect(looksPartial([...Array(10).fill('hostname r1'), ...Array(30).fill('')].join('\n'), 'x')).toBe(true);
});

test('looksPartial reads set-format hostname lines (Junos, PAN-OS, VyOS), not name-server', () => {
  const body = Array(25).fill('set interfaces ge-0/0/0 unit 0');
  expect(looksPartial(['set system host-name fw1', ...body].join('\n'), 'juniper-junos')).toBe(false);
  expect(looksPartial(['set deviceconfig system hostname fw1', ...body].join('\n'), 'paloalto-panos')).toBe(false);
  expect(looksPartial(["set system host-name 'r1'", ...body].join('\n'), 'vyos')).toBe(false);
  expect(looksPartial(['set system name-server 192.0.2.53', ...body].join('\n'), 'juniper-junos')).toBe(true);
  expect(looksPartial(['description hostname of the peer', ...body].join('\n'), 'x')).toBe(true);
});

test('banners order', () => {
  expect(banners({ tier: 'experimental', confidence: 'low', partial: true })).toEqual(['experimental', 'uncertain', 'partial']);
  expect(banners({ tier: 'tier1', confidence: 'high', partial: false })).toEqual([]);
  expect(banners({ tier: 'tier1', confidence: 'none', partial: true })).toEqual(['uncertain', 'partial']);
});

test('precheck', () => {
  expect(precheck('')).toEqual({ kind: 'empty' });
  expect(precheck('   \n')).toEqual({ kind: 'empty' });
  expect(precheck('a'.repeat(MAX_BYTES + 1))).toEqual({ kind: 'too-large' });
  expect(precheck('a'.repeat(MAX_BYTES))).toBeNull();
  expect(precheck('é'.repeat(MAX_BYTES / 2 + 1))).toEqual({ kind: 'too-large' });
});

test('an empty parse never renders as a successful check', () => {
  const empty = { vendor: { id: 'cisco-ios', name: 'Cisco IOS' }, findings: [], hasConfigurationStatements: false };
  expect(stateFor(empty, 'Cisco IOS')).toEqual({ kind: 'no-statements' });
  expect(stateFor({
    ...empty,
    parserWarnings: [{ code: 'UNSUPPORTED_FORMAT', message: 'unsupported format', lines: [] }],
  }, 'Cisco IOS')).toEqual({ kind: 'unsupported-format', reason: 'unsupported format' });
  expect(stateFor({
    ...empty,
    parserWarnings: [{ code: 'JUNOS_INHERITANCE_UNRESOLVED', lines: [] }],
  }, 'Junos')).toEqual({ kind: 'no-findings', platformName: 'Junos' });
});

test('partial parser recovery takes precedence over zero parsed statements', () => {
  const empty = { vendor: { id: 'paloalto-panos', name: 'PAN-OS' }, findings: [], hasConfigurationStatements: false };
  for (const code of ['UNBALANCED_BRACES', 'XML_MALFORMED']) {
    expect(stateFor({ ...empty, parserWarnings: [{ code, lines: [1] }] }, 'PAN-OS'))
      .toEqual({ kind: 'no-findings', platformName: 'PAN-OS' });
  }
  expect(stateFor({ ...empty, parserWarnings: [{ code: 'XML_DTD_IGNORED', lines: [1] }] }, 'PAN-OS'))
    .toEqual({ kind: 'no-statements' });
});

test('stateFor', () => {
  expect(stateFor({ vendor: null, findings: [], reason: 'nope' }, '')).toEqual({ kind: 'unknown-vendor', reason: 'nope' });
  const none: ScanOutcome = { vendor: { id: 'v', name: 'V' }, findings: [] };
  expect(stateFor(none, 'Cisco IOS')).toEqual({ kind: 'no-findings', platformName: 'Cisco IOS' });
  const one: ScanOutcome = { vendor: { id: 'v', name: 'V' }, findings: [{ ruleId: 'A', level: 'error', message: 'm', loc: { startLine: 0, endLine: 0 } }] };
  expect(stateFor(one, 'V')).toEqual({ kind: 'results', findings: [{ ruleId: 'A', level: 'error', message: 'm', line: 1 }] });
});

const FULL = ['hostname r1', ...Array(25).fill('interface x')].join('\n');

test('outcomeDefaults: a missing confidence reads as high and missing parserWarnings as []', () => {
  const old: ScanOutcome = { vendor: { id: 'cisco-ios', name: 'Cisco IOS' }, findings: [] };
  expect(outcomeDefaults(old)).toEqual({ confidence: 'high', parserWarnings: [], directiveWarnings: [], suppressed: 0 });
  const pw = [{ code: 'UNSTRUCTURED', lines: [3] }];
  expect(outcomeDefaults({ ...old, confidence: 'low', parserWarnings: pw, suppressed: 2 })).toEqual({ confidence: 'low', parserWarnings: pw, directiveWarnings: [], suppressed: 2 });
});

test('outcomeDefaults: missing directiveWarnings reads as []', () => {
  const old: ScanOutcome = { vendor: { id: 'cisco-ios', name: 'Cisco IOS' }, findings: [] };
  expect(outcomeDefaults(old).directiveWarnings).toEqual([]);
  const dw = [{ message: 'unknown directive "sentriflow-x"', lines: [2] }];
  expect(outcomeDefaults({ ...old, directiveWarnings: dw }).directiveWarnings).toEqual(dw);
});

test('suppressedNote: CLI-style wording, empty at 0', () => {
  expect(suppressedNote(0)).toBe('');
  expect(suppressedNote(1)).toBe('1 finding suppressed by an inline comment');
  expect(suppressedNote(3)).toBe('3 findings suppressed by inline comments');
});

test('a missing confidence shows no "uncertain" banner', () => {
  const old: ScanOutcome = { vendor: { id: 'cisco-ios', name: 'Cisco IOS' }, findings: [] };
  expect(bannersFor(old, 'tier1', FULL)).toEqual([]);
  expect(bannersFor({ ...old, confidence: 'low' }, 'tier1', FULL)).toEqual(['uncertain']);
  expect(bannersFor(old, 'experimental', 'hostname r1')).toEqual(['experimental', 'partial']);
});

test('testedOn: the Experimental banner sentence from the corpus count', () => {
  expect(testedOn(7)).toBe('It has been tested on 7 public configs.');
  expect(testedOn(1)).toBe('It has been tested on 1 public config.');
  expect(testedOn(undefined)).toBe('It has not been tested on public configs yet.');
  expect(testedOn(0)).toBe('It has not been tested on public configs yet.');
});

test('skippedLines counts distinct lines across parser warnings', () => {
  expect(skippedLines([])).toBe(0);
  expect(skippedLines([{ code: 'A', lines: [3, 5] }, { code: 'B', lines: [5, 9] }])).toBe(3);
});

test('parserWarningText shows the engine message, else the lines of an older engine', () => {
  const guessed =
    '1 banner(s) whose first line holds only the delimiter have no end delimiter; their text was guessed to run up to the next blank line, comment line, block or line that starts with a lowercase letter, and those lines were also parsed as configuration (line 2, text line 3)';
  expect(parserWarningText({ code: 'UNTERMINATED_BLOCK', message: guessed, lines: [2] })).toBe(guessed);
  expect(parserWarningText({ code: 'UNTERMINATED_BLOCK', lines: [2] })).toBe('line 2');
  expect(parserWarningText({ code: 'UNBALANCED_BRACES', lines: [1, 3] })).toBe('lines 1, 3');
  expect(parserWarningText({ code: 'UNBALANCED_BRACES', message: '', lines: [1, 3] })).toBe('lines 1, 3');
});

test('looksPartial: none of the playground samples looks like a fragment (fix round 1)', () => {
  // The data file the build writes (scripts/site-data.ts), as site.test.ts reads it.
  const data = JSON.parse(readFileSync(new URL('../src/data/site-data.json', import.meta.url), 'utf8')) as SiteData;
  expect(data.playground.samples.length).toBe(7);
  for (const s of data.playground.samples) expect({ sample: s.name, partial: looksPartial(s.text, s.vendorId) }).toEqual({ sample: s.name, partial: false });
});

test('looksPartial: Cumulus interfaces files count auto/iface stanzas instead of a hostname', () => {
  const stanzas = Array.from({ length: 7 }, (_, i) => [`auto swp${i}`, `iface swp${i}`, '    alias x'].join('\n')).join('\n\n');
  expect(looksPartial(stanzas, 'cumulus-linux')).toBe(false);
  // The same text for another platform still needs a hostname line.
  expect(looksPartial(stanzas, 'cisco-ios')).toBe(true);
  // 5 lines with no auto/iface: partial (both by length and by the stanza test).
  expect(looksPartial(['    address 10.0.0.1/24', '    alias Uplink', '    bond-mode 802.3ad', '    bridge-vids 10 20', '    mtu 9216'].join('\n'), 'cumulus-linux')).toBe(true);
  // 25 lines with no auto/iface: partial by the stanza test alone.
  expect(looksPartial(Array(25).fill('    alias x').join('\n'), 'cumulus-linux')).toBe(true);
});

test('looksPartial: a short set-form config with a hostname line is complete; without one it is a fragment', () => {
  const body = ['set service ssh port 2222', 'set interfaces ethernet eth0 address 192.0.2.1/24', '# a comment'];
  expect(looksPartial(["set system host-name 'r1'", ...body].join('\n'), 'vyos')).toBe(false);
  expect(looksPartial(body.join('\n'), 'vyos')).toBe(true);
  // Not set form (one line is not a set statement): the 20-line threshold still applies.
  expect(looksPartial(["set system host-name 'r1'", 'interfaces { }', ...body].join('\n'), 'vyos')).toBe(true);
  // A 5-line IOS snippet without a hostname.
  expect(looksPartial(['interface Gi0/1', ' ip address 10.0.0.1 255.255.255.0', '!', 'line vty 0 4', ' transport input telnet'].join('\n'), 'cisco-ios')).toBe(true);
});

// ---- runner ----

class FakeWorker {
  static all: FakeWorker[] = [];
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: { message?: string }) => void) | null = null;
  onmessageerror: ((e: unknown) => void) | null = null;
  sent: unknown[] = [];
  terminated = false;
  constructor() {
    FakeWorker.all.push(this);
  }
  postMessage(m: unknown) {
    this.sent.push(m);
  }
  terminate() {
    this.terminated = true;
  }
  emit(data: unknown) {
    this.onmessage?.({ data });
  }
}

interface Timer {
  at: number;
  fn: () => void;
  id: number;
}
function fakeTimers() {
  let now = 0;
  let next = 1;
  const list: Timer[] = [];
  return {
    set: ((fn: () => void, ms: number) => {
      const t = { at: now + ms, fn, id: next++ };
      list.push(t);
      return t.id;
    }) as unknown as typeof setTimeout,
    clear: ((id: number) => {
      const i = list.findIndex((t) => t.id === id);
      if (i >= 0) list.splice(i, 1);
    }) as unknown as typeof clearTimeout,
    advance(ms: number) {
      now += ms;
      // Due timers fire in due-time order (ties in the order they were set), as real timers do.
      const due = list.filter((t) => t.at <= now).sort((a, b) => a.at - b.at || a.id - b.id);
      for (const t of due) {
        // A timer cleared by an earlier one in this same advance does not fire (as with real timers).
        if (!list.includes(t)) continue;
        list.splice(list.indexOf(t), 1);
        t.fn();
      }
    },
  };
}

const mk = () => {
  FakeWorker.all = [];
  const timers = fakeTimers();
  const runner = new EngineRunner(() => new FakeWorker() as unknown as Worker, timers);
  return { runner, timers };
};
const idOf = (w: FakeWorker) => (w.sent[w.sent.length - 1] as { id: number }).id;

test('runner times out, terminates, and recreates the worker', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true });
  await runner.ready;
  const p = runner.check('hostname x', 'cisco-ios');
  timers.advance(4999);
  timers.advance(1);
  expect(await p).toEqual({ timedOut: true });
  expect(first.terminated).toBe(true);
  expect(FakeWorker.all.length).toBe(2);
  const second = FakeWorker.all[1]!;
  const p2 = runner.check('again');
  expect(second.sent.length).toBe(1);
  const outcome: ScanOutcome = { vendor: null, findings: [], reason: 'r' };
  second.emit({ id: idOf(second), outcome });
  expect(await p2).toEqual({ outcome });
});

test('runner settles replies, ignores stale and id -1, maps errors', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true });
  const p = runner.check('a');
  w.emit({ id: -1, error: 'bad' });
  w.emit({ id: 999, outcome: { vendor: null, findings: [], reason: 'x' } });
  w.emit({ id: idOf(w), error: 'boom' });
  expect(await p).toEqual({ error: 'boom' });
});

test('runner rejects ready on a load error and fails pending checks', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  const p = runner.check('a');
  w.onerror?.({ message: 'load failed' });
  await expect(runner.ready).rejects.toThrow('load failed');
  expect(await p).toEqual({ error: 'load failed' });
});

test('a pending id of -1 style error reply is not matched unless pending', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true });
  await runner.ready;
  w.emit({ id: -1, error: 'x' });
  const p = runner.check('a');
  w.emit({ id: idOf(w), outcome: { vendor: null, findings: [], reason: 'r' } });
  expect('outcome' in (await p)).toBe(true);
});

test('concurrent checks settle with their own outcome when replies arrive out of order', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true });
  const pa = runner.check('a');
  const pb = runner.check('b');
  const [ida, idb] = (w.sent as { id: number }[]).map((m) => m.id);
  const oa: ScanOutcome = { vendor: null, findings: [], reason: 'A' };
  const ob: ScanOutcome = { vendor: null, findings: [], reason: 'B' };
  w.emit({ id: idb, outcome: ob });
  w.emit({ id: ida, outcome: oa });
  expect(await pa).toEqual({ outcome: oa });
  expect(await pb).toEqual({ outcome: ob });
});

test('a timeout on the first of two checks fails the second with a restart error', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true });
  const pa = runner.check('a');
  timers.advance(1000);
  const pb = runner.check('b');
  timers.advance(4000); // A's limit (5000 ms) passes; B's does not
  expect(await pa).toEqual({ timedOut: true });
  expect(await pb).toEqual({ error: 'The engine was restarted' });
  expect(first.terminated).toBe(true);
  expect(FakeWorker.all.length).toBe(2);
  expect(FakeWorker.all[1]!.sent.length).toBe(0); // not re-posted
});

test('a timeout before ready rejects the old ready promise before replacing it', async () => {
  const { runner, timers } = mk();
  const oldReady = runner.ready;
  const p = runner.check('a');
  timers.advance(5000);
  let oldError = '';
  oldReady.catch((e: unknown) => {
    oldError = e instanceof Error ? e.message : String(e);
  });
  expect(await p).toEqual({ timedOut: true });
  await Promise.resolve();
  expect(oldError).toBe('The engine was restarted'); // settled, not left pending forever
  expect(runner.ready).not.toBe(oldReady);
  FakeWorker.all[1]!.emit({ ready: true });
  await runner.ready;
});

test('after a load error, check fails fast with the error instead of timing out', async () => {
  const { runner, timers } = mk();
  const w = FakeWorker.all[0]!;
  w.onerror?.({ message: 'blocked' });
  expect(runner.failed).toBe(true);
  const p = runner.check('a');
  expect(await p).toEqual({ error: 'blocked' });
  expect(w.sent.length).toBe(0);
  timers.advance(10_000);
  expect(FakeWorker.all.length).toBe(1); // no restart either
});

test('after a runtime error, the pending check and the next one fail with the error', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true });
  await runner.ready;
  const p = runner.check('a');
  w.onerror?.({});
  expect(await p).toEqual({ error: 'The engine failed to load' });
  expect(await runner.check('b')).toEqual({ error: 'The engine failed to load' });
  expect(runner.failed).toBe(true);
});

test('a messageerror fails the engine like an error', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true });
  const p = runner.check('a');
  w.onmessageerror?.({});
  expect(await p).toEqual({ error: 'The engine sent a reply that could not be read' });
  expect(runner.failed).toBe(true);
  expect(await runner.check('b')).toEqual({ error: 'The engine sent a reply that could not be read' });
});

test('a reply from the old worker after a timeout restart is ignored', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true });
  const pa = runner.check('a');
  const idA = idOf(first);
  timers.advance(5000);
  expect(await pa).toEqual({ timedOut: true });
  const second = FakeWorker.all[1]!;
  second.emit({ ready: true });
  const pb = runner.check('b');
  first.emit({ id: idOf(second), outcome: { vendor: null, findings: [], reason: 'stale' } });
  first.emit({ id: idA, outcome: { vendor: null, findings: [], reason: 'stale' } });
  const ob: ScanOutcome = { vendor: null, findings: [], reason: 'fresh' };
  second.emit({ id: idOf(second), outcome: ob });
  expect(await pb).toEqual({ outcome: ob });
});

// ---- sanitise requests (Task 7) ----

const sanitized: SanitizeOutcome = {
  text: 'hostname sfhost-1\n',
  spans: [{ line: 0, start: 9, end: 17, category: 'name' }],
  report: {
    vendor: { id: 'cisco-ios', name: 'Cisco IOS' },
    lines: 1,
    replacedLines: 1,
    counts: {
      secret: { values: 0, replacements: 0 },
      'snmp-community': { values: 0, replacements: 0 },
      account: { values: 0, replacements: 0 },
      ipv4: { values: 0, replacements: 0 },
      ipv6: { values: 0, replacements: 0 },
      mac: { values: 0, replacements: 0 },
      serial: { values: 0, replacements: 0 },
      name: { values: 1, replacements: 1 },
      text: { values: 0, replacements: 0 },
      token: { values: 0, replacements: 0 },
    },
    notices: [],
  },
};

test('canSanitize is false until a ready message says the engine has the sanitiser', async () => {
  const { runner } = mk();
  expect(runner.canSanitize).toBe(false);
  FakeWorker.all[0]!.emit({ ready: true, sanitize: true });
  await runner.ready;
  expect(runner.canSanitize).toBe(true);
});

test('canSanitize stays false for a ready message without the sanitiser', async () => {
  for (const ready of [{ ready: true }, { ready: true, sanitize: false }]) {
    const { runner } = mk();
    FakeWorker.all[0]!.emit(ready);
    await runner.ready;
    expect(runner.canSanitize).toBe(false);
  }
});

test('canSanitize follows the ready message of a restarted worker', async () => {
  const { runner, timers } = mk();
  FakeWorker.all[0]!.emit({ ready: true, sanitize: true });
  const p = runner.check('a');
  timers.advance(5000);
  expect(await p).toEqual({ timedOut: true });
  FakeWorker.all[1]!.emit({ ready: true, sanitize: false });
  await runner.ready;
  expect(runner.canSanitize).toBe(false);
});

test('sanitize posts a sanitise request and resolves with the sanitised outcome', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true, sanitize: true });
  const p = runner.sanitize('hostname r1\n', 'cisco-ios', true);
  expect(w.sent).toEqual([{ id: idOf(w), content: 'hostname r1\n', vendorId: 'cisco-ios', kind: 'sanitize', keepText: true }]);
  w.emit({ id: idOf(w), sanitized });
  expect(await p).toEqual({ sanitized });
});

test('sanitize without a platform or keepText sends neither', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true, sanitize: true });
  const p = runner.sanitize('hostname r1\n');
  expect(w.sent).toEqual([{ id: idOf(w), content: 'hostname r1\n', kind: 'sanitize' }]);
  w.emit({ id: idOf(w), error: 'boom' });
  expect(await p).toEqual({ error: 'boom' });
});

test('sanitize times out like check: the worker is terminated and restarted', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true, sanitize: true });
  // The module is loaded, so later sanitise requests have check's limit.
  const loaded = runner.sanitize('load');
  first.emit({ id: idOf(first), sanitized });
  await loaded;
  const pc = runner.check('a');
  const ps = runner.sanitize('b');
  timers.advance(4999);
  timers.advance(1);
  expect(await pc).toEqual({ timedOut: true });
  expect(await ps).toEqual({ error: 'The engine was restarted' });
  expect(first.terminated).toBe(true);
  expect(FakeWorker.all.length).toBe(2);

  const second = FakeWorker.all[1]!;
  second.emit({ ready: true, sanitize: true });
  const loaded2 = runner.sanitize('load');
  second.emit({ id: idOf(second), sanitized });
  await loaded2;
  const p = runner.sanitize('c');
  timers.advance(5000);
  expect(await p).toEqual({ timedOut: true });
  expect(second.terminated).toBe(true);
  expect(FakeWorker.all.length).toBe(3);
});

test('a reply of the wrong kind settles nothing but its own request', async () => {
  const { runner } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true, sanitize: true });
  const pc = runner.check('a');
  const idC = idOf(w);
  const ps = runner.sanitize('b');
  const idS = idOf(w);
  w.emit({ id: idS, sanitized });
  const outcome: ScanOutcome = { vendor: null, findings: [], reason: 'r' };
  w.emit({ id: idC, outcome });
  expect(await ps).toEqual({ sanitized });
  expect(await pc).toEqual({ outcome });
});

test('after a load error, sanitize fails fast with the error', async () => {
  const { runner } = mk();
  FakeWorker.all[0]!.onerror?.({ message: 'load failed' });
  expect(await runner.ready.then(() => 'ready', (e: unknown) => (e instanceof Error ? e.message : String(e)))).toBe('load failed');
  expect(await runner.sanitize('a')).toEqual({ error: 'load failed' });
});

test('engineWorkerUrl adds the sanitiser module URL as the sanitize parameter, when there is one', () => {
  expect(engineWorkerUrl('/play/engine.0123abcd.js')).toBe('/play/engine.0123abcd.js');
  expect(engineWorkerUrl('/play/engine.0123abcd.js', '')).toBe('/play/engine.0123abcd.js');
  expect(engineWorkerUrl('/play/engine.0123abcd.js', '/play/sanitize.89abcdef.js')).toBe(
    '/play/engine.0123abcd.js?sanitize=%2Fplay%2Fsanitize.89abcdef.js',
  );
});

test('the sanitise request that loads the module gets 20 s; later ones the check limit; a restarted worker loads again', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true, sanitize: true });
  // First request: 5 s is not enough to time it out, 20 s is not reached before the reply.
  const p1 = runner.sanitize('a');
  timers.advance(19_999);
  expect(first.terminated).toBe(false);
  first.emit({ id: idOf(first), sanitized });
  expect(await p1).toEqual({ sanitized });
  // Second request: check's limit.
  const p2 = runner.sanitize('b');
  timers.advance(5000);
  expect(await p2).toEqual({ timedOut: true });
  expect(first.terminated).toBe(true);
  // The restarted worker has not loaded the module: its first sanitise request gets 20 s again.
  const second = FakeWorker.all[1]!;
  second.emit({ ready: true, sanitize: true });
  const p3 = runner.sanitize('c');
  timers.advance(19_999);
  expect(second.terminated).toBe(false);
  timers.advance(1);
  expect(await p3).toEqual({ timedOut: true });
  expect(second.terminated).toBe(true);
  expect(FakeWorker.all.length).toBe(3);
});

test('a sanitise request that fails to load keeps the long limit for the next one', async () => {
  const { runner, timers } = mk();
  const w = FakeWorker.all[0]!;
  w.emit({ ready: true, sanitize: true });
  const p1 = runner.sanitize('a');
  w.emit({ id: idOf(w), error: 'The sanitiser did not load: x' });
  expect(await p1).toEqual({ error: 'The sanitiser did not load: x' });
  const p2 = runner.sanitize('b');
  timers.advance(19_999);
  expect(w.terminated).toBe(false);
  timers.advance(1);
  expect(await p2).toEqual({ timedOut: true });
});

test('a check keeps its own limit before the module is loaded', async () => {
  const { runner, timers } = mk();
  FakeWorker.all[0]!.emit({ ready: true, sanitize: true });
  const p = runner.check('a');
  timers.advance(5000);
  expect(await p).toEqual({ timedOut: true });
});

test('one advance past both a 20 s and a 5 s limit fires the earlier-due one first', async () => {
  const { runner, timers } = mk();
  const first = FakeWorker.all[0]!;
  first.emit({ ready: true, sanitize: true });
  const ps = runner.sanitize('a'); // set first, due at 20 s (the module is not loaded)
  const pc = runner.check('b'); // set second, due at 5 s
  timers.advance(25_000);
  // The check's limit is due first: it times out and the restart fails the sanitise, whose own timer is cleared.
  expect(await pc).toEqual({ timedOut: true });
  expect(await ps).toEqual({ error: 'The engine was restarted' });
  expect(FakeWorker.all.length).toBe(2);
});
