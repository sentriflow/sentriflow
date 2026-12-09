// Structural invariants (scripts/corpus/invariants.ts) over every file of
// packages/core/test/fixtures/<vendor>/, parsed with that directory's vendor. The same checks run over the
// fetched corpus, with the check for stale exceptions, from the command line:
//
//   bun scripts/corpus/invariants.ts --cache .corpus-cache
//
// A failure prints keys, line numbers, rule ids and shapes; never configuration text.

import { describe, expect, test } from 'bun:test';
import { lexLine } from '@sentriflow/core';
import { createHash } from 'crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { ConfigNode, IRule } from '@sentriflow/core';
import type { SecretLineContext } from '../../packages/core/src/engine/secrets/spans';
import { DiffArgsError, diffEntries, diffResults, diffVerdict, parseDiffArgs, readOutput } from '../../scripts/corpus/diff-results';
import {
  CROSS_VENDOR_STEP,
  FullResultsError,
  REPO_ROOT,
  crossVendorResults,
  fileResults,
  fixtureFiles,
  fromJsonl,
  fullResultsSummary,
  hasLineContext,
  lineContextsOf,
  loadEngine,
  currentSecretMask as secretMask,
  parseFile,
  parseFullResultsArgs,
  toJsonl,
  treeHashOf,
  treeHashes,
  type CoreModule,
  type CorpusFile,
  type Engine,
  type FileResults,
} from '../../scripts/corpus/full-results';
import {
  InvariantsError,
  LINE_FORMATS,
  PIECE_SEPARATORS,
  RAW_TEXT_LIMIT,
  checkFile,
  coverageShape,
  emptyInvariantRun,
  exceptionKey,
  formatFinding,
  hiddenShape,
  invariantsExitCode,
  respaceKey,
  shownPieces,
  wordsMayShow,
  type CheckName,
  lineCoverage,
  loadInvariantExceptions,
  loadRespaceExceptions,
  longLines,
  maskingAgreement,
  maskingDisagreements,
  parseInvariantArgs,
  parseInvariantExceptions,
  parseRespaceExceptions,
  rawTextRatio,
  staleExceptions,
  textLines,
} from '../../scripts/corpus/invariants';
import { classify, fileMaskDiff, maskDiffExitCode } from '../../scripts/corpus/mask-diff';
import { RESPACE_MODES, respace } from '../../scripts/corpus/respace';

const engine = await loadEngine();
/** The secret index's context of every source line of `text` read as IOS. */
const iosContexts = (text: string): ReadonlyMap<number, SecretLineContext> => engine.lineContexts(parseFile(engine, 'cisco-ios', text).ast, text, 'cisco-ios');
const fixtures = fixtureFiles((id) => engine.core.isValidVendor(id));
const invariantExceptions = loadInvariantExceptions();
const respaceExceptions = loadRespaceExceptions();

const excepted = (invariant: 'coverage' | 'masking', vendor: string, shape: string): boolean =>
  invariantExceptions.some((e) => e.invariant === invariant && e.vendor === vendor && e.shape === shape);

const node = (id: string, line: number, children: ConfigNode[] = [], rawText = id): ConfigNode => ({
  id,
  type: children.length > 0 ? 'section' : 'command',
  rawText,
  params: id.split(' '),
  words: lexLine(id).words,
  children,
  source: 'base',
  loc: { startLine: line, endLine: line },
  indent: rawText.length - rawText.trimStart().length,
});

describe('invariants over the fixtures', () => {
  test('there are fixtures of every layout checked', () => {
    expect(fixtures.length).toBeGreaterThan(50);
    const formats = new Set(fixtures.map((f) => parseFile(engine, f.vendor, f.text).inputFormat));
    for (const format of LINE_FORMATS) expect(formats.has(format)).toBe(true);
  });

  test('every statement line lies inside a node', () => {
    const uncovered: string[] = [];
    let checked = 0;
    for (const file of fixtures) {
      const parsed = parseFile(engine, file.vendor, file.text);
      if (parsed.inputFormat !== 'indent' && parsed.inputFormat !== 'brace') continue;
      checked++;
      if (excepted('coverage', file.vendor, coverageShape(parsed.inputFormat))) continue;
      const lines = lineCoverage(file.text, parsed.ast, engine.core.getVendor(file.vendor), parsed.inputFormat, longLines(parsed.warnings));
      for (const line of lines) uncovered.push(`${file.key} ${line + 1}`);
    }
    expect(checked).toBeGreaterThan(50);
    expect(uncovered).toEqual([]);
  });

  test('rawText stays within three times the input', () => {
    const over = fixtures
      .map((file) => ({ key: file.key, ratio: rawTextRatio(file.text, parseFile(engine, file.vendor, file.text).ast) }))
      .filter((r) => r.ratio > RAW_TEXT_LIMIT)
      .map((r) => `${r.key} ${r.ratio.toFixed(2)}`);
    expect(over).toEqual([]);
  });

  test('results on respaced text equal results as written', () => {
    const unexpected: string[] = [];
    const listedPerMode = new Map<string, number>();
    // fixtures whose respaced text parses to another tree, per mode: proof that the text was respaced
    const respacedPerMode = new Map<string, number>();
    let compared = 0;
    for (const file of fixtures) {
      const asWritten = [fileResults(engine, file.key, file.vendor, file.text)];
      compared += asWritten[0]?.results.length ?? 0;
      for (const mode of RESPACE_MODES) {
        const respaced = [fileResults(engine, file.key, file.vendor, file.text, mode)];
        if (respaced[0]?.treeHash !== asWritten[0]?.treeHash) respacedPerMode.set(mode, (respacedPerMode.get(mode) ?? 0) + 1);
        const lines = diffResults(asWritten, respaced, 'results', true);
        const entries = diffEntries(asWritten, respaced, 'results', true);
        expect(lines.length).toBe(entries.length);
        for (const e of entries) {
          const listed = respaceExceptions.some((x) => x.ruleId === e.ruleId && x.vendor === e.vendor);
          if (!listed) unexpected.push(`${e.key} ${e.ruleId || '-'} ${e.line} ${e.kind} ${mode}`);
          else listedPerMode.set(mode, (listedPerMode.get(mode) ?? 0) + 1);
        }
      }
    }
    expect(compared).toBeGreaterThan(1000);
    expect(unexpected).toEqual([]);
    // every mode respaced the text of most fixtures, and their results stayed those of the text as written
    for (const mode of RESPACE_MODES) expect(respacedPerMode.get(mode) ?? 0).toBeGreaterThan(50);
    // while any rule is listed, the listed rules do differ on the fixtures in every mode; invariants.ts
    // names a stale entry
    if (respaceExceptions.length > 0) for (const mode of RESPACE_MODES) expect(listedPerMode.get(mode) ?? 0).toBeGreaterThan(0);
  });

  test('the three masking outputs agree', () => {
    const disagreements: string[] = [];
    let lines = 0;
    for (const file of fixtures) {
      const parsed = parseFile(engine, file.vendor, file.text);
      const contexts = engine.lineContexts(parsed.ast, file.text, file.vendor);
      for (const context of contexts.values()) if (hasLineContext(context)) lines++;
      for (const d of maskingDisagreements(contexts, textLines(file.text))) {
        if (!excepted('masking', file.vendor, d.shape)) disagreements.push(`${file.key} ${d.line + 1} ${d.shape}`);
      }
    }
    expect(lines).toBeGreaterThan(1000);
    expect(disagreements).toEqual([]);
  });
});

describe('the invariants report what they are built to find', () => {
  const vendor = engine.core.getVendor('cisco-ios');

  test('an invariant fails on a tree that hides a line', () => {
    const text = 'hostname r1\ninterface GigabitEthernet1\n ip address 192.0.2.1 255.255.255.0\n shutdown\n!\nend\n';
    const parsed = parseFile(engine, 'cisco-ios', text);
    expect(lineCoverage(text, parsed.ast, vendor, 'indent')).toEqual([]);
    // the same tree without the `shutdown` line
    const hidden: ConfigNode[] = [
      node('hostname r1', 0),
      node('interface GigabitEthernet1', 1, [node('ip address 192.0.2.1 255.255.255.0', 2, [], ' ip address 192.0.2.1 255.255.255.0')]),
      node('end', 5),
    ];
    expect(lineCoverage(text, hidden, vendor, 'indent')).toEqual([3]);
    // a line the parser shortened is not checked; nor are layouts rebuilt from their lines
    expect(lineCoverage(text, hidden, vendor, 'indent', new Set([3]))).toEqual([]);
    expect(lineCoverage(text, hidden, vendor, 'set')).toEqual([]);
  });

  test('comments, block enders and brace structure are not statement lines', () => {
    const junos = engine.core.getVendor('juniper-junos');
    const text = [
      'system {',
      '    /* a comment',
      '       over lines */',
      '    host-name r1;',
      '    /* note */;',
      '    inactive: syslog {',
      '        file messages;',
      '    }',
      '}',
      'interfaces',
      '{',
      '}',
      'routing-options;',
    ].join('\n');
    const tree = [node('system', 0, [node('host-name r1', 3)]), node('interfaces', 9)];
    expect(lineCoverage(text, tree, junos, 'brace')).toEqual([12]);
  });

  test('on a node that copies its siblings\' text', () => {
    const lines = ['interface GigabitEthernet1', ' description uplink', ' ip address 192.0.2.1 255.255.255.0', ' shutdown'];
    const text = `${lines.join('\n')}\n`;
    const own = (i: number): string => lines[i] ?? '';
    const tree = [node('interface GigabitEthernet1', 0, [1, 2, 3].map((i) => node(own(i).trim(), i, [], own(i))))];
    expect(rawTextRatio(text, tree)).toBeLessThanOrEqual(1);
    // every child holds the whole block
    const copies = [node('interface GigabitEthernet1', 0, [1, 2, 3].map((i) => node(own(i).trim(), i, [], text)))];
    expect(rawTextRatio(text, copies)).toBeGreaterThan(RAW_TEXT_LIMIT);
    // a statement cut from its parent's line holds that line, not a copy
    const oneLine = 'system { host-name r1; services { ssh; } }';
    const cut = [node('system', 0, [node('host-name r1', 0, [], oneLine), node('services', 0, [node('ssh', 0, [], oneLine)], oneLine)], oneLine)];
    expect(rawTextRatio(oneLine, cut)).toBe(1);
  });

  test('a masker whose outputs disagree is reported', () => {
    const text = 'username admin secret Example-Key-1\nsnmp-server community S3cret-Example RO\n';
    const contexts = iosContexts(text);
    const lines = textLines(text);
    expect(maskingAgreement(contexts, lines)).toEqual([]);
    const noSpans = { ...secretMask, secretSpans: () => [] };
    // with no span the text masker may still fail closed, from some point to the end of the line
    expect(maskingAgreement(contexts, lines, noSpans)).toEqual(['1 words-hide-outside-spans', '2 words-hide-outside-spans']);
    const midLine = { ...noSpans, maskSecretWords: (line: string) => line, maskSecretText: (line: string) => line.replace(' ', ` ${secretMask.SECRET_MASK} `) };
    expect(maskingAgreement(contexts, lines, midLine)).toEqual(['1 text-without-span', '2 text-without-span']);
    const wordsShow = { ...secretMask, maskSecretWords: (line: string) => line };
    expect(maskingAgreement(contexts, lines, wordsShow)).toEqual(['1 words-show-span', '2 words-show-span']);
    const textShows = { ...secretMask, maskSecretText: (line: string) => line };
    expect(maskingAgreement(contexts, lines, textShows)).toEqual(['1 span-without-text', '2 span-without-text']);
    const textEarly = { ...secretMask, maskSecretText: () => secretMask.SECRET_MASK };
    expect(maskingAgreement(contexts, lines, textEarly)).toEqual(['1 text-before-span', '2 text-before-span']);
  });

  test('a respaced result that differs is reported, and an exception covers only its rule and vendor', () => {
    const text = 'interface GigabitEthernet1\n switchport mode access\n';
    const asWritten = fileResults(engine, 'k', 'cisco-ios', text);
    const changed: FileResults = {
      ...asWritten,
      results: asWritten.results.map((r, i) => (i === 0 ? { ...r, passed: !r.passed, nodeId: 'other', message: 'other' } : r)),
    };
    const first = asWritten.results[0];
    expect(first).toBeDefined();
    const entries = diffEntries([asWritten], [changed], 'results', true);
    const kinds: string[] = entries.map((e) => e.kind).sort();
    expect(kinds).toEqual([first?.passed ? 'extra:failed' : 'extra:passed', first?.passed ? 'missing:passed' : 'missing:failed'].sort());
    // texts are not compared on respaced text; they are as written
    const texts: FileResults = { ...asWritten, results: asWritten.results.map((r) => ({ ...r, message: `${r.message}.` })) };
    expect(diffResults([asWritten], [texts], 'results', true)).toEqual([]);
    expect(diffResults([asWritten], [texts], 'results').length).toBe(2 * asWritten.results.length);
  });
});

describe('exceptions', () => {
  test('every exception names what it covers and why', () => {
    expect(() => parseInvariantExceptions([{ invariant: 'size', vendor: 'x', shape: 'y', reason: 'z' }])).toThrow(InvariantsError);
    expect(() => parseInvariantExceptions([{ invariant: 'masking', vendor: 'x', shape: 'y' }])).toThrow(InvariantsError);
    expect(() => parseRespaceExceptions([{ ruleId: 'R-1', vendor: 'x', reason: '' }])).toThrow(InvariantsError);
    expect(() => parseRespaceExceptions({})).toThrow(InvariantsError);
    for (const e of respaceExceptions) expect(engine.core.isValidVendor(e.vendor)).toBe(true);
    for (const e of invariantExceptions) expect(engine.core.isValidVendor(e.vendor)).toBe(true);
  });

  test('an exception that covers nothing is stale; one that covers a difference is not', () => {
    const run = emptyInvariantRun();
    const file = { key: 'k', source: 's', vendor: 'cisco-ios', text: 'hostname r1\n' };
    const exceptions = {
      invariants: [{ invariant: 'masking' as const, vendor: 'cisco-ios', shape: 'words-show-span', reason: 'r' }],
      respace: [{ ruleId: 'NOPE-001', vendor: 'cisco-ios', reason: 'r' }],
    };
    checkFile(engine, file, new Set(['size', 'coverage', 'masking', 'respace']), exceptions, run);
    expect(run.findings).toEqual([]);
    expect(staleExceptions(exceptions, run, new Set(['masking', 'respace']))).toEqual(['masking cisco-ios words-show-span', 'respace NOPE-001 cisco-ios']);
    expect(staleExceptions(exceptions, run, new Set(['size']))).toEqual([]);
    run.used.set('respace\u0000NOPE-001\u0000cisco-ios', 1);
    expect(staleExceptions(exceptions, run, new Set(['respace']))).toEqual([]);
  });
});

describe('command lines and outputs', () => {
  test('full results round-trip through JSON lines and compare identical to themselves', () => {
    const files = fixtures.slice(0, 5).map((f) => fileResults(engine, f.key, f.vendor, f.text));
    const again = fromJsonl(toJsonl(files));
    expect(again).toEqual(files);
    expect(diffResults(files, again, 'all')).toEqual([]);
    const moved = again.map((f, i) => (i === 0 ? { ...f, treeHash: 'x', inputFormat: 'y' } : f));
    expect(diffResults(files, moved, 'tree')).toEqual([`${files[0]?.key} - 0 tree`, `${files[0]?.key} - 0 input-format`]);
    expect(diffResults(files, moved, 'results')).toEqual([]);
    expect(diffResults(files, again.slice(1), 'all')).toEqual([`${files[0]?.key} - 0 file-missing`]);
  });

  test('arguments', () => {
    expect(parseFullResultsArgs(['--out', 'x.jsonl', '--respace', 'tab', '--only', 'a,b']).respace).toBe('tab');
    expect(() => parseFullResultsArgs(['--respace', 'triple', '--out', 'x'])).toThrow();
    expect(() => parseFullResultsArgs([])).toThrow();
    expect(parseDiffArgs(['a', 'b', '--fields', 'tree', '--respaced'])).toEqual({ a: 'a', b: 'b', fields: 'tree', respaced: true });
    expect(() => parseDiffArgs(['a'])).toThrow();
    expect([...parseInvariantArgs(['--only', 'size,masking'], {}).checks]).toEqual(['size', 'masking']);
    expect(() => parseInvariantArgs(['--only', 'speed'], {})).toThrow(InvariantsError);
    expect(parseInvariantArgs([], { SENTRIFLOW_CORPUS_CACHE: '/c' }).cache).toBe('/c');
  });

  test('--files writes the tree hash of each <dir>/<vendor id>/<file> and takes only --root and --out', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'full-results-files-'));
    try {
      const write = (rel: string, text: string): void => {
        mkdirSync(join(dir, rel.split('/')[0] ?? ''), { recursive: true });
        writeFileSync(join(dir, rel), text);
      };
      const ios = 'hostname r1\ninterface GigabitEthernet1\n shutdown\n';
      const junos = 'system {\n    host-name r1;\n}\n';
      write('cisco-ios/a.txt', ios);
      write('juniper-junos/b.conf', junos);
      write('not-a-vendor/c.txt', ios);
      write('cisco-ios/huge.txt', 'hostname r1\n'.repeat(engine.core.MAX_LINE_COUNT + 1));
      const hashes = await treeHashes(REPO_ROOT, dir);
      expect(hashes).toEqual({
        'cisco-ios/a.txt': treeHashOf(parseFile(engine, 'cisco-ios', ios)),
        'cisco-ios/huge.txt': 'crashed:SentriflowSizeLimitError',
        'juniper-junos/b.conf': treeHashOf(parseFile(engine, 'juniper-junos', junos)),
      });
      expect(hashes['cisco-ios/a.txt']).toMatch(/^[0-9a-f]{64}$/);
      // the command line writes the same JSON and counts the crash
      const out = join(dir, 'hashes.json');
      const run = Bun.spawnSync(['bun', join(REPO_ROOT, 'scripts/corpus/full-results.ts'), '--files', dir, '--out', out]);
      expect(run.exitCode).toBe(0);
      expect(run.stdout.toString()).toBe(`3 files, 1 crashed -> ${out}\n`);
      expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual(hashes);
      // diff-results reads this output: a changed hash is a tree difference, and a crash never compares identical
      const read = readOutput(readFileSync(out, 'utf8'));
      expect(read.map((f) => f.key)).toEqual(['fixtures:cisco-ios/a.txt', 'fixtures:cisco-ios/huge.txt', 'fixtures:juniper-junos/b.conf']);
      expect(diffResults(read, read, 'tree')).toEqual(['fixtures:cisco-ios/huge.txt - 0 crashed']);
      const changed = read.map((f) => (f.key.endsWith('a.txt') ? { ...f, treeHash: 'x' } : f));
      expect(diffResults(read, changed, 'tree')).toEqual(['fixtures:cisco-ios/a.txt - 0 tree', 'fixtures:cisco-ios/huge.txt - 0 crashed']);
      const diff = Bun.spawnSync(['bun', join(REPO_ROOT, 'scripts/corpus/diff-results.ts'), out, out, '--fields', 'tree']);
      expect(diff.stdout.toString()).toBe('fixtures:cisco-ios/huge.txt - 0 crashed\n1 differences: 3 files, 0 results\n');
      // the core fixtures give the recorded hashes (packages/core/test/fixtures-tree-hashes.json)
      const fixturesDir = join(REPO_ROOT, 'packages/core/test/fixtures');
      const recorded = readFileSync(join(REPO_ROOT, 'packages/core/test/fixtures-tree-hashes.json'), 'utf8');
      expect(`${JSON.stringify(await treeHashes(REPO_ROOT, fixturesDir), null, 2)}\n`).toBe(recorded);
      expect(parseFullResultsArgs(['--files', dir])).toEqual({ root: REPO_ROOT, cache: '.corpus-cache', out: '', files: dir });
      for (const extra of [['--cross-vendor'], ['--respace', 'tab'], ['--only', 'a']]) {
        expect(() => parseFullResultsArgs(['--files', dir, ...extra])).toThrow(FullResultsError);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  test('every source line takes its context from the secret index; a checkout without one is refused', () => {
    const text = 'hostname r1\nsnmp-server community Example-Comm-1 RO\nbanner motd ^C\nhello\n^C\n';
    const contexts = iosContexts(text);
    expect(contexts.size).toBe(textLines(text).length);
    expect(contexts.get(0)).toEqual({ nested: false });
    expect(contexts.get(1)).toEqual({ snmp: true, nested: false });
    // a banner's text and closing lines: no node starts on them
    expect(contexts.get(3)).toEqual({});
    expect([...contexts.values()].filter(hasLineContext).length).toBe(3);
    const withoutIndex = lineContextsOf({ ...engine.core, SecretIndex: undefined } as unknown as CoreModule, 'old');
    expect(() => withoutIndex([], text, 'cisco-ios')).toThrow(FullResultsError);
  });

  test('--cross-vendor parses every seventh file under every other vendor, trees only', () => {
    const files = fixtures.slice(0, 2 * CROSS_VENDOR_STEP + 1);
    const vendors = engine.core.getAvailableVendors();
    const out = crossVendorResults(engine, files);
    const sampled = files.filter((_, i) => i % CROSS_VENDOR_STEP === 0);
    expect(sampled.length).toBe(3);
    expect(out.map((f) => f.key)).toEqual(sampled.flatMap((f) => vendors.filter((v) => v !== f.vendor).map((v) => `${f.key} as ${v}`)));
    for (const f of out) expect(f.results).toEqual([]);
    for (const f of out.filter((_, i) => i % 5 === 0)) {
      const file = sampled.find((s) => f.key.startsWith(`${s.key} as `));
      expect(file).toBeDefined();
      expect(f.treeHash).toBe(treeHashOf(parseFile(engine, f.vendor, file?.text ?? '')));
    }
    expect(parseFullResultsArgs(['--cross-vendor', '--out', 'x.jsonl']).crossVendor).toBe(true);
  });

  test('a parse that throws is counted, and never compares as identical', () => {
    const ok = fileResults(engine, 'k', 'cisco-ios', 'hostname r1\n');
    const crashed = fileResults(engine, 'k', 'cisco-ios', 'hostname r1\n'.repeat(engine.core.MAX_LINE_COUNT + 1));
    expect(crashed.treeHash).toBe('crashed:SentriflowSizeLimitError');
    expect(crashed.results).toEqual([]);
    const other = { ...ok, key: 'm' };
    expect(fullResultsSummary([crashed, other], 'x.jsonl')).toBe(`2 files, ${other.results.length} results, 1 crashed -> x.jsonl`);
    expect(fullResultsSummary([other], 'x.jsonl')).toBe(`1 files, ${other.results.length} results, 0 crashed -> x.jsonl`);
    // both sides crashed alike, or one side crashed: one difference, in every comparison
    for (const [a, b] of [[crashed, crashed], [ok, crashed], [crashed, ok]]) {
      for (const fields of ['results', 'tree', 'all'] as const) {
        for (const respaced of [false, true]) {
          const lines = diffResults([a ?? ok], [b ?? ok], fields, respaced);
          expect(lines).toEqual(['k - 0 crashed']);
          expect(diffVerdict([a ?? ok], [b ?? ok], lines.length).code).toBe(1);
        }
      }
    }
    expect(diffResults([ok], [ok], 'all')).toEqual([]);
  });

  test('--ignore words hashes the tree without the nodes\' words, and the diff compares those hashes', async () => {
    const text = 'hostname r1\ninterface GigabitEthernet1\n description Uplink to  core\n shutdown\n';
    const stripWords = (n: { words?: unknown; children: { children: unknown[] }[] }): void => {
      delete n.words;
      for (const c of n.children) stripWords(c as Parameters<typeof stripWords>[0]);
    };
    const parsed = parseFile(engine, 'cisco-ios', text);
    const copy = JSON.parse(JSON.stringify(parsed.ast)) as Parameters<typeof stripWords>[0][];
    copy.forEach(stripWords);
    const expected = createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    const withIgnore = fileResults(engine, 'k', 'cisco-ios', text, undefined, true, 'words');
    // the hash with the words left out is the hash of the tree built without them, and not the full one
    expect(withIgnore.treeHashIgnoring).toEqual({ words: expected });
    expect(expected).not.toBe(withIgnore.treeHash);
    expect(withIgnore.treeHash).toBe(treeHashOf(parsed));
    // without the flag the field is absent, and it survives the JSON lines
    expect(fileResults(engine, 'k', 'cisco-ios', text).treeHashIgnoring).toBeUndefined();
    expect(fromJsonl(toJsonl([withIgnore]))).toEqual([withIgnore]);
    // --files writes the hashes without words instead of the full ones
    const dir = mkdtempSync(join(tmpdir(), 'full-results-ignore-'));
    try {
      mkdirSync(join(dir, 'cisco-ios'));
      writeFileSync(join(dir, 'cisco-ios', 'a.txt'), text);
      expect(await treeHashes(REPO_ROOT, dir, 'words')).toEqual({ 'cisco-ios/a.txt': expected });
      expect(await treeHashes(REPO_ROOT, dir)).toEqual({ 'cisco-ios/a.txt': treeHashOf(parsed) });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    // arguments: only words is accepted, with --files too
    expect(parseFullResultsArgs(['--out', 'x.jsonl', '--ignore', 'words']).ignore).toBe('words');
    expect(parseFullResultsArgs(['--files', 'd', '--ignore', 'words']).ignore).toBe('words');
    expect(parseFullResultsArgs(['--out', 'x.jsonl']).ignore).toBeUndefined();
    expect(() => parseFullResultsArgs(['--out', 'x.jsonl', '--ignore', 'params'])).toThrow(FullResultsError);
    // cross-vendor trees leave the words out too
    const cross = crossVendorResults(engine, fixtures.slice(0, 1), undefined, 'words');
    expect(cross.length).toBeGreaterThan(0);
    for (const f of cross) expect(f.treeHashIgnoring?.words).toMatch(/^[0-9a-f]{64}$/);
  });

  test('diff-results --ignore compares the hashes without those fields, and falls back to the full hash', () => {
    const base = fileResults(engine, 'k', 'cisco-ios', 'hostname r1\n', undefined, true, 'words');
    // a side whose nodes hold words differs only in the full hash
    const head: FileResults = { ...base, treeHash: 'with-words' };
    expect(diffResults([base], [head], 'tree')).toEqual(['k - 0 tree']);
    expect(diffResults([base], [head], 'tree', false, 'words')).toEqual([]);
    expect(diffResults([base], [head], 'all', false, 'words')).toEqual([]);
    // a tree that differs in anything else still differs
    const other: FileResults = { ...head, treeHashIgnoring: { words: 'other' } };
    expect(diffResults([base], [other], 'tree', false, 'words')).toEqual(['k - 0 tree']);
    // an output written without the flag (an engine with no words) is compared by its full hash
    const plain: FileResults = { key: 'k', vendor: base.vendor, inputFormat: base.inputFormat, treeHash: base.treeHashIgnoring?.words ?? '', warnings: base.warnings, results: base.results };
    expect(diffResults([base], [plain], 'tree', false, 'words')).toEqual([]);
    expect(diffResults([plain], [head], 'tree', false, 'words')).toEqual([]);
    expect(diffResults([plain], [{ ...plain, treeHash: 'x' }], 'tree', false, 'words')).toEqual(['k - 0 tree']);
    // the verdict of a words-blind comparison of equal trees is identical
    expect(diffVerdict([base], [head], 0).code).toBe(0);
    // a list of fields reads the hash keyed by that list, as full-results.ts writes it
    const listed: FileResults = { ...base, treeHash: 'with-block', treeHashIgnoring: { 'block,placedBy': base.treeHash } };
    expect(diffResults([base], [listed], 'tree', false, 'block,placedBy')).toEqual([]);
    expect(diffResults([base], [listed], 'tree', false, 'words')).toEqual(['k - 0 tree']);
    expect(diffResults([base], [{ ...listed, treeHashIgnoring: { 'block,placedBy': 'other' } }], 'tree', false, 'block,placedBy')).toEqual(['k - 0 tree']);
    // arguments
    expect(parseDiffArgs(['a', 'b', '--ignore', 'words'])).toEqual({ a: 'a', b: 'b', fields: 'all', respaced: false, ignore: 'words' });
    expect(parseDiffArgs(['a', 'b', '--ignore', 'block,placedBy']).ignore).toBe('block,placedBy');
    expect(parseDiffArgs(['a', 'b']).ignore).toBeUndefined();
    expect(() => parseDiffArgs(['a', 'b', '--ignore', 'block,params'])).toThrow(DiffArgsError);
    expect(() => parseDiffArgs(['a', 'b', '--ignore', 'params'])).toThrow(DiffArgsError);
    expect(() => parseDiffArgs(['a', 'b', '--ignore'])).toThrow(DiffArgsError);
  });

  test('mask-diff classes', () => {
    const mask = secretMask.SECRET_MASK;
    expect(classify('secret ****', 'secret ****', mask)).toBe('equal');
    expect(classify('secret ****', 'secret "****"', mask)).toBe('equal');
    expect(classify('community public ro', 'community public ****', mask)).toBe('masks-more');
    expect(classify('key ****', 'key Example-Key-1', mask)).toBe('MASKS-LESS');
  });
});

describe('faults the checks must catch', () => {
  const mask = secretMask.SECRET_MASK;
  const real = secretMask;
  /** A word masker that keeps part of each span, or a whole span, where `keep` says. */
  const wordsKeeping = (keep: (text: string) => string) => ({
    ...real,
    maskSecretWords: (line: string, context: SecretLineContext = {}): string => {
      let out = '';
      let at = 0;
      for (const span of real.secretSpans(line, context)) {
        out += line.slice(at, span.start) + keep(line.slice(span.start, span.end));
        at = span.end;
      }
      return out + line.slice(at);
    },
  });
  const ios = (text: string): { contexts: ReadonlyMap<number, SecretLineContext>; lines: string[] } => ({ contexts: iosContexts(text), lines: textLines(text) });

  test('a masker that shows the start of a secret masks less', () => {
    expect(classify(`key ${mask}`, `key Exa${mask}`, mask)).toBe('MASKS-LESS');
    expect(classify(`secret ${mask}`, `secret E${mask}`, mask)).toBe('MASKS-LESS');
    expect(classify(`key Exa${mask}`, `key ${mask}`, mask)).toBe('masks-more');
    const { contexts, lines } = ios('username admin secret Example-Key-1\n');
    expect(maskingAgreement(contexts, lines, wordsKeeping((t) => `${t.slice(0, 3)}${mask}`))).toEqual(['1 words-show-span']);
  });

  test('a word masker that lets through what the others mask disagrees with them', () => {
    // pieces of up to five characters shown (a larger minimum piece length in the word masker only)
    const short = ios('username admin secret abc12\n');
    expect(maskingAgreement(short.contexts, short.lines, wordsKeeping((t) => (t.length <= 5 ? t : mask)))).toEqual(['1 words-show-span']);
    // one common password word never masked by the word masker only
    const word = ios('username admin secret cisco\n');
    expect(maskingAgreement(word.contexts, word.lines, wordsKeeping((t) => (t === 'cisco' ? t : mask)))).toEqual(['1 words-show-span']);
    // what the word masker may show is not asked of it: a masker that shows everything disagrees
    expect(maskingAgreement(word.contexts, word.lines, { ...real, maskSecretWords: (line: string) => line })).toEqual(['1 words-show-span']);
  });

  test('a text masker that shows the rest of the line after a value disagrees', () => {
    const { contexts, lines } = ios('snmp-server community S3cret-Example RO 5\nusername admin secret Example-Key-1 extra\n');
    const firstWordOnly = {
      ...real,
      maskSecretText: (line: string, context: SecretLineContext = {}): string => {
        const at = real.secretValueOffset(line, context);
        return at < 0 ? line : `${line.slice(0, at)}${mask}${line.slice(at).replace(/^\S+/, '')}`;
      },
    };
    expect(maskingAgreement(contexts, lines, firstWordOnly)).toEqual(['1 text-not-to-end', '2 text-not-to-end']);
  });

  test('a section whose descendants all hold the whole block is counted', () => {
    const lines = ['interface GigabitEthernet1', ' description uplink', ' ip address 192.0.2.1 255.255.255.0', ' no shutdown', ' no ip redirects'];
    const text = `${lines.join('\n')}\n`;
    const block = lines.join('\n');
    const children = [1, 2, 3, 4].map((i) => node((lines[i] ?? '').trim(), i, [], block));
    expect(rawTextRatio(text, [node('interface GigabitEthernet1', 0, children, block)])).toBeGreaterThan(RAW_TEXT_LIMIT);
  });

  test('a child that holds its parent\'s text on a line of its own is counted', () => {
    const parent = 'interface GigabitEthernet1 description a long description of the uplink to the core';
    const text = `${parent}\n shutdown\n no ip redirects\n`;
    const tree = [node('interface GigabitEthernet1', 0, [node('shutdown', 1, [], parent), node('no ip redirects', 2, [], parent)], parent)];
    expect(rawTextRatio(text, tree)).toBe((3 * parent.length) / text.length);
  });

  test('a section whose location spans its block still needs a node on each line', () => {
    const text = 'interface GigabitEthernet1\n description uplink\n shutdown\n';
    const section: ConfigNode = { ...node('interface GigabitEthernet1', 0, [node('description uplink', 1, [], ' description uplink')]), loc: { startLine: 0, endLine: 2 } };
    expect(lineCoverage(text, [section], engine.core.getVendor('cisco-ios'), 'indent')).toEqual([2]);
  });

  test('a comment line holding a brace opens no discarded block', () => {
    const junos = engine.core.getVendor('juniper-junos');
    const text = '# see the change note {\nsystem {\n    host-name r1;\n}\n';
    expect(lineCoverage(text, [node('system', 1)], junos, 'brace')).toEqual([2]);
  });
});

describe('the separators are the word masker\'s', () => {
  test('PIECE_SEPARATORS has the class of PIECE_SPLIT in engine/secrets/keywords.ts', () => {
    const source = readFileSync(join(import.meta.dir, '..', '..', 'packages', 'core', 'src', 'engine', 'secrets', 'keywords.ts'), 'utf8');
    const literal = /const PIECE_SPLIT = \/(.+)\/;/.exec(source)?.[1];
    expect(literal).toBeDefined();
    expect(PIECE_SEPARATORS.source).toBe(literal ?? '');
  });

  test('shown pieces: the mask separates, what is left of a piece is shown', () => {
    const mask = secretMask.SECRET_MASK;
    expect([...shownPieces(`key Exa${mask} "${mask}" a=${mask}=`, mask)]).toEqual([['key', 1], ['Exa', 1], ['a', 1]]);
    // the words of a node joined by `|` in one piece of a message: masking a second one masks more
    const probe = (words: string): string => `snmp-server user u1 [snmp-server|user|u1|${words}|localizedkey]`;
    expect(classify(probe(`${mask}|priv|pz8rnt4yd`), probe(`${mask}|priv|${mask}`), mask)).toBe('masks-more');
    expect(classify(probe(`${mask}|priv|${mask}`), probe(`${mask}|priv|pz8rnt4yd`), mask)).toBe('MASKS-LESS');
    expect(wordsMayShow('xxxx')).toBe(true);
    expect(wordsMayShow('42')).toBe(true);
    expect(wordsMayShow('1234')).toBe(false);
    expect(wordsMayShow('abc')).toBe(false);
    expect(wordsMayShow('eigrp-secret')).toBe(true);
    expect(wordsMayShow('Example-Key-1')).toBe(false);
  });

  test('shapes of what the word masker hides outside the spans', () => {
    expect(hiddenShape(['secret-data', '##'], 'x "y"; ## SECRET-DATA')).toBe('words-hide-secret-data-marker');
    expect(hiddenShape(['secret-data', 'abc'], 'x')).toBe('words-hide-outside-spans');
    expect(hiddenShape(['/phash'], '<phash>$1$a$b</phash>')).toBe('words-hide-closing-tag');
    expect(hiddenShape(['/phash'], 'set path /phash')).toBe('words-hide-outside-spans');
  });
});

describe('the runner the command line and CI use', () => {
  const file = (text: string, vendor = 'cisco-ios'): CorpusFile => ({ key: 'test:t', source: 'test', vendor, text });
  const ALL: ReadonlySet<CheckName> = new Set(['size', 'coverage', 'masking', 'respace']);
  const NONE = { invariants: [], respace: [] };
  /** The engine with a parser that returns `tree` (or throws), in `format`. */
  const parsing = (tree: ConfigNode[] | Error, format = 'indent'): Engine => {
    class Fixed {
      parse(): ConfigNode[] {
        if (tree instanceof Error) throw tree;
        return tree;
      }
      getWarnings(): never[] {
        return [];
      }
      getInputFormat(): string {
        return format;
      }
    }
    return { ...engine, core: { ...engine.core, SchemaAwareParser: Fixed as unknown as CoreModule['SchemaAwareParser'] } };
  };
  const text = 'interface GigabitEthernet1\n ip address 192.0.2.1 255.255.255.0\n shutdown\n';
  const lines = textLines(text);

  test('size: a tree whose nodes copy the text is a finding', () => {
    const run = emptyInvariantRun();
    const four = [node('interface GigabitEthernet1', 0, [node('a', 1, [], text), node('b', 2, [], text), node('c', 2, [], text)], text)];
    checkFile(parsing(four), file(text), new Set(['size']), NONE, run);
    expect(run.findings.map(formatFinding)).toEqual(['test:t size 0 rawText 4.00 times the input']);
    expect(run.counts.get('cisco-ios')?.maxRatio).toBe(4);
    // three times the input is still within the limit
    const more = emptyInvariantRun();
    const three = [node('interface GigabitEthernet1', 0, [node('a', 1, [], text), node('b', 2, [], text)], text)];
    checkFile(parsing(three), file(text), new Set(['size']), NONE, more);
    expect(more.findings).toEqual([]);
    expect(more.counts.get('cisco-ios')?.maxRatio).toBe(3);
  });

  test('a parser that throws is a finding', () => {
    const run = emptyInvariantRun();
    checkFile(parsing(new Error('boom')), file(text), ALL, NONE, run);
    expect(run.findings.map(formatFinding)).toEqual(['test:t size 0 parse threw Error']);
  });

  test('coverage: a hidden line is a finding unless its vendor and shape are listed', () => {
    const hidden = [node('interface GigabitEthernet1', 0, [node('shutdown', 2, [], ' shutdown')])];
    const run = emptyInvariantRun();
    checkFile(parsing(hidden), file(text), new Set(['coverage']), NONE, run);
    expect(run.findings.map(formatFinding)).toEqual(['test:t coverage 2 indent-statement']);
    expect(run.counts.get('cisco-ios')?.uncovered).toBe(1);

    const listed = { invariants: [{ invariant: 'coverage' as const, vendor: 'cisco-ios', shape: 'indent-statement', reason: 'r' }], respace: [] };
    const excepted = emptyInvariantRun();
    checkFile(parsing(hidden), file(text), new Set(['coverage']), listed, excepted);
    expect(excepted.findings).toEqual([]);
    expect(excepted.counts.get('cisco-ios')?.uncoveredExcepted).toBe(1);
    expect([...excepted.used]).toEqual([[exceptionKey('coverage', 'cisco-ios', 'indent-statement'), 1]]);

    const other = emptyInvariantRun();
    checkFile(parsing(hidden), file(text, 'arista-eos'), new Set(['coverage']), listed, other);
    expect(other.findings.map((f) => f.detail)).toEqual(['indent-statement']);
  });

  test('masking: a disagreement is a finding unless its vendor and shape are listed', () => {
    const secret = 'username admin secret Example-Key-1\n';
    const noSpans: Engine = { ...engine, secretMask: { ...secretMask, secretSpans: () => [] } };
    const run = emptyInvariantRun();
    checkFile(noSpans, file(secret), new Set(['masking']), NONE, run);
    expect(run.findings.map(formatFinding)).toEqual(['test:t masking 1 words-hide-outside-spans']);
    expect(run.counts.get('cisco-ios')?.disagreements).toBe(1);
    expect(run.counts.get('cisco-ios')?.maskingLines).toBe(1);

    const listed = { invariants: [{ invariant: 'masking' as const, vendor: 'cisco-ios', shape: 'words-hide-outside-spans', reason: 'r' }], respace: [] };
    const excepted = emptyInvariantRun();
    checkFile(noSpans, file(secret), new Set(['masking']), listed, excepted);
    expect(excepted.findings).toEqual([]);
    expect(excepted.counts.get('cisco-ios')?.disagreementsExcepted).toBe(1);
    const other = emptyInvariantRun();
    checkFile(noSpans, file(secret, 'arista-eos'), new Set(['masking']), listed, other);
    expect(other.findings.length).toBe(1);
    // a check that was not asked for finds nothing
    const skipped = emptyInvariantRun();
    checkFile(noSpans, file(secret), new Set(['size']), NONE, skipped);
    expect(skipped.findings).toEqual([]);
  });

  /** A rule that reads the raw line: respacing changes its result. */
  const rawRule: IRule = {
    id: 'TEST-RAW-001',
    selector: 'interface',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (n: ConfigNode) => ({
      passed: !n.children.some((c) => c.rawText.includes('ip address 192')),
      message: 'raw',
      ruleId: 'TEST-RAW-001',
      nodeId: n.id,
      level: 'warning',
      loc: n.loc,
    }),
  };
  const rawRules: Engine = { ...engine, rulesByVendor: new Map([['cisco-ios', [rawRule]], ['arista-eos', [rawRule]]]) };

  test('respace: each mode is run, and a difference is a finding unless its rule and vendor are listed', () => {
    const run = emptyInvariantRun();
    checkFile(rawRules, file(text), new Set(['respace']), NONE, run);
    expect(run.findings.map(formatFinding)).toEqual(
      RESPACE_MODES.flatMap((m) => [`test:t respace 1 TEST-RAW-001 missing:failed ${m}`, `test:t respace 1 TEST-RAW-001 extra:passed ${m}`])
    );
    for (const m of RESPACE_MODES) expect(run.counts.get('cisco-ios')?.respace[m]).toEqual({ diffs: 2, excepted: 0 });

    const listed = { invariants: [], respace: [{ ruleId: 'TEST-RAW-001', vendor: 'cisco-ios', reason: 'r' }] };
    const excepted = emptyInvariantRun();
    checkFile(rawRules, file(text), new Set(['respace']), listed, excepted);
    expect(excepted.findings).toEqual([]);
    for (const m of RESPACE_MODES) expect(excepted.counts.get('cisco-ios')?.respace[m]).toEqual({ diffs: 0, excepted: 2 });
    expect([...excepted.used]).toEqual([[respaceKey('TEST-RAW-001', 'cisco-ios'), 6]]);

    const other = emptyInvariantRun();
    checkFile(rawRules, file(text, 'arista-eos'), new Set(['respace']), listed, other);
    expect(other.findings.length).toBe(6);
    expect(lines.length).toBe(4);
  });

  test('exit codes', () => {
    expect(invariantsExitCode(10, 0, 0)).toBe(0);
    expect(invariantsExitCode(0, 0, 0)).toBe(1);
    expect(invariantsExitCode(10, 1, 0)).toBe(1);
    expect(invariantsExitCode(10, 0, 1)).toBe(1);
    expect(maskDiffExitCode(10, 0)).toBe(0);
    expect(maskDiffExitCode(0, 0)).toBe(1);
    expect(maskDiffExitCode(10, 1)).toBe(1);
    const one = [fileResults(engine, 'k', 'cisco-ios', text)];
    expect(diffVerdict(one, one, 0)).toEqual({ line: `identical: 1 files, ${one[0]?.results.length ?? 0} results`, code: 0 });
    expect(diffVerdict(one, one, 2).code).toBe(1);
    expect(diffVerdict([], [], 0).code).toBe(1);
  });

  test('mask-diff compares two engines line by line, each way', () => {
    const mask = secretMask.SECRET_MASK;
    const partial: Engine = {
      ...engine,
      secretMask: { ...secretMask, maskSecretWords: (line: string, c?: SecretLineContext) => secretMask.maskSecretWords(line, c).replace(mask, `Exa${mask}`) },
    };
    const f = file('hostname r1\nusername admin secret Example-Key-1\n');
    expect(fileMaskDiff(engine, engine, f)).toEqual({ lines: 2, differences: [] });
    expect(fileMaskDiff(engine, partial, f).differences).toEqual([{ key: 'test:t', line: 2, output: 'W', kind: 'MASKS-LESS' }]);
    expect(fileMaskDiff(partial, engine, f).differences).toEqual([{ key: 'test:t', line: 2, output: 'W', kind: 'masks-more' }]);
    const lateText: Engine = { ...engine, secretMask: { ...secretMask, maskSecretText: (line: string, c?: SecretLineContext) => secretMask.maskSecretText(line, c).replace(mask, `E${mask}`) } };
    expect(fileMaskDiff(engine, lateText, f).differences).toEqual([{ key: 'test:t', line: 2, output: 'T', kind: 'MASKS-LESS' }]);
    expect(maskingAgreement(iosContexts(f.text), textLines(f.text), lateText.secretMask)).toEqual(['2 text-after-span']);
  });
});

describe('the differential compares every field', () => {
  const text = 'hostname r1\ninterface GigabitEthernet1\n switchport mode access\n ip address 192.0.2.1 255.255.255.0\n';
  const base = fileResults(engine, 'k', 'cisco-ios', text);
  const at = base.results.findIndex((r) => r.loc !== null);
  const changed = (edit: (r: FileResults['results'][number]) => FileResults['results'][number]): FileResults => ({
    ...base,
    results: base.results.map((r, i) => (i === at ? edit(r) : r)),
  });

  test('the file has results to compare', () => {
    expect(base.results.length).toBeGreaterThan(3);
    expect(at).toBeGreaterThanOrEqual(0);
  });

  test('as written: rule id, passed, level, location, node id and message', () => {
    const edits: Array<(r: FileResults['results'][number]) => FileResults['results'][number]> = [
      (r) => ({ ...r, ruleId: `${r.ruleId}X` }),
      (r) => ({ ...r, passed: !r.passed }),
      (r) => ({ ...r, level: r.level === 'info' ? 'error' : 'info' }),
      (r) => ({ ...r, loc: r.loc ? { ...r.loc, startLine: r.loc.startLine + 1 } : null }),
      (r) => ({ ...r, loc: r.loc ? { ...r.loc, endLine: r.loc.endLine + 1 } : null }),
      (r) => ({ ...r, loc: null }),
      (r) => ({ ...r, nodeId: `${r.nodeId}X` }),
      (r) => ({ ...r, message: `${r.message}X` }),
    ];
    for (const edit of edits) expect(diffEntries([base], [changed(edit)], 'results').length).toBe(2);
  });

  test('respaced: rule id, passed, level and location, not the texts', () => {
    expect(diffEntries([base], [changed((r) => ({ ...r, nodeId: 'x', message: 'y' }))], 'results', true)).toEqual([]);
    const edits: Array<(r: FileResults['results'][number]) => FileResults['results'][number]> = [
      (r) => ({ ...r, ruleId: `${r.ruleId}X` }),
      (r) => ({ ...r, passed: !r.passed }),
      (r) => ({ ...r, level: r.level === 'info' ? 'error' : 'info' }),
      (r) => ({ ...r, loc: r.loc ? { ...r.loc, endLine: r.loc.endLine + 1 } : null }),
    ];
    for (const edit of edits) expect(diffEntries([base], [changed(edit)], 'results', true).length).toBe(2);
  });

  test('order, tree hash, warnings, input format and files', () => {
    const swapped: FileResults = { ...base, results: [...base.results].reverse() };
    expect(diffEntries([base], [swapped], 'results').map((e) => e.kind)).toEqual(['order']);
    expect(diffEntries([base], [{ ...base, treeHash: 'x' }], 'tree').map((e) => e.kind)).toEqual(['tree']);
    expect(diffEntries([base], [{ ...base, treeHash: 'x' }], 'tree', true)).toEqual([]);
    expect(diffEntries([base], [{ ...base, warnings: ['LINE_TOO_LONG 3'] }], 'tree').map((e) => e.kind)).toEqual(['warnings']);
    expect(diffEntries([base], [{ ...base, warnings: ['LINE_TOO_LONG 3'] }], 'tree', true).map((e) => e.kind)).toEqual(['warnings']);
    expect(diffEntries([base], [{ ...base, warnings: ['LINE_TOO_LONG 3'] }], 'results')).toEqual([]);
    expect(diffEntries([base], [{ ...base, inputFormat: 'brace' }], 'all').map((e) => e.kind)).toEqual(['input-format']);
    expect(diffEntries([], [base], 'all').map((e) => e.kind)).toEqual(['file-extra']);
    expect(diffEntries([base], [], 'all').map((e) => e.kind)).toEqual(['file-missing']);
  });

  test('fileResults holds what the engine gives, and the tree hash of the parse', () => {
    const parsed = parseFile(engine, 'cisco-ios', text);
    const direct = new engine.core.RuleEngine().run(parsed.ast, engine.rulesByVendor.get('cisco-ios') ?? []);
    expect(base.results).toEqual(
      direct.map((r) => ({ ruleId: r.ruleId, passed: r.passed, level: r.level, loc: r.loc ? { startLine: r.loc.startLine, endLine: r.loc.endLine } : null, nodeId: r.nodeId, message: r.message }))
    );
    expect(base.treeHash).toBe(createHash('sha256').update(JSON.stringify(parsed.ast)).digest('hex'));
    expect(base.inputFormat).toBe('indent');
    expect(fileResults(engine, 'k', 'cisco-ios', `${text}!\n`).treeHash).toBe(base.treeHash);
    expect(fileResults(engine, 'k', 'cisco-ios', text.replace('r1', 'r2')).treeHash).not.toBe(base.treeHash);
  });

  test('a location over several lines is kept whole', () => {
    const fixture = fixtures.find((f) => f.key === 'fixtures:arista-eos/basic-config.txt');
    expect(fixture).toBeDefined();
    if (!fixture) return;
    const results = fileResults(engine, fixture.key, fixture.vendor, fixture.text).results;
    const direct = new engine.core.RuleEngine().run(parseFile(engine, fixture.vendor, fixture.text).ast, engine.rulesByVendor.get(fixture.vendor) ?? []);
    expect(results.map((r) => r.loc)).toEqual(direct.map((r) => (r.loc ? { startLine: r.loc.startLine, endLine: r.loc.endLine } : null)));
    expect(results.some((r) => r.loc !== null && r.loc.endLine > r.loc.startLine)).toBe(true);
  });

  test('the respace mode is honoured', () => {
    for (const mode of RESPACE_MODES) {
      const respaced = fileResults(engine, 'k', 'cisco-ios', text, mode);
      expect(respaced.treeHash).toBe(fileResults(engine, 'k', 'cisco-ios', respace(text, mode)).treeHash);
      expect(respaced.treeHash).not.toBe(base.treeHash);
    }
  });
});

describe('three more faults', () => {
  const mask = secretMask.SECRET_MASK;
  const file = (text: string): CorpusFile => ({ key: 'test:t', source: 'test', vendor: 'cisco-ios', text });

  test('a value on its own line below a bare secret keyword agrees, and a text masker that shows it does not', () => {
    // T masks every piece of a line that is all part of a value where it stands, and keeps the separators
    for (const keyword of ['secret', 'encrypted-password']) {
      for (const value of ['Example-Sx5056xy;', 'public Example-Sx5056xy; } port 1812;']) {
        const text = `system {\n    radius-server {\n        192.0.2.1 {\n            ${keyword} {\n                ${value}\n            }\n        }\n    }\n}\n`;
        const contexts = engine.lineContexts(parseFile(engine, 'juniper-junos', text).ast, text, 'juniper-junos');
        const lines = textLines(text);
        expect([keyword, value, contexts.get(4)?.whole]).toEqual([keyword, value, true]);
        expect([keyword, value, maskingAgreement(contexts, lines)]).toEqual([keyword, value, []]);
        const shows = { ...secretMask, maskSecretText: (line: string) => line };
        expect([keyword, value, maskingAgreement(contexts, lines, shows)]).toEqual([keyword, value, ['5 span-without-text']]);
        // a text masker that masks the first piece only, or the line's first word to its end, shows the rest
        const firstPiece = { ...secretMask, maskSecretText: (line: string) => line.replace(/(?:public|Example-Sx5056xy)/, mask) };
        expect([keyword, value, maskingAgreement(contexts, lines, firstPiece)]).toEqual([keyword, value, value.startsWith('public') ? ['5 text-not-to-end'] : []]);
      }
    }
  });

  test('a text masker that shows the rest of a line whose value is a hash disagrees', () => {
    const text = 'username admin secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0 privilege 15\n';
    const contexts = iosContexts(text);
    const lines = textLines(text);
    expect(secretMask.secretSpans(lines[0] ?? '', {}).map((s) => s.kind)).toEqual(['blob']);
    expect(maskingAgreement(contexts, lines)).toEqual([]);
    const firstWordOnly = {
      ...secretMask,
      maskSecretText: (line: string, context: SecretLineContext = {}): string => {
        const at = secretMask.secretValueOffset(line, context);
        return at < 0 ? line : `${line.slice(0, at)}${mask}${line.slice(at).replace(/^\S+/, '')}`;
      },
    };
    expect(maskingAgreement(contexts, lines, firstWordOnly)).toEqual(['1 text-not-to-end']);
  });

  test('the dump keeps the line numbers of each warning', () => {
    const text = 'system {\n    host-name r1;\n';
    const parsed = parseFile(engine, 'juniper-junos', text);
    const dumped = fileResults(engine, 'k', 'juniper-junos', text).warnings;
    expect(parsed.warnings.some((w) => w.lines.length > 0)).toBe(true);
    expect(dumped).toEqual(parsed.warnings.map((w) => `${w.code} ${w.lines.join(',')}`));
  });

  test('mask-diff compares the spans too', () => {
    const noSpans: Engine = { ...engine, secretMask: { ...secretMask, secretSpans: () => [] } };
    const f = file('username admin secret Example-Key-1\n');
    expect(fileMaskDiff(engine, noSpans, f).differences).toEqual([{ key: 'test:t', line: 1, output: 'S', kind: 'MASKS-LESS' }]);
  });

  test('mask-diff gives each engine the contexts of its own tree', () => {
    // the head's tree puts nothing inside a section, so `password all` reads as the top-level policy word
    const flat: Engine = {
      ...engine,
      lineContexts: (ast, text, vendor) =>
        new Map([...engine.lineContexts(ast, text, vendor)].map(([line, context]) => [line, hasLineContext(context) ? { ...context, nested: false } : context])),
    };
    const f = file('line vty 0 4\n password all\n');
    expect(fileMaskDiff(engine, flat, f).differences).toEqual(
      (['T', 'W', 'S'] as const).map((output) => ({ key: 'test:t', line: 2, output, kind: 'MASKS-LESS' }))
    );
  });
});
