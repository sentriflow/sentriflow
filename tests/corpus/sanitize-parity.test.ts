// Sanitiser parity (gecko#60, sanitiser design D10): sanitising a configuration changes neither
// vendor detection nor the findings. Part (a) runs always, over the repository's own fixtures;
// part (b) runs over the whole corpus when its cache is present:
//
//   bun scripts/corpus/fetch.ts
//   SENTRIFLOW_CORPUS_CACHE=.corpus-cache bun test tests/corpus/sanitize-parity.test.ts
//
// A failure prints source ids, paths, rule ids and line numbers; never configuration text.

import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'fs';
import { join, resolve } from 'path';
import { detectVendorWithConfidence, type IRule } from '@sentriflow/core';
import { parseManifest, sourceRoot } from '../../scripts/corpus/manifest';
import { loadCorpusRules } from '../../scripts/corpus/rules';
import {
  ParityExceptionsError,
  fixtureParity,
  formatDiff,
  loadExceptions,
  parityOf,
  parseExceptions,
  sourceParity,
  staleExceptions,
  type ParityExceptions,
  type ParityRun,
} from '../../scripts/corpus/sanitize-parity';

const REPO_ROOT = join(import.meta.dir, '..', '..');
const cache = resolve(REPO_ROOT, process.env['SENTRIFLOW_CORPUS_CACHE'] ?? '.corpus-cache');
const manifest = parseManifest(JSON.parse(readFileSync(join(REPO_ROOT, 'scripts', 'corpus', 'corpus.json'), 'utf8')));
const exceptions = loadExceptions();
const rules = await loadCorpusRules();
const rulesFor = (vendor: string): IRule[] => rules.byVendor.get(vendor) ?? [];
const NONE: ParityExceptions = { textRules: [], files: [] };

/** Every run of this file: what the stale-exception check reads. */
const runs: ParityRun[] = [];

describe('parityOf', () => {
  const ios = (lines: string[]): string => `${['version 15.2', 'hostname r1', ...lines, 'end'].join('\n')}\n`;

  test('a configuration with nothing to replace has no difference', () => {
    const text = ios(['interface GigabitEthernet0/1', ' ip address 10.0.0.1 255.255.255.0', ' no shutdown']);
    expect(parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'keep-text', NONE)).toBeNull();
    expect(parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'default', NONE)).toBeNull();
  });

  test('a rule that reads free text differs in default mode only, and is left out as a text rule', () => {
    const text = ios(['interface GigabitEthernet0/1', ' description WAN uplink to the ISP', ' ip address 10.0.0.1 255.255.255.0', ' no shutdown']);
    expect(parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'keep-text', NONE)).toBeNull();
    const diff = parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'default', NONE);
    expect(diff?.mode).toBe('default');
    expect(diff?.onlyAfter).toEqual([]);
    const ids = new Set((diff?.onlyBefore ?? []).map((pair) => pair.slice(0, pair.lastIndexOf('|'))));
    expect(ids.size).toBeGreaterThan(0);
    // every rule that differs here is a listed text rule, so the listed exceptions leave no difference
    expect(parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'default', exceptions)).toBeNull();
    // a text rule is never left out in keep-text mode
    const one: ParityExceptions = { textRules: [...ids].map((ruleId) => ({ ruleId, reason: 'test' })), files: [] };
    expect(parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), 'default', one)).toBeNull();
  });

  test('a short public prefix loses the addresses inside it (D5): the difference is reported in both modes', () => {
    const text = ios(['interface GigabitEthernet0/1', ' ip address 44.0.1.1 255.255.255.0', 'router ospf 1', ' network 44.0.0.0 0.255.255.255 area 0']);
    for (const mode of ['keep-text', 'default'] as const) {
      const diff = parityOf(text, 'cisco-ios', rulesFor('cisco-ios'), mode, exceptions);
      expect(diff?.onlyBefore).toEqual([]);
      expect(diff?.onlyAfter.map((pair) => pair.slice(0, pair.lastIndexOf('|')))).toEqual(['NET-OSPF-001']);
    }
  });

  test('detection is compared by id and confidence', () => {
    // one word of another platform's detection marker in a comment the default mode replaces
    const text = '! Command: show running-config\nhostname r1\ninterface GigabitEthernet0/1\n ip address 10.0.0.1 255.255.255.0\n';
    const before = detectVendorWithConfidence(text);
    const diff = parityOf(text, 'cisco-ios', [], 'default', NONE);
    expect(diff?.detection ?? { before: `${before.vendor?.id}/${before.confidence}` }).toMatchObject({ before: `${before.vendor?.id}/${before.confidence}` });
  });

  test('a platform the engine does not support compares detection only', () => {
    expect(parityOf('lorem ipsum\ndolor sit amet\n', 'unsupported', [], 'default', NONE)).toBeNull();
  });

  test('a printed difference holds a place, rule ids and line numbers only', () => {
    const line = formatDiff({ source: 'demo', path: 'a/b.cfg', mode: 'default', detection: { before: 'cisco-ios/high', after: null }, onlyBefore: ['R-1|3'], onlyAfter: ['R-2|7'] });
    expect(line).toBe('demo a/b.cfg [default]; detection cisco-ios/high -> none; only before: R-1|3; only after: R-2|7');
  });
});

describe('parity exceptions file', () => {
  test('every exception has a reason, and no file is excepted twice', () => {
    for (const r of exceptions.textRules) expect(r.reason.length).toBeGreaterThan(20);
    for (const f of exceptions.files) expect(f.reason.length).toBeGreaterThan(20);
    const keys = exceptions.files.map((f) => `${f.source} ${f.path} ${f.mode}`);
    expect(new Set(keys).size).toBe(keys.length);
    const ids = exceptions.textRules.map((r) => r.ruleId);
    expect(new Set(ids).size).toBe(ids.length);
  });

  test('every text rule is a rule that exists, and every excepted file is a corpus path', () => {
    for (const r of exceptions.textRules) expect({ ruleId: r.ruleId, known: rules.byId.has(r.ruleId) }).toEqual({ ruleId: r.ruleId, known: true });
    const sources = new Set(manifest.sources.map((s) => s.id));
    for (const f of exceptions.files) expect({ source: f.source, known: sources.has(f.source) }).toEqual({ source: f.source, known: true });
  });

  test('a malformed file is refused', () => {
    expect(() => parseExceptions({ textRules: [] })).toThrow(ParityExceptionsError);
    expect(() => parseExceptions({ textRules: [{ ruleId: 'X-1' }], files: [] })).toThrow(/reason/);
    expect(() => parseExceptions({ textRules: [], files: [{ source: 's', path: 'p', mode: 'both', reason: 'r' }] })).toThrow(/mode/);
  });
});

describe('sanitiser parity over the repository fixtures', () => {
  const fixtures = fixtureParity(rules.byVendor, exceptions);
  for (const { run } of fixtures) runs.push(run);

  test('every platform with fixtures is compared, and the site samples', () => {
    expect(fixtures.length).toBeGreaterThan(16);
    expect(fixtures.map((f) => f.name)).toContain('tests/fixtures/site');
  });

  for (const { name, run } of fixtures) {
    test(name, () => {
      expect(run.files).toBeGreaterThan(0);
      expect(run.diffs.map(formatDiff)).toEqual([]);
      // no `files` exception hides a difference in a fixture of ours
      expect(run.excepted).toEqual([]);
    });
  }
});

describe.skipIf(!existsSync(cache))('sanitiser parity over the corpus', () => {
  let corpusRuns = 0;

  for (const source of manifest.sources) {
    test(source.id, () => {
      const root = sourceRoot(source, cache, REPO_ROOT);
      expect({ source: source.id, fetched: existsSync(root) }).toEqual({ source: source.id, fetched: true });
      const run = sourceParity(source, root, rules.byVendor, exceptions);
      runs.push(run);
      corpusRuns++;
      expect(run.files).toBeGreaterThan(0);
      expect(run.diffs.map(formatDiff)).toEqual([]);
    }, { timeout: 120_000 });
  }

  test('every exception is still needed', () => {
    // a filtered run (`-t`) did not see every source and cannot tell
    if (corpusRuns !== manifest.sources.length) return;
    expect(staleExceptions(exceptions, runs)).toEqual([]);
  });
});
