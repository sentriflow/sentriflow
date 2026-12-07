// Every masking path as a differential between two engines, and planted secrets on every path of one
// (scripts/corpus/mask-paths.ts). These run on the repository's fixtures and on generated cases; the
// corpus runs are the proofs the release process takes, not part of the test run.

import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { MASK_FAMILIES, plantedCases, type MaskFamily } from '../../scripts/corpus/mask-cases';
import {
  MASK_PATHS,
  MaskPathsError,
  countLine,
  loadExceptions,
  loadPathEngine,
  maskPaths,
  parseExceptions,
  parseMaskPathsArgs,
  plantedReveals,
  type MaskPath,
  type PathEngine,
} from '../../scripts/corpus/mask-paths';

const ROOT = join(import.meta.dir, '..', '..');
const FIXTURES = join(ROOT, 'packages', 'core', 'test', 'fixtures');

/** The repository's engine with every masking export returning its input. */
const blindEngine = async (): Promise<PathEngine> => {
  const real = await loadPathEngine(ROOT);
  return {
    ...real,
    secretMask: {
      ...real.secretMask,
      maskSecretText: (text: string) => text,
      maskSecretWords: (text: string) => text,
      secretSpans: () => [],
      secretValueOffset: () => -1,
    },
  };
};

describe('the differential', () => {
  test('an engine that masks nothing is MASKS-LESS on every path it serves', async () => {
    const { counts } = await maskPaths(ROOT, await blindEngine(), { files: FIXTURES }, ['T', 'W', 'S', 'O']);
    for (const path of ['T', 'W', 'S', 'O'] as const) expect(counts[path].masksLess).toBeGreaterThan(0);
    // and the other way round it masks more
    const reverse = await maskPaths(await blindEngine(), ROOT, { files: FIXTURES }, ['T', 'W', 'O']);
    for (const path of ['T', 'W', 'O'] as const) {
      expect(reverse.counts[path].masksMore).toBeGreaterThan(0);
      expect(reverse.counts[path].masksLess).toBe(0);
    }
  }, 120_000);

  test('the same engine on both sides is equal everywhere', async () => {
    const paths: MaskPath[] = ['T', 'W', 'S', 'O', 'M', 'N', 'Z0', 'Z1', 'F'];
    const { counts, differences, files } = await maskPaths(ROOT, ROOT, { files: FIXTURES, generated: { count: 200, seed: 19 } }, paths);
    expect(files).toBeGreaterThan(200);
    for (const path of paths) {
      expect(counts[path].items).toBeGreaterThan(0);
      expect([path, counts[path].masksMore, counts[path].masksLess, counts[path].unpaired]).toEqual([path, 0, 0, 0]);
    }
    expect(differences).toEqual([]);
  }, 120_000);

  test('P needs the files in hand', async () => {
    await expect(maskPaths(ROOT, ROOT, { cache: join(ROOT, 'no-such-cache') }, ['P'])).rejects.toThrow(MaskPathsError);
  });

  test('a count line', () => {
    expect(countLine('Z0', { items: 5, equal: 2, masksMore: 1, masksLess: 1, unpaired: 1 })).toBe(
      'Z0: items 5 equal 2 masks-more 1 MASKS-LESS 1 unpaired 1'
    );
  });
});

describe('planted secrets', () => {
  test('every family is generated', () => {
    const cases = [...plantedCases(19, 120)];
    expect(cases).toHaveLength(120);
    const seen = new Set<MaskFamily>(cases.map((c) => c.family));
    for (const family of MASK_FAMILIES) expect(seen.has(family)).toBe(true);
    expect(MASK_FAMILIES).toHaveLength(13);
    for (const c of cases) {
      expect(c.secrets.length).toBeGreaterThan(0);
      for (const s of c.secrets) {
        expect(s).toMatch(/^Sx[A-Za-z0-9]{9}$/);
        expect(c.text).toContain(s);
      }
      if (c.family !== 'wrong-schema-key-value') expect(c.parseAs).toBe(c.vendor);
      else expect(c.parseAs).not.toBe(c.vendor);
    }
    // the defaults to keep shown come with the SNMP family only
    expect(cases.filter((c) => c.shown.length > 0).every((c) => c.family === 'snmp-default')).toBe(true);
    expect(cases.some((c) => c.shown.includes('public'))).toBe(true);
    // a seed gives the same cases
    expect([...plantedCases(19, 30)]).toEqual(cases.slice(0, 30));
  });

  test('planted secrets show only where the exceptions say', async () => {
    const paths = MASK_PATHS.filter((p) => p !== 'P');
    const outcome = await plantedReveals(ROOT, plantedCases(19, 600), paths);
    expect(outcome.reveals.map((r) => `${r.family} ${r.path} ${r.vendor}`)).toEqual([]);
    expect(outcome.stale).toEqual([]);
    expect(outcome.defaults).toBeGreaterThan(0);
    expect(outcome.defaultsHidden).toBe(0);
    expect(outcome.documents).toBe(600);
  }, 120_000);

  test('a stale exception fails', async () => {
    const paths = MASK_PATHS.filter((p) => p !== 'P');
    const exceptions = [...loadExceptions(), { family: 'snmp-default' as const, paths: ['T' as const], register: 'EA-10', closedBy: 'Task 10' }];
    const outcome = await plantedReveals(ROOT, plantedCases(19, 600), paths, exceptions);
    expect(outcome.stale).toEqual(['snmp-default:T']);
  }, 120_000);

  test('a reveal outside the exceptions is reported', async () => {
    const blind = await blindEngine();
    const cases = [...plantedCases(19, 24)].filter((c) => c.family === 'in-word-quote');
    const outcome = await plantedReveals(blind, cases, ['T', 'W'], []);
    expect(outcome.reveals.map((r) => r.path).sort()).toEqual(['T', 'T', 'W', 'W']);
  });

  test('the exceptions file holds known families and paths only', () => {
    expect(() => parseExceptions([{ family: 'no-such-family', paths: ['T'], register: 'EA-10', closedBy: 'Task 10' }])).toThrow(MaskPathsError);
    expect(() => parseExceptions([{ family: 'xml-short', paths: ['Q'], register: 'EA-10', closedBy: 'Task 10' }])).toThrow(MaskPathsError);
    for (const e of loadExceptions()) expect(e.register).toMatch(/^EA-\d{2}$/);
  });
});

describe('the command line', () => {
  test('options', () => {
    expect(parseMaskPathsArgs(['--root', '.', '--planted', '20', '--seed', '7']).planted).toBe(20);
    expect(parseMaskPathsArgs(['--base', 'a', '--files', 'f', '--generated', '10', '--paths', 'T,P']).paths).toEqual(['T', 'P']);
    expect(() => parseMaskPathsArgs(['--base', 'a'])).toThrow(MaskPathsError);
    expect(() => parseMaskPathsArgs(['--base', 'a', '--cache', 'c', '--files', 'f'])).toThrow(MaskPathsError);
    expect(() => parseMaskPathsArgs(['--base', 'a', '--cache', 'c', '--generated', '5'])).toThrow(MaskPathsError);
    expect(() => parseMaskPathsArgs(['--base', 'a', '--cache', 'c', '--paths', 'T,Q'])).toThrow(MaskPathsError);
    expect(() => parseMaskPathsArgs(['--planted', 'x'])).toThrow(MaskPathsError);
  });
});
