// Every masking path as a differential between two engines, and planted secrets on every path of one
// (scripts/corpus/mask-paths.ts). These run on the repository's fixtures and on generated cases; the
// corpus runs are the proofs the release process takes, not part of the test run.

import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { MASK_FAMILIES, plantedCases, type MaskFamily } from '../../scripts/corpus/mask-cases';
import {
  MASK_PATHS,
  MIN_CASES_FOR_EVERY_SHAPE,
  MaskPathsError,
  countLine,
  loadExceptions,
  loadPathEngine,
  maskPaths,
  maskPathsFails,
  parseExceptions,
  parseMaskPathsArgs,
  plantedOutputs,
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
    expect(countLine('Z0', { items: 5, equal: 2, masksMore: 1, masksLess: 1, unpaired: 1, errors: 2 })).toBe(
      'Z0: items 5 equal 2 masks-more 1 MASKS-LESS 1 unpaired 1 errors 2'
    );
  });

  test('results that no longer pair fail the run', async () => {
    const real = await loadPathEngine(ROOT);
    // every result renamed, and left unmasked: nothing pairs, so nothing is compared
    const renamed: PathEngine = {
      ...real,
      core: {
        ...real.core,
        scan: ((text, options) => {
          const scanned = real.core.scan(text, options);
          return { ...scanned, results: scanned.results.map((r) => ({ ...r, ruleId: `${r.ruleId}-R` })) };
        }) as typeof real.core.scan,
      },
    };
    const { counts, files } = await maskPaths(ROOT, renamed, { files: FIXTURES }, ['M', 'N']);
    expect(counts.M.unpaired).toBeGreaterThan(0);
    expect(counts.M.masksLess).toBe(0);
    expect(maskPathsFails(counts, ['M', 'N'], files)).toBe(true);
  }, 120_000);

  test('a path that throws or gives nothing fails the run', async () => {
    const real = await loadPathEngine(ROOT);
    const throwing: PathEngine = {
      ...real,
      core: {
        ...real.core,
        sanitizeConfig: (() => {
          throw new Error('no sanitiser');
        }) as typeof real.core.sanitizeConfig,
      },
    };
    const sanitised = await maskPaths(ROOT, throwing, { files: FIXTURES }, ['Z0', 'Z1']);
    expect(sanitised.counts.Z0.errors).toBeGreaterThan(0);
    expect(maskPathsFails(sanitised.counts, ['Z0', 'Z1'], sanitised.files)).toBe(true);
    const silent: PathEngine = { ...real, lineContexts: () => new Map() };
    const lines = await maskPaths(ROOT, silent, { files: FIXTURES }, ['T']);
    expect(lines.counts.T.errors).toBeGreaterThan(0);
    const planted = await plantedReveals(throwing, plantedCases(19, 26), ['Z0', 'T'], []);
    expect(planted.empty.length).toBeGreaterThan(0);
    expect(new Set(planted.empty.map((e) => e.path))).toEqual(new Set(['Z0']));
  }, 120_000);

  test('F is what the SARIF builder hashes', async () => {
    const real = await loadPathEngine(ROOT);
    // a hash input the builder does not hash is an error, not a silent equal
    const other: PathEngine = { ...real, sarif: { ...real.sarif, sarifHashInput: () => 'not what is hashed' } };
    const { counts } = await maskPaths(ROOT, other, { files: FIXTURES }, ['F']);
    expect(counts.F.errors).toBeGreaterThan(0);
    // the builder's own input, from lines left as written, is a MASKS-LESS
    const raw: PathEngine = {
      ...real,
      sarif: { ...real.sarif, maskedLinesOf: (document) => ({ ...(document?.text ?? '').split('\n') }) },
    };
    const leaked = await maskPaths(ROOT, raw, { files: FIXTURES }, ['F']);
    expect(leaked.counts.F.masksLess).toBeGreaterThan(0);
  }, 120_000);
});

describe('planted secrets', () => {
  test('every family is generated', () => {
    const cases = [...plantedCases(19, 120)];
    expect(cases).toHaveLength(120);
    const seen = new Set<MaskFamily>(cases.map((c) => c.family));
    for (const family of MASK_FAMILIES) expect(seen.has(family)).toBe(true);
    expect(MASK_FAMILIES).toHaveLength(25);
    for (const c of cases) {
      expect(c.secrets.length).toBeGreaterThan(0);
      for (const s of c.secrets) {
        expect(s).toMatch(/^(?:Sx[A-Za-z0-9]{9}|\d{11})$/);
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

  test('every family of this release is planted and every shape is reached within 2,000 cases', () => {
    const families: readonly MaskFamily[] = ['type-word-before-key', 'community-forms', 'ipsec-and-net-snmp', 'value-over-lines', 'walk-misread', 'markup-and-policy'];
    for (const family of families) expect(MASK_FAMILIES).toContain(family);
    expect(MIN_CASES_FOR_EVERY_SHAPE).toBeLessThanOrEqual(2000);
    const pairs = (count: number): Set<string> => new Set([...plantedCases(19, count)].map((c) => `${c.family} ${c.shape}`));
    // far more rounds than any family has shapes: every pair there is
    const every = pairs(MASK_FAMILIES.length * 200);
    const reached = pairs(MIN_CASES_FOR_EVERY_SHAPE);
    expect([...every].filter((pair) => !reached.has(pair))).toEqual([]);
    for (const family of families) expect([...reached].some((pair) => pair.startsWith(`${family} `))).toBe(true);
  });

  test('a number secret is planted whole', () => {
    const cases = [...plantedCases(19, MIN_CASES_FOR_EVERY_SHAPE)].filter((c) => c.family === 'type-word-before-key' && c.vendor === 'cisco-nxos');
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) {
      const numbers = c.secrets.filter((s) => /^\d{11}$/.test(s));
      expect(numbers).toHaveLength(1);
      for (const n of numbers) expect(c.text).toContain(n);
    }
  });

  test('T, W, S and O cover lines no node starts on', async () => {
    const engine = await loadPathEngine(ROOT);
    const cases = [...plantedCases(19, MIN_CASES_FOR_EVERY_SHAPE)].filter(
      (c) => c.family === 'value-over-lines' && c.vendor === 'paloalto-panos' && c.text.includes('<phash>')
    );
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) {
      const { text } = await plantedOutputs(engine, c, new Set<MaskPath>(['T', 'W', 'S', 'O']));
      for (const path of ['T', 'W', 'S', 'O'] as const) {
        expect([path, (text.get(path) ?? '').split('\n').length]).toEqual([path, c.text.split('\n').length]);
      }
    }
  }, 120_000);

  test('the sanitiser and playground replace a repeated key from a wrapped RouterOS statement', async () => {
    // Only the sanitiser spreads a secret into unrelated free text.
    const vendor = 'mikrotik-routeros';
    const secret = 'example-reused-key';
    const text = `/ip ipsec identity add secret=example-first-key \\\n    xauth-password=${secret}\n/system script\nadd name=note source="key is ${secret}"`;
    const planted = { family: 'value-over-lines' as const, vendor, parseAs: vendor, text, secrets: [secret], shown: [], shape: 'wrapped-setting' };
    const outcome = await plantedReveals(ROOT, [planted], ['Z0', 'Z1', 'P']);
    expect(outcome.empty).toEqual([]);
    expect(outcome.reveals).toEqual([]);
  }, 120_000);

  test('the sanitiser and playground collect a credential split after another split value', async () => {
    const vendor = 'mikrotik-routeros';
    const secret = 'example-second-key';
    const text = `/user add name=admin password=example-first\\\n    example-tail xauth-password=${secret}\\\n    example-last\n/system script add name=note source="key is ${secret}"`;
    const planted = { family: 'value-over-lines' as const, vendor, parseAs: vendor, text, secrets: [secret], shown: [], shape: 'split-settings' };
    const outcome = await plantedReveals(ROOT, [planted], ['Z0', 'Z1', 'P']);
    expect(outcome.empty).toEqual([]);
    expect(outcome.reveals).toEqual([]);
  }, 120_000);

  test('planted secrets show only where the exceptions say', async () => {
    const paths = MASK_PATHS.filter((p) => p !== 'P');
    const outcome = await plantedReveals(ROOT, plantedCases(19, 600), paths);
    expect(outcome.reveals.map((r) => `${r.family} ${r.shape} ${r.path}`)).toEqual([]);
    expect(outcome.stale).toEqual([]);
    expect(outcome.empty).toEqual([]);
    expect(outcome.defaults).toBeGreaterThan(0);
    expect(outcome.defaultsHidden).toBe(0);
    expect(outcome.documents).toBe(600);
  }, 120_000);

  test('a stale exception fails', async () => {
    const paths = MASK_PATHS.filter((p) => p !== 'P');
    const exceptions = [...loadExceptions(), { family: 'snmp-default' as const, shapes: ['cisco-ios#1'], paths: ['T' as const], why: 'a test', until: 'a test' }];
    const outcome = await plantedReveals(ROOT, plantedCases(19, 600), paths, exceptions);
    expect(outcome.stale).toEqual(['snmp-default cisco-ios#1 T']);
  }, 120_000);

  test('an exception covers its own shapes only', async () => {
    // a W that shows every line: three Junos shapes of nested-password are excepted on W, the others are not
    const blind = await blindEngine();
    const nested = [...plantedCases(19, MIN_CASES_FOR_EVERY_SHAPE)].filter((c) => c.family === 'nested-password');
    const junos = { family: 'nested-password' as const, shapes: ['juniper-junos#1', 'juniper-junos#2', 'juniper-junos#3'], paths: ['W' as const], why: 'a test', until: 'a test' };
    const outcome = await plantedReveals(blind, nested, ['W'], [junos]);
    const shown = new Set(outcome.reveals.map((r) => r.shape));
    expect(shown.has('cisco-ios#1')).toBe(true);
    expect(shown.has('cisco-nxos#1')).toBe(true);
    expect(shown.has('nokia-sros#1')).toBe(true);
    expect(junos.shapes.some((s) => shown.has(s))).toBe(false);
    // a Junos shape of the family that the exception does not list
    expect(shown.has('juniper-junos#4')).toBe(true);
    expect(outcome.excepted.length).toBeGreaterThan(0);
    // another leak planted in a family an exception names, under a shape it does not list
    const secret = 'SxQ7bannerZ';
    const kept = { family: 'free-text-secret' as const, vendor: 'cisco-ios', parseAs: 'cisco-ios', shape: 'cisco-ios#99', secrets: [secret], shown: [] };
    const banner = { ...kept, text: `banner motd ^C\nenable secret ${secret}\n^C\n` };
    const listed = { family: 'free-text-secret' as const, shapes: ['cisco-ios#1'], paths: ['W' as const], why: 'a test', until: 'a test' };
    const other = await plantedReveals(blind, [banner], ['W'], [listed]);
    expect(other.reveals.map((r) => `${r.shape} ${r.path}`)).toEqual(['cisco-ios#99 W']);
    // the sanitiser replaces that secret in kept banner text too
    const sanitised = await plantedReveals(ROOT, [banner], ['Z0', 'Z1']);
    expect(sanitised.reveals).toEqual([]);
  }, 120_000);

  test('a reveal outside the exceptions is reported', async () => {
    const blind = await blindEngine();
    // two rounds of the families: two cases of the family
    const cases = [...plantedCases(19, MASK_FAMILIES.length * 2)].filter((c) => c.family === 'in-word-quote');
    const outcome = await plantedReveals(blind, cases, ['T', 'W'], []);
    expect(outcome.reveals.map((r) => r.path).sort()).toEqual(['T', 'T', 'W', 'W']);
  });

  test('the exceptions list is empty', () => {
    expect(loadExceptions()).toEqual([]);
  });

  test('the exceptions file holds known families and paths only', () => {
    const entry = { family: 'xml-short', shapes: ['paloalto-panos#1'], paths: ['O'], why: 'w', until: 'u' };
    expect(parseExceptions([entry])).toHaveLength(1);
    expect(() => parseExceptions([{ ...entry, family: 'no-such-family' }])).toThrow(MaskPathsError);
    expect(() => parseExceptions([{ ...entry, paths: ['Q'] }])).toThrow(MaskPathsError);
    expect(() => parseExceptions([{ ...entry, shapes: [] }])).toThrow(MaskPathsError);
    expect(() => parseExceptions([{ ...entry, why: '' }])).toThrow(MaskPathsError);
    // every listed shape exists in its family
    const shapes = new Set([...plantedCases(19, MIN_CASES_FOR_EVERY_SHAPE)].map((c) => `${c.family} ${c.shape}`));
    for (const e of loadExceptions()) for (const s of e.shapes) expect(shapes.has(`${e.family} ${s}`)).toBe(true);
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
