import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { CorpusManifestError, parseManifest, sourceRoot, sparsePatterns, matchesSet } from '../../scripts/corpus/manifest';

const valid = {
  sources: [
    {
      id: 'demo',
      repo: 'https://github.com/example/demo',
      commit: '0123456789abcdef0123456789abcdef01234567',
      license: 'Apache-2.0',
      description: 'demo',
      sets: [
        { name: 'a', kind: 'device', vendor: 'cisco-ios', include: ['configs/*.cfg'] },
        { name: 'b', kind: 'syntax', vendor: 'unsupported', include: ['tests/*'], exclude: ['**/BUILD.bazel'] },
      ],
    },
  ],
};

describe('corpus manifest', () => {
  test('accepts a well-formed manifest', () => {
    const m = parseManifest(valid);
    expect(m.sources).toHaveLength(1);
    expect(m.sources[0]?.sets[1]?.exclude).toEqual(['**/BUILD.bazel']);
  });

  test('rejects a source without a pinned 40-character commit', () => {
    const bad = structuredClone(valid);
    bad.sources[0]!.commit = 'main';
    expect(() => parseManifest(bad)).toThrow(/commit/);
  });

  test('rejects a source without a license', () => {
    const bad = structuredClone(valid) as { sources: Array<Record<string, unknown>> };
    delete bad.sources[0]!['license'];
    expect(() => parseManifest(bad)).toThrow(/license/);
  });

  test('rejects an unknown vendor id', () => {
    const bad = structuredClone(valid);
    bad.sources[0]!.sets[0]!.vendor = 'cisco-ioz';
    expect(() => parseManifest(bad)).toThrow(/vendor/);
  });

  test('rejects duplicate source ids and non-https repos', () => {
    const dup = structuredClone(valid);
    dup.sources.push(structuredClone(valid.sources[0]!));
    expect(() => parseManifest(dup)).toThrow(/duplicate/i);
    const http = structuredClone(valid);
    http.sources[0]!.repo = 'git@github.com:example/demo.git';
    expect(() => parseManifest(http)).toThrow(/repo/);
  });

  test('sparse patterns are anchored include globs of every set', () => {
    const m = parseManifest(valid);
    expect(sparsePatterns(m.sources[0]!)).toEqual(['/configs/*.cfg', '/tests/*']);
  });

  test('matchesSet applies include and exclude globs', () => {
    const set = parseManifest(valid).sources[0]!.sets[1]!;
    expect(matchesSet(set, 'tests/foo')).toBe(true);
    expect(matchesSet(set, 'tests/BUILD.bazel')).toBe(false);
    expect(matchesSet(set, 'tests/sub/foo')).toBe(false);
  });

  test('the committed corpus.json is valid', async () => {
    const file = Bun.file(join(import.meta.dir, '..', '..', 'scripts', 'corpus', 'corpus.json'));
    const m = parseManifest(await file.json());
    expect(m.sources.length).toBeGreaterThan(0);
  });
});

describe('a source kept in the repository (path)', () => {
  const local = (extra: Record<string, unknown>): unknown => ({
    sources: [
      {
        id: 'local',
        license: 'CC0-1.0',
        description: 'kept in the repository',
        sets: [{ name: 'a', kind: 'device', vendor: 'cisco-ios', include: ['cisco-ios/*.cfg'] }],
        ...extra,
      },
    ],
  });

  /** The error parseManifest throws for `raw`, which must be a CorpusManifestError. */
  const refusal = (raw: unknown): CorpusManifestError => {
    try {
      parseManifest(raw);
    } catch (error) {
      expect(error).toBeInstanceOf(CorpusManifestError);
      return error as CorpusManifestError;
    }
    throw new Error('parseManifest accepted the manifest');
  };

  test('parses, and resolves against the repository root, not the cache', () => {
    const m = parseManifest(local({ path: 'tests/fixtures/community' }));
    const source = m.sources[0]!;
    expect('path' in source && source.path).toBe('tests/fixtures/community');
    expect('repo' in source).toBe(false);
    expect(sourceRoot(source, '/cache', '/repo')).toBe(join('/repo', 'tests', 'fixtures', 'community'));
  });

  test('a git source still resolves under the cache', () => {
    expect(sourceRoot(parseManifest(valid).sources[0]!, '/cache', '/repo')).toBe(join('/cache', 'sources', 'demo'));
  });

  test('a path with "..", or an absolute path, is refused, naming the source', () => {
    for (const path of ['../outside', 'tests/../../outside', '..', '/etc', '/tests/fixtures/community', 'tests\\..\\x', 'C:/x']) {
      expect(refusal(local({ path })).message).toMatch(/^local: "path"/);
    }
  });

  test('both path and repo/commit, or neither, is refused, naming the source', () => {
    const repo = { repo: 'https://github.com/example/demo', commit: '0123456789abcdef0123456789abcdef01234567' };
    expect(refusal(local({ path: 'tests/fixtures/community', ...repo })).message).toMatch(/^local: .*either/);
    expect(refusal(local({ path: 'tests/fixtures/community', commit: repo.commit })).message).toMatch(/^local: .*either/);
    expect(refusal(local({})).message).toMatch(/^local: .*"path"/);
    expect(refusal(local({ path: '' })).message).toMatch(/^local: "path"/);
  });
});
