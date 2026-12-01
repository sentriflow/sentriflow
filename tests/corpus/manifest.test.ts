import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { parseManifest, sparsePatterns, matchesSet } from '../../scripts/corpus/manifest';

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
