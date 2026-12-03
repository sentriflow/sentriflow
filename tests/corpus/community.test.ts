// The community corpus (gecko#60 Task 11): configs shared through the share-config issue form and
// accepted by a maintainer with scripts/intake/accept.ts. They live in this repository under
// tests/fixtures/community/<vendor-id>/<issue>.cfg, listed in index.json, under CC0 1.0, and the
// corpus manifest reads them as the `community` source. A failure names files, never their text.

import { describe, expect, test } from 'bun:test';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Glob } from 'bun';
import { getAvailableVendors, isValidVendor, sanitizeConfig } from '@sentriflow/core';
import { COMMUNITY_DIR, parseIndex } from '../../scripts/intake/accept';
import { CorpusManifestError, parseManifest, sourceFiles, sourceRoot, type CorpusManifest } from '../../scripts/corpus/manifest';
import { loadCorpusRules } from '../../scripts/corpus/rules';
import { runCorpus } from '../../scripts/corpus/run';
import { buildSummary } from '../../scripts/corpus/summary';

const REPO_ROOT = join(import.meta.dir, '..', '..');
const DIR = join(REPO_ROOT, COMMUNITY_DIR);
const manifest = parseManifest(JSON.parse(readFileSync(join(REPO_ROOT, 'scripts', 'corpus', 'corpus.json'), 'utf8')));
const index = parseIndex(JSON.parse(readFileSync(join(DIR, 'index.json'), 'utf8')));
const rules = await loadCorpusRules();
const cfgFiles = [...new Glob('**/*.cfg').scanSync({ cwd: DIR, onlyFiles: true })].map((p) => p.split('\\').join('/')).sort();

describe('tests/fixtures/community', () => {
  test('index.json is sorted by file and lists each file once', () => {
    const files = index.configs.map((c) => c.file);
    expect(files).toEqual([...files].sort());
    expect(new Set(files).size).toBe(files.length);
    expect(new Set(index.configs.map((c) => c.issue)).size).toBe(index.configs.length);
  });

  test('no entry is a symbolic link, file or folder', () => {
    const links: string[] = [];
    const walk = (d: string, rel: string): void => {
      for (const name of readdirSync(d)) {
        const full = join(d, name);
        const stat = lstatSync(full);
        if (stat.isSymbolicLink()) links.push(`${rel}${name}`);
        else if (stat.isDirectory()) walk(full, `${rel}${name}/`);
      }
    };
    expect(lstatSync(DIR).isSymbolicLink()).toBe(false);
    walk(DIR, '');
    expect(links).toEqual([]);
  });

  test('every index entry has its file, and every .cfg file has an entry', () => {
    expect(cfgFiles).toEqual(index.configs.map((c) => c.file));
  });

  test('every entry: a valid vendor equal to its folder, the issue as the file name, CC0 1.0', () => {
    for (const entry of index.configs) {
      expect({ file: entry.file, valid: isValidVendor(entry.vendor) }).toEqual({ file: entry.file, valid: true });
      expect(entry.file).toBe(`${entry.vendor}/${entry.issue}.cfg`);
      expect(entry.license).toBe('CC0-1.0');
    }
  });

  test('every file is LF text with no NUL, ending in one newline, with nothing left to sanitise', () => {
    for (const entry of index.configs) {
      const text = readFileSync(join(DIR, entry.file), 'utf8');
      const spans = sanitizeConfig(text, { vendorId: entry.vendor }).spans.map((s) => `${s.category}@${s.line + 1}`);
      expect({ file: entry.file, cr: text.includes('\r'), nul: text.includes('\u0000'), end: text.endsWith('\n') && !text.endsWith('\n\n'), spans }).toEqual({
        file: entry.file,
        cr: false,
        nul: false,
        end: true,
        spans: [],
      });
    }
  });
});

describe('the community corpus source', () => {
  const community = manifest.sources.find((s) => s.id === 'community');

  test('corpus.json reads tests/fixtures/community as one device set per platform, under CC0 1.0', () => {
    expect(community).toBeDefined();
    if (!community) return;
    expect('path' in community && community.path).toBe(COMMUNITY_DIR);
    expect('repo' in community).toBe(false);
    expect(community.license).toBe('CC0-1.0');
    const vendors = [...getAvailableVendors()].sort();
    expect(community.sets.map((s) => s.vendor).sort()).toEqual(vendors);
    for (const set of community.sets) {
      expect(set).toEqual({ name: set.vendor, kind: 'device', vendor: set.vendor, include: [`${set.vendor}/*.cfg`], exclude: [] });
    }
  });

  const onlyCommunity = (): CorpusManifest => ({ sources: manifest.sources.filter((s) => s.id === 'community') });
  const withRoot = (fn: (root: string) => void): void => {
    const root = mkdtempSync(join(tmpdir(), 'sf-community-'));
    try {
      mkdirSync(join(root, COMMUNITY_DIR), { recursive: true });
      fn(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  test('a run counts an accepted file as a device file of its platform', () => {
    withRoot((root) => {
      mkdirSync(join(root, COMMUNITY_DIR, 'cisco-ios'));
      const config = ['hostname sfhost-1', '!', 'interface GigabitEthernet0/1', ' ip address 192.0.2.1 255.255.255.0', '!', 'end', ''].join('\n');
      writeFileSync(join(root, COMMUNITY_DIR, 'cisco-ios', '123.cfg'), config);
      const run = runCorpus(onlyCommunity(), { cache: join(root, 'no-cache'), repoRoot: root, fetchStatus: {}, rules, log: () => {} });
      expect(run.files.map((f) => [f.source, f.set, f.path, f.kind, f.vendor])).toEqual([['community', 'cisco-ios', 'cisco-ios/123.cfg', 'device', 'cisco-ios']]);
      expect(run.sources).toEqual([{ id: 'community', path: COMMUNITY_DIR, license: 'CC0-1.0', status: 'ok', files: 1 }]);
      const summary = buildSummary({ generatedAt: '2026-12-10T00:00:00.000Z', engineCommit: 'test', sources: run.sources, rules: rules.info, ruleSets: {}, files: run.files });
      expect(summary.totals).toEqual({ deviceFiles: 1, sources: 1 });
    });
  });

  test('while it holds no file it is not reported, so the source count does not grow', () => {
    withRoot((root) => {
      const run = runCorpus(onlyCommunity(), { cache: join(root, 'no-cache'), repoRoot: root, fetchStatus: {}, rules, log: () => {} });
      expect(run.files).toEqual([]);
      expect(run.sources).toEqual([]);
    });
  });

  test('a symlinked file or folder is not read, so nothing outside the folder gets in', () => {
    withRoot((root) => {
      const outside = join(root, 'outside');
      mkdirSync(join(outside, 'vyos'), { recursive: true });
      const config = ['hostname sfhost-1', 'end', ''].join('\n');
      writeFileSync(join(outside, 'a.cfg'), config);
      writeFileSync(join(outside, 'vyos', '2.cfg'), config);
      mkdirSync(join(root, COMMUNITY_DIR, 'cisco-ios'));
      writeFileSync(join(root, COMMUNITY_DIR, 'cisco-ios', '1.cfg'), config);
      symlinkSync(join(outside, 'a.cfg'), join(root, COMMUNITY_DIR, 'cisco-ios', '3.cfg'));
      symlinkSync(join(outside, 'vyos'), join(root, COMMUNITY_DIR, 'vyos'));
      const source = onlyCommunity().sources[0];
      if (!source) throw new Error('no community source');
      const at = sourceRoot(source, join(root, 'no-cache'), root);
      const sets = new Map(source.sets.map((s) => [s.vendor, s]));
      expect(sourceFiles(source, at, sets.get('cisco-ios')!)).toEqual(['cisco-ios/1.cfg']);
      expect(sourceFiles(source, at, sets.get('vyos')!)).toEqual([]);
      const run = runCorpus(onlyCommunity(), { cache: join(root, 'no-cache'), repoRoot: root, fetchStatus: {}, rules, log: () => {} });
      expect(run.files.map((f) => f.path)).toEqual(['cisco-ios/1.cfg']);
    });
  });

  test('a community folder that is itself a symbolic link is refused', () => {
    withRoot((root) => {
      const outside = join(root, 'outside');
      mkdirSync(outside);
      rmSync(join(root, COMMUNITY_DIR), { recursive: true });
      symlinkSync(outside, join(root, COMMUNITY_DIR));
      const source = onlyCommunity().sources[0];
      if (!source) throw new Error('no community source');
      expect(() => sourceRoot(source, join(root, 'no-cache'), root)).toThrow(CorpusManifestError);
      expect(() => runCorpus(onlyCommunity(), { cache: join(root, 'no-cache'), repoRoot: root, fetchStatus: {}, rules, log: () => {} })).toThrow(/symbolic link/);
    });
  });

  test('the folder holds README.md and index.json', () => {
    expect(existsSync(join(DIR, 'README.md'))).toBe(true);
    expect(existsSync(join(DIR, 'index.json'))).toBe(true);
  });
});
