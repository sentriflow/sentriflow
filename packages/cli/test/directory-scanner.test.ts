// packages/cli/test/directory-scanner.test.ts
//
// DirectoryScanner lists files in code-unit order of their path (gecko#60),
// whatever order the filesystem returns directory entries in, so directory
// scans give the same output under Node and Bun and on every filesystem.

import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { DEFAULT_CONFIG_EXTENSIONS, scanDirectory } from '../src/scanner/DirectoryScanner';

const root = realpathSync(mkdtempSync(join(tmpdir(), 'dirscan-')));
afterAll(() => rmSync(root, { recursive: true, force: true }));

// Created out of order, with names whose code-unit order differs from a
// case-insensitive or "directories first" order.
const created = [
  'z.cfg',
  'b/inner.cfg',
  'B.cfg',
  'a.cfg',
  'a/x.cfg',
  'a-b.cfg',
  'b.cfg',
  'a/sub/deep.cfg',
  'A.cfg',
  'a/Z.cfg',
  '_.cfg',
  'a.cfg.d/y.cfg',
];
for (const rel of created) {
  const parts = rel.split('/');
  if (parts.length > 1) mkdirSync(join(root, ...parts.slice(0, -1)), { recursive: true });
  writeFileSync(join(root, ...parts), 'hostname r1\n');
}

function relative(files: readonly string[]): string[] {
  return files.map((f) => f.slice(root.length + 1).replace(/\\/g, '/'));
}

describe('scanDirectory order', () => {
  test('recursive scan lists files sorted by path (code-unit order)', async () => {
    const result = await scanDirectory(root, { recursive: true, extensions: ['cfg'] });
    expect(relative(result.files)).toEqual([
      'A.cfg',
      'B.cfg',
      '_.cfg',
      'a-b.cfg',
      'a.cfg',
      'a.cfg.d/y.cfg',
      'a/Z.cfg',
      'a/sub/deep.cfg',
      'a/x.cfg',
      'b.cfg',
      'b/inner.cfg',
      'z.cfg',
    ]);
    expect(result.files).toHaveLength(created.length);
  });

  test('non-recursive scan lists the top-level files sorted', async () => {
    const result = await scanDirectory(root, { recursive: false, extensions: ['cfg'] });
    expect(relative(result.files)).toEqual(['A.cfg', 'B.cfg', '_.cfg', 'a-b.cfg', 'a.cfg', 'b.cfg', 'z.cfg']);
  });

  test('scanned directories are visited in sorted order', async () => {
    const result = await scanDirectory(root, { recursive: true, extensions: ['cfg'] });
    expect(relative(result.scannedDirs.filter((d) => d !== root))).toEqual([
      'a',
      'a/sub',
      'a.cfg.d',
      'b',
    ]);
  });
});

// PAN-OS XML is opt-in (gecko#60): with `xml` in the defaults, any unrelated
// XML file in a scanned tree (pom.xml, IDE settings) would be skipped as an
// undetectable vendor, and that makes the whole run exit 2.
describe('XML files in directory scans', () => {
  const xmlRoot = realpathSync(mkdtempSync(join(tmpdir(), 'dirscan-xml-')));
  afterAll(() => rmSync(xmlRoot, { recursive: true, force: true }));
  writeFileSync(join(xmlRoot, 'r1.cfg'), 'hostname r1\n');
  writeFileSync(join(xmlRoot, 'pom.xml'), '<?xml version="1.0"?>\n<project/>\n');

  test('are not scanned by default', async () => {
    expect(DEFAULT_CONFIG_EXTENSIONS).not.toContain('xml');
    const result = await scanDirectory(xmlRoot, {});
    expect(relativeTo(xmlRoot, result.files)).toEqual(['r1.cfg']);
  });

  test('are scanned when xml is among the extensions', async () => {
    const result = await scanDirectory(xmlRoot, { extensions: [...DEFAULT_CONFIG_EXTENSIONS, 'xml'] });
    expect(relativeTo(xmlRoot, result.files)).toEqual(['pom.xml', 'r1.cfg']);
  });
});

function relativeTo(base: string, files: readonly string[]): string[] {
  return files.map((f) => f.slice(base.length + 1).replace(/\\/g, '/'));
}
