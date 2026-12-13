import { afterEach, beforeEach, expect, test } from 'bun:test';
import { readdirSync } from 'node:fs';
import { link, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { sanitizeEditorText, sanitizeFolderCopies, writeSanitizedCopy } from '../src/services/sanitisedCopies';

const config = 'hostname private-device\r\nenable secret 0 private-password\r\n';
const reviewConfig = 'some unknown command\n';
let temporary: string;
let source: string;
let destination: string;

beforeEach(async () => {
  temporary = await mkdtemp(join(tmpdir(), 'sf-sanitised-test-'));
  source = join(temporary, 'source');
  destination = join(temporary, 'destination');
  await Promise.all([mkdir(source), mkdir(destination)]);
});

afterEach(async () => {
  await rm(temporary, { recursive: true, force: true });
});

test('sanitises editor text with the named vendor and preserves line endings', () => {
  const result = sanitizeEditorText(config, 'cisco-ios');
  expect(result.report.vendor?.id).toBe('cisco-ios');
  expect(result.text).not.toContain('private-device');
  expect(result.text).not.toContain('private-password');
  expect(result.text.match(/\r\n/g)).toHaveLength(2);
});

test.each([' \r\n', 'hostname example\u0000', 'hostname \uD800', 'é'.repeat(250_001)])(
  'rejects blank, binary, unpaired-surrogate or oversized UTF-8 editor text (%#)',
  (input) => expect(() => sanitizeEditorText(input)).toThrow(),
);

test('creates a private copy exclusively', async () => {
  const copy = join(destination, 'config.cfg');
  const sanitized = sanitizeEditorText(config, 'cisco-ios').text;
  await writeSanitizedCopy(copy, sanitized);
  expect(await readFile(copy, 'utf8')).toBe(sanitized);
  if (process.platform !== 'win32') {
    expect((await stat(copy)).mode & 0o777).toBe(0o600);
  }
  await expect(writeSanitizedCopy(copy, 'different text')).rejects.toThrow();
  expect(await readFile(copy, 'utf8')).toBe(sanitized);
});

test('writes neutral names for nested configurations and counts unknown-vendor reviews', async () => {
  const site = join(source, 'private-site');
  await mkdir(site);
  await writeFile(join(site, 'private-device.ios'), config, 'utf8');
  await writeFile(join(site, 'running-config'), reviewConfig, 'utf8');
  const result = await sanitizeFolderCopies(source, destination, () => false);
  expect(result.written).toBe(2);
  expect(result.skipped).toBe(0);
  expect(result.needsReview).toBeGreaterThanOrEqual(1);
  expect(result.cancelled).toBe(false);
  const directory = result.directory;
  if (!directory) throw new Error('Expected an output directory');
  expect(basename(directory)).toMatch(/^sentriflow-sanitised-/);
  const names = await readdir(directory);
  expect(names).toHaveLength(2);
  expect(names.every((name) => /^config-[12]\.(cfg|ios)$/.test(name))).toBe(true);
  expect(names.map((name) => name.split('.').at(-1)).sort()).toEqual(['cfg', 'ios']);
  const texts = await Promise.all(names.map((name) => readFile(join(directory, name), 'utf8')));
  expect(texts).toContain(reviewConfig);
  expect(texts.join('')).not.toContain('private-password');
  expect(await readFile(join(site, 'private-device.ios'), 'utf8')).toBe(config);
});

test('skips non-config, binary, invalid UTF-8, and oversized files without leaving an empty output folder', async () => {
  await writeFile(join(source, 'unrelated.json'), config, 'utf8');
  await writeFile(join(source, 'binary.cfg'), Buffer.from([0x52, 0x00, 0x52]));
  await writeFile(join(source, 'invalid.cfg'), Buffer.from([0xc3, 0x28]));
  const oversized = join(source, 'oversized.cfg');
  await writeFile(oversized, '');
  await truncate(oversized, 500_001);
  const result = await sanitizeFolderCopies(source, destination, () => false);
  expect(result.written).toBe(0);
  expect(result.skipped).toBeGreaterThanOrEqual(3);
  expect(result.directory).toBeUndefined();
  expect(await readdir(destination)).toEqual([]);
});

test.skipIf(process.platform === 'win32')('skips symbolic and hard links', async () => {
  const outside = join(temporary, 'outside');
  await mkdir(outside);
  const target = join(outside, 'outside.cfg');
  await writeFile(target, config, 'utf8');
  await symlink(target, join(source, 'linked.cfg'));
  await symlink(outside, join(source, 'linked-folder'), 'dir');
  await link(target, join(source, 'hardlinked.cfg'));
  const result = await sanitizeFolderCopies(source, destination, () => false);
  expect(result.written).toBe(0);
  expect(result.skipped).toBe(3);
  expect(await readdir(destination)).toEqual([]);
});

test('keeps format suffixes and skips repository history and dependencies', async () => {
  await writeFile(join(source, 'private.xml'), '<config><devices /></config>', 'utf8');
  await writeFile(join(source, 'private.set'), 'set system host-name hidden', 'utf8');
  for (const ignored of ['.git', 'node_modules']) {
    await mkdir(join(source, ignored));
    await writeFile(join(source, ignored, 'hidden.cfg'), config, 'utf8');
  }
  const result = await sanitizeFolderCopies(source, destination, () => false);
  expect(result.written).toBe(2);
  expect(result.skipped).toBe(2);
  if (!result.directory) throw new Error('Expected an output directory');
  const names = await readdir(result.directory);
  expect(names.every((name) => /^config-[12]\.(set|xml)$/.test(name))).toBe(true);
  expect(names.map((name) => name.split('.').at(-1)).sort()).toEqual(['set', 'xml']);
});

test('rejects an output parent inside the source', async () => {
  await writeFile(join(source, 'config.cfg'), config, 'utf8');
  await expect(sanitizeFolderCopies(source, source, () => false)).rejects.toThrow();
  expect(await readdir(source)).toEqual(['config.cfg']);
});

test.skipIf(process.platform === 'win32')('rejects a destination alias into the source tree', async () => {
  const alias = join(temporary, 'alias');
  await symlink(source, alias, 'dir');
  await expect(sanitizeFolderCopies(source, alias, () => false)).rejects.toThrow();
});

test('cancels without creating a folder when no file is processed', async () => {
  await writeFile(join(source, 'config.cfg'), config, 'utf8');
  const result = await sanitizeFolderCopies(source, destination, () => true);
  expect(result.cancelled).toBe(true);
  expect(result.written).toBe(0);
  expect(await readdir(destination)).toEqual([]);
});

test('retains completed copies when cancelled between files', async () => {
  await writeFile(join(source, 'first.ios'), config, 'utf8');
  await writeFile(join(source, 'second.ios'), config, 'utf8');
  const cancelAfterFirstCopy = () => readdirSync(destination).some((folder) =>
    readdirSync(join(destination, folder)).length > 0
  );
  const result = await sanitizeFolderCopies(source, destination, cancelAfterFirstCopy);
  expect(result.cancelled).toBe(true);
  expect(result.written).toBe(1);
  if (!result.directory) throw new Error('Expected an output directory');
  expect(await readdir(result.directory)).toEqual(['config-1.ios']);
});
