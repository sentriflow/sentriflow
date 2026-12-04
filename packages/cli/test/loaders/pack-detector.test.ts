// packages/cli/test/loaders/pack-detector.test.ts

import { describe, expect, test, beforeAll, afterAll } from 'bun:test';
import { writeFile, mkdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { SentriflowConfigError } from '@sentriflow/core';
import {
  readPackHeader,
  isPlainPackFile,
  UnsupportedPackFormatError,
  UNSUPPORTED_PACK_FORMAT_MESSAGE,
} from '../../src/loaders/pack-detector';

describe('Pack format checks', () => {
  let testDir: string;

  beforeAll(async () => {
    testDir = join(tmpdir(), `pack-detector-test-${Date.now()}`);
    await mkdir(testDir, { recursive: true });
  });

  afterAll(async () => {
    await rm(testDir, { recursive: true, force: true });
  });

  describe('isPlainPackFile', () => {
    test('accepts JS/TS module extensions, in any case', () => {
      expect(isPlainPackFile('/p/rules.js')).toBe(true);
      expect(isPlainPackFile('/p/rules.ts')).toBe(true);
      expect(isPlainPackFile('/p/rules.mjs')).toBe(true);
      expect(isPlainPackFile('/p/rules.cjs')).toBe(true);
      expect(isPlainPackFile('/p/RULES.JS')).toBe(true);
    });

    test('rejects every other extension', () => {
      expect(isPlainPackFile('/p/pack.bin')).toBe(false);
      expect(isPlainPackFile('/p/pack.json')).toBe(false);
      expect(isPlainPackFile('/p/pack.fakepack')).toBe(false);
      expect(isPlainPackFile('/p/pack')).toBe(false);
      expect(isPlainPackFile('/p/pack.js.bak')).toBe(false);
    });
  });

  describe('readPackHeader', () => {
    test('returns at most the requested number of bytes', async () => {
      const file = join(testDir, 'long.bin');
      await writeFile(file, Buffer.concat([Buffer.from('MAGC'), Buffer.alloc(100)]));
      const header = await readPackHeader(file, 16);
      expect(header.length).toBe(16);
      expect(Buffer.from(header.subarray(0, 4)).toString('ascii')).toBe('MAGC');
    });

    test('returns fewer bytes for short files', async () => {
      const file = join(testDir, 'short.js');
      await writeFile(file, 'ab');
      expect((await readPackHeader(file, 16)).length).toBe(2);
    });

    test('reports missing files', async () => {
      await expect(readPackHeader(join(testDir, 'missing.bin'), 16)).rejects.toThrow(
        'Pack file not found'
      );
    });
  });

  describe('UnsupportedPackFormatError', () => {
    test('is a config error with the plain unsupported-format message', () => {
      const err = new UnsupportedPackFormatError('/p/pack.bin');
      expect(err).toBeInstanceOf(SentriflowConfigError);
      expect(err.message).toBe(`${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.bin`);
      expect(UNSUPPORTED_PACK_FORMAT_MESSAGE).toBe('unsupported pack format');
    });

    test('reduces an absolute path to its file name, like other pack errors', () => {
      expect(new UnsupportedPackFormatError('/home/alice/secret dir/pack.bin').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.bin`
      );
      expect(new UnsupportedPackFormatError('C:\\Users\\alice\\pack.dat').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.dat`
      );
      expect(new UnsupportedPackFormatError('packs/pack.bin').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: packs/pack.bin`
      );
    });
  });
});
