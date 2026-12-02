// packages/cli/test/loaders/pack-detector.test.ts

import { describe, expect, test, beforeAll, afterAll } from 'bun:test';
import { writeFile, mkdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { SentriflowConfigError } from '@sentriflow/core';
import {
  readPackHeader,
  detectPackFormat,
  isEncryptedPackFormat,
  UnsupportedPackFormatError,
  UNSUPPORTED_PACK_FORMAT_MESSAGE,
} from '../../src/loaders/pack-detector';

const bytes = (s: string) => new Uint8Array(Buffer.from(s, 'latin1'));

describe('Pack Format Detection', () => {
  let testDir: string;

  beforeAll(async () => {
    testDir = join(tmpdir(), `pack-detector-test-${Date.now()}`);
    await mkdir(testDir, { recursive: true });
  });

  afterAll(async () => {
    await rm(testDir, { recursive: true, force: true });
  });

  describe('detectPackFormat', () => {
    test('detects GRX2 from magic bytes', () => {
      expect(detectPackFormat('/p/pack.bin', bytes('GRX2\0\0\0\0'))).toBe('grx2');
    });

    test('detects legacy GRPX from magic bytes', () => {
      expect(detectPackFormat('/p/pack.bin', bytes('GRPX\0\0\0\0'))).toBe('grpx');
    });

    test('falls back to the file extension', () => {
      expect(detectPackFormat('/p/pack.grx2', bytes('xxxx'))).toBe('grx2');
      expect(detectPackFormat('/p/PACK.GRPX', bytes(''))).toBe('grpx');
    });

    test('treats JS/TS modules as unencrypted', () => {
      expect(detectPackFormat('/p/rules.js', bytes('export default {}'))).toBe('unencrypted');
      expect(detectPackFormat('/p/rules.ts', bytes('impo'))).toBe('unencrypted');
      expect(detectPackFormat('/p/tiny.js', bytes('ab'))).toBe('unencrypted');
    });

    test('magic bytes are case-sensitive', () => {
      expect(detectPackFormat('/p/x.js', bytes('grx2'))).toBe('unencrypted');
    });
  });

  describe('isEncryptedPackFormat', () => {
    test('only unencrypted packs are readable without a plugin', () => {
      expect(isEncryptedPackFormat('grx2')).toBe(true);
      expect(isEncryptedPackFormat('grpx')).toBe(true);
      expect(isEncryptedPackFormat('unencrypted')).toBe(false);
    });
  });

  describe('readPackHeader', () => {
    test('returns at most the requested number of bytes', async () => {
      const file = join(testDir, 'long.grx2');
      await writeFile(file, Buffer.concat([Buffer.from('GRX2'), Buffer.alloc(100)]));
      const header = await readPackHeader(file, 16);
      expect(header.length).toBe(16);
      expect(Buffer.from(header.subarray(0, 4)).toString('ascii')).toBe('GRX2');
    });

    test('returns fewer bytes for short files', async () => {
      const file = join(testDir, 'short.js');
      await writeFile(file, 'ab');
      expect((await readPackHeader(file, 16)).length).toBe(2);
    });

    test('reports missing files', async () => {
      await expect(readPackHeader(join(testDir, 'missing.grx2'), 16)).rejects.toThrow(
        'Pack file not found'
      );
    });
  });

  describe('UnsupportedPackFormatError', () => {
    test('is a config error with the plain unsupported-format message', () => {
      const err = new UnsupportedPackFormatError('/p/pack.grx2');
      expect(err).toBeInstanceOf(SentriflowConfigError);
      expect(err.message).toBe(`${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.grx2`);
      expect(UNSUPPORTED_PACK_FORMAT_MESSAGE).toBe(
        'unsupported pack format (encrypted packs need the SentriFlow licensing plugin)'
      );
    });

    test('reduces an absolute path to its file name, like other pack errors', () => {
      expect(new UnsupportedPackFormatError('/home/alice/secret dir/pack.grx2').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.grx2`
      );
      expect(new UnsupportedPackFormatError('C:\\Users\\alice\\pack.grpx').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: pack.grpx`
      );
      expect(new UnsupportedPackFormatError('packs/pack.grx2').message).toBe(
        `${UNSUPPORTED_PACK_FORMAT_MESSAGE}: packs/pack.grx2`
      );
    });
  });
});
