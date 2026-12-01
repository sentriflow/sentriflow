/**
 * Open-core boundary for @sentriflow/core (decision 0004).
 *
 * Core has zero runtime dependencies and contains no licensing, machine
 * binding or encrypted-pack code. It keeps the PackProvider interface so a
 * host (CLI plugin, extension) can plug in pack loading from outside.
 */
import { describe, expect, test, afterEach } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as core from '../src/index';
import {
  setPackProvider,
  getPackProvider,
  hasPackProvider,
  clearPackProvider,
  type IPackProvider,
} from '../src/index';

const PKG_DIR = join(import.meta.dir, '..');
const pkg = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8')) as {
  dependencies?: Record<string, string>;
  exports: Record<string, string>;
};

describe('@sentriflow/core package', () => {
  test('has zero runtime dependencies', () => {
    expect(pkg.dependencies ?? {}).toEqual({});
  });

  test('does not export a grx2-loader subpath', () => {
    expect(Object.keys(pkg.exports)).not.toContain('./grx2-loader');
  });

  test('contains no encrypted-pack or machine-id modules', () => {
    expect(existsSync(join(PKG_DIR, 'src', 'grx2-loader'))).toBe(false);
    expect(existsSync(join(PKG_DIR, 'src', 'pack-loader'))).toBe(false);
  });

  test('public API has no licensing or decryption entry points', () => {
    const names = Object.keys(core);
    for (const removed of [
      'getMachineId',
      'getMachineIdSync',
      'loadExtendedPack',
      'loadEncryptedPack',
      'detectPackFormat',
      'LocalPackProvider',
      'createAndSetLocalProvider',
    ]) {
      expect(names).not.toContain(removed);
    }
  });
});

describe('PackProvider registry', () => {
  afterEach(() => clearPackProvider());

  test('a host can register, replace and clear a provider', async () => {
    let destroyed = 0;
    const first: IPackProvider = {
      loadPacks: async () => [
        { name: 'p', version: '1.0.0', publisher: 'x', priority: 1, rules: [] },
      ],
      destroy: () => {
        destroyed++;
      },
    };
    const second: IPackProvider = { loadPacks: async () => [] };

    expect(hasPackProvider()).toBe(false);
    setPackProvider(first);
    expect(getPackProvider()).toBe(first);
    expect((await getPackProvider()?.loadPacks())?.[0]?.name).toBe('p');

    setPackProvider(second);
    expect(destroyed).toBe(1);
    expect(getPackProvider()).toBe(second);

    clearPackProvider();
    expect(getPackProvider()).toBeNull();
  });
});
