/**
 * @sentriflow/core package shape and the PackProvider registry.
 *
 * Core has zero runtime dependencies. It keeps the PackProvider interface so
 * a host (CLI plugin, extension) can plug in pack loading from outside.
 */
import { describe, expect, test, afterEach } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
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
};

describe('@sentriflow/core package', () => {
  test('has zero runtime dependencies', () => {
    expect(pkg.dependencies ?? {}).toEqual({});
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
