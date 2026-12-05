// packages/vscode/test/settings-manifest.test.ts
//
// The settings declared in package.json must match what the extension and
// core accept: a vendor id core does not know silently falls back to auto.

import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { getAvailableVendors } from '@sentriflow/core';

interface SettingSchema {
  type?: string;
  enum?: unknown[];
  enumDescriptions?: unknown[];
  items?: SettingSchema;
  properties?: Record<string, SettingSchema | undefined>;
  additionalProperties?: SettingSchema | boolean;
}

interface MenuEntry {
  command: string;
  when?: string;
  group?: string;
}

const PKG_DIR = join(import.meta.dir, '..');
const pkgText = readFileSync(join(PKG_DIR, 'package.json'), 'utf8');
const pkg = JSON.parse(pkgText) as {
  contributes: {
    configuration: { properties: Record<string, SettingSchema | undefined> };
    menus: Record<string, MenuEntry[] | undefined>;
  };
};
const defaultVendor = pkg.contributes.configuration.properties['sentriflow.defaultVendor'];

describe('sentriflow.defaultVendor', () => {
  test('enum is exactly core vendor ids plus auto', () => {
    const ids = [...(defaultVendor?.enum ?? [])].map(String).sort();
    expect(ids).toEqual(['auto', ...getAvailableVendors()].sort());
  });

  test('auto comes first and every value has a description', () => {
    expect(defaultVendor?.enum?.[0]).toBe('auto');
    expect(defaultVendor?.enumDescriptions?.length).toBe(defaultVendor?.enum?.length);
  });
});

/** Every .ts file under a directory, recursively. */
function tsFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return tsFiles(path);
    return name.endsWith('.ts') ? [path] : [];
  });
}

describe('sentriflow.packOverrides', () => {
  test('packOverrides replaces packVendorOverrides', () => {
    const props = pkg.contributes.configuration.properties;
    const entry = props['sentriflow.packOverrides']?.additionalProperties;
    expect(typeof entry).toBe('object');
    const fields = typeof entry === 'object' ? entry.properties ?? {} : {};
    expect(fields['disabledVendors']?.type).toBe('array');
    expect(fields['disabledVendors']?.items?.type).toBe('string');
    expect(fields['disabledCategories']?.type).toBe('array');
    expect(fields['disabledCategories']?.items?.type).toBe('string');

    expect(pkgText).not.toContain('packVendorOverrides');
    const readers = tsFiles(join(PKG_DIR, 'src')).filter((file) =>
      readFileSync(file, 'utf8').includes('packVendorOverrides'),
    );
    expect(readers).toEqual([]);
  });
});

describe('Rules view menus', () => {
  /** The regex literal in each `when` of the given command's view/item/context entries. */
  function menuRegexes(command: string): RegExp[] {
    const entries = (pkg.contributes.menus['view/item/context'] ?? []).filter((m) => m.command === command);
    expect(entries.length).toBeGreaterThan(0);
    return entries.map((entry) => {
      const literal = entry.when?.match(/viewItem =~ \/(.+)\/$/);
      const source = literal?.[1];
      if (!source) throw new Error(`no viewItem regex in: ${entry.when ?? '(none)'}`);
      return new RegExp(source);
    });
  }

  function expectEvery(regexes: RegExp[], value: string, matches: boolean): void {
    for (const re of regexes) expect({ value, matches: re.test(value) }).toEqual({ value, matches });
  }

  test('enable and disable menus offer both actions on a partly disabled node', () => {
    const disable = menuRegexes('sentriflow.disableTreeItem');
    const enable = menuRegexes('sentriflow.enableTreeItem');
    expect(disable.length).toBe(2);
    expect(enable.length).toBe(2);

    for (const value of ['vendor-enabled', 'category-partial', 'rule-custom-enabled', 'pack-enabled']) {
      expectEvery(disable, value, true);
    }
    expectEvery(disable, 'vendor-disabled', false);

    for (const value of ['category-disabled', 'vendor-partial', 'rule-disabled']) {
      expectEvery(enable, value, true);
    }
    expectEvery(enable, 'rule-enabled', false);
  });
});

describe('sentriflow.treeGrouping', () => {
  const grouping = pkg.contributes.configuration.properties['sentriflow.treeGrouping'];
  const values = (grouping?.enum ?? []).map(String);

  test('treeGrouping offers framework, with a description for each value', () => {
    expect(values).toContain('framework');
    expect(grouping?.enumDescriptions?.length).toBe(values.length);
  });

  test('the Settings webview offers exactly the treeGrouping values', () => {
    const source = readFileSync(join(PKG_DIR, 'src', 'providers', 'SettingsWebviewProvider.ts'), 'utf8');
    const select = source.match(/<select id="treeGrouping">([\s\S]*?)<\/select>/)?.[1];
    if (select === undefined) throw new Error('no <select id="treeGrouping"> in SettingsWebviewProvider.ts');
    const options = Array.from(select.matchAll(/<option value="([^"]+)">/g), (m) => m[1]);
    expect(options).toEqual(values);
  });
});

describe('Rules view menus for framework and control nodes', () => {
  function whenRegexes(command: string): RegExp[] {
    const entries = (pkg.contributes.menus['view/item/context'] ?? []).filter((m) => m.command === command);
    expect(entries.length).toBeGreaterThan(0);
    return entries.map((entry) => {
      const source = entry.when?.match(/viewItem =~ \/(.+)\/$/)?.[1];
      if (!source) throw new Error(`no viewItem regex in: ${entry.when ?? '(none)'}`);
      return new RegExp(source);
    });
  }

  test('enable and disable menus match framework and control nodes', () => {
    const disable = whenRegexes('sentriflow.disableTreeItem');
    const enable = whenRegexes('sentriflow.enableTreeItem');
    const check = (regexes: RegExp[], value: string, matches: boolean): void => {
      for (const re of regexes) expect({ value, matches: re.test(value) }).toEqual({ value, matches });
    };
    for (const value of ['framework-enabled', 'control-partial', 'control-custom-enabled', 'pack-enabled', 'vendor-enabled', 'rule-custom-enabled']) {
      check(disable, value, true);
    }
    for (const value of ['control-disabled', 'unrelated']) check(disable, value, false);
    for (const value of ['framework-disabled', 'control-partial', 'vendor-disabled', 'rule-disabled']) {
      check(enable, value, true);
    }
    for (const value of ['framework-enabled', 'unrelated']) check(enable, value, false);
  });
});
