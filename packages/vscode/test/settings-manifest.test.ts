// packages/vscode/test/settings-manifest.test.ts
//
// The settings declared in package.json must match what the extension and
// core accept: a vendor id core does not know silently falls back to auto.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { getAvailableVendors } from '@sentriflow/core';

interface SettingSchema {
  enum?: unknown[];
  enumDescriptions?: unknown[];
}

const pkg = JSON.parse(readFileSync(join(import.meta.dir, '..', 'package.json'), 'utf8')) as {
  contributes: { configuration: { properties: Record<string, SettingSchema | undefined> } };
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
