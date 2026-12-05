import { expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { CORE_PACKAGE_JSON, resolveVersion } from '../src/cliOptions';
import { VENDOR_HINT, formatVersionInfo, runtimeVersions, withVendorHint } from '../src/versionInfo';

const corePkg: { version: string } = JSON.parse(readFileSync(CORE_PACKAGE_JSON, 'utf-8'));

test('formatVersionInfo prints four padded lines', () => {
  expect(formatVersionInfo({ cli: '0.13.0', core: '0.13.0', builtInRules: 608, node: '24.11.0' })).toBe(
    'SentriFlow CLI    0.13.0\n@sentriflow/core  0.13.0\nBuilt-in rules    608\nNode.js           24.11.0\n'
  );
});

test('under Bun the Node.js line names the Bun version', () => {
  expect(formatVersionInfo({ cli: '1', core: '1', builtInRules: 1, node: '24.3.0', bun: '1.3.4' }).split('\n')[3]).toBe(
    'Node.js           24.3.0 (Bun 1.3.4)'
  );
});

test('runtimeVersions reads node and bun', () => {
  expect(runtimeVersions({ node: '24.11.0' } as NodeJS.ProcessVersions)).toEqual({ node: '24.11.0' });
  expect(runtimeVersions({ node: '24.3.0', bun: '1.3.4' } as NodeJS.ProcessVersions)).toEqual({
    node: '24.3.0',
    bun: '1.3.4',
  });
});

test('withVendorHint adds the hint to the -v missing-argument error only', () => {
  const err = "error: option '-v, --vendor <vendor>' argument missing\n";
  expect(withVendorHint(err)).toBe(`${err}${VENDOR_HINT}\n`);
  expect(withVendorHint("error: option '-f, --format <format>' argument missing\n")).toBe(
    "error: option '-f, --format <format>' argument missing\n"
  );
});

test('resolveVersion falls back to the package.json it is given', () => {
  expect(resolveVersion(undefined, CORE_PACKAGE_JSON)).toBe(corePkg.version);
  expect(resolveVersion('9.9.9', CORE_PACKAGE_JSON)).toBe('9.9.9');
});
