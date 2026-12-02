import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { pathToFileURL } from 'url';
import { execFileSync } from 'child_process';

const distPath = resolve(import.meta.dir, '../dist/index.js');
const bundleExists = existsSync(distPath);

describe.skipIf(!bundleExists)('ESM bundle CJS compatibility', () => {
  test('banner contains createRequire polyfill', () => {
    const source = readFileSync(distPath, 'utf-8');
    expect(source).toContain("import { createRequire } from 'module'");
    expect(source).toContain('const require = createRequire(import.meta.url)');
  });

  test('bundle loads without "Dynamic require" crash', () => {
    const output = execFileSync('node', [distPath, '--help'], {
      encoding: 'utf-8',
      timeout: 10_000,
    });
    expect(output).toContain('sentriflow');
  });

  // Node 18.0-18.13 has no os.availableParallelism; a named ESM import of it
  // fails at link time, before any code runs (gecko#52). A resolve hook gives
  // the bundle an 'os' module without that export, as those versions do.
  test('bundle loads on a Node without os.availableParallelism', () => {
    const dir = mkdtempSync(join(tmpdir(), 'old-os-'));
    try {
      const hooks = join(dir, 'hooks.mjs');
      writeFileSync(
        hooks,
        `import { createRequire } from 'node:module';
const os = createRequire(import.meta.url)('node:os');
const names = Object.keys(os).filter((k) => k !== 'availableParallelism' && /^[A-Za-z_$][\\w$]*$/.test(k));
const source =
  "import realOs from 'node:os';" +
  'const os = { ...realOs }; delete os.availableParallelism;' +
  names.map((k) => 'export const ' + k + ' = os.' + k + ';').join('') +
  'export default os;';
export async function resolve(specifier, context, next) {
  if ((specifier === 'os' || specifier === 'node:os') && context.parentURL?.endsWith('/dist/index.js')) {
    return { url: 'data:text/javascript,' + encodeURIComponent(source), shortCircuit: true };
  }
  return next(specifier, context);
}
`
      );
      const register = join(dir, 'register.mjs');
      writeFileSync(
        register,
        `import { register } from 'node:module';\nregister(${JSON.stringify(pathToFileURL(hooks).href)});\n`
      );
      const output = execFileSync('node', ['--import', pathToFileURL(register).href, distPath, '--version'], {
        encoding: 'utf-8',
        timeout: 10_000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      expect(output.trim()).toMatch(/^\d+\.\d+\.\d+/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
