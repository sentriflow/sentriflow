// Exercise the actual npm tarball outside workspace resolution, including every public helper.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const consumer = mkdtempSync(join(tmpdir(), 'sentriflow-consumer-'));
try {
  const manifest = JSON.parse(readFileSync('packages/core/package.json', 'utf8'));
  execFileSync('npm', ['install', '--prefix', consumer, '--no-audit', '--no-fund', '--ignore-scripts',
    '--legacy-peer-deps', resolve('packages/core/dist/core.tgz')], { cwd: consumer });
  const installed = JSON.parse(readFileSync(join(consumer, 'node_modules/@sentriflow/core/package.json'), 'utf8'));
  assert.deepEqual(Object.keys(installed.exports), Object.keys(manifest.exports));
  execFileSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { ConfigDocument, RuleSet } from '@sentriflow/core';
    import { readFileSync } from 'node:fs';
    assert.equal(typeof ConfigDocument.prototype.hasGlobalBoundary, 'function');
    assert.ok(new RuleSet([]) instanceof RuleSet);
    for (const key of ${JSON.stringify(Object.keys(manifest.exports))}) {
      const specifier = '@sentriflow/core' + key.slice(1);
      if (key.endsWith('.json')) JSON.parse(readFileSync(new URL(import.meta.resolve(specifier)), 'utf8'));
      else assert.ok(Object.keys(await import(specifier)).length, specifier);
    }
  `], { cwd: consumer, stdio: 'inherit' });
  console.log('Verified all core exports on', process.version);
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
