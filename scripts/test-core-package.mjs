// Exercise the actual npm tarball outside workspace resolution, including every public helper.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const consumer = mkdtempSync(join(tmpdir(), 'sentriflow-consumer-'));
try {
  const manifest = JSON.parse(readFileSync('packages/core/package.json', 'utf8'));
  execFileSync('npm', ['install', '--prefix', consumer, '--no-audit', '--no-fund', '--ignore-scripts',
    '--legacy-peer-deps', resolve('packages/core/dist/core.tgz')], { cwd: consumer });
  const installed = JSON.parse(readFileSync(join(consumer, 'node_modules/@sentriflow/core/package.json'), 'utf8'));
  assert.deepEqual(installed.dependencies ?? {}, {});
  assert.deepEqual(Object.keys(installed.exports), Object.keys(manifest.exports));
  execFileSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { createHash } from 'node:crypto';
    import {
      noticeKeysFor, ConfigDocument, RuleSet, CiscoIOSSchema, scan, extractConsistency, analyzeConsistency,
      parseConsistencyPolicy, evaluateConsistencyPolicy, compareConsistencyCheck, formatConsistencyPolicy,
    } from '@sentriflow/core';
    import { readFileSync } from 'node:fs';
    const notice = 'Authorized use only.';
    assert.equal(noticeKeysFor(notice).exact, 'sha256:' + createHash('sha256').update(notice).digest('hex'));
    assert.equal(typeof ConfigDocument.prototype.hasGlobalBoundary, 'function');
    assert.ok(new RuleSet([]) instanceof RuleSet);
    const { document } = scan('hostname edge\\nntp server 192.0.2.10\\n', {
      vendor: CiscoIOSSchema, rules: new RuleSet([]),
    });
    const profile = extractConsistency(document, 'cisco-ios');
    const report = analyzeConsistency([{ deviceId: 'edge', group: 'access', vendor: 'cisco-ios', profile }]);
    const policy = parseConsistencyPolicy(JSON.stringify({
      version: 1, vendor: 'cisco-ios', expected: { ntp: ['192.0.2.10'] },
    }));
    const verdict = evaluateConsistencyPolicy(report, policy);
    assert.equal(verdict.status, 'pass');
    assert.match(formatConsistencyPolicy(verdict), /policy · pass/);
    const ntp = report.groups[0].checks.find(c => c.dimension === 'ntp');
    assert.equal(compareConsistencyCheck(ntp, []).mismatches, 1);
    for (const key of ${JSON.stringify(Object.keys(manifest.exports))}) {
      const specifier = '@sentriflow/core' + key.slice(1);
      if (key.endsWith('.json')) JSON.parse(readFileSync(new URL(import.meta.resolve(specifier)), 'utf8'));
      else assert.ok(Object.keys(await import(specifier)).length, specifier);
    }
  `], { cwd: consumer, stdio: 'inherit' });
  // Published type entries reference source files. Check consumer imports without workspace devDependencies.
  writeFileSync(join(consumer, 'example.ts'), "import { extractConsistency, noticeKeysFor } from '@sentriflow/core'; void [extractConsistency, noticeKeysFor];");
  execFileSync(process.execPath, [resolve('node_modules/typescript/bin/tsc'), '--noEmit', '--strict', '--skipLibCheck',
    '--module', 'esnext', '--moduleResolution', 'bundler', '--target', 'esnext', 'example.ts'],
    { cwd: consumer, stdio: 'inherit' });
  console.log('Verified core types and all exports on', process.version);
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
