import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { REPOSITORY_LAYOUT_FILE, type ConsistencyReport } from '@sentriflow/core';

const cwd = mkdtempSync(join(tmpdir(), 'sf-layout-'));
const entry = resolve(import.meta.dir, '../index.ts');
afterAll(() => rmSync(cwd, { recursive: true, force: true }));

const config = 'version 17.9\nhostname sw01\nntp server 192.0.2.1\n!\nend\n';
const layout = {
  version: 1, patterns: ['{site}/{vendor}/{role}/{device}.cfg'],
  groupBy: ['role', 'site'], exclude: ['**/history/**'],
};

function write(file: string, text: string | object = config) {
  const path = join(cwd, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof text === 'string' ? text : JSON.stringify(text));
}

function run(...args: string[]) {
  const result = Bun.spawnSync([process.execPath, entry, '--quiet', '--fail-on', 'never', '-f', 'json', ...args], {
    cwd, stdout: 'pipe', stderr: 'pipe',
  });
  return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() };
}

function scan(...args: string[]) {
  const result = run(...args);
  if (result.code !== 0) throw new Error(result.err);
  return JSON.parse(result.out) as { consistency: ConsistencyReport };
}

const normal = 'syd/cisco/access/switch.cfg';
write('tree/' + normal);
write('tree/syd/cisco/access/history/switch/old.cfg');
write('tree/history/legacy.cfg');
write('tree/mel/cisco/history-lab/switch.cfg');
write('tree/' + REPOSITORY_LAYOUT_FILE, layout);
const args = ['-D', 'tree', '-R'];

test('the -D root scopes discovery. Explicit layout and other exclusion filters compose', () => {
  const security = scan(...args);
  expect(security).toMatchObject({ summary: { filesScanned: 2 }, layout: {
    applied: 'scan', counts: { mapped: 2, excluded: 2 }, excluded: ['history', 'syd/cisco/access/history'],
  } });
  expect(security).not.toHaveProperty('consistency');
  for (const flag of ['--no-layout', '--no-config']) {
    const result = scan(...args, flag);
    expect(result).not.toHaveProperty('layout');
    expect(result).toMatchObject({ summary: { filesScanned: 4 } });
  }
  const child = scan('-D', 'tree/syd', '-R');
  expect(child).not.toHaveProperty('layout');
  expect(child).toMatchObject({ summary: { filesScanned: 2 } });
  const explicit = scan(...args, '--no-config', '--layout', 'tree/' + REPOSITORY_LAYOUT_FILE,
    '--exclude', 'mel/**', '--consistency');
  expect(explicit).toMatchObject({
    summary: { filesScanned: 1 }, layout: { source: '--layout', applied: 'peers', paths: [{
      path: normal, attributes: { site: 'syd', role: 'access' }, peerGroup: 'access · syd',
    }] },
  });
  expect(explicit.consistency.groups[0]?.group).toBe('access · syd');
  expect(scan(...args, '--peer-group-by', 'site').consistency.groups.map(g => g.group)).toEqual(['mel', 'syd']);
  expect(scan(...args, '--peer-group-by', 'platform').consistency.groups).toHaveLength(1);
}, 45000);

test('unmatched, ambiguous and incomplete paths remain in the security scan without voting', () => {
  write('mixed/' + REPOSITORY_LAYOUT_FILE, {
    version: 1, patterns: ['{site}/{role}/{device}.*', 'syd/*/{device}.*', 'cloud/{device}.*'], groupBy: ['role'],
  });
  for (const path of ['mel/access/sw.cfg', 'syd/access/sw.cfg', 'orphan.cfg', 'cloud/sw.cfg']) write('mixed/' + path);
  const result = scan('-D', 'mixed', '-R', '--consistency');
  expect(result).toMatchObject({ summary: { filesScanned: 4 }, layout: {
    counts: { mapped: 1, ambiguous: 1, unmatched: 1, incomplete: 1 },
  } });
  expect(result.consistency.groups).toMatchObject([{ group: 'access', devices: 1 }]);
  expect(result.consistency.excluded).toHaveLength(3);
  const human = run('-D', 'mixed', '-R', '--consistency', '-f', 'human');
  expect(human.out).toContain('ambiguous · syd/access/sw.cfg');
  expect(human.out).toContain('unmatched · orphan.cfg');
  expect(human.out).toContain('incomplete · cloud/sw.cfg');
}, 30000);

test('a hierarchy keeps its own member assignments, with a separate mapped advisory and missing members visible', () => {
  write('hierarchy/' + normal);
  write('hierarchy/' + REPOSITORY_LAYOUT_FILE, layout);
  const member = { path: normal, vendor: 'cisco-ios', site: 'policy-site', role: 'policy-role' };
  const policy = { version: 3, members: [member], rules: [{ expected: { ntp: ['192.0.2.1'] } }] };
  write('hierarchy.json', policy);
  const flags = ['-D', 'hierarchy', '-R', '--consistency-policy', 'hierarchy.json'];
  expect(scan(...flags)).toMatchObject({
    consistencyPolicy: { status: 'pass' }, layout: { applied: 'advisory' },
    peerComparison: { groups: [{ group: 'access · syd' }] },
  });
  write('hierarchy/history/old.cfg');
  write('hierarchy.json', { ...policy, members: [member, { ...member, path: 'history/old.cfg' }] });
  const missing = run(...flags);
  expect(missing.code).toBe(2);
  expect(JSON.parse(missing.out)).toMatchObject({
    consistencyPolicy: { status: 'incomplete' }, summary: { filesScanned: 1 },
  });
}, 30000);

test('a repository layout also filters ASTs, SARIF and exported reports', () => {
  expect(scan(...args, '--ast')).toMatchObject({ summary: { filesParsed: 2 } });
  const sarif = run(...args, '-f', 'sarif');
  expect(sarif.code).toBe(0);
  expect(sarif.err).toContain('Paths skipped: 2');
  expect(sarif.out).not.toContain('legacy.cfg');
  const report = run(...args, '--report', 'assessment', '--report-scope', 'complete', '--report-format', 'html');
  expect(report.code).toBe(0);
  const html = readFileSync(join(cwd, 'assessment/assessment.html'), 'utf8');
  expect(html).toContain('access · syd');
  expect(html).toContain('Paths skipped by repository layout · 2');
  expect(html).toContain('Grouped by folder fields · role + site');
  expect(html).not.toContain('legacy.cfg');
  expect(html).not.toContain('old.cfg');
}, 30000);

test('invalid layouts and conflicting or incomplete flags fail before scanning', () => {
  write('bad.json', '{"version":1,"exclude":[],"exclude":["**"]}');
  for (const flags of [
    [...args, '--layout', 'bad.json'], [...args, '--layout', 'bad.json', '--no-layout'],
    [...args, '--layout', 'missing.json'], [...args, '--layout', '--consistency'],
    [...args, '--layout=bad.json', '--layout=bad.json'], ['--layout', 'bad.json', 'tree/' + normal],
  ]) {
    const result = run(...flags);
    expect(result.code).toBe(2);
    expect(result.err).toContain('--layout');
    expect(result.out).toBe('');
  }
  write('none/' + REPOSITORY_LAYOUT_FILE, { version: 1, exclude: ['**/history/**'] });
  write('none/history/archived.cfg');
  const empty = run('-D', 'none', '-R', '--consistency');
  expect(empty.code).toBe(2);
  expect(JSON.parse(empty.out)).toMatchObject({ summary: { filesScanned: 0 }, layout: { counts: { excluded: 1 } } });
}, 45000);

test.skipIf(process.platform === 'win32')('links cannot substitute for the discovered layout or bring back excluded captures', () => {
  write('links/' + normal);
  write('links/history/old.cfg');
  write('links/' + REPOSITORY_LAYOUT_FILE, layout);
  symlinkSync('history/old.cfg', join(cwd, 'links/alias.cfg'));
  write('links/history/another.cfg');
  symlinkSync('history', join(cwd, 'links/alias-directory'));
  const linked = scan('-D', 'links', '-R', '--glob', '*');
  expect(linked).toMatchObject({ summary: { filesScanned: 1 }, layout: { counts: { excluded: 3 } } });
  mkdirSync(join(cwd, 'linked-layout'));
  symlinkSync('../links/' + REPOSITORY_LAYOUT_FILE, join(cwd, 'linked-layout', REPOSITORY_LAYOUT_FILE));
  const result = run('-D', 'linked-layout');
  expect(result.code).toBe(2);
  expect(result.err).toContain('regular file');
}, 30000);
