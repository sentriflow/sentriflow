import { afterAll, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { validatePolicy, parsePolicyDocument } from '@sentriflow/core';

const cwd = mkdtempSync(join(tmpdir(), 'sf-validate-policy-'));
const entry = resolve(import.meta.dir, '../index.ts');
afterAll(() => rmSync(cwd, { force: true, recursive: true }));
mkdirSync(join(cwd, 'fleet', 'campus'), { recursive: true });
writeFileSync(join(cwd, 'fleet', 'campus', 'switch.cfg'),
  'version 17.9\nhostname campus-01\nntp server 192.0.2.1\nline vty 0 4\n transport input ssh\n!\nend\n');
const ntp = ['192.0.2.1'];
const groupPolicy = JSON.stringify({ version: 2, grouping: { by: 'directory' }, platforms: {
  'cisco-ios': { expected: { ntp }, groups: { campus: { ntp } } },
} });
writeFileSync(join(cwd, 'group.json'), groupPolicy);
writeFileSync(join(cwd, 'invalid.json'), JSON.stringify({
  version: 1, vendor: 'cisco-ios', expected: { aaaAuthentication: ['login default group PRIVATE_GROUP local', 'login default local'] },
}));
writeFileSync(join(cwd, 'bad.json'), '{"version":1,"vendor":"cisco-ios","expected":{"snmpSecurity":["SECRET_COMMUNITY"]}}');

function cli(args: string[], exit = 0, plugins = '') {
  const result = Bun.spawnSync([process.execPath, entry, ...args], {
    cwd, env: { ...process.env, SENTRIFLOW_PLUGINS: plugins },
  });
  const stderr = result.stderr.toString();
  const stdout = result.stdout.toString();
  expect(result.exitCode, stderr + stdout.slice(0, 200)).toBe(exit);
  expect(stderr + stdout).not.toMatch(/PRIVATE_GROUP|SECRET_COMMUNITY/);
  return { stdout, stderr };
}

test('standalone policy checks return advisory issues without loading scan plugins', () => {
  const { stdout } = cli(['--no-config', '--validate-policy=group.json'], 0, './missing-plugin.js');
  expect(JSON.parse(stdout)).toEqual({ policyValidation: {
    valid: true, errors: 0, warnings: 1, diagnostics: validatePolicy(parsePolicyDocument(groupPolicy)),
  } });
  expect(cli(['--validate-policy', 'group.json', '-f', 'human']).stdout).toContain('redundant-override');
});

test('conflicts return exit 2 with safe feedback and prevent directory enforcement', () => {
  const result = cli(['--validate-policy', 'invalid.json'], 2);
  expect(JSON.parse(result.stdout).policyValidation).toMatchObject({
    valid: false, errors: 1, diagnostics: [{ severity: 'error', code: 'conflict', dimension: 'aaaAuthentication' }],
  });
  const human = cli(['--validate-policy', 'invalid.json', '-f', 'human'], 2);
  expect(human.stdout).toContain('AAA authentication');
  const scan = cli(['--consistency-policy', 'invalid.json', '-D', 'fleet', '-R', '--fail-on', 'never'], 2);
  expect(scan.stdout).toBe('');
  expect(scan.stderr).toContain('AAA authentication');
  expect(cli(['--validate-policy', 'bad.json'], 2).stderr).toContain('--validate-policy');
});

test('directory validation adds context without turning warnings into failures', () => {
  const args = ['--no-config', '--consistency-policy', 'group.json', '-D', 'fleet', '-R', '--fail-on', 'never'];
  const output = JSON.parse(cli(args).stdout);
  expect(output.policyImpact).toMatchObject({ matched: 1, exitCode: 0 });
  expect(output.policyValidation.diagnostics).toEqual(validatePolicy(parsePolicyDocument(groupPolicy), output.consistency));
  expect(cli([...args, '-f', 'human']).stdout).toContain('redundant-override');
});

test('missing, repeated, swallowed, scan and subcommand arguments cannot silently skip validation', () => {
  for (const args of [
    ['--validate-policy'], ['--validate-policy', 'group.json', '--validate-policy=group.json'],
    ['-c', '--validate-policy', 'group.json'], ['--validate-policy', 'group.json', 'version'],
    ['--validate-policy', 'group.json', '-D', 'fleet'], ['--validate-policy', 'group.json', '-f', 'sarif'],
    ['--validate-policy', 'group.json', '--consistency-policy', 'group.json'],
    ['--validate-policy', 'group.json', '-qV'], ['--validate-policy', 'group.json', '-qh'],
    ['--validate-policy', 'group.json', '--version'], ['--help', '--validate-policy', 'group.json'],
  ]) expect(cli(args, 2).stderr).toContain('--validate-policy');
}, 20_000);

test('standalone hierarchy validation shows the authored scope and rejects incomplete selectors', () => {
  const vendor = 'cisco-ios';
  const site = 'campus';
  const role = 'switch';
  const members = [{ vendor, site, role, path: 'campus/switch.cfg' }];
  const expected = { ntp };
  writeFileSync(join(cwd, 'hierarchy.json'), JSON.stringify({
    version: 3, members, rules: [{ expected }, { vendor, site, expected }],
  }));
  const args = ['--no-config', '--validate-policy', 'hierarchy.json'];
  expect(JSON.parse(cli(args).stdout).policyValidation).toMatchObject({
    valid: true, errors: 0, warnings: 2, diagnostics: [
      { code: 'redundant-override', hierarchyScope: 'site' },
      { code: 'fully-overridden', hierarchyScope: 'global', dimension: 'ntp' },
    ],
  });
  expect(cli([...args, '-f', 'human']).stdout).toContain('Site / cisco-ios / campus/switch.cfg');

  writeFileSync(join(cwd, 'hierarchy.json'), JSON.stringify({ version: 3, members, rules: [{ site, expected }] }));
  expect(cli(args, 2).stderr).toContain('Hierarchy rule selectors');
});

test('standalone validation explains blocked overrides and rejects unsupported controls before scanning', () => {
  const vendor = 'cisco-ios';
  const site = 'campus';
  const role = 'access';
  const members = [{ vendor, site, role, path: 'campus/switch.cfg' }];
  const rules = [
    { vendor, site, role, expected: { ntp: [] }, enforced: ['ntp'] },
    { vendor, site, expected: { ntp } },
  ];
  const args = ['--no-config', '--validate-policy', 'controls.json'];
  const save = (overrides: object) => writeFileSync(join(cwd, 'controls.json'),
    JSON.stringify({ version: 3, members, rules, precedence: 'site-wins', ...overrides }));
  save({});
  expect(JSON.parse(cli(args).stdout).policyValidation).toMatchObject({
    valid: true, errors: 0, warnings: 1, diagnostics: [
      { code: 'enforced-override', hierarchyScope: 'site', dimension: 'ntp' },
    ],
  });
  expect(cli([...args, '-f', 'human']).stdout).toContain('Role enforces this setting');
  save({ precedence: 'unknown' });
  expect(cli(args, 2).stderr).toContain('precedence');
  save({ rules: [{ expected: { ntp }, enforced: ['dns'] }] });
  expect(cli(args, 2).stderr).toContain('Enforced settings');
});

test('a forced vendor cannot satisfy a hierarchy policy for a capture identified as a different platform', () => {
  mkdirSync(join(cwd, 'wrong-vendor'));
  writeFileSync(join(cwd, 'wrong-vendor', 'switch.cfg'),
    '!Command: show running-config\nversion 10.4(4)\nhostname nexus-1\nfeature interface-vlan\nfeature bgp\nntp server 192.0.2.1\n');
  writeFileSync(join(cwd, 'forced-vendor.json'), JSON.stringify({
    version: 3, members: [{ vendor: 'cisco-ios', site: 'campus', role: 'switch', path: 'switch.cfg' }],
    rules: [{ expected: { ntp } }],
  }));
  const { stdout } = cli(['--no-config', '--consistency-policy', 'forced-vendor.json',
    '-D', 'wrong-vendor', '-v', 'cisco-ios', '--fail-on', 'never'], 2);
  expect(JSON.parse(stdout).consistencyPolicy).toMatchObject({
    status: 'incomplete', unassessed: expect.arrayContaining([
      expect.objectContaining({ deviceId: 'switch.cfg', reason: 'detected capture platform conflicts with the selected vendor' }),
    ]),
  });
});

test('hierarchy members resolve capture aliases with or without an external inventory', () => {
  const vendor = 'cisco-ios';
  const path = 'member.cfg';
  const site = 'campus';
  const role = 'access';
  mkdirSync(join(cwd, 'hierarchy-alias'));
  writeFileSync(join(cwd, 'hierarchy-alias', 'target.cfg'),
    'version 17.9\nhostname campus-01\nntp server 192.0.2.1\nend\n');
  symlinkSync('target.cfg', join(cwd, 'hierarchy-alias', path));
  writeFileSync(join(cwd, 'hierarchy-alias.json'), JSON.stringify({
    version: 3, members: [{ vendor, site, role, path }], rules: [{ expected: { ntp } }],
  }));
  writeFileSync(join(cwd, 'hierarchy-alias-inventory.json'), JSON.stringify({
    devices: [{ deviceId: 'campus-01', path, site, role, peerGroup: 'core' }],
  }));
  const args = ['--no-config', '--consistency-policy', 'hierarchy-alias.json',
    '-D', 'hierarchy-alias', '--fail-on', 'never'];
  const direct = JSON.parse(cli(args).stdout);
  const inventoried = JSON.parse(cli([...args, '--inventory', 'hierarchy-alias-inventory.json']).stdout);
  expect(direct.consistencyPolicy).toEqual(inventoried.consistencyPolicy);
  expect(direct.policyImpact).toEqual(inventoried.policyImpact);
  expect(direct.peerGrouping).toEqual(inventoried.peerGrouping);
  expect(direct.peerGrouping.comparisons).toEqual(expect.arrayContaining([
    expect.objectContaining({ by: 'inventory', groups: 1, excluded: 0 }),
    expect.objectContaining({ by: 'site', groups: 1, excluded: 0 }),
  ]));
  expect(direct.consistency.groups).toEqual([expect.objectContaining({ group: path, vendor, devices: 1 })]);
  expect(direct).not.toHaveProperty('coverage');

  cli([...args, '--report', 'hierarchy-alias-report', '--report-audience', 'anonymised']);
  const report = readFileSync(join(cwd, 'hierarchy-alias-report', 'assessment.html'), 'utf8');
  expect(report).toMatch(/<li>D1<span class="meta">Source line 3<\/span><\/li>/);
  expect(report).not.toMatch(/member\.cfg|target\.cfg|campus-01/);
});
