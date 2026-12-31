import { afterAll, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  consistencyDimensions, isEndpointDimension, isNoticeDimension, noticeKeysFor, type PeerPolicy,
  parseConsistencyPolicy, type ConsistencyPolicy, type ConsistencyPolicyResult, type ConsistencyReport, type NoticeMode,
} from '@sentriflow/core';

const root = mkdtempSync(join(tmpdir(), 'sf-access-'));
const fleet = join(root, 'fleet');
const entry = resolve(import.meta.dir, '../index.ts');
mkdirSync(fleet);
afterAll(() => rmSync(root, { recursive: true, force: true }));

const notice = 'PRIVATE-NOTICE-CANARY';
const iosLogin = (hostname: string, site: string) => `${notice} for ${hostname}\nSite: ${site}`;
const captures = {
  'cisco-ios': [
    'version 17.9', 'hostname campus-ID', 'aaa new-model', 'aaa authentication login default group tacacs+ local',
    'aaa authorization exec default group tacacs+ local', 'ip ssh version 2', 'ip ssh server algorithm encryption aes256-ctr aes128-ctr',
    'ip ssh client algorithm mac hmac-sha2-512 hmac-sha2-256', 'banner login ^C', iosLogin('campus-ID', 'site-ID'), '^C',
    `banner motd #${notice} MOTD#`, `banner exec #${notice} EXEC#`, 'snmp-server group OPERATORS v3 priv',
    'snmp-server user service-ID OPERATORS v3 auth sha SECRET-AUTH-ID priv aes 256 SECRET-PRIV-ID',
    'no aaa authorization config-commands', 'line vty 0 4', ' exec-timeout 5 30', '!', 'end',
  ],
  'cisco-nxos': [
    '!Command: show running-config', 'version 10.4(4)', 'hostname nexus-ID', 'feature interface-vlan', 'feature bgp',
    `banner motd #${notice} NX#`, 'ssh ciphers aes256-ctr aes128-ctr', 'ssh macs hmac-sha2-512 hmac-sha2-256',
    'aaa authentication login default group AUTH local', 'aaa authorization commands default group AUTH local',
    'snmp-server user service-ID network-operator auth sha SECRET-AUTH-ID priv aes-128 SECRET-PRIV-ID',
    'snmp-server globalEnforcePriv', 'line console', ' exec-timeout 5',
  ],
  'arista-eos': [
    '! device: leaf-ID (cEOSLab, EOS-4.32.2F)', 'hostname leaf-ID', 'service routing protocols model multi-agent',
    'aaa authentication login default local', 'aaa authorization exec default local',
    'banner login', `${notice} EOS login`, 'EOF', 'banner motd', `${notice} EOS MOTD`, 'EOF',
    'management ssh', '   cipher aes256-ctr aes128-ctr', '   mac hmac-sha2-512 hmac-sha2-256',
    'management console', '   idle-timeout 5', 'snmp-server group OPERATORS v3 priv',
    'snmp-server user service-ID OPERATORS v3 auth sha SECRET-AUTH-ID priv aes SECRET-PRIV-ID',
  ],
  'juniper-junos': [
    'set system host-name edge-ID', `set system login message "${notice} Junos login"`,
    `set system login announcement "${notice} Junos announcement"`, 'set system services ssh protocol-version v2',
    'set system services ssh ciphers [aes256-ctr aes128-ctr]', 'set system services ssh macs [hmac-sha2-512 hmac-sha2-256]',
    'set system authentication-order [tacplus radius password]', 'set system login class Operations permissions [view network]',
    'set system login class Operations idle-timeout 5',
    'set snmp v3 usm local-engine user service-ID authentication-sha authentication-password "SECRET-AUTH-ID"',
    'set snmp v3 usm local-engine user service-ID privacy-aes128 privacy-password "SECRET-PRIV-ID"',
  ],
  'fortinet-fortigate': [
    'config system global', '    set hostname firewall-ID', '    set pre-login-banner enable', '    set post-login-banner enable',
    '    set admin-ssh-v1 disable', '    set ssh-enc-algo aes256-ctr aes128-ctr', '    set ssh-mac-algo hmac-sha2-512 hmac-sha2-256',
    '    set admintimeout 5', 'end', 'config system replacemsg admin "pre_admin-disclaimer-text"',
    `    set buffer "${notice} FortiOS login"`, 'end', 'config system replacemsg admin "post_admin-disclaimer-text"',
    `    set buffer "${notice} FortiOS announcement"`, 'end', 'config system admin', '    edit "service-ID"',
    '        set remote-auth enable', '        set accprofile-override enable', '        set password ENC SECRET-ADMIN-ID', '    next', 'end',
    'config system snmp user', '    edit "monitor-ID"', '        set security-level auth-priv',
    '        set auth-pwd ENC SECRET-AUTH-ID', '        set priv-pwd ENC SECRET-PRIV-ID', '    next', 'end',
  ],
  'mikrotik-routeros': [
    '# RouterOS 7.20', '/system identity', 'set name=branch-ID', '/system note',
    `set note="${notice} RouterOS login" show-at-login=yes`, '/ip ssh', 'set strong-crypto=yes',
    '/user aaa', 'set use-radius=yes default-group=read', '/radius', 'add service=login address=192.0.2.10 secret="SECRET-RADIUS-ID"',
    '/snmp', 'set enabled=yes trap-version=3 trap-community="SECRET-TRAP-ID"', '/snmp community',
    'add name="monitor-ID" security=private authentication-password="SECRET-AUTH-ID" encryption-password="SECRET-PRIV-ID"',
  ],
};

for (const [vendor, lines] of Object.entries(captures)) {
  const extension = vendor === 'mikrotik-routeros' ? 'rsc' : 'cfg';
  for (const id of [1, 2, 3]) {
    writeFileSync(join(fleet, `${vendor}-${id}.${extension}`), lines.join('\n').replaceAll('-ID', `-${id}`) + '\n');
  }
}

function run(jobs: number, policy?: ConsistencyPolicy, expectedExit = 0) {
  const path = join(root, 'policy.json');
  if (policy) writeFileSync(path, JSON.stringify(policy));
  const child = Bun.spawnSync([process.execPath, entry, '--no-config', '-D', fleet, '--fail-on', 'never',
    '--quiet', '-f', 'json', '--jobs', String(jobs), ...(policy ? ['--consistency-policy', path] : ['--consistency'])], {
    cwd: root, stdout: 'pipe', stderr: 'pipe',
  });
  const stdout = child.stdout.toString();
  const stderr = child.stderr.toString();
  expect({ exit: child.exitCode, stderr }).toEqual({ exit: expectedExit, stderr: expect.not.stringMatching(/fall(?:ing)? back|could not start|invalid policy/i) });
  const output = JSON.parse(stdout) as { consistency: ConsistencyReport; consistencyPolicy?: ConsistencyPolicyResult };
  expect(JSON.stringify([output.consistency, output.consistencyPolicy])).not.toMatch(/PRIVATE-NOTICE-CANARY|SECRET-(?:AUTH|PRIV|ADMIN|RADIUS|TRAP)-|(?:service|monitor)-[123]/);
  return output;
}

function iosNotice(mode: NoticeMode): string {
  const hostname = mode.includes('hostname') ? '{{hostname}}' : 'campus-1';
  const site = mode.includes('fields') ? '{{field}}' : 'site-1';
  const hash = createHash('sha256').update(iosLogin(hostname, site)).digest('hex');
  return `sha256${mode === 'exact' ? '' : '+' + mode}:${hash}`;
}

test('compares all supported explicit access controls on six auto-detected platforms and round-trips policies', () => {
  const { consistency } = run(1);
  expect(consistency.excluded).toEqual([]);
  expect(consistency.groups.map(({ vendor }) => vendor)).toEqual(Object.keys(captures).sort());
  expect(run(4).consistency).toEqual(consistency);
  for (const { vendor, devices, checks } of consistency.groups) {
    expect(devices).toBe(3);
    const settings = checks.filter(({ dimension }) => !isEndpointDimension(dimension) && dimension !== 'managementAcl');
    expect(settings.map(({ dimension }) => dimension)).toEqual(
      consistencyDimensions(vendor).filter((dimension) => !isEndpointDimension(dimension) && dimension !== 'managementAcl'),
    );
    const expected: ConsistencyPolicy['expected'] = {};
    for (const check of settings) {
      expect(check.compared).toBe(3);
      expect(check.unassessed).toEqual([]);
      const values = check.variants[0]!.values;
      expect(values.length).toBeGreaterThan(0);
      expect(check.variants.every(({ devices }) => devices.every(({ lines }) => lines.length > 0))).toBe(true);
      if (isNoticeDimension(check.dimension)) expect(values[0]).toMatch(/^sha256:[a-f\d]{64}$/);
      if (vendor === 'cisco-ios' && check.dimension === 'loginBanner') {
        expect(check.status).toBe('no-majority');
        expect(check.variants).toHaveLength(3);
        expected[check.dimension] = [iosNotice('hostname+fields')];
      } else {
        expect(check.status).toBe('consistent');
        expected[check.dimension] = values;
      }
    }
    const candidate = { version: 1, vendor, expected };
    const policy = parseConsistencyPolicy(JSON.stringify(candidate));
    expect(candidate).toEqual(policy);
    const gate = run(1, policy);
    expect(gate.consistencyPolicy).toMatchObject({ ...policy, status: 'pass', mismatches: [], unassessed: [] });
    if (vendor === 'cisco-ios') {
      const parallel = run(4, policy);
      expect(parallel.consistency).toEqual(gate.consistency);
      expect(parallel.consistencyPolicy).toEqual(gate.consistencyPolicy);
    }
  }
}, 60000);

test.each(['exact', 'hostname', 'fields', 'hostname+fields'] as const)(
  'uses the %s notice comparison requested by CLI policy', (mode) => {
    const value = iosNotice(mode);
    const matches = mode === 'hostname+fields';
    const { consistency, consistencyPolicy } = run(1, {
      version: 1, vendor: 'cisco-ios', expected: { loginBanner: [value] },
    }, matches ? 0 : 1);
    const check = consistency.groups.find(({ vendor }) => vendor === 'cisco-ios')?.checks.find(({ dimension }) => dimension === 'loginBanner');
    expect(check).toMatchObject({ dimension: 'loginBanner', status: matches ? 'consistent' : 'no-majority', compared: 3 });
    expect(check?.noticeMode ?? 'exact').toBe(mode);
    expect(check?.variants).toHaveLength(matches ? 1 : 3);
    expect(check?.variants).toContainEqual(expect.objectContaining({ values: [value] }));
    expect(consistencyPolicy).toMatchObject({ status: matches ? 'pass' : 'mismatch', unassessed: [] });
    const mismatches = consistencyPolicy?.mismatches.map(({ deviceId, dimension, lines }) => ({ deviceId, dimension, lines }))
      .sort((left, right) => left.deviceId.localeCompare(right.deviceId));
    expect(mismatches).toEqual(matches ? [] : [
      { deviceId: 'cisco-ios-2.cfg', dimension: 'loginBanner', lines: [9] },
      { deviceId: 'cisco-ios-3.cfg', dimension: 'loginBanner', lines: [9] },
    ]);
  }, 30000,
);

test('approved templates work for every platform without disclosing their metadata to CLI output', () => {
  const path = join(root, 'all-notices.json');
  const policy: PeerPolicy = { version: 2, grouping: { by: 'platform' }, platforms: {}, noticeTemplates: [] };
  const hostname = 'Sample-Canary';
  for (const [vendor, body] of [
    ['cisco-ios', iosLogin(hostname, 'PRIVATE-SITE')],
    ['cisco-nxos', notice + ' NX'],
    ['arista-eos', notice + ' EOS login'],
    ['juniper-junos', notice + ' Junos login'],
    ['fortinet-fortigate', notice + ' FortiOS login'],
    ['mikrotik-routeros', notice + ' RouterOS login'],
  ] as const) {
    const dimension = vendor === 'cisco-nxos' ? 'motdBanner' : 'loginBanner';
    const fingerprint = noticeKeysFor(body, hostname)['hostname+fields'];
    policy.platforms[vendor] = { expected: { [dimension]: [fingerprint] }, groups: {} };
    policy.noticeTemplates!.push({ name: 'PrivateTemplate ' + vendor, fingerprint, hostname, text: body });
  }
  writeFileSync(path, JSON.stringify(policy));
  function execute(args: string[], exit: number) {
    const child = Bun.spawnSync([process.execPath, entry, '--no-config', ...args], { cwd: root });
    const stdout = child.stdout.toString();
    const stderr = child.stderr.toString();
    expect({ exit: child.exitCode, stderr }).toEqual({ exit, stderr: expect.not.stringMatching(/fall(?:ing)? back|could not start/i) });
    expect(stdout + stderr).not.toMatch(/Sample-Canary|PrivateTemplate|PRIVATE-SITE|PRIVATE-NOTICE-CANARY|noticeTemplates/);
    return stdout;
  }
  const gate = ['-D', fleet, '--fail-on', 'never', '--consistency-policy', path];
  expect(JSON.parse(execute(['--validate-policy', path], 0)).policyValidation.valid).toBe(true);
  for (const jobs of ['1', '4']) {
    const output = JSON.parse(execute([...gate, '-f', 'json', '--jobs', jobs], 0));
    expect(output.consistencyPolicy).toEqual({
      version: 2, grouping: policy.grouping, platforms: policy.platforms, status: 'pass', mismatches: [], unassessed: [],
    });
    expect(output.policyImpact.matched).toBe(18);
  }
  expect(execute([...gate, '-f', 'human'], 0)).toContain('Configuration consistency policy');
  policy.noticeTemplates![0]!.text = 'PrivateTemplate changed';
  writeFileSync(path, JSON.stringify(policy));
  for (const args of [['--validate-policy', path], gate]) execute(args, 2);
}, 60_000);

test('ordinary rule findings never use an inline RouterOS note or malformed NX-OS banner body as a label', () => {
  const identity = '# RouterOS 7.16\n/system identity set name=branch\n';
  for (const [vendor, rule, source] of [
    ['mikrotik-routeros', 'MIK-SYS-001', '/system note set note="CANARY Cisco" show-at-login=yes'],
    ['mikrotik-routeros', 'MIK-SEC-015', identity + '/system note set show-at-login=no note="CANARY"'],
    ['mikrotik-routeros', 'MIK-SEC-015', identity + '/system note set show-at-login=yes note="CANARY RouterOS version"'],
    ['cisco-nxos', 'NXOS-MGMT-008', '!Command: show running-config\nversion 10.4(4)\nhostname nexus-1\nbanner motd ##CANARY Cisco#'],
  ] as const) {
    const path = join(root, vendor === 'mikrotik-routeros' ? 'note.rsc' : 'banner.cfg');
    writeFileSync(path, source + '\n');
    const child = Bun.spawnSync([process.execPath, entry, '--no-config', '--quiet', '--fail-on', 'never', '-v', vendor, '-f', 'json', path], {cwd: root});
    const stdout = child.stdout.toString();
    expect(child.exitCode).toBe(0);
    expect(JSON.parse(stdout).results).toContainEqual(expect.objectContaining({
      ruleId: rule, passed: false, nodeId: expect.stringContaining('****'),
    }));
    expect(stdout + child.stderr.toString()).not.toContain('CANARY');
  }
}, 30_000);
