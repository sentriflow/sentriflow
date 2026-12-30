import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import {
  analyzeConsistency, assertValidPolicy, ConfigDocument, consistencyDimensions, consistencyLabels, ConsistencyPolicyError,
  consistencyVendors, evaluateConsistencyPolicy, extractConsistency, getVendor, junosPermissionNames, normalizePolicyRows,
  noticeKeysFor, parsePolicyDocument, SchemaAwareParser, validatePolicy,
  type ConsistencyDevice, type ConsistencyDimension, type ConsistencyPolicy, type ConsistencyVendor, type PeerPolicy,
} from '../src';
import { validAccessValue } from '../src/consistency/access-policy';

type Expected = ConsistencyPolicy['expected'];
const policy = (vendor: ConsistencyVendor, expected: Expected): ConsistencyPolicy => ({ version: 1, vendor, expected });
const peers = (platforms: PeerPolicy['platforms']): PeerPolicy => ({ version: 2, grouping: { by: 'directory' }, platforms });

test('all supported exact sets, including explicit absence, work in both policy versions', () => {
  const checked = new Set<string>();
  const fleet = peers({});
  for (const vendor of Object.keys(consistencyVendors) as ConsistencyVendor[]) {
    const expected: Expected = {};
    for (const dimension of consistencyDimensions(vendor)) {
      checked.add(dimension);
      expected[dimension] = normalizePolicyRows(vendor, dimension, []);
    }
    expect(validatePolicy(policy(vendor, expected))).toEqual([]);
    fleet.platforms[vendor] = { expected, groups: {} };
  }
  expect(checked).toEqual(new Set(Object.keys(consistencyLabels)));
  expect(validatePolicy(parsePolicyDocument(JSON.stringify(fleet)))).toEqual([]);
  expect(validatePolicy(peers({}))).toEqual([]);
  expect(validatePolicy(policy('cisco-ios', {}))).toEqual([]);
});

test('the editor and imported policies share scoped conflicts on each platform', () => {
  const conflicts: [ConsistencyVendor, ConsistencyDimension, string, string][] = [
    ['juniper-junos', 'aaa', 'radius 192.0.2.1 auth-port 1812', 'radius 192.0.2.1 auth-port 1813'],
    ['juniper-junos', 'dns', '192.0.2.1', '192.0.2.1 vrf blue'],
    ['juniper-junos', 'ntp', 'pool.example vrf red', 'pool.example vrf blue'],
    ['juniper-junos', 'syslog', 'sys.example tcp 514', 'sys.example tcp 1514'],
    ['arista-eos', 'aaa', 'radius 192.0.2.1 auth-port 1812 vrf blue', 'radius 192.0.2.1 auth-port 1813 vrf blue'],
    ['cisco-nxos', 'aaa', 'radius 192.0.2.1 auth-port 1812', 'radius 192.0.2.1 acct-port 1813'],
    ['cisco-ios', 'aaaAuthentication', 'login default group SecretName local', 'login default local'],
    ['cisco-ios', 'aaaAuthorization', 'commands 15 SecretName group Corp local', 'commands 15 SecretName local'],
    ['cisco-ios', 'aaaAuthorization', 'config-commands enabled', 'config-commands disabled'],
    ['cisco-ios', 'sshVersion', 'server 1', 'server 2'],
    ['cisco-ios', 'sessionTimeout', 'vty 4-8 session-timeout 600s output', 'vty 0-4 session-timeout 600s'],
    ['cisco-nxos', 'aaaAuthorization', 'commands default local', 'commands default group radius'],
    ['cisco-nxos', 'sshCiphers', 'server mode weak', 'server mode strong'],
    ['arista-eos', 'aaaAuthorization', 'commands all default local', 'commands all default none'],
    ['arista-eos', 'sshMacs', 'server hmac-sha2-256', 'server hmac-sha2-512'],
    ['juniper-junos', 'aaaAuthentication', 'login local radius', 'login radius local'],
    ['juniper-junos', 'aaaAuthorization', 'login-class SecretName permissions network', 'login-class SecretName permissions view'],
    ['fortinet-fortigate', 'bannerDisplay', 'pre-login enabled', 'pre-login disabled'],
    ['fortinet-fortigate', 'snmpSecurity', 'agent enabled', 'agent disabled'],
    ['fortinet-fortigate', 'sshCiphers', 'server cbc disabled', 'server cbc enabled'],
    ['mikrotik-routeros', 'aaaAuthentication', 'local', 'local then radius'],
    ['mikrotik-routeros', 'aaaAuthorization', 'radius default group read', 'radius default group write'],
    ['mikrotik-routeros', 'snmpSecurity', 'traps v3', 'traps v2c'],
    ['mikrotik-routeros', 'sshCrypto', 'strong-crypto disabled', 'strong-crypto enabled'],
  ];
  for (const [vendor, dimension, first, second] of conflicts) {
    const rows = [first, second];
    expect(() => normalizePolicyRows(vendor, dimension, rows)).toThrow(/Row 2 conflicts/);
    const imported = parsePolicyDocument(JSON.stringify(policy(vendor, { [dimension]: rows })));
    const issues = validatePolicy(imported);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({ severity: 'error', code: 'conflict', vendor, dimension });
    expect(JSON.stringify(issues)).not.toContain('SecretName');
    expect(() => assertValidPolicy(imported)).toThrow(ConsistencyPolicyError);
  }
});

test('endpoint requirements respect platform capture limits without rejecting valid VRFs or transport controls elsewhere', () => {
  const unavailable: [ConsistencyVendor, ConsistencyDimension, string][] = [
    ['fortinet-fortigate', 'ntp', 'pool.example vrf blue'],
    ['fortinet-fortigate', 'dns', '192.0.2.1 vrf blue'],
    ['fortinet-fortigate', 'syslog', 'sys.example tcp 1514 vrf blue'],
    ['fortinet-fortigate', 'dns', '0.0.0.0'],
    ['fortinet-fortigate', 'dns', '0:0:0:0:0:0:0:0'],
    ['fortinet-fortigate', 'ntp', '0.0.0.0'],
    ['fortinet-fortigate', 'aaa', 'radius 0.0.0.0'],
    ['juniper-junos', 'dns', '0.0.0.0'],
    ['juniper-junos', 'ntp', '0:0:0:0:0:0:0:0'],
    ['juniper-junos', 'aaa', 'radius 0.0.0.0'],
    ['juniper-junos', 'syslog', 'scc-master'],
    ['juniper-junos', 'syslog', 'other-routing-engine'],
    ['cisco-nxos', 'syslog', 'sys.example tcp 514'],
    ['cisco-nxos', 'syslog', 'sys.example udp 1514 vrf blue'],
  ];
  for (const [vendor, dimension, value] of unavailable) {
    expect(() => normalizePolicyRows(vendor, dimension, [value])).toThrow(ConsistencyPolicyError);
    const parsed = parsePolicyDocument(JSON.stringify(policy(vendor, { [dimension]: [value] })));
    expect(validatePolicy(parsed)[0]).toMatchObject({ vendor, dimension, code: 'invalid-setting', severity: 'error' });
  }
  expect(normalizePolicyRows('cisco-nxos', 'syslog', ['sys.example udp 514 vrf blue'])).toEqual(['sys.example vrf blue']);
  // An absolute hostname can normalize to the spelling of an NX-OS subcommand.
  expect(normalizePolicyRows('cisco-nxos', 'syslog', ['dns-refresh-interval.'])).toEqual(['dns-refresh-interval']);
  const aaa = ['radius 192.0.2.1 auth-port 1812 vrf blue', 'radius 192.0.2.1 auth-port 1813 vrf red'];
  for (const vendor of ['arista-eos', 'cisco-nxos'] as const) {
    expect(validatePolicy(policy(vendor, { aaa }))).toEqual([]);
  }
  expect(validatePolicy(policy('juniper-junos', {
    aaa: ['radius router.example', 'tacacs+ router.example'], syslog: ['sys.example tcp 1514 vrf blue'],
  }))).toEqual([]);
  expect(validatePolicy(policy('fortinet-fortigate', {
    ntp: ['pool.example'], dns: ['192.0.2.1'], syslog: ['sys.example tcp 1514'],
  }))).toEqual([]);
});

test('ordered methods, distinct names, multiple users and independent toggles remain valid', () => {
  const byVendor: Record<ConsistencyVendor, Expected> = {
    'cisco-ios': {
      aaaAuthentication: ['login Admin local', 'login admin group CAMPUS local', 'enable default group tacacs+ enable'],
      aaaAuthorization: ['commands 1 default local', 'commands 15 default group CAMPUS local', 'exec default group CAMPUS local'],
      sshCiphers: ['client aes128-ctr aes256-ctr', 'server aes256-ctr aes128-ctr'],
      sessionTimeout: ['vty 0-4 exec-timeout 60s', 'vty 0-4 session-timeout 300s output'],
      managementAcl: ['vty 0-4 ipv4 STAFF', 'vty 0-4 ipv6 STAFF6'],
    },
    'cisco-nxos': {
      aaaAuthentication: ['login default group radius local', 'login console local'],
      sshCiphers: ['server aes256-ctr', 'server mode strong'],
      snmpSecurity: ['group v3 auth', 'group v3 priv', 'user v3 priv', 'v3 enforce-privacy'],
    },
    'arista-eos': { aaaAuthorization: ['commands all default local', 'commands 15 default none'] },
    'juniper-junos': {
      aaaAuthentication: ['login tacacs+ radius local'],
      aaaAuthorization: ['commands tacacs+ disabled', 'login-class Field permissions network view', 'login-class Operator permissions view'],
      snmpSecurity: ['v3 auth-priv', 'v3 auth-no-priv'],
    },
    'fortinet-fortigate': {
      aaaAuthentication: ['login local', 'login remote'], aaaAuthorization: ['exec local', 'exec remote'],
      sshCiphers: ['server cbc disabled', 'server aes128-ctr'], snmpSecurity: ['agent enabled', 'v3', 'v3 auth-priv'],
    },
    'mikrotik-routeros': {
      aaaAuthentication: ['local then radius'], aaaAuthorization: ['local group', 'radius default group read', 'radius group'],
      snmpSecurity: ['agent enabled', 'community v3 authNoPriv', 'community v3 authPriv', 'traps v3'],
    },
  };
  for (const vendor of Object.keys(byVendor) as ConsistencyVendor[]) {
    const expected = byVendor[vendor];
    for (const [dimension, values] of Object.entries(expected)) {
      expect(normalizePolicyRows(vendor, dimension as ConsistencyDimension, values)).toEqual([...values].sort());
    }
    expect(validatePolicy(parsePolicyDocument(JSON.stringify(policy(vendor, expected))))).toEqual([]);
  }
  for (const name of junosPermissionNames) {
    expect(validAccessValue('juniper-junos', 'aaaAuthorization', `login-class Field permissions ${name}`)).toBe(true);
  }
  expect(validAccessValue('juniper-junos', 'aaaAuthorization', 'login-class Field permissions invented')).toBe(false);
});

test('raw and pre-existing invalid requirements fail safely without copying values', () => {
  for (const invalid of [
    policy('cisco-ios', { managementAcl: ['vty 0-4 ipv4 Staff', 'vty 4-9 ipv4 SecretName'] }),
    policy('cisco-ios', { dns: ['SecretName'] }),
    policy('cisco-ios', { loginBanner: ['SecretName'] }),
    policy('juniper-junos', { snmpSecurity: ['v3 auth-priv SecretName'] }),
    policy('fortinet-fortigate', { aaa: ['radius hidden.example acct-port 1813'] }),
    policy('mikrotik-routeros', { aaa: ['tacacs+ hidden.example'] }),
    policy('arista-eos', { sshVersion: [] }),
    policy('cisco-nxos', { SecretName: [] } as Expected),
    policy('SecretName' as ConsistencyVendor, { ntp: [] }),
  ]) {
    const issues = validatePolicy(invalid);
    expect(issues[0]?.severity).toBe('error');
    expect(JSON.stringify(issues)).not.toMatch(/SecretName|hidden.example/);
  }
  expect(() => normalizePolicyRows('cisco-ios', 'managementAcl', ['vty 0-4 ipv4 Staff', 'vty 4-8 ipv4 Other'])).toThrow(/overlap/);
  // The interactive input limit does not invalidate a larger parsed policy.
  const ntp = Array.from({ length: 257 }, (_, i) => `time-${i}.example`);
  expect(validatePolicy(policy('cisco-ios', { ntp }))).toEqual([]);
});

test('RouterOS authorization follows the effective login mode across group overrides', () => {
  const doc = peers({ 'mikrotik-routeros': {
    expected: { aaaAuthentication: ['local then radius'], aaaAuthorization: ['local group', 'radius group'] },
    groups: {
      branch: { aaaAuthentication: ['local'] },
      campus: { aaaAuthorization: ['local group'] },
      lab: { aaaAuthentication: [], aaaAuthorization: ['radius default group read'] },
    },
  } });
  const issues = validatePolicy(doc);
  expect(issues.map(issue => [issue.severity, issue.group, issue.dimension])).toEqual([
    ['error', 'branch', 'aaaAuthentication'], ['error', 'campus', 'aaaAuthorization'],
  ]);
  expect(issues[0]?.message).toContain('Choose Local then RADIUS or require only the local group');
  expect(issues[1]?.message).toContain('Local then RADIUS requires both local and RADIUS groups');
  expect(validatePolicy(policy('mikrotik-routeros', { aaaAuthentication: [], aaaAuthorization: ['local group'] }))[0]?.message)
    .toContain('Choose a login order');
  expect(validatePolicy(policy('mikrotik-routeros', { aaaAuthentication: ['local'], aaaAuthorization: [] }))[0]?.message)
    .toContain('Local-only login requires the local group');
  expect(() => assertValidPolicy(doc)).toThrow(/MikroTik RouterOS.*branch.*AAA authentication/);
  expect(validatePolicy(policy('mikrotik-routeros', { aaaAuthorization: ['radius group'] }))[0]?.severity).toBe('error');
  expect(validatePolicy(policy('mikrotik-routeros', { aaaAuthorization: ['radius default group read'] }))).toEqual([]);
});

test('FortiOS warns only above the supported DNS family and syslog capture slots', () => {
  const v4 = ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4'];
  const v6 = ['2001:db8:0:0:0:0:0:1', '2001:db8:0:0:0:0:0:2'];
  const fitting = { dns: [...v4, ...v6], syslog: v4 };
  expect(validatePolicy(policy('fortinet-fortigate', fitting))).toEqual([]);
  const larger = [...v4, '192.0.2.5'];
  const doc = peers({ 'fortinet-fortigate': {
    expected: { dns: larger, syslog: larger },
    groups: { campus: { dns: [...v6, '2001:db8:0:0:0:0:0:3'] } },
  } });
  const warnings = validatePolicy(doc);
  expect(warnings.map(issue => [issue.dimension, issue.group])).toEqual([['dns', undefined], ['syslog', undefined], ['dns', 'campus']]);
  expect(warnings.every(issue => issue.code === 'capture-limit' && issue.severity === 'warning')).toBe(true);
  expect(() => assertValidPolicy(doc)).not.toThrow();
  expect(validatePolicy(policy('cisco-ios', { dns: larger, syslog: larger }))).toEqual([]);
});

test('advisories do not prevent application or change policy evaluation', () => {
  const draft = peers({ 'fortinet-fortigate': {
    expected: { ntp: [], sshCiphers: ['server cbc disabled', 'server aes128-cbc'], sshMacs: ['server hmac-md5 disabled', 'server hmac-md5'] },
    groups: { campus: { ntp: [] } },
  } });
  const findings = validatePolicy(draft);
  expect(findings.map(issue => issue.code).sort()).toEqual(['redundant-override', 'ssh-toggle', 'ssh-toggle']);
  expect(findings.every(issue => issue.severity === 'warning')).toBe(true);
  expect(() => assertValidPolicy(draft)).not.toThrow();
  const unmatched = validatePolicy(draft, analyzeConsistency([]));
  expect(unmatched.map(issue => issue.code)).toContain('no-target-platform');
  expect(unmatched.map(issue => issue.code)).toContain('no-target-group');
});

function capture(deviceId: string, group: string, text: string, platform: ConsistencyVendor = 'cisco-ios'): ConsistencyDevice {
  const vendor = getVendor(platform);
  const parser = new SchemaAwareParser({ vendor });
  const document = ConfigDocument.from({
    roots: parser.parse(text), text, vendor, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings(),
  });
  return { deviceId, group, vendor: platform, profile: extractConsistency(document, platform)! };
}

test('extracted exact sets survive authoring, import and application across platforms', () => {
  const fixtures: Record<ConsistencyVendor, string> = {
    'cisco-ios': 'security-hardening', 'cisco-nxos': 'nxos-security', 'arista-eos': 'basic-config',
    'juniper-junos': 'basic-interface', 'fortinet-fortigate': 'basic-config', 'mikrotik-routeros': 'security-config',
  };
  for (const vendor of Object.keys(fixtures) as ConsistencyVendor[]) {
    const source = readFileSync(new URL(`./fixtures/${vendor}/${fixtures[vendor]}.txt`, import.meta.url), 'utf8');
    const device = capture('switch', 'campus', source, vendor);
    const expected: Expected = {};
    for (const dimension of consistencyDimensions(vendor)) {
      const observation = device.profile![dimension];
      if (observation) expected[dimension] = normalizePolicyRows(vendor, dimension, observation.values);
    }
    const parsed = parsePolicyDocument(JSON.stringify(policy(vendor, expected)));
    assertValidPolicy(parsed);
    if (parsed.version !== 1) throw new Error('Expected a platform policy');
    expect(evaluateConsistencyPolicy(analyzeConsistency([device]), parsed).status).toBe('pass');
  }
});

test('VTY coverage uses observed ranges only, deduplicates captures and tracks default ownership', () => {
  const captureText = 'line vty 0 4\n!\nline vty 5 15\n access-class SecretName in';
  const report = analyzeConsistency([
    capture('private-device-a', 'campus', captureText),
    capture('private-device-b', 'campus', captureText),
    capture('private-device-c', 'branch', 'line vty 5 15\n access-class Other in'),
    capture('private-device-d', 'limited', 'line vty 5 15\n access-class Other in'),
  ]);
  const doc = peers({ 'cisco-ios': {
    expected: { managementAcl: ['vty 5-15 ipv4 SecretName'] },
    groups: { branch: { managementAcl: ['vty 5-10 ipv4 Other'] } },
  } });
  const issues = validatePolicy(doc, report);
  expect(issues.filter(issue => issue.code === 'vty-gap').map(issue => [issue.group, issue.count, issue.inherited]))
    .toEqual([['branch', 1, undefined], ['campus', 2, true]]);
  expect(issues.filter(issue => issue.code === 'vty-undefined').map(issue => issue.count)).toEqual([1, 2, 1]);
  expect(JSON.stringify(issues)).not.toMatch(/private-device|SecretName/);
  const flat = policy('cisco-ios', { managementAcl: ['vty 5-15 ipv4 SecretName'] });
  const one = analyzeConsistency([capture('a', 'campus', captureText)]);
  expect(validatePolicy(flat, one).every(issue => !issue.inherited && issue.severity === 'warning')).toBe(true);
  expect(evaluateConsistencyPolicy(one, flat).status).toBe('pass');
  expect(validatePolicy(policy('cisco-ios', { managementAcl: [] }), one)).toEqual([]);
  expect(validatePolicy(policy('cisco-ios', { managementAcl: ['vty 0-1e100 ipv4 SecretName'] }), one)[0]?.severity).toBe('error');
});

test('warnings distinguish absent settings, unresolved captures, missing targets and banner comparison mismatches', () => {
  const device = capture('private-device', 'campus', 'hostname edge\nbanner login #restricted#');
  device.profile!.ntp = null;
  const report = analyzeConsistency([device, { deviceId: 'missing', excluded: 'private-reason' }]);
  const draft = peers({ 'cisco-ios': {
    expected: { ntp: [], dns: [], loginBanner: [noticeKeysFor('restricted', 'edge').hostname] },
    groups: { campus: { ntp: ['192.0.2.10'] }, absent: { dns: ['192.0.2.53'] } },
  } });
  const findings = validatePolicy(draft, report);
  expect(findings.map(issue => [issue.code, issue.group, issue.dimension, issue.count, issue.inherited])).toEqual([
    ['no-target-group', 'absent', undefined, undefined, undefined],
    ['unassessed', 'campus', 'ntp', 1, undefined],
    ['unassessed', 'campus', 'loginBanner', 1, true],
    ['excluded-captures', undefined, undefined, 1, undefined],
  ]);
  expect(JSON.stringify(findings)).not.toMatch(/private-|restricted|192\.0\.2/);
});
