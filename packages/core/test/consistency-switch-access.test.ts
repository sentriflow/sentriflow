import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { ConfigDocument, extractConsistency, getVendor, SchemaAwareParser } from '../src';
import { validSwitchAccessValue } from '../src/consistency/switch-access';

type Vendor = 'cisco-ios' | 'cisco-nxos' | 'arista-eos';

function profile(vendorId: Vendor, ...lines: string[]) {
  const vendor = getVendor(vendorId);
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  const roots = parser.parse(text);
  const document = ConfigDocument.from({ roots, text, vendor, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings() });
  return extractConsistency(document, vendorId)!;
}

function fixture(vendor: Vendor, filename: string) {
  return profile(vendor, readFileSync(new URL(`./fixtures/${vendor}/${filename}`, import.meta.url), 'utf8'));
}

test('IOS projects management methods and security modes from the hardening fixture', () => {
  const result = fixture('cisco-ios', 'security-hardening.txt');
  expect(result.sshVersion).toEqual({ values: ['server 2'], lines: [115] });
  expect(result.aaaAuthentication).toEqual({
    values: ['enable default group tacacs+ enable', 'login default group tacacs+ local'], lines: [8, 9],
  });
  expect(result.aaaAuthorization).toEqual({
    values: ['commands 15 default group tacacs+ local', 'exec default group tacacs+ local'], lines: [10, 11],
  });
  expect(result.sessionTimeout).toEqual({
    values: ['console 0 exec-timeout 300s', 'vty 0-4 exec-timeout 600s', 'vty 5-15 exec-timeout 600s'], lines: [97, 103, 110],
  });
  expect(result.snmpSecurity).toEqual({ values: ['group v3 priv', 'host v3 priv', 'user v3 priv'], lines: [92, 93, 94] });
  for (const token of ['SNMPV3-RO', 'snmpuser', 'AuthPassword123', 'PrivPassword123', '10.10.30.10']) {
    // The address may occur as an endpoint in another dimension, so check SNMP on its own.
    expect(JSON.stringify(result.snmpSecurity)).not.toContain(token);
  }
});

test('the IOS banner fixture supplies distinct private notices for each stage', () => {
  const result = fixture('cisco-ios', 'edge-cases.txt');
  expect(result.motdBanner?.lines).toEqual([10]);
  expect(result.loginBanner?.lines).toEqual([21]);
  expect(result.execBanner?.lines).toEqual([27]);
  const keys = [result.motdBanner, result.loginBanner, result.execBanner].map((notice) => notice?.values[0]);
  expect(new Set(keys).size).toBe(3);
  for (const key of keys) expect(key).toMatch(/^sha256:[a-f0-9]{64}$/);
  expect(JSON.stringify(result)).not.toContain('Authentication Required');
});

test('IOS SNMP group and user can end in both an IPv6 and an IPv4 access list', () => {
  const result = profile('cisco-ios',
    'snmp-server group G3 v3 priv read V1 access ipv6 V6-G 98',
    'snmp-server user U1 G3 v3 auth sha synthetic-auth priv aes 128 synthetic-priv access ipv6 V6-U V4-U',
    'line vty 0 4', ' transport input ssh');
  expect(result.snmpSecurity).toEqual({ values: ['group v3 priv', 'user v3 priv'], lines: [1, 2] });
  expect(result.vtyIssues?.[0]?.range).toBe('0-4');
  expect(JSON.stringify(result)).not.toMatch(/synthetic-|V6-U|V6-G/);
  for (const suffix of ['ipv6', 'ipv6 V6-G 98 extra', 'ipv6 V6-G "quoted"', 'ipv6 V6-G read']) {
    const invalid = profile('cisco-ios', 'snmp-server group G3 v3 priv access ' + suffix);
    expect(invalid.snmpSecurity).toBeNull();
    expect(invalid.issues?.snmpSecurity?.lines).toEqual([1]);
  }
  expect(profile('arista-eos', 'snmp-server group G3 v3 priv access ipv6 V6-G 98').snmpSecurity).toBeNull();
});

test('IOS normalizes delimiters and preserves server and client SSH preference order', () => {
  const result = profile('cisco-ios',
    'hostname Router1',
    'banner login \u0003Notice canary\u0003',
    'banner login #Notice canary#',
    'banner motd #',
    'ip ssh version 1',
    '#',
    'ip ssh version 2',
    'ip ssh server algorithm encryption aes256-ctr aes128-ctr',
    'ip ssh client algorithm encryption aes128-ctr aes256-ctr',
    'ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256',
    'ip ssh client algorithm mac hmac-sha1 hmac-sha2-256',
    '! ip ssh version 1',
    'line vty 0 4',
    ' exec-timeout 0 45',
    ' session-timeout 1 output',
  );
  expect(result.loginBanner?.lines).toEqual([2, 3]);
  expect(result.motdBanner?.lines).toEqual([4]);
  expect(result.sshVersion).toEqual({ values: ['server 2'], lines: [7] });
  expect(result.sshCiphers?.values).toEqual(['client aes128-ctr aes256-ctr', 'server aes256-ctr aes128-ctr']);
  expect(result.sshMacs?.values).toEqual(['client hmac-sha1 hmac-sha2-256', 'server hmac-sha2-512 hmac-sha2-256']);
  expect(result.sessionTimeout?.values).toEqual(['vty 0-4 exec-timeout 45s', 'vty 0-4 session-timeout 60s output']);
  expect(JSON.stringify(result)).not.toContain('Notice canary');
});

test('NX-OS supports bare line modes, MOTD, login contexts and SNMP privacy', () => {
  const configured = fixture('cisco-nxos', 'nxos-security.txt');
  expect(configured.sessionTimeout).toEqual({ values: ['console exec-timeout 300s', 'vty exec-timeout 600s'], lines: [103, 107] });
  expect(configured.snmpSecurity).toEqual({ values: ['user v3 priv'], lines: [99, 100] });

  const result = profile('cisco-nxos',
    'hostname Nexus1',
    'banner motd #NX notice canary#',
    'ssh ciphers aes256-ctr aes128-ctr',
    'ssh macs all',
    'ssh cipher-mode weak',
    'aaa authentication login console group AuthGroup local',
    'aaa authentication login default local group AuthGroup',
    'aaa authorization config-commands default group AuthGroup local',
    'snmp-server community "community-canary" group network-admin',
    'snmp-server user user-canary network-admin auth sha pass-canary',
    'snmp-server user user-canary enforcePriv',
    'snmp-server globalEnforcePriv',
  );
  expect(result.motdBanner?.lines).toEqual([2]);
  expect(result.loginBanner).toBeUndefined();
  expect(result.sshCiphers?.values).toEqual(['server aes256-ctr aes128-ctr', 'server mode weak']);
  expect(result.sshMacs?.values).toEqual(['server all']);
  expect(result.aaaAuthentication?.values).toEqual(['login console group AuthGroup local', 'login default local group AuthGroup']);
  expect(result.aaaAuthorization?.values).toEqual(['config-commands default group AuthGroup local']);
  expect(result.snmpSecurity?.values).toEqual(['community v1/v2c', 'user v3 auth', 'user v3 enforce-privacy', 'v3 enforce-privacy']);
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('EOS reads EOF notices and the scoped SSH and console controls', () => {
  const configured = fixture('arista-eos', 'basic-config.txt');
  expect(configured.loginBanner?.lines).toEqual([54]);
  expect(configured.aaaAuthentication?.values).toEqual(['login default local']);
  expect(configured.aaaAuthorization?.values).toEqual(['exec default local']);

  const result = profile('arista-eos',
    'hostname Leaf1',
    'banner motd',
    'canary notice',
    'EOF',
    'management ssh',
    '   cipher aes256-ctr aes128-ctr',
    '   mac hmac-sha2-512 hmac-sha1',
    '   idle-timeout 10',
    'management console',
    '   idle-timeout 5',
    'aaa authorization commands all default group TACACS local',
    'snmp-server group name-canary v2c',
    'snmp-server user user-canary name-canary v3 auth sha auth-canary priv aes priv-canary',
    'snmp-server host 192.0.2.12 version 2c community-canary',
  );
  expect(result.motdBanner?.lines).toEqual([2]);
  expect(result.execBanner).toBeUndefined();
  expect(result.sshCiphers?.values).toEqual(['server aes256-ctr aes128-ctr']);
  expect(result.sshMacs?.values).toEqual(['server hmac-sha2-512 hmac-sha1']);
  expect(result.aaaAuthorization?.values).toEqual(['commands all default group TACACS local']);
  expect(result.sessionTimeout?.values).toEqual(['console idle-timeout 300s', 'ssh idle-timeout 600s']);
  expect(result.snmpSecurity?.values).toEqual(['group v2c', 'host v2c', 'user v3 priv']);
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('invalid, reset and conflicting declarations fail closed on their own dimensions', () => {
  const result = profile('cisco-ios',
    'hostname Router1',
    'banner login #one#',
    'banner login #two#',
    'banner motd #one#',
    'no banner motd',
    'banner exec #unsupported# extra-canary',
    'ip ssh version 2',
    'ip ssh version 1',
    'ip ssh server algorithm encryption aes256-ctr invalid-canary',
    'aaa authentication login default local extra-canary',
    'aaa authorization exec default local',
    'line vty 0 4',
    ' exec-timeout 5 0',
    'line vty 3 5',
    ' exec-timeout 10 0',
    'snmp-server group GROUP v3 bogus-canary',
  );
  expect(result.loginBanner).toBeNull();
  expect(result.issues?.loginBanner?.lines).toEqual([2, 3]);
  expect(result.motdBanner).toBeNull();
  expect(result.issues?.motdBanner?.lines).toEqual([5]);
  expect(result.execBanner).toBeNull();
  expect(result.issues?.execBanner?.lines).toEqual([6]);
  expect(result.issues?.sshVersion?.lines).toEqual([7, 8]);
  expect(result.issues?.sshCiphers?.lines).toEqual([9]);
  expect(result.issues?.aaaAuthentication?.lines).toEqual([10]);
  expect(result.aaaAuthorization?.values).toEqual(['exec default local']);
  expect(result.issues?.sessionTimeout?.lines).toEqual([13, 15]);
  expect(result.issues?.snmpSecurity?.lines).toEqual([16]);
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('a flat timeout cannot establish its line scope solely from the schema', () => {
  const result = fixture('cisco-ios', 'security-hardening-flat.txt');
  expect(result.sessionTimeout).toBeNull();
  expect(result.issues?.sessionTimeout?.lines).toEqual([97, 103, 110]);
});

test('IOS projects the independent configuration-command authorization toggle', () => {
  const enabled = profile('cisco-ios', 'aaa authorization exec default local', 'aaa authorization config-commands');
  expect(enabled.aaaAuthorization).toEqual({ values: ['config-commands enabled', 'exec default local'], lines: [1, 2] });
  const disabled = profile('cisco-ios', 'no aaa authorization config-commands');
  expect(disabled.aaaAuthorization).toEqual({ values: ['config-commands disabled'], lines: [1] });
  const reset = profile('cisco-ios', 'default aaa authorization config-commands');
  expect(reset.aaaAuthorization).toBeNull();
  expect(reset.issues?.aaaAuthorization?.lines).toEqual([1]);
  const conflicting = profile('cisco-ios', 'aaa authorization config-commands', 'no aaa authorization config-commands');
  expect(conflicting.aaaAuthorization).toBeNull();
  expect(conflicting.issues?.aaaAuthorization?.lines).toEqual([1, 2]);
});

test('EOS does not report settings parsed in a notice with a missing terminator', () => {
  const result = profile('arista-eos', 'banner login', 'hostname canary-host',
    'aaa authentication login default none', 'ntp server canary.example', 'ip name-server 192.0.2.53');
  expect(result.loginBanner).toBeNull();
  expect(result.aaaAuthentication).toBeNull();
  expect(result.hostname).toBeUndefined();
  expect(result.ntp).toBeNull();
  expect(result.dns).toBeNull();
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('IOS does not derive VTY ACL evidence from a notice with a missing delimiter', () => {
  const result = profile('cisco-ios',
    'hostname Router1', 'banner motd ^Cunfinished', 'line vty 0 4', ' access-class canary-acl in');
  expect(result.motdBanner).toBeNull();
  expect(result.managementAcl).toBeNull();
  expect(result.vtyIssues).toBeUndefined();
  expect(JSON.stringify(result)).not.toContain('canary');
});

test.each([
  ['caret fallback', 'banner login ^C\nNonfinal caret ^'],
  ['indented caret fallback', ' banner login ^C\nNonfinal caret ^'],
  ['raw control-C fallback', 'banner login \u0003\nNonfinal caret ^'],
  ['empty delimiter', 'banner login'],
] as const)('IOS does not derive endpoint evidence from a notice with %s', (_, opener) => {
  const result = profile('cisco-ios', opener, 'ntp server canary.example', '!');
  expect(result.loginBanner).toBeNull();
  expect(result.issues?.loginBanner?.lines).toEqual([1]);
  expect(result.ntp).toBeNull();
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('switch policy values validate the same canonical syntax as extraction', () => {
  expect(validSwitchAccessValue('cisco-ios', 'sshVersion', 'server 2')).toBe(true);
  expect(validSwitchAccessValue('cisco-nxos', 'sshVersion', 'server 2')).toBe(false);
  expect(validSwitchAccessValue('cisco-ios', 'sshCiphers', 'client aes128-ctr aes256-ctr')).toBe(true);
  expect(validSwitchAccessValue('arista-eos', 'sshMacs', 'client hmac-sha2-256')).toBe(false);
  expect(validSwitchAccessValue('cisco-nxos', 'sshMacs', 'server all')).toBe(true);
  expect(validSwitchAccessValue('cisco-ios', 'sshCiphers', 'server aes256-ctr canary')).toBe(false);
  expect(validSwitchAccessValue('cisco-ios', 'aaaAuthentication', 'login Management local group AuthGroup')).toBe(true);
  expect(validSwitchAccessValue('cisco-ios', 'aaaAuthorization', 'commands 15 default local')).toBe(true);
  expect(validSwitchAccessValue('cisco-ios', 'aaaAuthorization', 'config-commands disabled')).toBe(true);
  expect(validSwitchAccessValue('cisco-ios', 'aaaAuthorization', 'config-commands default local')).toBe(false);
  expect(validSwitchAccessValue('cisco-ios', 'aaaAuthorization', 'commands 16 default local')).toBe(false);
  expect(validSwitchAccessValue('cisco-ios', 'sessionTimeout', 'vty 0-4 exec-timeout 45s')).toBe(true);
  expect(validSwitchAccessValue('cisco-nxos', 'sessionTimeout', 'vty exec-timeout 45s')).toBe(false);
  expect(validSwitchAccessValue('arista-eos', 'sessionTimeout', 'console idle-timeout 300s')).toBe(true);
  expect(validSwitchAccessValue('cisco-nxos', 'snmpSecurity', 'user v3 enforce-privacy')).toBe(true);
  expect(validSwitchAccessValue('arista-eos', 'snmpSecurity', 'user v3 priv canary')).toBe(false);
});
