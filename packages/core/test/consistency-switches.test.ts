import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { ConfigDocument, extractConsistency, getVendor, SchemaAwareParser } from '../src';

type Vendor = 'cisco-nxos' | 'arista-eos';

function profile(vendorId: Vendor, ...lines: string[]) {
  const vendor = getVendor(vendorId);
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  const roots = parser.parse(text);
  const document = ConfigDocument.from({ roots, text, vendor, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings() });
  return extractConsistency(document, vendorId)!;
}

test('NX-OS projects native NTP, DNS, logging and split AAA declarations', () => {
  const result = profile(
    'cisco-nxos',
    'version 10.4(4)',
    'switchname Nexus-East01',
    'feature tacacs+',
    'ntp server TIME.Example. use-vrf management key 3 minpoll 4 maxpoll 16 prefer',
    'ntp peer 192.0.2.1',
    'ip name-server 192.0.2.53 2001:DB8::53 use-vrf management',
    'vrf context Customer',
    '  ip name-server 192.0.2.54',
    '!',
    'logging server Log.Example. 6 use-vrf management',
    'logging server dns-refresh-interval 30',
    'radius-server host 192.0.2.11 key 0 "secret-canary" authentication accounting',
    'radius-server host 192.0.2.11 acct-port 1813',
    'radius-server host 192.0.2.11 auth-port 1812',
    'tacacs-server host Auth.Example. port 49 key 7 synthetic-pass',
    'aaa group server radius RADIUS',
    '  server 192.0.2.11',
    '  use-vrf management',
    'line vty',
    '  access-class MGMT in',
  );
  expect(result).toMatchObject({
    hostname: 'Nexus-East01',
    ntp: { values: ['192.0.2.1', 'time.example vrf management'], lines: [4, 5] },
    dns: { values: ['192.0.2.53 vrf management', '192.0.2.54 vrf Customer', '2001:db8:0:0:0:0:0:53 vrf management'], lines: [6, 8] },
    syslog: { values: ['log.example vrf management'], lines: [10] },
    aaa: { values: ['radius 192.0.2.11 auth-port 1812 acct-port 1813', 'tacacs+ auth.example port 49'], lines: [12, 13, 14, 15] },
    managementAcl: null,
  });
  expect(JSON.stringify(result)).not.toContain('secret-canary');
});

test('EOS projects native scoped endpoints and evidence across one-line sections', () => {
  const result = profile(
    'arista-eos',
    'hostname EOS-East01',
    '!',
    'ntp server vrf Time Time.Example. prefer key 2',
    'logging host 192.0.2.21 514 protocol udp',
    'logging vrf Ops host 2001:DB8::20 5514 protocol tcp',
    'ip name-server vrf Ops 192.0.2.53',
    'radius-server host 192.0.2.11 vrf Auth auth-port 1812 key canary-radius',
    'tacacs-server host AAA.Example. key 7 "canary-tacacs" timeout 5 vrf Auth',
  );
  expect(result).toMatchObject({
    hostname: 'EOS-East01',
    ntp: { values: ['time.example vrf Time'], lines: [3] },
    dns: { values: ['192.0.2.53 vrf Ops'], lines: [6] },
    syslog: { values: ['192.0.2.21', '2001:db8:0:0:0:0:0:20 tcp 5514 vrf Ops'], lines: [4, 5] },
    aaa: { values: ['radius 192.0.2.11 auth-port 1812 vrf Auth', 'tacacs+ aaa.example vrf Auth'], lines: [7, 8] },
    managementAcl: null,
  });
  expect(JSON.stringify(result)).not.toContain('canary-');
});

test.each([
  ['cisco-nxos', 'comprehensive-nexus.txt', 'NEXUS-SPINE-01'],
  ['arista-eos', 'basic-config.txt', 'arista-leaf-01'],
] as const)('reads the hostname in the %s parser fixture', (vendor, fixture, expected) => {
  const config = readFileSync(new URL(`./fixtures/${vendor}/${fixture}`, import.meta.url), 'utf8');
  const result = profile(vendor, config);
  expect(result.hostname).toBe(expected);
  expect(result.managementAcl).toBeNull();
  expect(result.vtyIssues).toBeUndefined();
  if (vendor === 'arista-eos') {
    expect(result.ntp).toEqual({ values: ['10.0.100.10', '10.0.100.11'], lines: [48, 49] });
    expect(result.syslog).toEqual({ values: ['10.0.100.20', '10.0.100.21'], lines: [51, 52] });
  }
});

test('NX-OS marks ambiguity, negation, unsupported endpoints and conflicting ports per dimension', () => {
  const result = profile(
    'cisco-nxos',
    'hostname nexus1',
    'ntp server 192.0.2.3',
    'no ntp server 192.0.2.3',
    'logging server 192.0.2.20 8 use-vrf mgmt',
    'radius-server host 192.0.2.11 auth-port 1812 key cred-canary',
    'radius-server host 192.0.2.11 auth-port 4000',
    'vrf context management',
    'ip name-server 192.0.2.53',
  );
  expect(result.issues?.ntp?.lines).toEqual([3]);
  expect(result.issues?.dns?.lines).toEqual([8]);
  expect(result.issues?.syslog?.lines).toEqual([4]);
  expect(result.issues?.aaa?.lines).toEqual([5, 6]);
  expect(result.ntp).toBeNull();
  expect(result.dns).toBeNull();
  expect(result.syslog).toBeNull();
  expect(result.aaa).toBeNull();
  expect(JSON.stringify(result)).not.toContain('cred-canary');
});

test('EOS leaves unrelated scopes and credentials outside the evidence', () => {
  const result = profile(
    'arista-eos',
    'hostname EOS1',
    'banner motd',
    'hostname ignore-banner',
    'logging host ignored.example',
    'EOF',
    'interface Ethernet1',
    '   hostname ignored-child',
    '   logging host ignored.example',
    '!',
    'ntp server 192.0.2.1 version 4',
    'logging vrf mgmt host 192.0.2.1 5514 protocol invalid-transport',
    'tacacs-server host 192.0.2.3 key 7 "unclosed-secret',
  );
  expect(result.hostname).toBe('EOS1');
  expect(result.ntp).toEqual({ values: ['192.0.2.1'], lines: [10] });
  expect(result.issues?.syslog?.lines).toEqual([11]);
  expect(result.issues?.aaa?.lines).toEqual([12]);
  expect(JSON.stringify(result)).not.toContain('unclosed-secret');
});

test.each([
  ['with separator', ['!', 'ip name-server vrf MGMT 192.0.2.53'], '192.0.2.53 vrf MGMT', 4],
  ['without separator', ['ip name-server 192.0.2.53'], '192.0.2.53', 3],
] as const)('EOS reads DNS after a confirmed single-line NTP declaration (%s)', (_condition, lines, value, line) => {
  const result = profile('arista-eos', 'hostname EOS1', 'ntp server 192.0.2.1', ...lines);
  expect(result.dns).toEqual({ values: [value], lines: [line] });
});

test('NX-OS leaves DNS unassessed when its VRF is removed', () => {
  const result = profile('cisco-nxos', 'vrf context M', '  ip name-server 192.0.2.53', 'no vrf context M');
  expect(result.dns).toBeNull();
  expect(result.issues?.dns?.lines).toEqual([3]);
});

test('EOS reads every DNS declaration following a projected NTP section', () => {
  const result = profile('arista-eos', 'hostname EOS1', 'ntp server 192.0.2.1',
    'ip name-server vrf MGMT 192.0.2.53', 'ip name-server vrf MGMT 192.0.2.54');
  expect(result.dns).toEqual({ values: ['192.0.2.53 vrf MGMT', '192.0.2.54 vrf MGMT'], lines: [3, 4] });
});

test('an exact EOS separator establishes DNS scope after an SNMP declaration', () => {
  const snmp = [
    'hostname EOS1', 'snmp-server group OPERATORS v3 priv',
    'snmp-server user monitor OPERATORS v3 auth sha synthetic-auth priv aes synthetic-priv',
  ];
  const separated = profile('arista-eos', ...snmp, '!', 'ip name-server 192.0.2.53');
  expect(separated.dns).toEqual({ values: ['192.0.2.53'], lines: [5] });
  const ambiguous = profile('arista-eos', ...snmp, '! comment', 'ip name-server 192.0.2.53');
  expect(ambiguous.dns).toBeNull();
  expect(ambiguous.issues?.dns?.lines).toEqual([5]);
  const indented = profile('arista-eos', ...snmp, '  ip name-server 192.0.2.53');
  expect(indented.dns).toBeNull();
});

test.each([
  ['cisco-nxos', 'use-vrf'],
  ['arista-eos', 'vrf'],
] as const)('%s withholds AAA evidence when a quoted key has an escaped terminator', (vendor, option) => {
  const result = profile(vendor, 'hostname Switch01',
    'radius-server host 192.0.2.1 key 0 "abc\\" ' + option + ' secret-canary');
  expect(result.aaa).toBeNull();
  expect(result.issues?.aaa?.lines).toEqual([2]);
  expect(JSON.stringify(result)).not.toContain('secret-canary');
});
