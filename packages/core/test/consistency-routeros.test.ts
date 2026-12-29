import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { ConfigDocument, extractConsistency, getVendor, SchemaAwareParser } from '../src';

const vendorId = 'mikrotik-routeros';

function profile(...lines: string[]) {
  const vendor = getVendor(vendorId);
  const parser = new SchemaAwareParser({ vendor });
  const text = lines.join('\n');
  const roots = parser.parse(text);
  const document = ConfigDocument.from({ roots, text, vendor, inputFormat: parser.getInputFormat(), warnings: parser.getWarnings() });
  return extractConsistency(document, vendorId)!;
}

const empty = { values: [], lines: [] };

test('reads RouterOS 7 path headers, terse lines and wrapped exports', () => {
  const result = profile(
    '# RouterOS 7.20',
    '/system identity',
    'set name="Edge01"',
    '/system ntp client',
    'set enabled=yes vrf=Mgmt',
    '/system ntp client servers',
    'add address=TIME.Example. comment="disabled=yes address=irrelevant.example"',
    'add address=unselected.example disabled=yes',
    '/ip/dns/set servers="192.0.2.53,2001:DB8::53@Mgmt" \\',
    '  allow-remote-requests=yes',
    '/system logging action',
    'set [ find name=remote ] remote=192.0.2.21 remote-port=514',
    'add name=log-sec target=remote remote=LOG.Example. remote-port=5514 remote-protocol=tcp vrf=Mgmt',
    '/radius add address=192.0.2.11@Mgmt service=login authentication-port=1812 accounting-port=1813 secret="cred-canary"',
    '/radius',
    'add address=192.0.2.12 disabled=yes service=login secret=disabled-canary',
    '/ip dns static',
    'add name=time.example address=192.0.2.54',
  );
  expect(result).toMatchObject({
    hostname: 'Edge01',
    ntp: { values: ['time.example vrf Mgmt'], lines: [7] },
    dns: { values: ['192.0.2.53', '2001:db8:0:0:0:0:0:53 vrf Mgmt'], lines: [9] },
    syslog: { values: ['192.0.2.21', 'log.example tcp 5514 vrf Mgmt'], lines: [12, 13] },
    aaa: { values: ['radius 192.0.2.11 auth-port 1812 acct-port 1813 vrf Mgmt'], lines: [14] },
    managementAcl: null,
  });
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('reads RouterOS 6 NTP addresses, a default logging action and a DNS update', () => {
  const result = profile(
    '# RouterOS 6.49',
    '/system identity set name=Branch03',
    '/system ntp client',
    'set enabled=yes primary-ntp=192.0.2.10 secondary-ntp=0.0.0.0 server-dns-names=POOL.Example.',
    '/ip dns',
    'set servers=192.0.2.53',
    'set servers=192.0.2.54',
    '/system logging action set 3 remote=192.0.2.21 remote-port=5514',
    '/radius',
    'add address=192.0.2.11 service=login secret=cred-canary',
  );
  expect(result).toMatchObject({
    hostname: 'Branch03',
    ntp: { values: ['192.0.2.10', 'pool.example'], lines: [4] },
    dns: { values: ['192.0.2.54'], lines: [7] },
    syslog: { values: ['192.0.2.21 udp 5514'], lines: [8] },
    aaa: { values: ['radius 192.0.2.11'], lines: [10] },
    managementAcl: null,
  });
});

test('reads configured services and ignores unrelated properties in the RouterOS 7 fixture', () => {
  const config = readFileSync(new URL('./fixtures/mikrotik-routeros/basic-config.txt', import.meta.url), 'utf8');
  const result = profile(config);
  expect(result).toMatchObject({
    hostname: 'EDGE-ROUTER-01',
    ntp: { values: ['pool.ntp.org'], lines: [15] },
    dns: { values: ['8.8.4.4', '8.8.8.8'], lines: [32] },
    syslog: empty,
    aaa: empty,
    managementAcl: null,
  });
});

test('marks unsupported DNS transport, logging selectors, NTP commands and RadSec without exposing values', () => {
  const result = profile(
    '/system identity',
    'set name="A1"',
    'set name="B2"',
    '/ip dns',
    'set use-doh-server="https://dns.example/path/doh-canary"',
    '/system ntp client servers',
    'remove [ find address=time.example ]',
    '/system logging action',
    'set [ find default=yes ] remote=192.0.2.21',
    '/radius',
    'add address=192.0.2.11 protocol=radsec secret="radius-canary"',
  );
  expect(result.hostname).toBeUndefined();
  expect(result.issues?.ntp?.lines).toEqual([7]);
  expect(result.issues?.dns?.lines).toEqual([5]);
  expect(result.issues?.syslog?.lines).toEqual([9]);
  expect(result.issues?.aaa?.lines).toEqual([11]);
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('ignores nonremote logging actions and reports malformed property writes as unassessed', () => {
  const result = profile(
    '/ip dns',
    'set servers=192.0.2.53 servers=192.0.2.54',
    '/system logging action',
    'set disk disk-file-name="target=remote remote=canary.example"',
    'set remote remote=0.0.0.0',
    '/radius',
    'add address=192.0.2.11 secret="unclosed-canary',
  );
  expect(result.syslog).toEqual(empty);
  expect(result.dns).toBeNull();
  expect(result.issues?.dns?.lines).toEqual([2]);
  expect(result.aaa).toBeNull();
  expect(result.issues?.aaa?.lines).toEqual([7]);
  expect(JSON.stringify(result)).not.toContain('canary');
});

test('leaves pathless RouterOS commands unassessed', () => {
  const result = profile('set servers=192.0.2.53', '/system identity', 'set name=Edge');
  expect(result.hostname).toBeUndefined();
  expect(result.dns).toBeNull();
  expect(result.issues?.dns?.lines).toEqual([1]);
});

test.each([
  ['brace', 'add name=script source={', '}'],
  ['quote', 'add name=script source="', '"'],
])('puts a path inside a script %s outside the evidence', (_kind, opener, closer) => {
  const result = profile('/system script', opener, '/ip dns set servers=192.0.2.1', closer);
  expect(result.dns).toBeNull();
  expect(result.issues?.dns?.lines).toEqual([3]);
});

test('marks an unknown RouterOS logging action target unassessed', () => {
  const result = profile('/system logging action', 'add name=log01 remote=192.0.2.1 target=remtoe');
  expect(result.syslog).toBeNull();
  expect(result.issues?.syslog?.lines).toEqual([2]);
});

test('reports incomplete RouterOS exports without echoing their error text', () => {
  const result = profile(
    '# RouterOS 7.20',
    '/system identity set name=Edge',
    '#error exporting "/ip/dns" (error-text-canary)',
    '/radius add address=192.0.2.11',
  );
  expect(result.hostname).toBeUndefined();
  for (const dim of ['dns', 'ntp', 'syslog', 'aaa'] as const) {
    expect(result[dim]).toBeNull();
    expect(result.issues?.[dim]?.lines).toEqual([3]);
  }
  expect(JSON.stringify(result)).not.toContain('error-text-canary');
});
