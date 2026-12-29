import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import {
  analyzeConsistency, evaluateConsistencyPolicy, expectedNoticeModes, extractConsistency, formatConsistency,
  getVendor, normaliseNotice, noticeKeysFor, noticeTemplate, parseConsistencyPolicy, scan, type ConsistencyDevice,
} from '../src';

test('notice normalization preserves legal wording and rejects oversized and unsafe text', () => {
  expect(normaliseNotice('\r\n  Access \r\n denied.\t\r\n\r\n')).toBe('  Access\n denied.');
  for (const text of ['   ', 'a'.repeat(65_537), 'a\u001b[0m', 'a\u202eb']) expect(normaliseNotice(text)).toBeUndefined();
  const banner = 'Sécurité\nAccess restricted';
  expect(noticeKeysFor(banner).exact).toBe('sha256:' + createHash('sha256').update(banner).digest('hex'));
  expect(noticeKeysFor(banner).exact).not.toEqual(noticeKeysFor(banner.toLowerCase()).exact);
});

test('hostname and labelled field masks only replace bounded tokens and keep literal syntax distinct', () => {
  expect(noticeTemplate('edge. edge-2 edge.example\nSite: LON\nOwner: LON\nAsset ID = A-1\nLocation: North Wing',
    'hostname+fields', 'edge')).toBe('{{hostname}}. edge-2 edge.example\nSite: {{field}}\nOwner: LON\nAsset ID = {{field}}\nLocation: North Wing');
  expect(noticeTemplate('Site: A1\nfield', 'hostname+fields', 'field')).toBe('Site: {{field}}\n{{hostname}}');
  expect(noticeTemplate('{{hostname}}', 'hostname', 'edge')).not.toBe(noticeTemplate('edge', 'hostname', 'edge'));
  expect(noticeTemplate('Switch edge', 'hostname')).toBe('Switch edge');
});

test('trusted text stays in the observer, selected comparison is explicit and a wrong analysis mode cannot pass CI', () => {
  const devices: ConsistencyDevice[] = [];
  for (const host of ['alpha', 'beta', 'gamma']) {
    const body = 'Private warning for ' + host + '\nLocation: site-' + host;
    const text = 'version 17.9\nhostname ' + host + '\nbanner login ^C\n' + body + '\n^C\nend';
    const { document } = scan(text, { vendor: getVendor('cisco-ios'), rules: { forVendor: () => [] } });
    const observed: string[] = [];
    const profile = extractConsistency(document!, 'cisco-ios', (_dimension, _key, value) => observed.push(value));
    expect(observed).toEqual([body]);
    devices.push({ vendor: 'cisco-ios', deviceId: host, profile });
  }
  const exact = analyzeConsistency(devices);
  expect(exact.groups[0]!.checks.find(c => c.dimension === 'loginBanner')?.variants.length).toBe(3);
  const digest = devices[0]!.profile!.loginBanner!.noticeKeys!['hostname+fields']!;
  const policy = parseConsistencyPolicy(JSON.stringify({ version: 1, vendor: 'cisco-ios', expected: { loginBanner: [digest] } }));
  const matched = analyzeConsistency(devices, { 'cisco-ios': expectedNoticeModes(policy.expected) });
  expect(evaluateConsistencyPolicy(matched, policy).status).toBe('pass');
  expect(evaluateConsistencyPolicy(exact, policy).status).toBe('incomplete');
  expect(JSON.stringify([devices, exact, matched, policy, formatConsistency(matched)])).not.toContain('Private warning');
  expect(formatConsistency(matched)).not.toContain(digest);
});

test('rejects raw banners, unsupported settings, malformed digests and arbitrary free text in policies', () => {
  for (const expected of [{ loginBanner: ['Private warning'] }, { loginBanner: ['sha256:123'] },
    { loginBanner: ['sha256+wildcard:' + '0'.repeat(64)] }, { sshCrypto: [] }, { snmpSecurity: ['community PRIVATE'] }]) {
    expect(() => parseConsistencyPolicy(JSON.stringify({ version: 1, vendor: 'cisco-ios', expected }))).toThrow();
  }
});
