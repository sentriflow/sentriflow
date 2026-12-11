import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const prefix = 'interface Ethernet1\n shutdown\n';
const peers = [
  ['crypto map VPN 10 ipsec-isakmp dynamic DYN', 'crypto dynamic-map DYN 10', ' match address ACL\n set transform-set TS\n set pfs group2'],
  ['crypto isakmp key example address 192.0.2.1 255.255.255.255', 'crypto keyring VPN', '  pre-shared-key address 192.0.2.1 key example\n  local-address 192.0.2.2'],
];

test.each(peers)('IOS verifies a complete peer after %s', (header, peer, body) => {
  const text = prefix + [header, '!', peer, body, '!'].join('\n');
  const doc = parsedDocument('cisco-ios', text);
  const node = doc.topLevel().at(-1)!;
  expect(doc.uncertainTopLevel(node)).toBe(true);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
  for (const source of [text.replace(body, ' unknown'), text.slice(0, -1), text.replace(header, header + ' extra')]) {
    const bad = parsedDocument('cisco-ios', source);
    expect(bad.hasGlobalBoundary(bad.topLevel().at(-1)!)).toBe(false);
  }
  expect(ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace(body, ' unknown') })
    .hasGlobalBoundary(node)).toBe(false);
});

test('IOS requires independent global syntax after an empty certificate chain', () => {
  const text = prefix + 'crypto pki certificate chain CA\n!\ndiagnostic bootup level minimal\nspanning-tree extend system-id\npassword example';
  const doc = parsedDocument('cisco-ios', text);
  expect(doc.topLevel().slice(-3).map(n => doc.hasGlobalBoundary(n))).toEqual([true, true, false]);
});

test('IOS peer evidence stops before an incomplete map and cannot expose a flat key', () => {
  const text = prefix + [
    'crypto map VPN 10 ipsec-isakmp dynamic DYN', '!',
    'crypto dynamic-map DYN 10', ' match address ACL', ' set transform-set TS', '!',
    'crypto dynamic-map DYN 20', ' match address ACL', '!',
    'crypto dynamic-map DYN 30', ' match address ACL', ' set transform-set TS', '!',
    'pre-shared-key address 192.0.2.1 key example',
  ].join('\n');
  const doc = parsedDocument('cisco-ios', text);
  expect(doc.topLevel().slice(-4).map(n => doc.hasGlobalBoundary(n))).toEqual([true, false, false, false]);
});

test('a noncontiguous ISAKMP mask cannot establish scope', () => {
  const text = prefix + 'crypto isakmp key example address 192.0.2.1 255.0.255.0\n!\ncrypto keyring VPN\n' +
    '  pre-shared-key address 192.0.2.1 key example\n  local-address 192.0.2.2\n!';
  const doc = parsedDocument('cisco-ios', text);
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});
