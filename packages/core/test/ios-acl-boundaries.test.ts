import { expect, test } from 'bun:test';
import { SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';

test.each([
  'access-list 10 deny any',
  'access-list 10 permit 10.0.0.0 0.255.255.255',
  'ACCESS-LIST 1300 PERMIT ANY',
  'access-list 1999 deny any',
])('confirms a global setting after %s without relaxing masking', (header) => {
  const doc = parsedDocument('cisco-ios', [
    'interface GigabitEthernet0/0', ' shutdown', header, 'ip nat inside source list 10 interface Loopback0 overload',
  ].join('\n'));
  const command = doc.statements().at(-1);
  if (!command) throw new Error('missing NAT command');
  expect(doc.uncertainTopLevel(command)).toBe(true);
  expect(doc.hasGlobalBoundary(command)).toBe(true);
});

test.each([
  'access-list 0 permit any', 'access-list 100 permit any', 'access-list 1299 deny any',
  'access-list 2000 deny any', 'access-list 10 permit any extra', 'access-list 10 permit',
  'access-list 10 permit 10.0.0.0 0.256.255.255', 'access-list 10 deny 999.0.0.0 0.0.0.0',
  'ip access-list standard SAFE', 'redundancy', 'ip vrf MGMT',
])('keeps flat commands attached to %s', (header) => {
  const doc = parsedDocument('cisco-ios', header + '\nhostname leaf');
  expect(doc.firstStatement()?.children[0]?.id).toBe('hostname leaf');
  const mixed = parsedDocument('cisco-ios', 'interface GigabitEthernet0/0\n  shutdown\n' + header + '\nhostname leaf');
  const line = mixed.byFirstWord('hostname')[0]!;
  expect(mixed.isTopLevel(line)).toBe(true);
  expect(mixed.hasGlobalBoundary(line)).toBe(false);
});

test('keeps a mixed body attached and masked after a complete ACL', () => {
  const doc = parsedDocument('cisco-ios', 'access-list 10 permit any\nhostname leaf\npassword example-value');
  expect(doc.firstStatement()?.children).toHaveLength(2);
  expect(SecretIndex.of(doc).maskedLine(2)).not.toContain('example-value');
});
