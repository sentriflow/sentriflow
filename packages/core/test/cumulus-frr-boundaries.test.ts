import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

const prefix = ['iface swp1', '  address 192.0.2.2/24'];
const user = 'username cumulus nopassword';
const route = 'ip route 1.1.1.1/24 10.0.0.1 100';

test.each([
  ['hostname D-Cumulus', user],
  ['frr version 4.0+cl3.7.14u1', route],
  ['frr version 8.5.2', route],
])('confirms top-level scope after %s while keeping masking conservative', (header, command) => {
  const doc = parsedDocument('cumulus-linux', [...prefix, header, command].join('\r\n'));
  const node = doc.statements().at(-1);
  if (!node) throw new Error('missing FRR command');
  expect(doc.isTopLevel(node)).toBe(true);
  expect(doc.uncertainTopLevel(node)).toBe(true);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
});

test.each(['hostname leaf extra', 'hostname -', 'frr version 4.0 extra', 'frr version test'])(
  'leaves the command after %s uncertain', (header) => {
    const doc = parsedDocument('cumulus-linux', [...prefix, header, route].join('\n'));
    const node = doc.statements().at(-1);
    if (!node) throw new Error('missing route');
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  },
);

test('keeps flat FRR bodies attached to their headers', () => {
  const doc = parsedDocument('cumulus-linux', ['hostname leaf', user, 'frr version 4.0+cl3u8', route].join('\n'));
  const [host, account, version, network] = doc.statements();
  if (!account || !network) throw new Error('missing FRR body');
  expect(host?.children).toEqual([account]);
  expect(version?.children).toEqual([network]);
});
