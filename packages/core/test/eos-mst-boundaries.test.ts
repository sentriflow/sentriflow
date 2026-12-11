import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

function boundary(header: string) {
  const text = ['interface Ethernet1', '   shutdown', header, '!', 'username operator privilege 1'].join('\r\n');
  const doc = parsedDocument('arista-eos', text);
  const user = doc.byFirstWord('username')[0]!;
  expect(doc.uncertainTopLevel(user)).toBe(true);
  return doc.hasGlobalBoundary(user);
}

test.each([
  'spanning-tree mst 0 priority 4096',
  'SPANNING-TREE MST 0 PRIORITY 16384',
  'spanning-tree mst 0 priority 61440',
  'aaa authorization exec default local',
  'aaa authentication policy local allow-nopassword-remote-login',
])('a complete EOS setting confirms the next flat command after %s', header => {
  expect(boundary(header)).toBe(true);
});

test.each([
  'spanning-tree mst 0 priority 4097',
  'spanning-tree mst 0 priority 65536',
  'spanning-tree mst configuration',
  'spanning-tree mst 0 priority 4096 extra',
  'aaa authentication policy local',
  'aaa authorization exec default local extra',
  'aaa group server radius EXAMPLE',
])('does not trust a partial, malformed or block setting after %s', header => {
  expect(boundary(header)).toBe(false);
});
