import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

const acl = ['ip access-list BASE', '  10 permit ip any any', 'ipv6 access-list EDGE'];
const filters = [
  'ip as-path access-list TRANSIT seq 10 permit "_64512_"',
  'ip community-list expanded RANGE seq 20 permit "_64512:1[0-9][0-9][0-9][0-9]_"',
  'ip community-list standard LOCAL seq 30 permit 64512:10 64512:20',
  'ip community-list standard LOCAL seq 40 permit 64512:30',
];

test.each(['\n', '\r\n'])('NX-OS BGP filters after IPv6 ACLs supply rule evidence only (%j)', eol => {
  const doc = parsedDocument('cisco-nxos', [...acl, ...filters].join(eol));
  const nodes = doc.topLevel().slice(-4);
  expect(nodes.map(node => node.id)).toEqual(filters);
  expect(nodes.map(node => doc.uncertainTopLevel(node))).toEqual(filters.map(() => true));
  expect(nodes.map(node => doc.hasGlobalBoundary(node))).toEqual(filters.map(() => true));
});

test.each([
  '10 permit ipv6 any any', 'remark LOCAL', 'ip as-path access-list TRANSIT seq 0 permit "_64512_"',
  'ip as-path access-list TRANSIT seq 10 permit "_64512_', 'ip community-list standard LOCAL seq 1 permit 1:65536',
  'ip community-list expanded RANGE seq 20 permit "_64512:1[9-0][0-9][0-9][0-9]_"',
])('NX-OS stops BGP evidence at %s', invalid => {
  const doc = parsedDocument('cisco-nxos', [...acl, invalid, ...filters].join('\n'));
  expect(doc.topLevel().slice(-4).map(node => doc.hasGlobalBoundary(node))).toEqual(filters.map(() => false));
});
