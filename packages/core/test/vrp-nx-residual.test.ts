import { expect, test } from 'bun:test';
import { SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';

const nx = 'cisco-nxos';
const vrp = 'huawei-vrp';
const prefix = ['interface Ethernet1', ' description uplink'];
const acl = 'ip access-list TIME_SOURCES';

test('NX-OS NTP commands carry their own scope evidence up to the first unverified line', () => {
  const commands = [
    'ntp access-group match-all', 'ntp access-group peer TIME_SOURCES',
    'ntp access-group query-only QUERIES', 'ntp access-group serve CLIENTS',
    'ntp access-group serve-only OTHER', 'ntp authenticate', 'ntp authentication-key 42 md5 example-marker',
  ];
  const lines = [...prefix, acl, ...commands, 'ntp authentication-key 0 md5 invalid-marker', 'ntp authenticate'];
  const doc = parsedDocument(nx, lines.join('\r\n'));
  const nodes = doc.byFirstWord('ntp');
  expect(nodes.map((node) => doc.hasGlobalBoundary(node))).toEqual([...commands.map(() => true), false, false]);
  expect(nodes.every((node) => doc.uncertainTopLevel(node))).toBe(true);
  expect(SecretIndex.of(doc).maskedLine(lines.length - 3)).not.toContain('example-marker');
  expect(SecretIndex.of(doc).maskedLine(lines.length - 2)).not.toContain('invalid-marker');
});

test('VRP drop profiles are independent of a preceding DiffServ domain', () => {
  const doc = parsedDocument(vrp, [...prefix, 'diffserv domain default', '#', 'drop-profile default', 'description local'].join('\n'));
  expect(doc.statements().slice(-2).map((node) => doc.hasGlobalBoundary(node))).toEqual([true, false]);
});

test.each([
  [nx, acl, 'ntp access-group peer'],
  [nx, acl, 'ntp access-group match-all extra'],
  [nx, acl, 'ntp authenticate extra'],
  [nx, 'ip access-list TIME extra', 'ntp authenticate'],
  [nx, 'line vty', 'ntp authenticate'],
  [vrp, 'diffserv domain default', 'drop-profile default extra'],
  [vrp, 'diffserv domain default', ' drop-profile default'],
  [vrp, 'stack', 'drop-profile default'],
])('leaves ambiguous %s scope after %s for %s', (vendor, header, command) => {
  const doc = parsedDocument(vendor, [...prefix, header, command].join('\n'));
  const node = doc.statements().at(-1);
  if (!node) throw new Error('missing command');
  expect(doc.hasGlobalBoundary(node)).toBe(false);
});
