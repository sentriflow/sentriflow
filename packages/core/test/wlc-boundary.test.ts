import { expect, test } from 'bun:test';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const vendor = 'aruba-wlc';

test.each([
  'snmp-server trap wlsxAPDeauthContainment',
  'snmp-server trap coldStart',
  'snmp-server trap authenticationFailure',
  'SNMP-SERVER ENABLE TRAP',
  'controller-ip vlan 12',
  'vlan-name VLAN1315',
])('places a flat hostname after %s without losing masking uncertainty', header => {
  const doc = parsedDocument(vendor, 'interface vlan 1\n  shutdown\n' + header + '\nhostname leaf');
  const line = doc.byFirstWord('hostname')[0]!;
  expect(doc.hasGlobalBoundary(line)).toBe(true);
  expect(doc.uncertainTopLevel(line)).toBe(true);
  expectHiddenEverywhere(vendor, header + '\nhostname leaf\npassword example-private', ['example-private']);
});

test.each([
  'snmp-server trap',
  'snmp-server trap wlsxFake', 'snmp-server trap wlsx1',
  'snmp-server trap wlsxExample extra',
  'snmp-server community private',
  'controller-ip vlan 4095',
  'controller-ip vlan 0',
  'vlan-name example extra',
])('preserves ambiguous scope after %s', header => {
  const doc = parsedDocument(vendor, header + '\nhostname leaf');
  expect(doc.firstStatement()?.children[0]?.id).toBe('hostname leaf');
  const mixed = parsedDocument(vendor, 'interface vlan 1\n  shutdown\n' + header + '\nhostname leaf');
  const line = mixed.byFirstWord('hostname')[0]!;
  expect(mixed.isTopLevel(line)).toBe(true);
  expect(mixed.hasGlobalBoundary(line)).toBe(false);
});

test.each([
  'snmp-server community "examplePrivate"',
  'snmp-server host 192.0.2.1 version 1 examplePrivate udp-port 162',
  'snmp-server host 192.0.2.2 version 2c examplePrivate udp-port 162',
])('recognizes complete WLC SNMP settings for rules only (%s)', header => {
  const text = 'interface vlan 1\n  shutdown\n' + header + '\n!\nhostname leaf';
  const doc = parsedDocument(vendor, text);
  const line = doc.byFirstWord('hostname')[0]!;
  expect(doc.hasGlobalBoundary(line)).toBe(true);
  expect(doc.uncertainTopLevel(line)).toBe(true);
  expectHiddenEverywhere(vendor, text, ['examplePrivate']);
  const flat = parsedDocument(vendor, header + '\nhostname leaf');
  expect(flat.firstStatement()?.children[0]?.id).toBe('hostname leaf');
});

test.each([
  'snmp-server community "examplePrivate',
  'snmp-server community "examplePrivate" extra',
  'snmp-server host 192.0.2.256 version 2c examplePrivate udp-port 162',
  'snmp-server host 192.0.2.1 version 3 examplePrivate udp-port 162',
  'snmp-server host 192.0.2.1 version 2c udp-port 162',
  'snmp-server host 192.0.2.1 version 2c examplePrivate udp-port 162 extra',
])('retains uncertainty after unsupported SNMP syntax (%s)', header => {
  const doc = parsedDocument(vendor, 'interface vlan 1\n  shutdown\n' + header + '\nhostname leaf');
  expect(doc.hasGlobalBoundary(doc.byFirstWord('hostname')[0]!)).toBe(false);
});
