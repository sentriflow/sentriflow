import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';

test.each([
  ['arista-eos', 'spanning-tree mode mstp', 'hostname leaf'],
  ['arista-eos', 'ip virtual-router mac-address 0200.0000.0001', 'ip routing'],
  ['arista-eos', 'aaa authentication login default local', 'no ip routing'],
  ['cisco-ios', 'snmp-server view SAFE iso included', 'hostname leaf'],
  ['cisco-ios', 'ip prefix-list EDGE permit 192.0.2.0/24', 'ip routing'],
  ['huawei-vrp', 'vlan batch 10 20', 'sysname leaf'],
  ['huawei-vrp', 'dhcp enable', 'stelnet server enable'],
  ['aruba-wlc', 'ntp server 192.0.2.1 iburst', 'hostname leaf'],
])('rule placement after %s %s preserves legacy uncertainty', (vendor, header, command) => {
  const doc = parsedDocument(vendor, header + '\r\n' + command + '\r\n');
  const line = doc.topLevel()[1]!;
  expect(doc.hasGlobalBoundary(line)).toBe(true);
  expect(doc.uncertainTopLevel(line)).toBe(true);
  const excerpt = ConfigDocument.from({ vendor: doc.vendor, roots: doc.roots.slice(1) });
  expect(excerpt.hasGlobalBoundary(line)).toBe(false);
  expect(doc.hasGlobalBoundary(structuredClone(line))).toBe(false);
});

test('an empty global header cannot own a following command across comments', () => {
  const text = 'spanning-tree mode mstp\n!\npassword all\ninterface Ethernet1\n  shutdown';
  const doc = parsedDocument('arista-eos', text);
  const password = doc.byFirstWord('password')[0]!;
  expect(doc.hasGlobalBoundary(password)).toBe(true);
  expect(doc.uncertainTopLevel(password)).toBe(true);
  expect(SecretIndex.of(doc).maskedId(password)).toBe('password ****');
  expect(doc.hasGlobalBoundary(doc.byFirstWord('shutdown')[0]!)).toBe(false);
});

test('omitting an intervening interface cannot extend certainty', () => {
  const text = 'spanning-tree mode mstp\ninterface Ethernet1\n  shutdown\n!\npassword all';
  const doc = parsedDocument('arista-eos', text);
  const roots = doc.roots.filter(node => !node.id.startsWith('interface '));
  const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(copy.hasGlobalBoundary(copy.byFirstWord('password')[0]!)).toBe(false);
});

test('a missing initial section prevents certainty even when the legacy guess disappears', () => {
  const text = 'interface Ethernet1\n!\npassword all\ninterface Ethernet2\n  shutdown';
  const doc = parsedDocument('arista-eos', text);
  const roots = doc.roots.filter(node => node.type === 'virtual_root');
  const copy = ConfigDocument.from({ roots, text, vendor: doc.vendor });
  expect(copy.hasGlobalBoundary(copy.byFirstWord('password')[0]!)).toBe(false);
});

test('placement requires matching source and can be queried before metadata arrives', () => {
  const text = 'spanning-tree mode mstp\nhostname edge';
  const original = parsedDocument('arista-eos', text);
  const roots = structuredClone(original.roots);
  const doc = ConfigDocument.of(roots);
  const host = doc.byFirstWord('hostname')[0]!;
  expect(doc.hasGlobalBoundary(host)).toBe(false);
  ConfigDocument.from({ roots, text, vendor: original.vendor });
  expect(doc.hasGlobalBoundary(host)).toBe(true);
  const wrong = ConfigDocument.from({ roots: structuredClone(roots), text: '!\n!', vendor: original.vendor });
  expect(wrong.hasGlobalBoundary(wrong.byFirstWord('hostname')[0]!)).toBe(false);
});

test('a detached nested section and a projected indented command lack boundary evidence', () => {
  const bgp = parsedDocument('arista-eos', 'router bgp 64512\n  address-family ipv4');
  const roots = structuredClone(bgp.roots[0]!.children);
  const copy = ConfigDocument.from({ roots, text: bgp.text, vendor: bgp.vendor });
  expect(copy.hasGlobalBoundary(roots[0]!)).toBe(false);
  const ntp = parsedDocument('arista-eos', 'ntp server 10.0.0.1\n  password all');
  expect(ntp.hasGlobalBoundary(ntp.byFirstWord('password')[0]!)).toBe(false);
});

test('a truncated header cannot establish a global boundary', () => {
  const header = 'vlan batch ' + '1'.repeat(16384 - 'vlan batch '.length) + ' broken';
  const doc = parsedDocument('huawei-vrp', header + '\nsysname EDGE');
  expect(doc.hasGlobalBoundary(doc.byFirstWord('sysname')[0]!)).toBe(false);
});

test.each([
  ['cisco-ios', 'interface Ethernet1\n shutdown\nline vty 0 4\n!\n!\nend'],
  ['huawei-vrp', 'user-interface vty 0 4\n#\nreturn'],
  ['aruba-aosswitch', 'interface 1\n   no ip address\n   exit'],
])('%s mode exits cannot establish global placement', (vendor, text) => {
  const doc = parsedDocument(vendor, text);
  const last = doc.statements().at(-1)!;
  expect(last.id).toMatch(/^(end|return|exit)$/);
  expect(doc.hasGlobalBoundary(last)).toBe(false);
});
