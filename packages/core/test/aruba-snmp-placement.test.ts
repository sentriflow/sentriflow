import { ConfigDocument, SecretIndex } from '../src';
import { expect, test } from 'bun:test';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const cx = 'aruba-aoscx';
const aos = 'aruba-aosswitch';
const route = 'ip route 0.0.0.0/0 192.0.2.1';
const https = 'https-server vrf default';
const trap = 'snmp-server host 192.0.2.2 trap version v2c community ExampleCommunity';
const host = 'snmp-server host 192.0.2.2 community "ExampleCommunity" trap-level critical';
const community = 'snmp-server community "ExampleCommunity" operator';
const user = 'snmpv3 user "monitor" auth sha "ExampleAuth" priv aes "ExamplePriv"';
const engine = 'snmpv3 engineid "80:00:00:0b:03:01:02:03:04:05:06:07"';

function config(vendor: string, ...lines: string[]): string {
  const body = vendor === cx ? 'interface 1/1/1\n  no shutdown' : 'vlan 10\n  name "staff"\n  exit';
  return [body, ...lines].join('\n');
}

test.each([
  [cx, trap, route], [cx, 'snmp-server community ExampleCommunity', route],
  [aos, host, user], [aos, community, user], [aos, host, engine],
])('rule evidence after %s %s for %s preserves credential masking', (vendor, header, peer) => {
  const text = config(vendor, header, peer);
  const doc = parsedDocument(vendor, text);
  const node = doc.topLevel().at(-1)!;
  expect(node.id).toBe(peer);
  expect(doc.uncertainTopLevel(node)).toBe(true);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
  expectHiddenEverywhere(vendor, text, peer === user ? ['ExampleCommunity', 'ExampleAuth', 'ExamplePriv'] : ['ExampleCommunity']);
  const omitted = doc.byFirstWord('snmp-server')[0]!;
  const clipped = ConfigDocument.from({ roots: doc.roots.filter(root => root !== omitted), vendor: doc.vendor, text });
  expect(clipped.hasGlobalBoundary(node)).toBe(false);
  expect(SecretIndex.of(clipped).maskedLine(omitted.loc.startLine)).not.toContain('ExampleCommunity');
});

test('CX allows a global HTTPS setting after a complete default route', () => {
  const doc = parsedDocument(cx, config(cx, 'snmp-server community <removed>', route, '!', https));
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(true);
});

test.each([
  [cx, trap.replace('192', '999'), route], [cx, trap, route.replace('192', '999')],
  [cx, trap, route + ' extra'], [aos, community, user.slice(0, -1)],
  [aos, host, engine.replace('80', 'zz')], [aos, host + ' extra', user],
])('reject incomplete evidence in %s %s %s', (vendor, header, peer) => {
  const doc = parsedDocument(vendor, config(vendor, header, peer));
  expect(doc.hasGlobalBoundary(doc.topLevel().at(-1)!)).toBe(false);
});

test.each(['ciphertext', 'password', 'encrypted'])('SNMPv3 masks %s in either credential slot', value => {
  expectHiddenEverywhere(aos, user.replace('ExampleAuth', value), [value, 'ExamplePriv']);
  expectHiddenEverywhere(aos, user.replace('ExamplePriv', value), ['ExampleAuth', value]);
});

test.each([
  [cx, 'snmp-server community ExampleCommunity'], [cx, trap], [aos, host], [aos, community],
])('SNMP community operands in %s stay masked except defaults', (vendor, line) => {
  expectHiddenEverywhere(vendor, line.replace('ExampleCommunity', 'Secret'), ['Secret']);
  expectHiddenEverywhere(vendor, line.replace('ExampleCommunity', 'public'), [], ['public']);
});

test.each(['a!', 'x@', '$h', '!!', 'r=0'])('short community %s stays hidden on every path', value => {
  for (const [vendor, line] of [[cx, 'snmp-server community ExampleCommunity'], [cx, trap], [aos, host], [aos, community]] as const) {
    expectHiddenEverywhere(vendor, line.replace('ExampleCommunity', value), [value]);
  }
});

test('an opening quote protects the entire community including spaces', () => {
  expectHiddenEverywhere(aos, community.replace('ExampleCommunity', 'aa bb'), ['aa bb']);
});
