import { describe, expect, test } from 'bun:test';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

for (const [vendor, header, child] of [
  ['arista-eos', 'system l1', 'unsupported speed action error'],
  ['aruba-wlc', 'firewall', 'session-idle-timeout 16'],
] as const) {
  describe(vendor + ' ' + header, () => {
    test.each(['\n', '\r\n'])('confirms an indented body with %j lines', (eol) => {
      const prefix = vendor === 'arista-eos' ? 'spanning-tree mode mstp' : 'ntp server 192.0.2.1';
      const doc = parsedDocument(vendor, ['interface Ethernet1', '   shutdown', prefix, '!', header,
        '   ' + child, '!', 'hostname example-leaf'].join(eol));
      const block = doc.topLevel().find(node => node.id === header);
      if (!block) throw new Error('missing block');
      expect(doc.hasGlobalBoundary(block)).toBe(true);
      expect(doc.uncertainTopLevel(block)).toBe(true);
      expect(block?.children.map(node => node.id)).toEqual([child]);
      expect(doc.roots.some(node => node.type === 'virtual_root' && node.children.some(child => child.id === 'hostname example-leaf'))).toBe(true);
    });

    test('preserves ambiguous password operands across the new section', () => {
      for (const gap of ['', '!\n']) {
        expectHiddenEverywhere(vendor, 'interface Ethernet1\n' + header + '\n   ' + child +
          '\n' + gap + 'password AAA example-marker', ['example-marker']);
      }
    });

    test('keeps flat community operands in SNMP scope', () => {
      expectHiddenEverywhere(vendor, 'snmp-server view SAFE iso included\n' + header +
        '\ncommunity example-marker', ['example-marker']);
    });

    test('keeps credentials masked inside and after the block', () => {
      expectHiddenEverywhere(vendor, header + '\n   password example-inside\n!\npassword example-after',
        ['example-inside', 'example-after']);
    });
  });
}
