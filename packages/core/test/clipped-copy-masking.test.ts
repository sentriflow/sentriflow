import { expect, test } from 'bun:test';
import { ConfigDocument, SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';

const marker = 'example-private';
const password = 'password AAA ' + marker;
for (const [vendor, header] of [
  ['cisco-ios', 'access-list 10 permit any'],
  ['arista-eos', 'aaa authorization exec default local'],
  ['aruba-wlc', 'snmp-server enable trap'],
] as const) {
  for (const padding of [[], ['interface Ethernet1', '  shutdown']]) {
    test(vendor + ' masks a detached virtual root at offset ' + (padding.length + 1), () => {
      const lines = [...padding, header, 'hostname leaf', 'exit', password];
      const doc = parsedDocument(vendor, lines.join('\n'));
      const startLine = padding.length + 1;
      const last = lines.length - 1;
      expect(SecretIndex.of(doc).maskedLine(last)).not.toContain(marker);
      for (const schema of [doc.vendor, undefined]) {
        for (const source of [
          { startLine, text: lines.slice(startLine).join('\r\n') },
          { startLine },
          { text: doc.text },
          {},
        ]) {
          for (const selected of [
            doc.roots.filter(n => n.type === 'virtual_root'),
            doc.topLevel().filter(n => n.loc.startLine >= startLine),
            doc.topLevel().slice(-1),
          ]) {
            const roots = structuredClone(selected);
            const copy = ConfigDocument.from({ roots, vendor: schema, ...source });
            const node = copy.byFirstWord('password')[0]!;
            const index = SecretIndex.of(copy);
            expect(index.maskedId(node)).not.toContain(marker);
            expect(index.maskedLine(last)).not.toContain(marker);
            const result = index.maskResult({
              ruleId: 'T-CLIP', passed: false, level: 'warning', nodeId: node.id, loc: node.loc,
              message: password, remediation: password,
            }, node);
            expect(JSON.stringify(result)).not.toContain(marker);
          }
        }
      }
    });
  }
}

test('a known section resets missing prefix context and comments do not create a gap', () => {
  const doc = parsedDocument('cisco-nxos', 'hostname leaf\ninterface Ethernet1\n  shutdown\n!\npassword complexity');
  const copy = ConfigDocument.from({
    roots: structuredClone(doc.roots.slice(1)), vendor: doc.vendor, startLine: 1,
    text: 'interface Ethernet1\n  shutdown\n!\npassword complexity',
  });
  expect(SecretIndex.of(copy).maskedLine(4)).toBe('password complexity');
});

test.each([
  ['huawei-vrp', 'password complexity', 'password complexity'],
  ['extreme-voss', 'password default-lockout-retries 3', 'password **** 3'],
])('vendor comments do not imply an omitted section on %s', (vendor, setting, expected) => {
  const doc = parsedDocument(vendor, '#\n' + setting);
  expect(SecretIndex.of(doc).maskedLine(1)).toBe(expected);
});
