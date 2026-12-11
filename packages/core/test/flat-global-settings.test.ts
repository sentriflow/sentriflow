import { describe, expect, test } from 'bun:test';
import { ConfigDocument, getVendor, SecretIndex } from '../src';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { parsedDocument } from './helpers/every-path';

const marker = 'example-setting-value';

describe.each([
  ['cisco-ios', 'snmp-server view SAFE iso included', 'hostname leaf', 'ip routing', 'exit'],
  ['arista-eos', 'spanning-tree mode mstp', 'hostname leaf', 'ip routing', 'exit'],
  ['huawei-vrp', 'vlan batch 10 20', 'sysname leaf', 'stelnet server enable', 'quit'],
  ['cisco-ios', 'snmp-server view SAFE iso included', 'hostname leaf', 'no ip routing', 'exit'],
  ['arista-eos', 'spanning-tree mode mstp', 'hostname leaf', 'no ip routing', 'exit'],
  ['huawei-vrp', 'vlan batch 10 20', 'sysname leaf', 'undo stelnet server enable', 'quit'],
])('%s flat global settings after %s with %s and %s', (vendor, header, name, setting, exit) => {
  test('keeps the setting global even without a device name', () => {
    const doc = parsedDocument(vendor, [header, setting].join('\n'));
    expect(doc.topLevel().map((node) => node.id)).toEqual([header, setting]);
    expect(doc.firstStatement()?.children).toEqual([]);
  });

  test.each([[name, setting], [setting, name]])('keeps %s and %s together at top level', (first, second) => {
    const lines = [header, first, second, 'interface Ethernet1'];
    const doc = parsedDocument(vendor, lines.join('\n'));
    expect(doc.topLevel().map((node) => node.id)).toEqual(lines);
    expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', loc: { startLine: 1, endLine: 2 } });
  });

  test('preserves the source order of opposite settings around a device name', () => {
    const opposite = /^(?:no |undo )/.test(setting)
      ? setting.replace(/^(?:no |undo )/, '')
      : (vendor === 'huawei-vrp' ? 'undo ' : 'no ') + setting;
    const lines = [header, setting, name, opposite];
    const doc = parsedDocument(vendor, lines.join('\n'));
    expect(doc.topLevel().map((node) => node.id)).toEqual(lines);
  });

  test.each([setting + ' extra', ' ' + setting, 'password AAA ' + marker])(
    'keeps an ambiguous body ending in %s on the copied section', (last) => {
      const text = [header, name, setting, last].join('\n');
      const original = parsedDocument(vendor, text);
      const roots = structuredClone(original.roots.filter((node) => node.type === 'section'));
      const copy = ConfigDocument.from({ roots, vendor: original.vendor, text });
      expect(copy.firstStatement()?.children[0]?.id).toBe(name);
      expect(SecretIndex.of(copy).maskedLine(3)).not.toContain(marker);
    },
  );

  test.each([true, false])('the setting retains uncertainty without the header or name (vendor %j)', (supplied) => {
    const lines = [header, name, setting, exit, 'password AAA ' + marker];
    const original = parsedDocument(vendor, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.type === 'virtual_root'));
    for (const root of roots) root.children = root.children.filter((node) => node.loc.startLine >= 2);
    const copy = ConfigDocument.from({
      roots, ...(supplied ? { vendor: original.vendor } : {}), startLine: 2, text: lines.slice(2).join('\n'),
    });
    expect(copy.firstStatement()?.id).toBe(setting);
    const password = copy.byFirstWord('password')[0];
    if (!password) throw new Error('missing password after exit');
    expect(copy.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(copy).maskedLine(4)).toBe('password **** ****');
  });

  test('edits after a leading setting match full parses', () => {
    const parser = new IncrementalParser({ vendor: getVendor(vendor) });
    const pair = [setting, name];
    const edits = [[setting], pair, [...pair, 'password AAA ' + marker], pair, [name, setting], pair];
    for (const [index, body] of edits.entries()) {
      const text = [header, ...body, 'interface Ethernet1', 'interface Ethernet2'].join('\n');
      expect(parser.parseDocument('mixed', text, index + 1).roots).toEqual(parsedDocument(vendor, text).roots);
    }
  });
});

test('a vendor-less clipped copy retains uncertainty after an unrecognised hostname', () => {
  const text = 'hostname bad name\npassword all';
  const original = parsedDocument('cisco-nxos', 'vlan 10\n' + text);
  const roots = structuredClone(original.roots.filter((node) => node.type === 'virtual_root'));
  const copy = ConfigDocument.from({ roots, startLine: 1, text });
  const password = copy.byFirstWord('password')[0];
  if (!password) throw new Error('missing password statement');
  expect(copy.uncertainTopLevel(password)).toBe(true);
  expect(SecretIndex.of(copy).maskedLine(2)).toBe('password ****');
});
