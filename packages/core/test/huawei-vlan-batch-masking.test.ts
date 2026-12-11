import { describe, expect, test } from 'bun:test';
import { ConfigDocument, getVendor, SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';
import { expectEditMatchesFullParse } from './helpers/edit-equals-full-parse';

const batch = 'vlan batch 10 20';
const marker = 'example-vlan-value';

describe.each([batch, 'dhcp enable'])('Huawei %s masking in copied configurations', (headerLine) => {
  test.each([
    ['password AAA ' + marker, 'password **** ****'],
    ['sysname SW-CORE\npassword AAA ' + marker, 'password **** ****'],
    ['sysname SW-OLD\nsysname SW-CORE\npassword AAA ' + marker, 'password **** ****'],
    ['sysname SW-OLD\nsysname SW-CORE\npassword\n  ' + marker, '  ****'],
    ['password\n  ' + marker, '  ****'],
  ])('protects source rows and source-less header findings for %j', (body, expected) => {
    const text = headerLine + '\n' + body;
    const original = parsedDocument('huawei-vrp', text);
    const roots = structuredClone(original.roots.filter((node) => node.type === 'section'));
    const vendor = original.vendor;
    const copy = ConfigDocument.from({ roots, vendor, text });
    expect(SecretIndex.of(copy).maskedLine(text.split('\n').length - 1)).toBe(expected);

    const excerpt = ConfigDocument.from({ roots: structuredClone(roots), vendor });
    const header = excerpt.firstStatement();
    if (!header) throw new Error('missing Huawei header');
    const finding = SecretIndex.of(excerpt).maskResult({
      ruleId: 'T-VLAN-HEADER', passed: false, level: 'warning', nodeId: header.id, loc: header.loc,
      message: 'Review "' + marker + '"', remediation: 'Replace password AAA ' + marker,
    }, header);
    expect(finding.message).toBe('Review "****"');
    expect(finding.remediation).toContain('Replace password');
    expect(finding.remediation).not.toContain(marker);
  });

  test('preserves public uncertainty when the preceding interface is clipped', () => {
    const text = ['interface GE0/0/1', ' description uplink', headerLine, 'password all'].join('\n');
    const original = parsedDocument('huawei-vrp', text);
    const roots = structuredClone(original.roots.filter((node) => node.loc.startLine >= 2));
    const excerpt = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 2 });
    const password = excerpt.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');
    expect(excerpt.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(excerpt).maskedId(password)).toBe('password ****');
  });
});

describe('Huawei system view', () => {
  const name = 'sysname SW-CORE';
  const flat = batch + '\n' + name;
  const sensitive = flat + '\npassword AAA ' + marker;
  const renamed = flat + '\nsysname SW-NEW';

  test.each([batch, 'dhcp enable'])('groups successive flat sysname commands in source order after %s', (header) => {
    const doc = parsedDocument('huawei-vrp', header + '\n' + name + '\nsysname SW-NEW\nsysname SW-FINAL');
    expect(doc.roots).toHaveLength(2);
    expect(doc.roots[0]).toMatchObject({ id: header, children: [] });
    expect(doc.roots[1]).toMatchObject({
      type: 'virtual_root', loc: { startLine: 1, endLine: 3 },
      children: [{ id: name }, { id: 'sysname SW-NEW' }, { id: 'sysname SW-FINAL' }],
    });
  });

  test.each([batch, 'dhcp enable', 'vlan batch 10 to 20', 'vlan batch 10 to 20 30 to 40'])('keeps a sole flat sysname outside %s', (header) => {
    const doc = parsedDocument('huawei-vrp', header + '\n' + name);
    expect(doc.roots[0]).toMatchObject({ id: header, children: [] });
    expect(doc.roots[1]).toMatchObject({ type: 'virtual_root', children: [{ id: name }] });
  });

  test.each([
    batch + '\n ' + name,
    batch + '\nsysname SW CORE',
    'vlan 10\n' + name,
    'vlan batch 10 to 20 to 30\n' + name,
    flat + '\n password AAA ' + marker,
    sensitive,
    renamed + '\nsysname SW BAD',
    renamed + '\n sysname SW-INDENTED',
    renamed + '\n description nested',
  ])('retains the existing hierarchy for %j', (text) => {
    const doc = parsedDocument('huawei-vrp', text);
    expect(doc.roots).toHaveLength(1);
    expect(doc.roots[0]?.children[0]?.id).toMatch(/^sysname /);
  });

  test.each([batch, 'dhcp enable'])('keeps masking context across a delimiter after %s', (header) => {
    const vendor = getVendor('huawei-vrp');
    for (const boundary of ['#', 'quit', 'interface Ethernet10\n#']) {
      for (const names of [name, name + '\nsysname SW-NEW']) {
        const prefix = [header, names, boundary].join('\n');
        const text = prefix + '\npassword AAA ' + marker;
        const original = parsedDocument('huawei-vrp', text);
        const roots = structuredClone(original.roots.filter((node) => node.children.length));
        const copy = ConfigDocument.from({ roots, vendor, text });
        expect(SecretIndex.of(copy).maskedLine(text.split('\n').length - 1)).toBe('password **** ****');

        const tail = '\ninterface GE0/0/1\ninterface GE0/0/2\ninterface GE0/0/3';
        const section = prefix + '\ninterface GE0/0/0' + tail;
        expectEditMatchesFullParse(vendor, text + tail, section);
        expectEditMatchesFullParse(vendor, section, text + tail);
      }
    }
  });

  test.each([batch, 'dhcp enable'])('adding or removing a password after %s and sysname matches a full parse', (header) => {
    const vendor = getVendor('huawei-vrp');
    const tail = '\ninterface GE0/0/1\ninterface GE0/0/2';
    const single = header + '\n' + name;
    const password = single + '\npassword AAA ' + marker;
    expectEditMatchesFullParse(vendor, single + tail, password + tail);
    expectEditMatchesFullParse(vendor, password + tail, single + tail);
    const names = single + '\nsysname SW-NEW';
    const mixed = names + '\npassword AAA ' + marker;
    expectEditMatchesFullParse(vendor, names + tail, mixed + tail);
    expectEditMatchesFullParse(vendor, mixed + tail, names + tail);
    expectEditMatchesFullParse(vendor, single + tail, names + tail);
    expectEditMatchesFullParse(vendor, names + tail, single + tail);
  });
});
