import { describe, expect, test } from 'bun:test';
import { ConfigDocument, getVendor, SecretIndex } from '../src';
import { parsedDocument } from './helpers/every-path';
import { expectEditMatchesFullParse } from './helpers/edit-equals-full-parse';

const batch = 'vlan batch 10 20';
const marker = 'example-vlan-value';

describe('Huawei VLAN batch masking in copied configurations', () => {
  test.each([
    ['password AAA ' + marker, 'password **** ****'],
    ['sysname SW-CORE\npassword AAA ' + marker, 'password **** ****'],
    ['password\n  ' + marker, '  ****'],
  ])('protects source rows and source-less header findings for %j', (body, expected) => {
    const text = batch + '\n' + body;
    const original = parsedDocument('huawei-vrp', text);
    const roots = structuredClone(original.roots.filter((node) => node.type === 'section'));
    const vendor = original.vendor;
    const copy = ConfigDocument.from({ roots, vendor, text });
    expect(SecretIndex.of(copy).maskedLine(text.split('\n').length - 1)).toBe(expected);

    const excerpt = ConfigDocument.from({ roots: structuredClone(roots), vendor });
    const header = excerpt.firstStatement();
    if (!header) throw new Error('missing VLAN batch header');
    const finding = SecretIndex.of(excerpt).maskResult({
      ruleId: 'T-VLAN-HEADER', passed: false, level: 'warning', nodeId: header.id, loc: header.loc,
      message: 'Review "' + marker + '"', remediation: 'Replace password AAA ' + marker,
    }, header);
    expect(finding.message).toBe('Review "****"');
    expect(finding.remediation).toContain('Replace password');
    expect(finding.remediation).not.toContain(marker);
  });

  test('preserves public uncertainty when the preceding interface is clipped', () => {
    const text = ['interface GE0/0/1', ' description uplink', batch, 'password all'].join('\n');
    const original = parsedDocument('huawei-vrp', text);
    const roots = structuredClone(original.roots.filter((node) => node.loc.startLine >= 2));
    const excerpt = ConfigDocument.from({ roots, vendor: original.vendor, startLine: 2 });
    const password = excerpt.byFirstWord('password')[0];
    if (!password) throw new Error('missing password statement');
    expect(excerpt.uncertainTopLevel(password)).toBe(true);
    expect(SecretIndex.of(excerpt).maskedId(password)).toBe('password ****');
  });
});

describe('Huawei VLAN batch and system view', () => {
  const name = 'sysname SW-CORE';
  const flat = batch + '\n' + name;
  const sensitive = flat + '\npassword AAA ' + marker;

  test.each([batch, 'vlan batch 10 to 20', 'vlan batch 10 to 20 30 to 40'])('keeps a sole flat sysname outside %s', (header) => {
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
  ])('retains the existing hierarchy for %j', (text) => {
    const doc = parsedDocument('huawei-vrp', text);
    expect(doc.roots).toHaveLength(1);
    expect(doc.roots[0]?.children[0]?.id).toMatch(/^sysname /);
  });

  test('adding or removing a password after sysname matches a full parse', () => {
    const vendor = getVendor('huawei-vrp');
    const tail = '\ninterface GE0/0/1\ninterface GE0/0/2';
    expectEditMatchesFullParse(vendor, flat + tail, sensitive + tail);
    expectEditMatchesFullParse(vendor, sensitive + tail, flat + tail);
  });
});
