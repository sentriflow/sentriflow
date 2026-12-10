import { describe, expect, test } from 'bun:test';
import { coreOutputs, expectHiddenEverywhere, parsedDocument } from './helpers/every-path';
import { ConfigDocument, IncrementalParser, SecretIndex, getVendor, sanitizeConfig, scan, type IRule } from '../src';

const eos = 'arista-eos';
const routing = 'ip routing vrf BLUE\n';

describe('Arista IPv4 routing followed by configuration fragments', () => {
  test.each(['', 'vrf instance BLUE\n   description example-blue\n'])('keeps password values masked with prefix %j', (prefix) => {
    const head = prefix + routing;
    for (const value of ['all', 'complexity', 'secure-mode', 'manager', 'operator', 'port-access']) {
      expectHiddenEverywhere(eos, head + 'password ' + value, [value]);
    }
    expectHiddenEverywhere(eos, head + 'password example-first example-second', ['example-first', 'example-second']);
    expectHiddenEverywhere(eos, head + 'no password complexity', ['complexity']);
    expectHiddenEverywhere(eos, head + 'pass"wo"rd all', ['all']);
    for (const words of ['strength-check', 'encryption aes', 'prompt username']) {
      const out = coreOutputs(eos, head + 'password ' + words);
      for (const path of ['W', 'S', 'L'] as const) {
        expect(out[path].split('\n').at(-1)).toBe(words.includes(' ') ? 'password **** ****' : 'password ****');
      }
    }
  });

  test('a flat line password does not acquire an NX-OS policy exemption', () => {
    for (const value of ['strength-check', 'strength-check-blue']) {
      expectHiddenEverywhere(eos, routing + 'password ' + value, [value]);
    }
  });

  test('retains the possible SNMP reading of a bare community across a flat routing boundary', () => {
    for (const fragment of [
      'community example-vrf-private',
      'community\n   example-vrf-private',
      'address-family ipv4\ncommunity example-vrf-private',
      'set name example-vrf-private',
      'name=example-vrf-private',
    ]) {
      const text = 'ip routing vrf SNMP_BLUE\n' + fragment;
      expectHiddenEverywhere(eos, text, ['example-vrf-private']);
    }
  });

  test('an indented value resembling a section remains below its bare keyword', () => {
    for (const value of ['interface example-synthetic-31', 'router example-synthetic-31', 'ip routing vrf example-synthetic-31']) {
      expectHiddenEverywhere(eos, routing + 'secret\n   ' + value, ['example-synthetic-31']);
      expectHiddenEverywhere(eos, 'ip routing vrf SNMP_BLUE\ncommunity\n   ' + value, ['example-synthetic-31']);
    }
  });

  test('an indented line section after a closed routing fragment retains its own scope', () => {
    const anchor = routing + 'exit\n  management console\ninterface Ethernet4\n   description example-leaf\n';
    expectHiddenEverywhere(eos, anchor + 'password all', ['all']);
  });

  test('copied parser trees retain the fragment scope without the source document', () => {
    const text = 'ip routing vrf SNMP_BLUE\ncommunity example-private\npassword all';
    const doc = parsedDocument(eos, text);
    const copy = ConfigDocument.from({ roots: structuredClone(doc.roots), text, vendor: getVendor(eos), inputFormat: 'indent' });
    const index = SecretIndex.of(copy);
    expect(index.maskedLine(1)).toBe('community ****');
    expect(index.maskedLine(2)).toBe('password ****');
  });

  test.each(['password', 'community'])('retains a multiline %s in a document reconstructed without a vendor', (keyword) => {
    const text = 'ip routing vrf SNMP_BLUE\n' + keyword + ' "example-first\nexample-interior\nexample-end"';
    const { roots } = parsedDocument(eos, text);
    const copied = ConfigDocument.from({ roots: structuredClone(roots), text });
    const index = SecretIndex.of(copied);
    expect(index.maskedLine(2)).not.toContain('example-interior');
    expect(index.maskedLine(3)).not.toContain('example-end');
  });

  test('a partial tree does not inherit an unrelated header scope', () => {
    const text = 'interface Ethernet1\n  description example-port\nip routing vrf SNMP_BLUE\n  community example-private';
    const full = parsedDocument(eos, text);
    const roots = structuredClone(full.roots.filter((node) => node.children.length > 0));
    const partial = ConfigDocument.from({ roots, text, vendor: getVendor(eos), inputFormat: 'indent' });
    expect(SecretIndex.of(partial).maskedLine(3)).toBe('  community ****');
  });

  test('an indentation edit does not resynchronise in the middle of a projected fragment', () => {
    const ports = (...ids: number[]) => ids.flatMap((id) => [`interface Ethernet${id}`, '  description example-port']);
    const lines = [
      'ip routing vrf OTHER', '  description example-vrf', ...ports(1, 2),
      'ip routing vrf SNMP_BLUE', '  class first', 'address-family ipv4',
      '  description example-family', 'community example-private', ...ports(4, 5, 6),
    ];
    const parser = new IncrementalParser();
    parser.parseDocument('eos', lines.join('\n'), 1, getVendor(eos));
    const text = lines.with(7, 'class first').join('\n');
    const edited = parser.parseDocument('eos', text, 2, getVendor(eos));
    expect(edited.roots).toEqual(parsedDocument(eos, text).roots);
    expect(SecretIndex.of(edited).maskedLine(10)).toBe('community ****');
  });

  test('a childless routing header still depends on indentation seen outside a reparse window', () => {
    const lines = [
      'ip routing vrf OTHER', '  description example-vrf',
      'ip routing vrf SNMP_BLUE', 'hostname example-name', 'community example-private',
      'interface Ethernet4', '  description example-port',
    ];
    const parser = new IncrementalParser();
    parser.parseDocument('eos', lines.join('\n'), 1, getVendor(eos));
    const text = lines.with(3, 'class first').join('\n');
    const edited = parser.parseDocument('eos', text, 2, getVendor(eos));
    expect(edited.roots).toEqual(parsedDocument(eos, text).roots);
    expect(SecretIndex.of(edited).maskedLine(4)).toBe('community ****');
  });

  test.each([true, false])('masks a finding reported on a projected child or its virtual root (quoted: %s)', (quoted) => {
    const value = 'example-private';
    const text = 'ip routing vrf SNMP_BLUE\ncommunity ' + value;
    const rule: IRule = {
      id: 'T-PROJECTED-FINDING',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => node.children.filter((child) => child.id.startsWith('community ')).map((child) => {
        const operand = child.params.at(-1);
        return {
          passed: false,
          ruleId: 'T-PROJECTED-FINDING',
          level: 'warning',
          loc: quoted ? node.loc : child.loc,
          nodeId: quoted ? node.id : child.id,
          message: quoted ? `Review "${operand}"` : `Review ${operand}`,
          remediation: quoted ? `Replace '${operand}'` : `Replace ${operand}`,
        };
      }),
    };
    const { results } = scan(text, { vendor: getVendor(eos), rules: { forVendor: () => [rule] } });
    expect(results).toHaveLength(1);
    expect(JSON.stringify(results[0])).not.toContain(value);
  });

  test.each(['community example-private', 'address-family ipv4\n  community example-private'])(
    'masks quoted values and listed statements in a finding on the original header (%j)',
    (body) => {
      const rule: IRule = {
        id: 'T-HEADER-FINDING',
        metadata: { level: 'warning', obu: 'test', owner: 'test' },
        check: (node, context) => {
          const target = context.doc?.statements().at(-1);
          if (node.loc.startLine !== 0 || !target) return [];
          return {
            passed: false,
            ruleId: 'T-HEADER-FINDING',
            level: 'warning',
            loc: node.loc,
            nodeId: node.id,
            message: `Review "${target.params.at(-1)}"`,
            remediation: `Replace ${target.id}`,
          };
        },
      };
      const { results } = scan('ip routing vrf SNMP_BLUE\n' + body, { vendor: getVendor(eos), rules: { forVendor: () => [rule] } });
      expect(results).toHaveLength(1);
      expect(results[0]).toMatchObject({ message: 'Review "****"', remediation: 'Replace community ****' });
    },
  );

  test('incremental edits preserve the same masks as a full parse, even for a shifted line', () => {
    const interfaces = (numbers: number[]) => numbers.flatMap((n) => [`interface Ethernet${n}`, '   description example-port']);
    const lines = [
      ...interfaces([1, 2, 3]),
      'ip routing vrf SNMP_BLUE',
      'community example-first',
      'password all',
      'secret',
      '  interface example-second',
      ...interfaces([4, 5, 6, 7]),
    ];
    for (const edit of [
      lines.with(8, 'password complexity'),
      lines.with(10, '  interface example-changed'),
      [...lines.slice(0, 2), '   no shutdown', ...lines.slice(2)],
    ]) {
      const incremental = new IncrementalParser();
      incremental.parseDocument('eos', lines.join('\n'), 1, getVendor(eos));
      const text = edit.join('\n');
      const updated = incremental.parseDocument('eos', text, 2, getVendor(eos));
      const full = parsedDocument(eos, text);
      expect(updated.roots).toEqual(full.roots);
      const masked = SecretIndex.of(updated);
      const reference = SecretIndex.of(full);
      for (const i of edit.keys()) expect(masked.maskedLine(i)).toBe(reference.maskedLine(i));
    }
  });

  test('a following route map still reads a routing community as configuration', () => {
    const text = 'ip routing vrf SNMP_BLUE\nroute-map MAP permit 10\n   set community 64512:100';
    const doc = parsedDocument(eos, text);
    expect(SecretIndex.of(doc).maskedLine(2)).toBe('   set community 64512:100');
    for (const keepText of [true, false]) {
      expect(sanitizeConfig(text, { vendorId: eos, keepText }).text.split('\n').at(-1)).toBe('   set community 64512:100');
    }
  });
});
