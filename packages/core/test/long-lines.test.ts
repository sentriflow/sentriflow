// packages/core/test/long-lines.test.ts
//
// Over-long lines must never disappear from the parsed configuration: padding
// a line past MAX_LINE_LENGTH would otherwise hide it from every rule.

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, getVendor, MAX_LINE_LENGTH } from '../src';
import type { ConfigNode } from '../src/types/ConfigNode';

const PAD = ' '.repeat(MAX_LINE_LENGTH + 52);

function parse(text: string, vendorId = 'cisco-ios'): { nodes: ConfigNode[]; parser: SchemaAwareParser } {
  const parser = new SchemaAwareParser({ vendor: getVendor(vendorId) });
  return { nodes: parser.parse(text), parser };
}

function find(nodes: readonly ConfigNode[], prefix: string): ConfigNode | undefined {
  for (const node of nodes) {
    if (node.id.startsWith(prefix)) return node;
    const hit = find(node.children, prefix);
    if (hit) return hit;
  }
  return undefined;
}

describe('Over-long lines (indentation format)', () => {
  test('trailing whitespace padding does not hide a command', () => {
    const { nodes, parser } = parse(`hostname R1\nsnmp-server community public RW${PAD}\n`);
    const node = find(nodes, 'snmp-server');
    expect(node?.id).toBe('snmp-server community public RW');
    expect(node?.params).toEqual(['snmp-server', 'community', 'public', 'RW']);
    expect(node?.loc.startLine).toBe(1);
    // Nothing meaningful was cut, so there is nothing to warn about
    expect(parser.getWarnings()).toEqual([]);
  });

  test('trailing whitespace padding does not hide a child command', () => {
    const { nodes } = parse(`line vty 0 4\n transport input telnet${PAD}\r\n login\n`);
    const vty = find(nodes, 'line vty');
    expect(vty?.children.map((c) => c.id)).toEqual(['transport input telnet', 'login']);
  });

  test('padding a section header keeps the section and its children', () => {
    const { nodes } = parse(`line vty 0 4${PAD}\n transport input telnet\n`);
    expect(nodes[0]?.id).toBe('line vty 0 4');
    expect(nodes[0]?.type).toBe('section');
    expect(nodes[0]?.children.map((c) => c.id)).toEqual(['transport input telnet']);
  });

  test('a line still over the limit is shortened, kept, and reported', () => {
    const description = 'description ' + 'x'.repeat(MAX_LINE_LENGTH + 500);
    const { nodes, parser } = parse(`interface Gi1\n ${description}\n shutdown\n`);
    const iface = find(nodes, 'interface Gi1');
    expect(iface?.children.map((c) => c.id.slice(0, 12))).toEqual(['description ', 'shutdown']);
    const kept = iface?.children[0];
    // The line, indentation included, is cut at the limit
    expect(kept?.rawText.length).toBe(MAX_LINE_LENGTH);
    expect(kept?.id).toBe(description.slice(0, MAX_LINE_LENGTH - 1));

    const warnings = parser.getWarnings();
    expect(warnings.map((w) => w.code)).toEqual(['LINE_TOO_LONG']);
    expect(warnings[0]?.lines).toEqual([1]);
    expect(warnings[0]?.message).toContain('line 2');
  });

  test('whitespace padding inside a line does not push its content out', () => {
    const { nodes, parser } = parse(`snmp-server community public${PAD}RW\n`);
    const node = find(nodes, 'snmp-server');
    expect(node?.params).toEqual(['snmp-server', 'community', 'public', 'RW']);
    expect(parser.getWarnings().map((w) => w.code)).toEqual(['LINE_TOO_LONG']);
  });

  test('deep indentation padding keeps the line as a child', () => {
    const { nodes } = parse(`line vty 0 4\n${PAD}transport input telnet\n`);
    const vty = find(nodes, 'line vty');
    expect(vty?.children.map((c) => c.id)).toEqual(['transport input telnet']);
  });

  test('an over-long banner line does not end or extend the banner differently', () => {
    const body = 'x'.repeat(MAX_LINE_LENGTH + 10);
    const { nodes, parser } = parse(`banner motd ^C\n${body} ^C\nsnmp-server community public RW\n`);
    expect(nodes[0]?.id).toBe('banner motd ^C');
    expect(find(nodes, 'snmp-server')?.id).toBe('snmp-server community public RW');
    // Banner text is not configuration: no warning for it
    expect(parser.getWarnings()).toEqual([]);
  });
});

describe('Over-long lines (brace and set formats)', () => {
  test('brace format: a padded statement is kept', () => {
    const { nodes, parser } = parse(
      `system {\n    services {\n        telnet;${PAD}\n    }\n}\n`,
      'juniper-junos'
    );
    expect(find(nodes, 'services')?.children.map((c) => c.id)).toEqual(['telnet']);
    expect(parser.getWarnings()).toEqual([]);
  });

  test('set format: a padded set command is kept', () => {
    const { nodes, parser } = parse(
      `set system host-name r1\nset system services telnet${PAD}\nset system services ssh\n`,
      'juniper-junos'
    );
    expect(find(nodes, 'services')?.children.map((c) => c.id)).toEqual(['telnet', 'ssh']);
    expect(parser.getWarnings()).toEqual([]);
  });

  test('brace format: a statement over the limit is shortened and reported', () => {
    const value = 'x'.repeat(MAX_LINE_LENGTH + 10);
    const { nodes, parser } = parse(
      `system {\n    host-name ${value};\n    services {\n        telnet;\n    }\n}\n`,
      'juniper-junos'
    );
    expect(find(nodes, 'host-name')?.id.length).toBeLessThanOrEqual(MAX_LINE_LENGTH);
    expect(find(nodes, 'services')?.children.map((c) => c.id)).toEqual(['telnet']);
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([['LINE_TOO_LONG', [1]]]);
  });

  test('set format: a set command over the limit is shortened and reported', () => {
    const value = 'x'.repeat(MAX_LINE_LENGTH + 10);
    const { nodes, parser } = parse(
      `set system host-name ${value}\nset system services telnet\n`,
      'juniper-junos'
    );
    expect(find(nodes, 'host-name')).toBeDefined();
    expect(find(nodes, 'services')?.children.map((c) => c.id)).toEqual(['telnet']);
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([['LINE_TOO_LONG', [0]]]);
  });
});

describe('Line length limit fits real configurations (gecko#43)', () => {
  test('a Junos interface-range member list from a validated design is not shortened', () => {
    // Juniper Validated Design leaf configs list 400 VLAN members on one line (2,583 characters)
    const members = Array.from({ length: 400 }, (_, i) => `vn${400 + i}`).join(' ');
    const { nodes, parser } = parse(
      `interfaces {\n    interface-range R1 {\n        unit 0 {\n            family ethernet-switching {\n                vlan {\n                    members [ ${members} ];\n                }\n            }\n        }\n    }\n}\n`,
      'juniper-junos'
    );
    expect(members.length).toBeGreaterThan(2048);
    expect(find(nodes, 'members')?.id).toBe(`members [ ${members} ]`);
    expect(parser.getWarnings()).toEqual([]);
  });

  test('brace statements at the limit are tokenized in linear time', () => {
    // Whitespace inside a statement was the worst case: the tokenizer trimmed
    // the statement so far at every character
    const statement = `    description a${' '.repeat(MAX_LINE_LENGTH - 40)}b;`;
    const text = Array.from({ length: 40 }, () => `system {\n${statement}\n}`).join('\n');
    const start = performance.now();
    const { parser } = parse(text, 'juniper-junos');
    expect(performance.now() - start).toBeLessThan(1000);
    expect(parser.getWarnings()).toEqual([]);
  });
});
