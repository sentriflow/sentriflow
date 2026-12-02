// packages/core/test/parser-huawei-nokia.test.ts
//
// Hierarchy of Huawei VRP and Nokia SR OS configurations (gecko#60): VRP `#`
// section delimiters and BGP `group` commands; SR OS MD-CLI braces, classic
// CLI indentation and `exit` lines.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import type { ConfigNode } from '../src/types/ConfigNode';
import { SchemaAwareParser, getVendor } from '../src';

const fixture = (dir: string, name: string): string =>
  readFileSync(join(__dirname, 'fixtures', dir, name), 'utf-8');

const parse = (vendorId: string, text: string): { ast: ConfigNode[]; parser: SchemaAwareParser } => {
  const parser = new SchemaAwareParser({ vendor: getVendor(vendorId) });
  return { ast: parser.parse(text), parser };
};

/** Every node with its parent (undefined at the top level), in line order. */
const withParents = (ast: readonly ConfigNode[]): Array<{ node: ConfigNode; parent?: ConfigNode }> => {
  const out: Array<{ node: ConfigNode; parent?: ConfigNode }> = [];
  const walk = (list: readonly ConfigNode[], parent: ConfigNode | undefined): void => {
    for (const node of list) {
      // Top-level commands are grouped under a virtual root
      if (node.type === 'virtual_root') {
        walk(node.children, undefined);
        continue;
      }
      out.push({ node, parent });
      walk(node.children, node);
    }
  };
  walk(ast, undefined);
  return out.sort((a, b) => a.node.loc.startLine - b.node.loc.startLine);
};

/**
 * `line: text` of every node whose parent is not the closest line above it
 * that is indented less (the hierarchy the display format shows). VRP lines
 * that continue a header (`snmp-agent`, then `snmp-agent sys-info ...`) may
 * be children of that header.
 */
const misplaced = (ast: readonly ConfigNode[]): string[] => {
  const out: string[] = [];
  const stack: ConfigNode[] = [];
  for (const { node, parent } of withParents(ast)) {
    while (stack.length > 0 && (stack.at(-1)?.indent ?? -1) >= node.indent) stack.pop();
    const continuesHeader =
      parent !== undefined && parent.indent === node.indent && node.id.startsWith(`${parent.id} `);
    if (stack.at(-1) !== parent && !continuesHeader) out.push(`${node.loc.startLine + 1}: ${node.id}`);
    stack.push(node);
  }
  return out;
};

/** `type id` of a node's direct children. */
const children = (node: ConfigNode | undefined): string[] =>
  (node?.children ?? []).map((n) => `${n.type} ${n.id}`);

/** Path of ids from the top level to the first node with this id, or []. */
const pathTo = (ast: readonly ConfigNode[], id: string, nth = 0): string[] => {
  const found: string[][] = [];
  const walk = (list: readonly ConfigNode[], path: string[]): void => {
    for (const node of list) {
      const here = node.type === 'virtual_root' ? path : [...path, node.id];
      if (node.id === id) found.push(here);
      walk(node.children, here);
    }
  };
  walk(ast, []);
  return found[nth] ?? [];
};

const allNodes = (ast: readonly ConfigNode[]): ConfigNode[] => withParents(ast).map((e) => e.node);

// ============ Huawei VRP ============

describe('Huawei VRP: # separates top-level sections', () => {
  test('display current-configuration: every line sits under the line its indentation shows', () => {
    const { ast, parser } = parse('huawei-vrp', fixture('huawei-vrp', 'display-current-configuration.txt'));
    expect(parser.getWarnings()).toEqual([]);
    expect(misplaced(ast)).toEqual([]);
  });

  test('an unindented line after # is top level, after childless blocks too', () => {
    // No block here has an indented body, so indentation alone cannot tell
    const { ast } = parse('huawei-vrp', [
      'interface GigabitEthernet0/0/2',
      '#',
      'icmp redirect send',
      '#',
      'hwtacacs-server template TAC1',
      '#',
      'ntp-service unicast-server 192.0.2.123',
      '#',
      'snmp-agent',
      'snmp-agent sys-info version v3',
      '#',
      'sysname CORE-SW1',
      '#',
      'return',
    ].join('\n'));
    const top = withParents(ast).filter((e) => e.parent === undefined).map((e) => e.node.id);
    expect(top).toEqual([
      'interface GigabitEthernet0/0/2',
      'icmp redirect send',
      'hwtacacs-server template TAC1',
      'ntp-service unicast-server 192.0.2.123',
      'snmp-agent',
      'sysname CORE-SW1',
      'return',
    ]);
    // `snmp-agent ...` lines continue the snmp-agent section
    expect(children(ast.find((n) => n.id === 'snmp-agent'))).toEqual(['command snmp-agent sys-info version v3']);
  });

  test('an indented # inside a view does not end the view', () => {
    const { ast } = parse('huawei-vrp', [
      'bgp 65001',
      ' peer 192.0.2.1 as-number 65002',
      ' #',
      ' ipv4-family unicast',
      '  peer 192.0.2.1 enable',
      '#',
      'sysname R1',
    ].join('\n'));
    expect(pathTo(ast, 'peer 192.0.2.1 enable')).toEqual(['bgp 65001', 'ipv4-family unicast', 'peer 192.0.2.1 enable']);
    expect(pathTo(ast, 'sysname R1')).toEqual(['sysname R1']);
  });
});

describe('Huawei VRP: BGP group lines are commands', () => {
  test('group X external does not swallow the peer lines after it', () => {
    const { ast } = parse('huawei-vrp', [
      'bgp 65001',
      ' group EBGP external',
      ' peer EBGP as-number 65002',
      ' peer 192.0.2.1 group EBGP',
      ' group IBGP internal',
      ' peer 10.0.0.2 group IBGP',
      '#',
    ].join('\n'));
    expect(children(ast[0])).toEqual([
      'command group EBGP external',
      'command peer EBGP as-number 65002',
      'command peer 192.0.2.1 group EBGP',
      'command group IBGP internal',
      'command peer 10.0.0.2 group IBGP',
    ]);
  });

  test('flattened text: peers stay in bgp and the line after # is top level', () => {
    const { ast } = parse('huawei-vrp', [
      'bgp 65001',
      'group EBGP external',
      'peer EBGP as-number 65002',
      'peer 192.0.2.1 group EBGP',
      '#',
      'sysname R1',
    ].join('\n'));
    expect(children(ast.find((n) => n.id === 'bgp 65001'))).toEqual([
      'command group EBGP external',
      'command peer EBGP as-number 65002',
      'command peer 192.0.2.1 group EBGP',
    ]);
    expect(pathTo(ast, 'sysname R1')).toEqual(['sysname R1']);
  });
});
