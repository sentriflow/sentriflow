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

// ============ Nokia SR OS ============

describe('Nokia SR OS MD-CLI: brace hierarchy', () => {
  test('info / admin show configuration output is parsed by its braces', () => {
    const { ast, parser } = parse('nokia-sros', fixture('nokia-sros', 'md-cli-info.txt'));
    expect(parser.getInputFormat()).toBe('brace');
    expect(parser.getWarnings()).toEqual([]);
    // No node for a closing brace, no brace left in a node id
    expect(allNodes(ast).filter((n) => n.id === '}' || n.id.endsWith('{'))).toEqual([]);
    expect(misplaced(ast)).toEqual([]);
    expect(ast.map((n) => `${n.type} ${n.id}`)).toEqual(['section configure']);
    expect(pathTo(ast, 'interface "to-P1"', 1)).toEqual([
      'configure',
      'router "Base"',
      'ospf 0',
      'area 0.0.0.0',
      'interface "to-P1"',
    ]);
  });

  test('a port is a block under configure and a reference under a router interface', () => {
    const { ast } = parse('nokia-sros', fixture('nokia-sros', 'md-cli-info.txt'));
    const ports = allNodes(ast).filter((n) => n.id.startsWith('port '));
    expect(ports.map((n) => `${n.type} ${n.id}`)).toEqual([
      'section port 1/1/c1',
      'section port 1/1/c1/1',
      'command port 1/1/c1/1',
    ]);
  });

  test('a neighbor\'s group reference is a command', () => {
    const { ast } = parse('nokia-sros', fixture('nokia-sros', 'md-cli-info.txt'));
    const neighbor = allNodes(ast).find((n) => n.id === 'neighbor "192.0.2.1"');
    expect(children(neighbor)).toContain('command group "EBGP"');
  });

  test('a context `info` snippet that opens a block later is still brace-structured', () => {
    const { ast, parser } = parse('nokia-sros', [
      '    admin-state enable',
      '    interface "to-P1" {',
      '        port 1/1/1',
      '    }',
    ].join('\n'));
    expect(parser.getInputFormat()).toBe('brace');
    expect(pathTo(ast, 'port 1/1/1')).toEqual(['interface "to-P1"', 'port 1/1/1']);
  });

  test('output cut before its first closing brace is brace-structured when it opens with a block', () => {
    const { parser } = parse('nokia-sros', ['configure {', '    system {', '        name "PE1"'].join('\n'));
    expect(parser.getInputFormat()).toBe('brace');
  });

  test('`/configure` lines in a brace configuration are still reported', () => {
    const { parser } = parse(
      'nokia-sros',
      ['configure {', '    system {', '        name "PE1"', '    }', '}', '/configure system location "Lab"'].join('\n')
    );
    expect(parser.getInputFormat()).toBe('brace');
    expect(parser.getWarnings().map((w) => w.code)).toEqual(['FLAT_FORMAT_UNSTRUCTURED_LINES']);
  });
});

describe('Nokia SR OS classic CLI: indentation and exit', () => {
  test('admin display-config output: every line sits under the line its indentation shows', () => {
    const { ast, parser } = parse('nokia-sros', fixture('nokia-sros', 'classic-display-config.txt'));
    expect(parser.getInputFormat()).toBe('indent');
    expect(parser.getWarnings()).toEqual([]);
    expect(misplaced(ast)).toEqual([]);
  });

  test('exit lines close their block and are not nodes', () => {
    const { ast } = parse('nokia-sros', fixture('nokia-sros', 'classic-display-config.txt'));
    expect(allNodes(ast).filter((n) => /^exit(\s+all)?$/i.test(n.id))).toEqual([]);
    expect(ast.filter((n) => n.type !== 'virtual_root').map((n) => n.id)).toEqual(['configure']);
  });

  test('interface, area, group, neighbor and level blocks stay where they are', () => {
    const { ast } = parse('nokia-sros', fixture('nokia-sros', 'classic-display-config.txt'));
    expect(pathTo(ast, 'interface "to-P1"', 1)).toEqual([
      'configure',
      'router Base',
      'ospf 0',
      'area 0.0.0.0',
      'interface "to-P1"',
    ]);
    expect(pathTo(ast, 'neighbor 192.0.2.1')).toEqual([
      'configure',
      'router Base',
      'bgp',
      'group "EBGP"',
      'neighbor 192.0.2.1',
    ]);
    expect(pathTo(ast, 'wide-metrics-only')).toEqual([
      'configure',
      'router Base',
      'isis 0',
      'level 2',
      'wide-metrics-only',
    ]);
    expect(pathTo(ast, 'interface "to-P1" dual-stack')).toEqual([
      'configure',
      'router Base',
      'ldp',
      'interface-parameters',
      'interface "to-P1" dual-stack',
    ]);
  });

  test('exit after an empty block closes that block only', () => {
    const { ast } = parse('nokia-sros', [
      'configure',
      '    system',
      '        security',
      '            dist-cpu-protection',
      '                policy "_default-access-policy" create',
      '                exit',
      '                policy "_default-network-policy" create',
      '                exit',
      '            exit',
      '            per-peer-queuing',
      '        exit',
      '        name "PE1"',
      '    exit',
      'exit',
    ].join('\n'));
    expect(misplaced(ast)).toEqual([]);
    expect(pathTo(ast, 'per-peer-queuing')).toEqual(['configure', 'system', 'security', 'per-peer-queuing']);
    expect(pathTo(ast, 'name "PE1"')).toEqual(['configure', 'system', 'name "PE1"']);
  });

  test('a misindented exit does not move the lines after it', () => {
    const { ast } = parse('nokia-sros', [
      'configure',
      '    qos',
      '        sap-ingress 10 create',
      '            queue 1 create',
      '            exit',
      '\t\texit',
      '        network 25 create',
      '            description "per-VLAN shaper"',
      '        exit',
      '    exit',
      'exit',
    ].join('\n'));
    expect(misplaced(ast)).toEqual([]);
    expect(pathTo(ast, 'network 25 create')).toEqual(['configure', 'qos', 'network 25 create']);
  });

  test('a line with an indented body is a section', () => {
    const { ast } = parse('nokia-sros', fixture('nokia-sros', 'classic-display-config.txt'));
    const ntp = allNodes(ast).find((n) => n.id === 'ntp');
    expect(ntp?.type).toBe('section');
    expect(children(ntp)).toEqual(['command server 192.0.2.123', 'command no shutdown']);
  });

  test('system name is a command: it does not swallow the lines after it', () => {
    const lines = ['configure', 'system', 'name "PE1"', 'location "lab"', 'snmp', 'no shutdown', 'exit', 'exit', 'exit'];
    for (const text of [lines.join('\n'), fixture('nokia-sros', 'classic-display-config.txt')]) {
      const { ast } = parse('nokia-sros', text);
      const name = allNodes(ast).find((n) => n.id === 'name "PE1"');
      expect(name?.type).toBe('command');
      expect(name?.children).toEqual([]);
    }
    const { ast } = parse('nokia-sros', lines.join('\n'));
    expect(pathTo(ast, 'location "lab"').slice(-2)).toEqual(['system', 'location "lab"']);
  });

  test('a classic line that happens to end in `{` does not switch the file to brace parsing', () => {
    const { ast, parser } = parse('nokia-sros', [
      'configure',
      '    router Base',
      '        interface "system"',
      '            description core-{',
      '            address 192.0.2.1/32',
      '        exit',
      '        interface "to-P1"',
      '            address 10.0.0.1/31',
      '        exit',
      '    exit',
      'exit',
    ].join('\n'));
    expect(parser.getInputFormat()).toBe('indent');
    expect(parser.getWarnings()).toEqual([]);
    expect(ast.map((n) => n.id)).toEqual(['configure']);
    expect(pathTo(ast, 'address 10.0.0.1/31')).toEqual(['configure', 'router Base', 'interface "to-P1"', 'address 10.0.0.1/31']);
  });

  test('the existing classic fixtures keep the hierarchy their indentation shows', () => {
    for (const name of ['basic-config.txt', 'bgp-config.txt', 'filter-config.txt', 'lag-config.txt', 'mpls-config.txt', 'vpls-service.txt']) {
      const { ast } = parse('nokia-sros', fixture('nokia-sros', name));
      expect({ name, misplaced: misplaced(ast) }).toEqual({ name, misplaced: [] });
    }
  });
});
