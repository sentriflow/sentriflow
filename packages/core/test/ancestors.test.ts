// packages/core/test/ancestors.test.ts

import { describe, expect, test } from 'bun:test';
import { ancestorsOf, SchemaAwareParser, JuniperJunOSSchema } from '../src';
import type { ConfigNode } from '../src';
import { countingTree, expectLinearWork } from './helpers/work-counter';

const parse = (config: string): ConfigNode[] => new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config);

const CONFIG = [
  'groups {',
  '    g1 {',
  '        system {',
  '            host-name r1;',
  '        }',
  '    }',
  '}',
  'system {',
  '    host-name r2;',
  '}',
].join('\n');

describe('ancestorsOf', () => {
  test('a top-level node has no enclosing block', () => {
    const ast = parse(CONFIG);
    const system = ast[1];
    expect(system?.id).toBe('system');
    if (!system) return;
    expect(ancestorsOf(ast, system)).toEqual([]);
  });

  test('a nested node lists its enclosing blocks, outermost first', () => {
    const ast = parse(CONFIG);
    const hostName = ast[0]?.children[0]?.children[0]?.children[0];
    expect(hostName?.id).toBe('host-name r1');
    if (!hostName) return;
    expect(ancestorsOf(ast, hostName)?.map((n) => n.id)).toEqual(['groups', 'g1', 'system']);
  });

  test('a node that is not in the tree gives undefined', () => {
    const ast = parse(CONFIG);
    const other = parse(CONFIG)[1];
    if (!other) throw new Error('no node');
    expect(ancestorsOf(ast, other)).toBeUndefined();
    expect(ancestorsOf([], other)).toBeUndefined();
  });

  test('a tree changed after the first lookup is read again', () => {
    const ast = parse(CONFIG);
    const groups = ast[0];
    const system = ast[1];
    const nested = groups?.children[0]?.children[0];
    if (!groups || !system || !nested) throw new Error('no node');
    expect(ancestorsOf(ast, nested)?.map((n) => n.id)).toEqual(['groups', 'g1']);

    // Move the group's stanza under the top-level one, and drop the group.
    system.children.push(nested);
    ast.splice(0, 1);
    expect(ancestorsOf(ast, nested)?.map((n) => n.id)).toEqual(['system']);
    expect(ancestorsOf(ast, groups)).toBeUndefined();
  });

  test('a node whose position in its block changed keeps its enclosing blocks', () => {
    const ast = parse(CONFIG);
    const g1 = ast[0]?.children[0];
    const nested = g1?.children[0];
    if (!g1 || !nested) throw new Error('no node');
    expect(ancestorsOf(ast, nested)?.map((n) => n.id)).toEqual(['groups', 'g1']);

    // A statement inserted before it, and a top-level block before its group.
    const [before] = parse('snmp {\n    location lab;\n}');
    if (!before) throw new Error('no node');
    g1.children.unshift(before.children[0] ?? before);
    ast.unshift(before);
    expect(ancestorsOf(ast, nested)?.map((n) => n.id)).toEqual(['groups', 'g1']);
    expect(ancestorsOf(ast, ast[1] ?? before)).toEqual([]);
  });

  test('each lookup reads as many nodes as the depth of the node, not the width of its block', () => {
    const wide = (n: number): string =>
      ['routing-instances {', ...Array.from({ length: n }, (_, i) => `    VRF${i} {\n        instance-type vrf;\n    }`), '}'].join('\n');
    expectLinearWork((n) => {
      const counted = countingTree(parse(wide(n)));
      const top = counted.nodes[0];
      if (!top) throw new Error('no node');
      for (const instance of top.children) {
        for (const statement of instance.children) ancestorsOf(counted.nodes, statement);
      }
      return counted.reads();
    }, 500);
  });
});
