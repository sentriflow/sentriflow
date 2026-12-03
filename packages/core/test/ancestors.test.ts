// packages/core/test/ancestors.test.ts

import { describe, expect, test } from 'bun:test';
import { ancestorsOf, SchemaAwareParser, JuniperJunOSSchema } from '../src';
import type { ConfigNode } from '../src';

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
});
