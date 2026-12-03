import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { isLineConfigPassword } from '../src/helpers/cisco/helpers';
import type { ConfigNode } from '../src/types/ConfigNode';

const find = (nodes: ConfigNode[], pred: (n: ConfigNode) => boolean): ConfigNode | undefined => {
  for (const n of nodes) {
    if (pred(n)) return n;
    const hit = find(n.children, pred);
    if (hit) return hit;
  }
  return undefined;
};

const check = (header: string, vendor?: string): boolean => {
  const ast = new SchemaAwareParser().parse(`${header}\n password cisco123\n`, vendor ? { vendor } : undefined);
  const pw = find(ast, (n) => n.id.toLowerCase().startsWith('password'));
  if (!pw) throw new Error('password node not found');
  return isLineConfigPassword(ast, pw);
};

describe('isLineConfigPassword (IOS line forms)', () => {
  test.each([
    'line con 0',
    'line console 0',
    'line aux 0',
    'line tty 1 8',
    'line vty 0 4',
    'LINE CON 0',
    'line 1',
  ])('%s is a line', (header) => {
    expect(check(header)).toBe(true);
  });

  test('a non-line section is not a line', () => {
    expect(check('username admin')).toBe(false);
    expect(check('line-protocol-group 1')).toBe(false);
  });
});
