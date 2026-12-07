import { describe, expect, test } from 'bun:test';
import { lexLine } from '../src';
import { locOf } from '../src';
import type { ConfigNode } from '../src';

const node = (startLine: number, endLine: number): ConfigNode => ({
  id: 'x',
  type: 'section',
  rawText: 'x',
  params: ['x'],
  words: lexLine('x').words,
  children: [],
  source: 'base',
  indent: 0,
  loc: { startLine, endLine },
});

describe('locOf', () => {
  test('collapses a multi-line node to its header line', () => {
    expect(locOf(node(4, 20))).toEqual({ startLine: 4, endLine: 4 });
  });
  test('does not alias the node loc', () => {
    const n = node(1, 1);
    expect(locOf(n)).not.toBe(n.loc);
  });
});
