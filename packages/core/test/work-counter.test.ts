// packages/core/test/work-counter.test.ts
//
// The work counter that replaces wall-clock limits in the default test run:
// a quadratic rule must fail `expectLinearWork`, a linear one must pass, and
// the counted tree must behave like the tree it wraps.

import { describe, expect, test } from 'bun:test';
import type { ConfigNode } from '../src';
import { countingTree, expectLinearWork } from './helpers/work-counter';

function node(id: string, children: ConfigNode[] = []): ConfigNode {
  const params = id.split(' ');
  return {
    id,
    type: children.length > 0 ? 'section' : 'command',
    rawText: id,
    params,
    children,
    source: 'base',
    loc: { startLine: 0, endLine: 0 },
    indent: 0,
  };
}

/** A section holding `n` command children. */
function tree(n: number): ConfigNode[] {
  const children = Array.from({ length: n }, (_, i) => node(`line ${i}`));
  return [node('section', children)];
}

/** For each child, scans all its siblings: quadratic in the child count. */
function quadraticRule(nodes: ConfigNode[]): number {
  let hits = 0;
  for (const section of nodes) {
    for (const child of section.children) {
      for (const sibling of section.children) {
        if (sibling.id === child.id) hits++;
      }
    }
  }
  return hits;
}

/** Reads each child once: linear in the child count. */
function linearRule(nodes: ConfigNode[]): number {
  const seen = new Set<string>();
  for (const section of nodes) {
    for (const child of section.children) seen.add(child.id);
  }
  return seen.size;
}

function readsOf(rule: (nodes: ConfigNode[]) => number): (n: number) => number {
  return (n) => {
    const counted = countingTree(tree(n));
    expect(rule(counted.nodes)).toBe(n);
    return counted.reads();
  };
}

describe('work counter', () => {
  test('a quadratic rule fails expectLinearWork', () => {
    expect(() => expectLinearWork(readsOf(quadraticRule), 200)).toThrow();
  });

  test('a linear rule passes', () => {
    expect(() => expectLinearWork(readsOf(linearRule), 200)).not.toThrow();
  });

  test('a rule that reads nothing fails expectLinearWork', () => {
    expect(() => expectLinearWork(() => 0, 200)).toThrow();
  });

  test('proxies are stable', () => {
    const counted = countingTree(tree(3));
    expect(counted.nodes[0]).toBe(counted.nodes[0]);
    const root = counted.nodes;
    const first = root[0];
    if (!first) throw new Error('empty tree');
    expect(first.children).toBe(first.children);
    expect(first.children[1]).toBe(first.children[1]);
    expect(Array.isArray(root)).toBe(true);
    expect(Array.isArray(first.children)).toBe(true);

    const byRoot = new WeakMap<ConfigNode[], number>();
    byRoot.set(counted.nodes, 1);
    expect(byRoot.get(counted.nodes)).toBe(1);

    const byNode = new WeakMap<ConfigNode, string>();
    for (const child of first.children) byNode.set(child, child.id);
    const again = counted.nodes[0];
    if (!again) throw new Error('empty tree');
    expect(again.children.map((c) => byNode.get(c))).toEqual(['line 0', 'line 1', 'line 2']);
  });

  test('reads counts element reads', () => {
    const counted = countingTree(tree(100));
    const section = counted.nodes[0];
    if (!section) throw new Error('empty tree');
    const children = section.children;
    const before = counted.reads();
    let seen = 0;
    for (const child of children) {
      if (child) seen++;
    }
    expect(seen).toBe(100);
    expect(counted.reads() - before).toBeGreaterThanOrEqual(100);
  });

  test('reads counts the node fields a rule looks at, and not the others', () => {
    const counted = countingTree([node('hostname r1')]);
    const n = counted.nodes[0];
    if (!n) throw new Error('empty tree');
    const start = counted.reads();
    void n.id;
    void n.params;
    void n.rawText;
    void n.children;
    void n.loc;
    expect(counted.reads() - start).toBe(5);
    void n.type;
    void n.indent;
    void n.source;
    expect(counted.reads() - start).toBe(5);
  });
});
