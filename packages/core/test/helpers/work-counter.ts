// packages/core/test/helpers/work-counter.ts
//
// Work counters for scaling tests. A wall-clock limit fails under CPU
// contention although nothing regressed; a count of the tree reads a rule
// makes does not. `countingTree` wraps a parsed tree so every read a rule
// makes of it is counted, and `expectLinearWork` checks that four times the
// input costs at most 4.5 times the reads: linear work gives about 4,
// quadratic work about 16.

import { expect } from 'bun:test';
import type { ConfigNode } from '../../src';

/** The node fields whose reads are counted. */
const COUNTED_FIELDS: ReadonlySet<PropertyKey> = new Set(['id', 'params', 'rawText', 'children', 'loc']);

function isIndex(key: PropertyKey): boolean {
  return typeof key === 'string' && key !== '' && String(Number(key) >>> 0) === key;
}

/**
 * The same tree behind proxies: one stable proxy per node and per children
 * array (and the root array), so identity checks and `WeakMap` caches keyed
 * on nodes or arrays behave as on the plain tree. Every read of `id`,
 * `params`, `rawText`, `children` or `loc` on a node, and every indexed read
 * of a `children` array or of the root array, adds one to `reads()`.
 */
export function countingTree(nodes: ConfigNode[]): { nodes: ConfigNode[]; reads: () => number } {
  let reads = 0;
  const nodeProxies = new WeakMap<ConfigNode, ConfigNode>();
  const arrayProxies = new WeakMap<ConfigNode[], ConfigNode[]>();

  const wrapNode = (node: ConfigNode): ConfigNode => {
    let proxy = nodeProxies.get(node);
    if (!proxy) {
      proxy = new Proxy(node, {
        get(target, key, receiver) {
          if (COUNTED_FIELDS.has(key)) reads++;
          const value: unknown = Reflect.get(target, key, receiver);
          return key === 'children' && Array.isArray(value) ? wrapArray(value as ConfigNode[]) : value;
        },
      });
      nodeProxies.set(node, proxy);
    }
    return proxy;
  };

  const wrapArray = (array: ConfigNode[]): ConfigNode[] => {
    let proxy = arrayProxies.get(array);
    if (!proxy) {
      proxy = new Proxy(array, {
        get(target, key, receiver) {
          const value: unknown = Reflect.get(target, key, receiver);
          if (!isIndex(key)) return value;
          reads++;
          return value !== null && typeof value === 'object' ? wrapNode(value as ConfigNode) : value;
        },
      });
      arrayProxies.set(array, proxy);
    }
    return proxy;
  };

  return { nodes: wrapArray(nodes), reads: () => reads };
}

/**
 * Asserts that the work counted by `reads` grows linearly: the count for an
 * input of size 4n is at most 4.5 times the count for size n, and the count
 * for size n is not zero (a rule that reads nothing proves nothing).
 */
export function expectLinearWork(reads: (n: number) => number, n: number): void {
  const small = reads(n);
  const big = reads(4 * n);
  expect(small, 'reads at n').toBeGreaterThan(0);
  expect(big, `reads at 4n (${big}) over reads at n (${small})`).toBeLessThanOrEqual(4.5 * small);
}
