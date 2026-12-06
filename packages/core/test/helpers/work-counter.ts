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

type Cost = (self: unknown, args: readonly unknown[], out: unknown, before: number) => number;

const lengthOf = (value: unknown): number =>
  typeof value === 'string' || Array.isArray(value) ? value.length : 0;

const at = (value: unknown, fallback: number): number => {
  const n = typeof value === 'number' ? value : value === undefined ? fallback : Number(value);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
};

const one: Cost = () => 1;
const selfLength: Cost = (self) => lengthOf(self);
const outLength: Cost = (_self, _args, out) => lengthOf(out);
const searchLength: Cost = (_self, args) => lengthOf(args[0]);

/** String built-ins: an upper bound of the characters each call visits. */
const STRING_COSTS: Readonly<Record<string, Cost>> = {
  at: one,
  charAt: one,
  charCodeAt: one,
  codePointAt: one,
  indexOf: (self, args, out) => {
    const from = Math.max(0, at(args[1], 0));
    return typeof out === 'number' && out >= 0 ? out - from + lengthOf(args[0]) : lengthOf(self) - from;
  },
  lastIndexOf: (self, _args, out) => (typeof out === 'number' && out >= 0 ? lengthOf(self) - out : lengthOf(self)),
  includes: (self, args) => lengthOf(self) - Math.max(0, at(args[1], 0)),
  startsWith: searchLength,
  endsWith: searchLength,
  slice: outLength,
  substring: outLength,
  substr: outLength,
  split: selfLength,
  trim: selfLength,
  trimStart: selfLength,
  trimEnd: selfLength,
  toLowerCase: selfLength,
  toUpperCase: selfLength,
  toLocaleLowerCase: selfLength,
  toLocaleUpperCase: selfLength,
  normalize: selfLength,
  localeCompare: selfLength,
  replace: selfLength,
  replaceAll: selfLength,
  match: selfLength,
  matchAll: selfLength,
  search: selfLength,
  concat: outLength,
  padStart: outLength,
  padEnd: outLength,
  repeat: outLength,
};

/** Array built-ins: the elements each call visits. */
const ARRAY_COSTS: Readonly<Record<string, Cost>> = {
  indexOf: selfLength,
  lastIndexOf: selfLength,
  includes: selfLength,
  join: selfLength,
  forEach: selfLength,
  map: selfLength,
  filter: selfLength,
  some: selfLength,
  every: selfLength,
  find: selfLength,
  findIndex: selfLength,
  findLast: selfLength,
  findLastIndex: selfLength,
  reduce: selfLength,
  reduceRight: selfLength,
  flat: outLength,
  flatMap: selfLength,
  fill: selfLength,
  reverse: selfLength,
  sort: selfLength,
  toSorted: selfLength,
  toReversed: selfLength,
  copyWithin: selfLength,
  splice: selfLength,
  shift: selfLength,
  unshift: selfLength,
  slice: outLength,
  concat: outLength,
  push: (_self, args) => Math.max(1, args.length),
  pop: one,
};

/**
 * Regular-expression `exec`, which `test`, `match`, `matchAll`, `replace`,
 * `search` and `split` call: the characters from where the search starts to
 * the end of the match, or to the end of the input when nothing matches (one
 * position for a sticky expression, which tries only there).
 */
const execCost: Cost = (self, args, out, before) => {
  const re = self as RegExp;
  const input = lengthOf(args[0]);
  const start = re.global || re.sticky ? before : 0;
  if (out === null || typeof out !== 'object') return re.sticky ? 1 : Math.max(1, input - start);
  const match = out as RegExpExecArray;
  const length = lengthOf(match[0]);
  return Math.max(1, re.sticky ? length : match.index + length - start);
};

/**
 * Runs `fn` and counts the work the language built-ins do for it: characters
 * visited by string and regular-expression built-ins, and elements visited by
 * array built-ins and by string and array iterators (`for...of`, spread). The
 * costs are upper bounds per call, so a scan inside a scan, a copy of a list
 * for each item, or a search from every position counts quadratically, while
 * linear code counts linearly. Work in plain loops over indexes (`s[i]`,
 * `a[i]`) is not seen; tree reads are counted by `countingTree`.
 */
export function countBuiltinWork<T>(fn: () => T): { result: T; work: number } {
  let work = 0;
  const restores: Array<() => void> = [];
  const patch = (target: object, key: PropertyKey, cost: Cost): void => {
    const descriptor = Object.getOwnPropertyDescriptor(target, key);
    if (!descriptor || typeof descriptor.value !== 'function') return;
    const original = descriptor.value as (...args: unknown[]) => unknown;
    const wrapped = function (this: unknown, ...args: unknown[]): unknown {
      const before = this instanceof RegExp ? this.lastIndex : 0;
      const out = Reflect.apply(original, this, args);
      // A built-in that calls another (replace calls exec) is counted at both
      // levels: still within a constant of the real work.
      work += Math.max(1, cost(this, args, out, before));
      return out;
    };
    Object.defineProperty(target, key, { ...descriptor, value: wrapped });
    restores.push(() => Object.defineProperty(target, key, descriptor));
  };
  const stringIterator = Object.getPrototypeOf(''[Symbol.iterator]()) as object;
  const arrayIterator = Object.getPrototypeOf([][Symbol.iterator]()) as object;
  try {
    for (const [key, cost] of Object.entries(STRING_COSTS)) patch(String.prototype, key, cost);
    for (const [key, cost] of Object.entries(ARRAY_COSTS)) patch(Array.prototype, key, cost);
    patch(RegExp.prototype, 'exec', execCost);
    patch(stringIterator, 'next', one);
    patch(arrayIterator, 'next', one);
    patch(Array, 'from', outLength);
    const result = fn();
    return { result, work };
  } finally {
    for (const restore of restores.reverse()) restore();
  }
}
