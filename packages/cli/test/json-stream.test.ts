// packages/cli/test/json-stream.test.ts
//
// Streamed JSON output (gecko#60). JSON.stringify of a very large report
// exceeds V8's maximum string length under Node ("Invalid string length"),
// so reports are serialised in pieces. The text must be byte-identical to
// JSON.stringify(value, null, 2).

import { describe, expect, test } from 'bun:test';
import { EventEmitter } from 'events';
import { OutputWriter, jsonChunks } from '../src/output';

function streamed(value: unknown, chunkSize?: number): string {
  return [...jsonChunks(value, chunkSize)].join('');
}

function expectSameAsStringify(value: unknown): void {
  const expected = JSON.stringify(value, null, 2);
  expect(streamed(value)).toBe(expected);
  expect(streamed(value, 1)).toBe(expected);
  expect(streamed(value, 7)).toBe(expected);
}

class Box {
  constructor(private readonly v: number) {}
  toJSON(key: string): unknown {
    return { boxed: this.v, key };
  }
}

describe('jsonChunks', () => {
  test('primitives', () => {
    for (const v of [null, true, false, 0, -0, 1.5, 1e21, NaN, Infinity, -Infinity, '', 'a"b\\c\n \u0001', 'é😀']) {
      expectSameAsStringify(v);
    }
  });

  test('empty and nested containers', () => {
    expectSameAsStringify([]);
    expectSameAsStringify({});
    expectSameAsStringify([[], {}, [[]], { a: {} }, { b: [] }]);
    expectSameAsStringify({ a: { b: { c: { d: [1, [2, [3, { e: 'f' }]]] } } } });
  });

  test('undefined, functions and symbols are omitted from objects and null in arrays', () => {
    expectSameAsStringify({ a: undefined, b: () => 1, c: Symbol('s'), d: 1 });
    expectSameAsStringify({ a: undefined });
    expectSameAsStringify([undefined, () => 1, Symbol('s'), 1]);
    // eslint-disable-next-line no-sparse-arrays
    expectSameAsStringify([1, , 3]);
  });

  test('toJSON (with the property key), Date and boxed primitives', () => {
    expectSameAsStringify({ when: new Date(0), box: new Box(1), list: [new Box(2)] });
    expectSameAsStringify(new Box(3));
    expectSameAsStringify({ n: Object(1), s: Object('x'), b: Object(false) });
    expectSameAsStringify({ undef: { toJSON: () => undefined }, keep: 1 });
  });

  test('key order follows the object (integer keys first)', () => {
    expectSameAsStringify({ b: 1, 2: 'two', a: 2, 1: 'one', '': 'empty', 'x y': 3 });
  });

  test('a report-shaped object with many small leaves', () => {
    const files = Array.from({ length: 50 }, (_, i) => ({
      file: `/configs/router-${i}.cfg`,
      vendor: { id: 'cisco-ios', name: 'Cisco IOS' },
      results: Array.from({ length: 40 }, (_, j) => ({
        passed: j % 3 === 0,
        message: `Finding ${j} on "interface Gi0/${j}"`,
        ruleId: `NET-${j}`,
        nodeId: `interface GigabitEthernet0/${j}`,
        level: 'warning',
        loc: { startLine: j, endLine: j + 2 },
        category: j % 2 ? 'security' : ['a', 'b'],
        tags: [{ type: 'security', label: 'hardening' }],
        remediation: j % 5 ? undefined : 'Fix it',
      })),
      ipSummary: { ipv4Addresses: ['10.0.0.1', '10.0.0.2'], ipv6Addresses: [], counts: { ipv4: 2, ipv6: 0 } },
    }));
    expectSameAsStringify({ summary: { filesScanned: 50, failures: 1, passed: 2 }, files });
  });

  test('pieces stay near the chunk size instead of one string per report', () => {
    const big = { items: Array.from({ length: 20_000 }, (_, i) => ({ id: i, name: `item-${i}`, tags: ['a', 'b'] })) };
    const chunks = [...jsonChunks(big, 4096)];
    expect(chunks.length).toBeGreaterThan(100);
    expect(Math.max(...chunks.map((c) => c.length))).toBeLessThan(4096 * 2);
    expect(chunks.join('')).toBe(JSON.stringify(big, null, 2));
  });

  test('long arrays of primitives are split too', () => {
    const ips = { ipv4Addresses: Array.from({ length: 50_000 }, (_, i) => `10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`) };
    const chunks = [...jsonChunks(ips, 4096)];
    expect(Math.max(...chunks.map((c) => c.length))).toBeLessThan(4096 * 2);
    expect(chunks.join('')).toBe(JSON.stringify(ips, null, 2));
  });

  test('a report longer than the maximum string length (V8: 2^29 - 24 characters)', () => {
    // Shared result objects keep memory small while the text is over 1 GB.
    const result = {
      ruleId: 'NET-001',
      passed: false,
      level: 'error',
      message: 'x'.repeat(400),
      loc: { startLine: 1, endLine: 2 },
      tags: [{ type: 'security', label: 'hardening' }],
    };
    const results = Array.from({ length: 10_000 }, () => result);
    const report = (n: number) => ({
      summary: { filesScanned: n },
      files: Array.from({ length: n }, (_, i) => ({ file: `f${String(i).padStart(4, '0')}`, results })),
    });
    // Each file entry adds the same number of characters.
    const one = JSON.stringify(report(1), null, 2).length;
    const perFile = JSON.stringify(report(2), null, 2).length - one;
    const files = 200;
    let length = 0;
    let maxChunk = 0;
    for (const chunk of jsonChunks(report(files))) {
      length += chunk.length;
      maxChunk = Math.max(maxChunk, chunk.length);
    }
    expect(length).toBe(one + perFile * (files - 1) + String(files).length - 1);
    expect(length).toBeGreaterThan(2 ** 29);
    expect(maxChunk).toBeLessThan(1024 * 1024);
  }, 60_000);

  test('circular structures and BigInt throw a TypeError like JSON.stringify', () => {
    const cyclic: { self?: unknown } = {};
    cyclic.self = cyclic;
    expect(() => streamed(cyclic)).toThrow(TypeError);
    expect(() => streamed({ n: 1n })).toThrow(TypeError);
  });

  test('a value seen twice (not a cycle) is serialised twice', () => {
    const shared = { a: 1 };
    expectSameAsStringify({ x: shared, y: shared, z: [shared, shared] });
  });
});

describe('OutputWriter.writeJson', () => {
  test('writes JSON.stringify(value, null, 2) plus a newline, in pieces', async () => {
    const chunks: string[] = [];
    const stream = Object.assign(new EventEmitter(), {
      write(chunk: string, cb: () => void): boolean {
        chunks.push(chunk);
        cb();
        return true;
      },
    });
    const value = { list: Array.from({ length: 30_000 }, (_, i) => ({ i })) };
    await new OutputWriter(stream).writeJson(value);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.join('')).toBe(`${JSON.stringify(value, null, 2)}\n`);
  });
});
