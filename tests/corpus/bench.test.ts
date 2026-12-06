// The relative benchmark: two engine checkouts timed in one process, alternating, best round of
// each step, judged on the ratio. These tests use stub checkouts and an injected clock; no test
// here reads a real clock.

import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { BenchError, bench, bestOf, parseBenchArgs, verdict, type Step } from '../../scripts/corpus/bench';
import { stubProbe } from '../fixtures/bench/stub-engine';

const FIXTURES = join(import.meta.dir, '..', 'fixtures', 'bench');
const BASE = join(FIXTURES, 'base');
const HEAD = join(FIXTURES, 'head');
const FILES = join(FIXTURES, 'files');

const steps = (detect: number, parse: number, index: number, rules: number): Record<Step, number> => ({ detect, parse, index, rules });

describe('bestOf', () => {
  test('bestOf takes the minimum', () => {
    expect(bestOf([12, 9.5, 30, 10])).toBe(9.5);
    expect(bestOf([4])).toBe(4);
  });

  test('no rounds is an error', () => {
    expect(() => bestOf([])).toThrow(BenchError);
  });
});

describe('verdict', () => {
  test('verdict judges the ratio, not the time', () => {
    const base = steps(100, 100, 100, 100);
    const pass = verdict(base, steps(100, 114, 100, 100), 1.15, 20);
    expect(pass.ok).toBe(true);
    expect(pass.rows.find((r) => r.step === 'parse')).toEqual({ step: 'parse', baseMs: 100, headMs: 114, ratio: 1.14, judged: true });

    const fail = verdict(base, steps(100, 116, 100, 100), 1.15, 20);
    expect(fail.ok).toBe(false);
    expect(fail.rows.filter((r) => r.ratio > 1.15).map((r) => r.step)).toEqual(['parse']);

    // the same ratio passes or fails the same way at any scale
    expect(verdict(steps(1000, 1000, 1000, 1000), steps(1000, 1140, 1000, 1000), 1.15, 20).ok).toBe(true);
    expect(verdict(steps(1000, 1000, 1000, 1000), steps(1000, 1160, 1000, 1000), 1.15, 20).ok).toBe(false);
    // a ratio exactly at the limit passes; a faster head always passes
    expect(verdict(base, steps(100, 115, 100, 100), 1.15, 20).ok).toBe(true);
    expect(verdict(base, steps(50, 50, 50, 50), 1.15, 20).ok).toBe(true);
  });

  test('a step under the floor is reported and not judged', () => {
    const result = verdict(steps(100, 100, 5, 100), steps(100, 100, 50, 100), 1.15, 20);
    expect(result.ok).toBe(true);
    expect(result.rows.map((r) => r.step)).toEqual(['detect', 'parse', 'index', 'rules']);
    expect(result.rows.find((r) => r.step === 'index')).toEqual({ step: 'index', baseMs: 5, headMs: 50, ratio: 10, judged: false });
    // at the floor itself the step is judged
    expect(verdict(steps(100, 100, 20, 100), steps(100, 100, 50, 100), 1.15, 20).ok).toBe(false);
  });
});

describe('bench', () => {
  test('bench alternates base and head in every round', async () => {
    const probe = stubProbe();
    probe.log.length = 0;
    const rounds = 3;
    const result = await bench({ base: BASE, head: HEAD, files: FILES, rounds, clock: () => probe.now });

    // one untimed pass that checks both checkouts read every file, then `rounds` timed rounds;
    // in each, base runs over every file, then head does
    const order: string[] = [];
    for (const entry of probe.log) {
      const side = entry.slice(0, entry.indexOf(':'));
      if (order[order.length - 1] !== side) order.push(side);
    }
    expect(order).toEqual(Array.from({ length: 2 * (rounds + 1) }, (_, i) => (i % 2 === 0 ? 'base' : 'head')));
    // within a file the steps run in pipeline order
    expect(probe.log.slice(-4)).toEqual(['head:detect', 'head:parse', 'head:index', 'head:rules']);

    // two files have a vendor (one call per step each, per round); the stub is slow on its first
    // calls, so these exact costs are what the best round gives, not the first or the mean
    expect(result.base).toEqual(steps(2, 20, 4, 10));
    expect(result.head).toEqual(steps(2, 24, 4, 8));
    expect(result.files).toEqual({ benched: 2, noVendor: 1, notText: 1, failed: [] });
  });

  test('a missing checkout fails with its path', async () => {
    const missing = join(FIXTURES, 'no-such-checkout');
    const run = (base: string, head: string) => bench({ base, head, files: FILES, rounds: 1, clock: () => 0 });
    await expect(run(missing, HEAD)).rejects.toThrow(missing);
    await expect(run(BASE, missing)).rejects.toThrow(missing);
    const noFiles = join(FIXTURES, 'no-such-dir');
    await expect(bench({ base: BASE, head: HEAD, files: noFiles, rounds: 1, clock: () => 0 })).rejects.toThrow(noFiles);
  });
});

describe('parseBenchArgs', () => {
  test('defaults and required options', () => {
    expect(parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c'])).toEqual({
      base: 'a',
      head: 'b',
      files: 'c',
      rounds: 7,
      maxRatio: 1.15,
      minMs: 20,
    });
    expect(parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--rounds', '15', '--max-ratio', '1.25', '--min-ms', '5', '--json', 'out.json'])).toEqual({
      base: 'a',
      head: 'b',
      files: 'c',
      rounds: 15,
      maxRatio: 1.25,
      minMs: 5,
      json: 'out.json',
    });
  });

  test('a bad option is an error', () => {
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--rounds', '0'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--max-ratio', 'x'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files', 'c', '--fast'])).toThrow(BenchError);
    expect(() => parseBenchArgs(['--base', 'a', '--head', 'b', '--files'])).toThrow(BenchError);
  });
});
