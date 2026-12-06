// packages/rules-default/test/nokia-rules.timing.test.ts
//
// Time checks of nokia-rules.test.ts, run only by the serial timing job
// (`bun run test:timing`). Each compares the time for an input with the time
// for four times that input: linear work gives about 4, quadratic work about
// 16, and the checks allow 10. No absolute limit.

import { describe, expect, test } from 'bun:test';
import { MAX_LINE_LENGTH, NokiaSROSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import { allNokiaRules, UrpfRequired } from '../src/nokia/sros-rules';
import { scalingRatio } from '../../core/test/helpers/timing';

const parseNokia = (config: string) => new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(config);

// Each timed run gets a new root array (`[...ast]`): the rules cache their
// per-configuration work on it, and a cached run would time nothing.

// A regex that backtracks over a whitespace run (`/\s*\{\s*$/` in the
// line-key helper) made NOKIA-MGMT-004, NOKIA-CPM-002, NOKIA-DATA-001 and
// NOKIA-URPF-001 quadratic in that run: about 4 s each for 40 lines of
// MAX_LINE_LENGTH. The work is inside one string, so no tree read counts it.
describe('Nokia rules on lines of MAX_LINE_LENGTH', () => {
  /** The configuration of nokia-rules.test.ts with lines `width` long. */
  const build = (width: number): string => {
    // `<indent><words><spaces>b`, `width` long
    const pad = (indent: string, words = 'a'): string =>
      `${indent}${words}${' '.repeat(width - indent.length - words.length - 1)}b`;
    return [
      'configure',
      '    system',
      '        time',
      '            ntp',
      ...Array.from({ length: 20 }, (_, i) => pad('                ', `server 10.0.0.${i + 1} a`)),
      '                no shutdown',
      '            exit',
      '        exit',
      '    exit',
      '    router',
      '        interface "to-pe2"',
      ...Array.from({ length: 20 }, () => pad('            ')),
      '        exit',
      '    exit',
      'exit',
    ].join('\n');
  };

  test('every Nokia rule stays linear in a whitespace run', () => {
    const small = parseNokia(build(MAX_LINE_LENGTH / 4));
    const big = parseNokia(build(MAX_LINE_LENGTH));
    const slow: string[] = [];
    for (const rule of allNokiaRules) {
      const { small: smallMs, big: bigMs, ratio } = scalingRatio(
        () => new RuleEngine().run([...small], [rule]),
        () => new RuleEngine().run([...big], [rule]),
        3
      );
      if (ratio >= 10) slow.push(`${rule.id} 1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`);
    }
    expect(slow).toEqual([]);
  }, 120_000);
});

// The indentation tree the ported rules read copied a parent's child list for
// every child it added: quadratic in the number of siblings. The copies are of
// the rules' own arrays, so the tree-read count in nokia-rules.test.ts does not
// see them; this check does.
describe('Nokia rules on a section with many lines', () => {
  test('the indentation tree is built in linear time', () => {
    const build = (n: number) => {
      const routes = Array.from(
        { length: n },
        (_, i) => `        static-route 10.${(i >> 8) & 255}.${i & 255}.0/24 next-hop 192.0.2.1`
      );
      return ['configure', '    router', ...routes, '        interface "to-pe2"', '        exit', '    exit', 'exit'].join('\n');
    };
    const small = parseNokia(build(10_000));
    const big = parseNokia(build(40_000));
    const { small: smallMs, big: bigMs, ratio } = scalingRatio(
      () => new RuleEngine().run([...small], [UrpfRequired]),
      () => new RuleEngine().run([...big], [UrpfRequired]),
      3
    );
    expect(ratio, `1x=${smallMs.toFixed(1)}ms 4x=${bigMs.toFixed(1)}ms`).toBeLessThan(10);
  }, 60_000);
});
