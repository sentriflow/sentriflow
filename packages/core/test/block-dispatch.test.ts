// Block-starter dispatch (parser/blockDispatch.ts): a line is tested only against the block starters
// whose literal prefix it starts with, and the parser's trees are those of a test against every pattern.

import { describe, expect, test } from 'bun:test';
import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { BlockStarterIndex, literalPrefixesOf } from '../src/parser/blockDispatch';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { sanitizeText } from '../src/parser/Sanitizer';
import type { BlockStarterDef, VendorSchema } from '../src/parser/VendorSchema';
import { getAvailableVendors, getVendor } from '../src/parser/vendors';
import type { ConfigNode } from '../src/types/ConfigNode';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';

const FIXTURES = join(import.meta.dir, 'fixtures');
const HASHES = join(import.meta.dir, 'fixtures-tree-hashes.json');
const VENDORS = getAvailableVendors();

/** `<vendor id>/<file>` of every fixture in a directory named after a vendor. */
const fixtureFiles = (): string[] =>
  [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })]
    .filter((rel) => VENDORS.includes(rel.split('/')[0] ?? ''))
    .sort();

const readFixture = (rel: string): string => readFileSync(join(FIXTURES, rel), 'utf8');

/** Every distinct line of every fixture (vendor directories and the others), as written and sanitized. */
const fixtureLines = (): string[] => {
  const lines = new Set<string>();
  for (const rel of new Glob('**/*').scanSync({ cwd: FIXTURES, onlyFiles: true })) {
    for (const line of readFixture(rel).split(/\r?\n/)) {
      lines.add(line);
      lines.add(sanitizeText(line));
    }
  }
  return [...lines];
};

/** A small seeded generator (mulberry32), so the generated lines are the same on every run. */
const seeded = (seed: number): (() => number) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

const SUFFIX_CHARS = ' \tabcxyzABCXYZ0189-_/:.{}"\'#!';

/**
 * Lines built from each definition's own prefixes: letter case flipped at random and all upper case,
 * with and without a leading `no `, with a generated suffix, and with U+0130 or U+212A placed in the
 * first ten characters (in place of a character and inserted).
 */
const generatedLines = (defs: readonly BlockStarterDef[], seed: number): string[] => {
  const next = seeded(seed);
  const pick = (chars: string): string => chars[Math.floor(next() * chars.length)] ?? '';
  const suffix = (): string => {
    let s = '';
    const n = Math.floor(next() * 12);
    for (let i = 0; i < n; i++) s += pick(SUFFIX_CHARS);
    return s;
  };
  const flip = (s: string): string => [...s].map((c) => (next() < 0.5 ? c.toUpperCase() : c)).join('');
  const out: string[] = [];
  for (const def of defs) {
    for (const prefix of literalPrefixesOf(def.pattern)) {
      const bases = [prefix, flip(prefix), prefix.toUpperCase()];
      for (const base of bases) {
        for (const head of [base, `no ${base}`, `NO ${base}`]) {
          for (const line of [head, `${head} ${suffix()}`, `${head}${suffix()}`]) {
            out.push(line);
            for (const odd of ['İ', 'K']) {
              const at = Math.floor(next() * Math.min(10, line.length + 1));
              out.push(line.slice(0, at) + odd + line.slice(at + 1));
              out.push(line.slice(0, at) + odd + line.slice(at));
            }
          }
        }
      }
    }
  }
  return out;
};

/**
 * Block starters a schema of its own might hold: not anchored, an optional first group, alternation at
 * the top and in the first group (with one alternative a prefix of another), a look-ahead, a class or a
 * quantifier first, no `i` flag, the `u` flag, which folds U+212A to k, and the `m` and `g` flags.
 */
const oddStarters = (): BlockStarterDef[] => [
  { pattern: /interface-odd/i, depth: 0 },
  { pattern: /^(?:no\s+)?router\s+odd\b/i, depth: 0 },
  { pattern: /^(a|b)?c-odd/i, depth: 0 },
  { pattern: /^(?=x)x-odd/i, depth: 0 },
  { pattern: /^[a-z]+ odd-foo/i, depth: 0 },
  { pattern: /^vlans?\s+odd/i, depth: 0 },
  { pattern: /^odd-one|^odd-two/i, depth: 0 },
  { pattern: /^(?:int|interface)\s+odd/i, depth: 0 },
  { pattern: /^(?:dup|DUP)-odd/i, depth: 0 },
  { pattern: /^odd_@\[x\s/i, depth: 0 },
  { pattern: /^Case-Odd\s/, depth: 0 },
  { pattern: /^key-odd\s/iu, depth: 0 },
  { pattern: /^sk-odd\s/iu, depth: 0 },
  { pattern: /^multi-odd/im, depth: 0 },
  // a fresh object each time: a `g` pattern keeps its lastIndex between tests
  { pattern: new RegExp('^global-odd', 'gi'), depth: 0 },
];

const withStarters = (vendor: VendorSchema, extra: readonly BlockStarterDef[]): VendorSchema => ({
  ...vendor,
  blockStarters: [...extra, ...vendor.blockStarters],
});

/** The same schema with every pattern behind `(?:)`, which no prefix can be read from: a test against every pattern. */
const linearOf = (vendor: VendorSchema): VendorSchema => ({
  ...vendor,
  blockStarters: vendor.blockStarters.map((def) => ({ ...def, pattern: new RegExp(`(?:)${def.pattern.source}`, def.pattern.flags) })),
});

const ODD_LINES = [
  'interface-odd 1',
  'x interface-odd',
  'router odd 1',
  'no  router odd',
  'c-odd',
  'ac-odd',
  'bc-odd',
  'x-odd',
  'abc odd-foo',
  'vlan odd',
  'vlans odd',
  'VLANS ODD',
  'odd-one',
  'odd-two',
  'int odd',
  'interface odd',
  'dup-odd',
  'odd_@[x 1',
  'ODD_@[X 2',
  'Case-Odd x',
  'case-odd x',
  'Key-odd x',
  'sK-odd x',
  'ſk-odd x',
  'first multi-odd',
  'global-odd',
  'global-odd',
];

/** The indexes of the definitions whose pattern matches a line, tested in order as a linear scan does. */
const matching = (defs: readonly BlockStarterDef[], line: string): number[] => {
  const out: number[] = [];
  defs.forEach((def, i) => {
    def.pattern.lastIndex = 0;
    if (def.pattern.test(line)) out.push(i);
    def.pattern.lastIndex = 0;
  });
  return out;
};

const expectSuperset = (vendor: VendorSchema, lines: Iterable<string>): number => {
  const index = BlockStarterIndex.of(vendor);
  let matched = 0;
  for (const line of lines) {
    const candidates = index.candidates(line);
    for (let i = 1; i < candidates.length; i++) {
      if (!((candidates[i - 1] ?? 0) < (candidates[i] ?? 0))) throw new Error(`candidates not ascending for a line of ${vendor.id}`);
    }
    const have = new Set(candidates);
    for (const i of matching(vendor.blockStarters, line)) {
      matched++;
      if (!have.has(i)) {
        throw new Error(`${vendor.id}: definition ${i} (${vendor.blockStarters[i]?.pattern}) matches a line it is not a candidate for: ${JSON.stringify(line)}`);
      }
    }
  }
  return matched;
};

const treeHash = (ast: ConfigNode[]): string => createHash('sha256').update(JSON.stringify(ast)).digest('hex');

describe('block-starter dispatch', () => {
  test('candidates are a superset, in definition order', () => {
    const lines = fixtureLines();
    for (const [n, id] of VENDORS.entries()) {
      const vendor = getVendor(id);
      const matched = expectSuperset(vendor, [...lines, ...generatedLines(vendor.blockStarters, 1000 + n)]);
      expect(matched).toBeGreaterThan(0);
    }
    const odd = withStarters(getVendor('cisco-ios'), oddStarters());
    const oddLines = [...ODD_LINES, ...generatedLines(odd.blockStarters, 7)];
    expect(expectSuperset(odd, oddLines)).toBeGreaterThan(ODD_LINES.length);
  }, 30_000);

  test('patterns that cannot be indexed are always candidates', () => {
    expect(literalPrefixesOf(/interface/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?:no\s+)?router\b/)).toEqual(['']);
    expect(literalPrefixesOf(/^(a|b)?c/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?=x)x/)).toEqual(['']);
    expect(literalPrefixesOf(/^[a-z]+ foo/)).toEqual(['']);
    expect(literalPrefixesOf(/^a|^b/)).toEqual(['']);
    expect(literalPrefixesOf(/^.x/)).toEqual(['']);
    expect(literalPrefixesOf(/^\sx/)).toEqual(['']);
    expect(literalPrefixesOf(/^x*y/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?<n>x)/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?:a|)x/)).toEqual(['']);
    expect(literalPrefixesOf(/^key/iu)).toEqual(['']);
    expect(literalPrefixesOf(/^multi/im)).toEqual(['']);
    expect(literalPrefixesOf(/^global/gi)).toEqual(['']);
    expect(literalPrefixesOf(/^sticky/iy)).toEqual(['']);
    // inline modifiers: none is read inside a group; the literal start before one is
    expect(literalPrefixesOf(new RegExp('^(?i:a)b'))).toEqual(['']);
    expect(literalPrefixesOf(new RegExp('^a(?i:kx)', 'u'))).toEqual(['a']);
    // a group repeated from zero, and a class holding `|` or `)` in a first group
    expect(literalPrefixesOf(/^(?:ab){0}c/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?:[a|b]|c)/)).toEqual(['']);
    expect(literalPrefixesOf(/^(?:[)]x|c)/)).toEqual(['']);
    // a pattern whose matching its `source` does not tell: a subclass, an own `exec` or `test`
    class Overridden extends RegExp {
      override exec(line: string): RegExpExecArray | null {
        return line.startsWith('odd') ? super.exec('never') : null;
      }
    }
    class Plain extends RegExp {}
    const ownExec = /^never/i;
    ownExec.exec = () => null;
    const ownTest = /^never/i;
    ownTest.test = () => true;
    for (const pattern of [new Overridden('^never'), new Plain('^never'), ownExec, ownTest]) {
      expect(literalPrefixesOf(pattern)).toEqual(['']);
    }

    // Each prefix read is one every matching line starts with, compared without ASCII case.
    const confirm = (pattern: RegExp, lines: string[], expected: string[]): void => {
      const prefixes = literalPrefixesOf(pattern);
      expect(prefixes).toEqual(expected);
      for (const p of prefixes) expect(p.length).toBeLessThanOrEqual(10);
      let hits = 0;
      for (const line of lines) {
        if (!pattern.test(line)) continue;
        hits++;
        expect(prefixes.some((p) => line.toLowerCase().startsWith(p))).toBe(true);
      }
      expect(hits).toBeGreaterThan(0);
    };
    confirm(/^vlans?\s/i, ['vlan 10', 'VLANS 10', 'vlan\t2'], ['vlan']);
    confirm(/^(?:int|interface)\s/i, ['int x', 'Interface y'], ['int', 'interface']);
    confirm(/^(?:a|b)+c/i, ['abc', 'bc', 'ac'], ['a', 'b']);
    confirm(/^router bgp\s/i, ['router bgp 1', 'ROUTER BGP 2'], ['router bgp']);
    confirm(/^address-family\s/i, ['address-family ipv4'], ['address-fa']);
    confirm(/^\/interface\s/i, ['/interface ether1'], ['/interface']);
    confirm(/^set\.x/i, ['set.x'], ['set.x']);
    confirm(/^interface/iu, ['interface x', 'INTERFACE'], ['interface']);
    confirm(/^ask/iu, ['ask', 'aſk', 'asK'], ['a']);
    // an escaped `|` in a first group: `a|b` starts with `a`, and `b` is one prefix too many
    confirm(/^(?:a\|b|c)/i, ['a|b', 'c'], ['a', 'b', 'c']);
  });

  test('a pattern without the i flag still gets its lines', () => {
    const vendor = withStarters(getVendor('cisco-ios'), [{ pattern: /^Odd-Block\s/, depth: 0 }]);
    expect(BlockStarterIndex.of(vendor).candidates('Odd-Block 1')).toContain(0);
    const ast = new SchemaAwareParser({ vendor }).parse('Odd-Block 1\n child one\n');
    expect(ast[0]?.type).toBe('section');
    expect(ast[0]?.children.map((c) => c.id)).toEqual(['child one']);
  });

  test('a changed blockStarters array is re-indexed', () => {
    const base = getVendor('cisco-ios');
    const vendor: VendorSchema = { ...base, blockStarters: [...base.blockStarters] };
    const parser = new SchemaAwareParser({ vendor });
    // the kinds of the top-level statements (an indented line under a command is kept under a virtual root)
    const kinds = (text: string): string[] =>
      parser.parse(text).flatMap((n) => (n.type === 'virtual_root' ? n.children : [n])).map((n) => n.type);
    const text = 'odd-pushed 1\n child\nodd-replaced 2\n child\n';
    expect(kinds(text)).toEqual(['command', 'command']);

    vendor.blockStarters.push({ pattern: /^odd-pushed\s/i, depth: 0 });
    const pushed = vendor.blockStarters.length - 1;
    expect(BlockStarterIndex.of(vendor).candidates('odd-pushed 1')).toContain(pushed);
    expect(kinds(text)).toEqual(['section', 'command']);

    // The same length, one definition replaced in place.
    vendor.blockStarters[0] = { pattern: /^odd-replaced\s/i, depth: 0 };
    expect(BlockStarterIndex.of(vendor).candidates('odd-replaced 2')).toContain(0);
    expect(kinds(text)).toEqual(['section', 'section']);

    // A pattern with an `exec` of its own put in place of another: always tested.
    const owned = /^odd-never\s/i;
    owned.exec = (line: string): RegExpExecArray | null => (line.startsWith('odd-owned') ? /x/.exec('x') : null);
    vendor.blockStarters[2] = { pattern: owned, depth: 0 };
    expect(kinds('odd-owned 5\n child\n')).toEqual(['section']);

    // Two parsers sharing one schema object see a change made between their parses.
    const other = new SchemaAwareParser({ vendor });
    const kindsOf = (p: SchemaAwareParser, text: string): string[] =>
      p.parse(text).flatMap((n) => (n.type === 'virtual_root' ? n.children : [n])).map((n) => n.type);
    expect(kindsOf(other, 'odd-shared 6\n child\n')).toEqual(['command']);
    vendor.blockStarters.push({ pattern: /^odd-shared\s/i, depth: 0 });
    expect(kindsOf(parser, 'odd-shared 6\n child\n')).toEqual(['section']);
    expect(kindsOf(other, 'odd-shared 6\n child\n')).toEqual(['section']);

    // A new array.
    vendor.blockStarters = [{ pattern: /^odd-new\s/i, depth: 0 }];
    expect(kinds('odd-new 3\n child\nodd-pushed 1\n child\n')).toEqual(['section', 'command']);
  });

  test('a schema without usable block starters fails in parse(), not when the parser is made', () => {
    const broken = { ...getVendor('cisco-ios'), blockStarters: undefined } as unknown as VendorSchema;
    const parser = new SchemaAwareParser({ vendor: broken });
    expect(() => parser.parse('interface Gi0/1\n description x\n')).toThrow(TypeError);
  });

  test('a `g` and a `y` block starter with bodies give the trees of 0.16.0', () => {
    // Base-anchored: the hash is that of the parser before block-starter dispatch. A skipped test of a
    // `g` or `y` pattern would leave its lastIndex where a test of every pattern resets it.
    const base = getVendor('cisco-ios');
    const vendor: VendorSchema = {
      ...base,
      blockStarters: [
        { pattern: new RegExp('^global-odd', 'gi'), depth: 0, body: /^member\b/i },
        ...base.blockStarters.slice(0, 5),
        { pattern: new RegExp('^sticky-odd', 'iy'), depth: 0, body: false },
        { pattern: /^odd-body\s/i, depth: 0, body: /^allowed\b/i },
        ...base.blockStarters.slice(5),
      ],
    };
    const text =
      'global-odd 1\n member a\n other b\nglobal-odd 2\n member c\nsticky-odd 1\n child\nodd-body x\n allowed y\n' +
      ' not z\ninterface Gi0/1\n description d\nglobal-odd 3\nsticky-odd 2\n';
    const parser = new SchemaAwareParser({ vendor });
    const first = parser.parse(text);
    const second = parser.parse(text);
    // `words` came after 0.16.0: the anchor is every other field of the trees
    const withoutWords = (key: string, value: unknown): unknown => (key === 'words' ? undefined : value);
    const hash = createHash('sha256').update(JSON.stringify([first, second, parser.getWarnings()], withoutWords)).digest('hex');
    expect(hash).toBe('54004afde55591ff2da789908cb77a35c7460ef82f9bce1a27eeb7b036b5a7fb');
  });

  test('a line head not seen before costs bounded work, whatever the number of definitions', () => {
    const ios = getVendor('cisco-ios');
    // 400 patterns with no prefix: candidates for every line
    const unindexable = Array.from({ length: 400 }, (_, i) => ({ pattern: new RegExp(`(?:)^odd-${i}\\s`, 'i'), depth: 0 }));
    const vendor: VendorSchema = { ...ios, blockStarters: [...ios.blockStarters, ...unindexable] };
    const defs = vendor.blockStarters.length;
    const index = BlockStarterIndex.of(vendor);
    let next = 1_000_000;
    /** n lines, each with a head not seen before; half start with a number, half with `vlan` (a prefix). */
    const fresh = (n: number): string[] =>
      Array.from({ length: n }, (_, i) => (i % 2 ? `${next++} permit ip any` : `vlan ${(next++).toString(36)} x`));
    const work = (lines: readonly string[]): number =>
      countBuiltinWork(() => {
        for (const line of lines) index.candidates(line);
      }).work;
    // linear in the lines, and per line a walk of at most ten characters, whatever `defs` is: the lists
    // are merged when the index is built
    expectLinearWork((n) => work(fresh(n)), 500);
    const lines = fresh(1000);
    expect(work(lines) / lines.length).toBeLessThanOrEqual(10);
    expect(defs).toBeGreaterThan(400);

    // A head that starts with no prefix gets the shared list of patterns with none, not a copy.
    const none = index.candidates('1234 permit');
    expect(index.candidates('5678 deny')).toBe(none);
    expect(none.length).toBe(400);
    // A head that starts with one prefix while every pattern has one gets that prefix's list itself.
    const iosIndex = BlockStarterIndex.of({ ...ios, blockStarters: [...ios.blockStarters] });
    const vlan = iosIndex.candidates('vlan 10');
    expect(vlan.length).toBeGreaterThan(0);
    expect(iosIndex.candidates('vlan 20')).toBe(vlan);
  });

  test('many new line heads with a block-starter prefix cost a walk of at most ten characters each', () => {
    // The shape of a switch with thousands of VLANs: every head new, every head led by an indexed prefix.
    // The counter sees each character read (charCodeAt); the lookups by char code are Map reads it does
    // not count, one per character read.
    const ios = getVendor('cisco-ios');
    const index = BlockStarterIndex.of({ ...ios, blockStarters: [...ios.blockStarters] });
    let next = 1_000_000;
    const vlans = (n: number): string[] => Array.from({ length: n }, () => `vlan ${(next++).toString(36)} name x`);
    const work = (lines: readonly string[]): number =>
      countBuiltinWork(() => {
        for (const line of lines) index.candidates(line);
      }).work;
    expectLinearWork((n) => work(vlans(n)), 2_000);
    const lines = vlans(60_000);
    expect(work(lines) / lines.length).toBeLessThanOrEqual(10);
    // no state kept per line: every one of them gets the one list the index holds for `vlan`
    const list = index.candidates('vlan 1');
    expect(list.length).toBeGreaterThan(0);
    for (const line of lines) {
      if (index.candidates(line) !== list) throw new Error(`another list for ${line}`);
    }
    // and the index stores nothing per line: no Map, Set, WeakMap or array grows while lines are looked up
    const grows = (fn: () => void): number => {
      let calls = 0;
      const targets: Array<[object, string]> = [
        [Map.prototype, 'set'],
        [Set.prototype, 'add'],
        [WeakMap.prototype, 'set'],
        [Array.prototype, 'push'],
      ];
      const restores: Array<() => void> = [];
      for (const [target, key] of targets) {
        const descriptor = Object.getOwnPropertyDescriptor(target, key);
        const original: unknown = descriptor?.value;
        if (!descriptor || typeof original !== 'function') throw new Error(`no ${key} to wrap`);
        Object.defineProperty(target, key, {
          ...descriptor,
          value(this: unknown, ...args: unknown[]): unknown {
            calls++;
            return Reflect.apply(original, this, args);
          },
        });
        restores.push(() => Object.defineProperty(target, key, descriptor));
      }
      try {
        calls = 0; // the wrapping above pushed to `restores`
        fn();
      } finally {
        for (const restore of restores.reverse()) restore();
      }
      return calls;
    };
    const unseen = vlans(60_000); // heads no earlier lookup has met
    expect(
      grows(() => {
        for (const line of unseen) index.candidates(line);
      })
    ).toBe(0);
    // the same probe sees an index being built
    expect(grows(() => BlockStarterIndex.of({ ...ios, blockStarters: [...ios.blockStarters] }))).toBeGreaterThan(0);
  });

  test('a parse that changes no block starter reads none of their patterns', () => {
    // The refresh at each parse() compares pattern identities only: the reads of `source` and `flags`
    // and the calls of Reflect.ownKeys a parse makes do not grow with the definitions.
    const countPatternReads = (fn: () => void): number => {
      let reads = 0;
      const restores: Array<() => void> = [];
      for (const key of ['source', 'flags']) {
        const descriptor = Object.getOwnPropertyDescriptor(RegExp.prototype, key);
        const get = descriptor?.get;
        if (!descriptor || !get) throw new Error(`RegExp.prototype.${key} is not a getter`);
        Object.defineProperty(RegExp.prototype, key, {
          ...descriptor,
          get(this: RegExp): unknown {
            reads++;
            return get.call(this);
          },
        });
        restores.push(() => Object.defineProperty(RegExp.prototype, key, descriptor));
      }
      const ownKeys = Reflect.ownKeys;
      Reflect.ownKeys = (target: object): (string | symbol)[] => {
        reads++;
        return ownKeys(target);
      };
      restores.push(() => {
        Reflect.ownKeys = ownKeys;
      });
      try {
        fn();
      } finally {
        for (const restore of restores.reverse()) restore();
      }
      return reads;
    };
    const vyos = getVendor('vyos');
    const once = { ...vyos, blockStarters: [...vyos.blockStarters] };
    // four times the definitions; the copies come after the originals, so no line's result changes
    const four = { ...vyos, blockStarters: [1, 2, 3, 4].flatMap(() => vyos.blockStarters) };
    const text = 'zzz one\nzzz two\n';
    const reads = (vendor: VendorSchema): number => {
      const parser = new SchemaAwareParser({ vendor });
      parser.parse(text); // builds the index
      return countPatternReads(() => {
        for (let i = 0; i < 10; i++) parser.parse(text);
      });
    };
    expect(four.blockStarters.length).toBe(4 * once.blockStarters.length);
    // other steps of a parse read a few patterns of their own (about 10 per parse): the same count
    // with four times the definitions, and far fewer than one read per definition
    const base = reads(once);
    expect(reads(four)).toBe(base);
    expect(base).toBeLessThan(10 * once.blockStarters.length);
    // the same probe sees an index being built
    expect(countPatternReads(() => BlockStarterIndex.of({ ...vyos, blockStarters: [...vyos.blockStarters] }))).toBeGreaterThan(0);
  });

  test('most lines test few patterns', () => {
    const vendor = getVendor('cisco-ios');
    const index = BlockStarterIndex.of(vendor);
    let lines = 0;
    let tested = 0;
    for (const rel of fixtureFiles().filter((f) => f.startsWith('cisco-ios/'))) {
      for (const line of readFixture(rel).split(/\r?\n/)) {
        lines++;
        tested += index.candidates(sanitizeText(line)).length;
      }
    }
    expect(lines).toBeGreaterThan(500);
    expect(tested).toBeLessThan((lines * vendor.blockStarters.length) / 4);
  });

  test('trees are unchanged', () => {
    const recorded = JSON.parse(readFileSync(HASHES, 'utf8')) as Record<string, string>;
    // Regenerate only for a change that claims a tree change:
    //   bun scripts/corpus/full-results.ts --files packages/core/test/fixtures > packages/core/test/fixtures-tree-hashes.json
    expect(Object.keys(recorded).sort()).toEqual(fixtureFiles());
    for (const rel of fixtureFiles()) {
      const vendor = getVendor(rel.split('/')[0] ?? '');
      const hash = treeHash(new SchemaAwareParser({ vendor }).parse(readFixture(rel)));
      if (hash !== recorded[rel]) throw new Error(`tree of ${rel} changed`);
    }
  });

  test('trees equal a test against every pattern, for every vendor and for odd block starters', () => {
    const files = fixtureFiles();
    const oddText = `${ODD_LINES.join('\n child\n')}\n child\n`;
    for (const id of VENDORS) {
      for (const vendor of [getVendor(id), withStarters(getVendor(id), oddStarters())]) {
        const linear = linearOf(vendor);
        // the vendor's own fixtures, and every fifth fixture of the others under this vendor's schema
        const chosen = files.filter((rel, i) => rel.startsWith(`${id}/`) || i % 5 === 0);
        for (const rel of chosen) {
          const text = readFixture(rel);
          const fast = new SchemaAwareParser({ vendor });
          const slow = new SchemaAwareParser({ vendor: linear });
          const a = fast.parse(text);
          const b = slow.parse(text);
          if (treeHash(a) !== treeHash(b) || JSON.stringify(fast.getWarnings()) !== JSON.stringify(slow.getWarnings())) {
            throw new Error(`${rel} under ${id}: the tree differs from a test against every pattern`);
          }
        }
        expect(treeHash(new SchemaAwareParser({ vendor }).parse(oddText))).toBe(
          treeHash(new SchemaAwareParser({ vendor: linear }).parse(oddText))
        );
      }
    }
  }, 30_000);
});
