// packages/rules-default/test/scope-guard.test.ts
//
// Holds the rule files to the document model. A whole-configuration fact is
// computed once per document (`defineFact`, or one of the document's own),
// not kept in a rule file's cache keyed on the root array (or on the run's
// context) nor rebuilt as a private copy of the top-level statements, and a
// rule that judges the whole configuration says so with `scope: 'config'`.
// The files under scope-pending/ list, per rule family, what has not moved
// yet; a family's file goes when the family moves, and an entry that is no
// longer needed fails here so the lists only shrink.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import type { IRule } from '@sentriflow/core';
import { allRules } from '../src';

interface Pending {
  caches: Record<string, number>;
  copies: Record<string, number>;
  unscoped: string[];
}

const PENDING_DIR = join(import.meta.dir, 'scope-pending');
const RULES_SRC = join(import.meta.dir, '..', 'src');
const CORE_SRC = join(import.meta.dir, '..', '..', 'core', 'src');
/** The one cache keyed on the root array: the document of each array. */
const DOCUMENT_FILE = 'core/engine/document.ts';

const pending: ReadonlyMap<string, Pending> = new Map(
  readdirSync(PENDING_DIR)
    .filter((name) => name.endsWith('.json'))
    .map((name) => [name.replace(/\.json$/, ''), JSON.parse(readFileSync(join(PENDING_DIR, name), 'utf8')) as Pending])
);

/** A key type that stands for the root array or the run: `ConfigNode[]`, `readonly ConfigNode[]`, `(Readonly)Array<ConfigNode>`, `Context`, or a union holding one. */
const ROOT_KEY_TYPE = /\bConfigNode\s*\[\s*\]|\b(?:Readonly)?Array\s*<\s*ConfigNode\s*>|\bContext\b/;
/** The first type argument of a `WeakMap<...>`, across line breaks. */
const WEAK_MAP_TYPE = /\bWeakMap\s*<\s*([^,]+?)\s*,/g;
/** A `WeakMap` declaration: its name, its annotation and its type arguments. */
const WEAK_MAP_DECLARATION = /\b(?:const|let|var|readonly|private|static)\s+(\w+)\s*(:[^=;]*)?=\s*new\s+WeakMap\b\s*(<[^(]*>)?\s*\(/g;
/** A key expression that is the root array or the run's context. */
const ROOT_KEY = String.raw`(?:ast|roots|context|ctx|[\w?.!]*getAst[?!]*\.?\(\)!?)`;
/** A private copy of the top-level statements: virtual roots opened by hand. */
const TOP_LEVEL_COPY = /'virtual_root'\s*\?\s*\w+\.children\s*:\s*\[\s*\w+\s*\]/g;

/**
 * The caches in `text` keyed on the root array or the run's context: every
 * `WeakMap` whose key type is one, plus every other `WeakMap` (untyped, a
 * type alias, `object`) that is read or written with such a key.
 */
const rootArrayCacheCount = (text: string): number => {
  let count = 0;
  for (const [, key = ''] of text.matchAll(WEAK_MAP_TYPE)) if (ROOT_KEY_TYPE.test(key)) count++;
  for (const [, name = '', annotation = '', args = ''] of text.matchAll(WEAK_MAP_DECLARATION)) {
    if ([...`${annotation} ${args}`.matchAll(WEAK_MAP_TYPE)].some(([, key = '']) => ROOT_KEY_TYPE.test(key))) continue;
    if (ROOT_KEY_TYPE.test(args.replace(/^<|>$/g, '').split(',')[0] ?? '')) continue;
    if (new RegExp(String.raw`\b${name}\.(?:get|set|has)\(\s*${ROOT_KEY}\s*[,)]`).test(text)) count++;
  }
  return count;
};

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter((name) => name.endsWith('.ts'))
    .map((name) => join(dir, name));

/** Per file (rule files relative to src/, core files as `core/<path>`), what `measure` finds; the document itself is left out. */
const perFile = (measure: (text: string) => number): Map<string, number> => {
  const counts = new Map<string, number>();
  const count = (dir: string, prefix: string): void => {
    for (const file of sourceFiles(dir)) {
      const key = prefix + relative(dir, file).split('\\').join('/');
      const found = measure(readFileSync(file, 'utf8'));
      if (found > 0 && key !== DOCUMENT_FILE) counts.set(key, found);
    }
  };
  count(RULES_SRC, '');
  count(CORE_SRC, 'core/');
  return counts;
};

const rootArrayCaches = (): Map<string, number> => perFile(rootArrayCacheCount);
const topLevelCopies = (): Map<string, number> => perFile((text) => text.match(TOP_LEVEL_COPY)?.length ?? 0);

const pendingOf = (field: 'caches' | 'copies'): Map<string, number> => {
  const counts = new Map<string, number>();
  for (const family of pending.values()) {
    for (const [file, n] of Object.entries(family[field])) counts.set(file, (counts.get(file) ?? 0) + n);
  }
  return counts;
};

const hasSelector = (rule: IRule): boolean =>
  [rule.selector, ...(rule.selectors ?? [])].some((s) => typeof s === 'string' && s.length > 0);

/** Rules that run on every node because they have no selector and no scope. */
const unscopedIds = (): string[] =>
  allRules.filter((rule) => !hasSelector(rule) && rule.scope !== 'config').map((rule) => rule.id);

const sorted = <T>(entries: Iterable<[string, T]>): [string, T][] => [...entries].sort(([a], [b]) => a.localeCompare(b));

describe('scope guard', () => {
  test('no rule file keeps a cache keyed on the root array', () => {
    expect(sorted(rootArrayCaches())).toEqual(sorted(pendingOf('caches')));
  });

  test('no rule file keeps a private copy of the top-level statements', () => {
    expect(sorted(topLevelCopies())).toEqual(sorted(pendingOf('copies')));
  });

  test('the cache count sees every spelling of a root-array or run cache', () => {
    const spellings = [
      'const c = new WeakMap<ConfigNode[], X>();',
      'const c = new WeakMap<readonly ConfigNode[], X>();',
      'const c = new WeakMap<ReadonlyArray<ConfigNode>, X>();',
      'const c = new WeakMap<Array<ConfigNode>, X>();',
      'const c = new WeakMap<ConfigNode[] | readonly ConfigNode[], X>();',
      'const c = new WeakMap<\n  ConfigNode[],\n  X\n>();',
      'const runs = new WeakMap<Context, { topLevel: ConfigNode[] }>();',
      'const c: WeakMap<ConfigNode[], X> = new WeakMap();',
      'const c = new WeakMap(); c.set(ast, v);',
      'const c = new WeakMap<object, X>(); c.set(context.getAst!(), v);',
      'type Roots = ConfigNode[]; const c = new WeakMap<Roots, X>(); const v = c.get(roots);',
      'class A { private readonly c = new WeakMap(); f(ctx: Context) { return this.c.get(ctx); } }',
    ];
    expect(spellings.map(rootArrayCacheCount)).toEqual(spellings.map(() => 1));
    const allowed = [
      'const c = new WeakMap<ConfigNode, X>();',
      'const c = new WeakMap<SymbolTable, X>(); c.get(table);',
      'const c = new WeakMap<IndentTree, ConfigNode[]>();',
      'const c = new WeakMap(); c.set(node, v);',
    ];
    expect(allowed.map(rootArrayCacheCount)).toEqual(allowed.map(() => 0));
  });

  test('every selector-less rule has a scope or is pending', () => {
    const listed = [...pending.values()].flatMap((family) => family.unscoped);
    expect(unscopedIds().sort()).toEqual(['NET-IP-001', ...listed].sort());
  });

  test('what is still pending is exactly one rule that judges each statement', () => {
    // ARU-SEC-003 reports every telnet statement, so it is not a whole-configuration rule.
    expect([...pending.keys()]).toEqual(['aruba']);
    expect(pending.get('aruba')).toEqual({ caches: {}, copies: {}, unscoped: ['ARU-SEC-003'] });
  });

  test('a pending entry that is no longer needed fails', () => {
    const byId = new Map(allRules.map((rule) => [rule.id, rule]));
    const seen = new Set<string>();
    const stale: string[] = [];
    for (const [name, family] of pending) {
      for (const id of family.unscoped) {
        const rule = byId.get(id);
        if (seen.has(id)) stale.push(`${name}: ${id} is listed twice`);
        seen.add(id);
        if (!rule) stale.push(`${name}: ${id} is not a built-in rule`);
        else if (hasSelector(rule) || rule.scope === 'config') stale.push(`${name}: ${id} no longer runs on every node`);
      }
    }
    for (const [field, actual] of [['caches', rootArrayCaches()], ['copies', topLevelCopies()]] as const) {
      for (const [file, n] of pendingOf(field)) {
        const found = actual.get(file) ?? 0;
        if (found < n) stale.push(`${file}: ${n} ${field} pending, ${found} left`);
      }
    }
    expect(stale).toEqual([]);
  });
});
