// packages/rules-default/test/scope-guard.test.ts
//
// Holds the rule files to the document model. A whole-configuration fact is
// computed once per document (`defineFact`, or one of the document's own),
// not kept in a rule file's cache keyed on the root array, and a rule that
// judges the whole configuration says so with `scope: 'config'`. The files
// under scope-pending/ list, per rule family, what has not moved yet; a
// family's file goes when the family moves, and an entry that is no longer
// needed fails here so the lists only shrink.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import type { IRule } from '@sentriflow/core';
import { allRules } from '../src';

interface Pending {
  caches: Record<string, number>;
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

const ROOT_ARRAY_CACHE = /WeakMap<(?:readonly )?ConfigNode\[\]/g;

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter((name) => name.endsWith('.ts'))
    .map((name) => join(dir, name));

/** Caches keyed on the root array, by file (rule files relative to src/, core files as `core/<path>`). */
const rootArrayCaches = (): Map<string, number> => {
  const counts = new Map<string, number>();
  const count = (dir: string, prefix: string): void => {
    for (const file of sourceFiles(dir)) {
      const key = prefix + relative(dir, file).split('\\').join('/');
      const found = readFileSync(file, 'utf8').match(ROOT_ARRAY_CACHE)?.length ?? 0;
      if (found > 0 && key !== DOCUMENT_FILE) counts.set(key, found);
    }
  };
  count(RULES_SRC, '');
  count(CORE_SRC, 'core/');
  return counts;
};

const pendingCaches = (): Map<string, number> => {
  const counts = new Map<string, number>();
  for (const family of pending.values()) {
    for (const [file, n] of Object.entries(family.caches)) counts.set(file, (counts.get(file) ?? 0) + n);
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
    expect(sorted(rootArrayCaches())).toEqual(sorted(pendingCaches()));
  });

  test('every selector-less rule has a scope or is pending', () => {
    const listed = [...pending.values()].flatMap((family) => family.unscoped);
    expect(unscopedIds().sort()).toEqual(['NET-IP-001', ...listed].sort());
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
    const actual = rootArrayCaches();
    for (const [file, n] of pendingCaches()) {
      const found = actual.get(file) ?? 0;
      if (found < n) stale.push(`${file}: ${n} caches pending, ${found} left`);
    }
    expect(stale).toEqual([]);
  });
});
