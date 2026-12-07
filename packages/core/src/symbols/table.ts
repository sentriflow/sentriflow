// packages/core/src/symbols/table.ts
//
// Vendor-neutral SymbolTable built from a resolver's definitions, references
// and word mentions.

import type {
  SymbolDefinition,
  SymbolKind,
  SymbolReference,
  SymbolTable,
  SymbolTableVendor,
} from './types';

/** What a vendor resolver extracts from one configuration. */
export interface SymbolScan {
  definitions: SymbolDefinition[];
  references: SymbolReference[];
  /**
   * Every word that appears on a line which could refer to an object: all
   * configuration lines except definitions, their entries, comments,
   * `description` and `remark` lines. Used by `unusedDefinitions()`.
   */
  mentions: ReadonlySet<string>;
}

const keyOf = (kind: SymbolKind, name: string): string => `${kind}\u0000${name}`;

const push = <K, T>(map: Map<K, T[]>, key: K, value: T): void => {
  const bucket = map.get(key);
  if (bucket) bucket.push(value);
  else map.set(key, [value]);
};

const EMPTY: readonly never[] = Object.freeze([]);

/** Freezes every bucket of `map` in place and returns it. */
const freezeBuckets = <K, T>(map: Map<K, T[]>): Map<K, readonly T[]> => {
  for (const bucket of map.values()) Object.freeze(bucket);
  return map;
};

/**
 * Builds the immutable table that `context.getSymbols()` returns, with its entries frozen. Definitions
 * and references are indexed once, by kind and by kind and name, so lookups
 * return the stored (frozen) lists without copying them.
 */
export const createSymbolTable = (vendor: SymbolTableVendor, scan: SymbolScan): SymbolTable => {
  // Entries are frozen too: the engine keeps one table per configuration, so
  // every rule of every run shares them.
  for (const def of scan.definitions) {
    Object.freeze(def.loc);
    Object.freeze(def);
  }
  for (const ref of scan.references) {
    Object.freeze(ref.loc);
    Object.freeze(ref.kinds);
    Object.freeze(ref);
  }
  const definitions = Object.freeze([...scan.definitions]);
  const references = Object.freeze([...scan.references]);

  const defsByKeyBuild = new Map<string, SymbolDefinition[]>();
  const defsByKindBuild = new Map<SymbolKind, SymbolDefinition[]>();
  for (const def of definitions) {
    push(defsByKeyBuild, keyOf(def.kind, def.name), def);
    push(defsByKindBuild, def.kind, def);
  }

  const refsByKeyBuild = new Map<string, SymbolReference[]>();
  const refsByKindBuild = new Map<SymbolKind, SymbolReference[]>();
  for (const ref of references) {
    for (const kind of ref.kinds) {
      push(refsByKeyBuild, keyOf(kind, ref.name), ref);
      push(refsByKindBuild, kind, ref);
    }
  }

  const defsByKey = freezeBuckets(defsByKeyBuild);
  const defsByKind = freezeBuckets(defsByKindBuild);
  const refsByKey = freezeBuckets(refsByKeyBuild);
  const refsByKind = freezeBuckets(refsByKindBuild);

  const isDefined = (kind: SymbolKind, name: string): boolean => defsByKey.has(keyOf(kind, name));

  return Object.freeze({
    vendor,
    definitions,
    references,
    definitionsOf: (kind: SymbolKind, name?: string): readonly SymbolDefinition[] =>
      (name === undefined ? defsByKind.get(kind) : defsByKey.get(keyOf(kind, name))) ?? EMPTY,
    referencesTo: (kind: SymbolKind, name?: string): readonly SymbolReference[] =>
      (name === undefined ? refsByKind.get(kind) : refsByKey.get(keyOf(kind, name))) ?? EMPTY,
    isDefined,
    undefinedReferences: (kinds?: readonly SymbolKind[]): SymbolReference[] =>
      references.filter(
        (ref) => (!kinds || kinds.includes(ref.kind)) && !ref.kinds.some((kind) => isDefined(kind, ref.name))
      ),
    unusedDefinitions: (kinds?: readonly SymbolKind[]): SymbolDefinition[] => {
      const unused: SymbolDefinition[] = [];
      for (const [key, defs] of defsByKey) {
        const first = defs[0];
        if (!first || (kinds && !kinds.includes(first.kind))) continue;
        if (refsByKey.has(key) || scan.mentions.has(first.name)) continue;
        unused.push(first);
      }
      return unused.sort((a, b) => a.loc.startLine - b.loc.startLine);
    },
  });
};
