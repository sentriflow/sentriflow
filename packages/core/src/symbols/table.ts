// packages/core/src/symbols/table.ts
//
// Vendor-neutral SymbolTable built from a resolver's definitions, references
// and word mentions (gecko#59).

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

const push = <T>(map: Map<string, T[]>, key: string, value: T): void => {
  const bucket = map.get(key);
  if (bucket) bucket.push(value);
  else map.set(key, [value]);
};

/** Builds the immutable table that `context.getSymbols()` returns. */
export const createSymbolTable = (vendor: SymbolTableVendor, scan: SymbolScan): SymbolTable => {
  const definitions = Object.freeze([...scan.definitions]);
  const references = Object.freeze([...scan.references]);

  const defsByKey = new Map<string, SymbolDefinition[]>();
  const defsByKind = new Map<SymbolKind, SymbolDefinition[]>();
  for (const def of definitions) {
    push(defsByKey, keyOf(def.kind, def.name), def);
    const bucket = defsByKind.get(def.kind);
    if (bucket) bucket.push(def);
    else defsByKind.set(def.kind, [def]);
  }

  const refsByKey = new Map<string, SymbolReference[]>();
  for (const ref of references) {
    for (const kind of ref.kinds) push(refsByKey, keyOf(kind, ref.name), ref);
  }

  const isDefined = (kind: SymbolKind, name: string): boolean => defsByKey.has(keyOf(kind, name));

  return Object.freeze({
    vendor,
    definitions,
    references,
    definitionsOf: (kind: SymbolKind, name?: string): SymbolDefinition[] =>
      name === undefined ? [...(defsByKind.get(kind) ?? [])] : [...(defsByKey.get(keyOf(kind, name)) ?? [])],
    referencesTo: (kind: SymbolKind, name?: string): SymbolReference[] =>
      name === undefined
        ? references.filter((ref) => ref.kinds.includes(kind))
        : [...(refsByKey.get(keyOf(kind, name)) ?? [])],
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
