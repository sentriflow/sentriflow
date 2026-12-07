// packages/core/test/helpers/edit-equals-full-parse.ts

import { expect } from 'bun:test';
import { IncrementalParser } from '../../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../../src/parser/SchemaAwareParser';
import type { ConfigNode } from '../../src/types/ConfigNode';
import type { VendorSchema } from '../../src/parser/VendorSchema';

const fullParse = (content: string, vendor: VendorSchema): ConfigNode[] =>
  new SchemaAwareParser({ vendor }).parse(content);

/** Parses `before`, then `after` as the next version, and checks it against a full parse. */
export const expectEditMatchesFullParse = (
  vendor: VendorSchema,
  before: string,
  after: string
): IncrementalParser => {
  const parser = new IncrementalParser({ vendor });
  parser.parse('doc', before, 1);
  const ast = parser.parse('doc', after, 2);
  expect(ast).toEqual(fullParse(after, vendor));
  return parser;
};
