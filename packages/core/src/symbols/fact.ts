import { defineFact } from '../engine/document';
import { buildCiscoIosSymbolTable } from './cisco-ios';

/** Shared by rule evaluation and consistency extraction for the same document. */
export const symbolsFact = defineFact('cisco-ios/symbols', (doc) => buildCiscoIosSymbolTable(doc.roots));
