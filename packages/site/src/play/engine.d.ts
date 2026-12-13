// The engine's browser entry (`<engineRoot>/scripts/browser-entry.ts`), which
// scripts/build-playground.ts bundles into the worker through the esbuild alias
// `@engine/browser-entry`. Declared here, not mapped in tsconfig, so
// `astro check` never type-checks the engine (preflight M19, ruling M12).
// The sanitiser (`<engineRoot>/scripts/browser-sanitize-entry.ts`) is not
// declared here: it is its own module, which worker.ts imports by URL and
// checks at run time (ruling A14).
declare module '@engine/browser-entry' {
  export function scanConfig(content: string, vendorId?: string): import('../lib/types').ScanOutcome;
}

declare module '@engine/parser' {
  export function getVendor(vendorId: string): unknown;
  export interface ParsedNode {
    type: string;
    children: ParsedNode[];
  }
  export class SchemaAwareParser {
    constructor(options: { vendor: unknown });
    parse(content: string): ParsedNode[];
  }
}
