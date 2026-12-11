// packages/cli/src/parseWarnings.ts
// Surfaces non-fatal parser warnings (e.g. set-format lines that could not be
// structured) so a scan never silently evaluates less than the whole config.

import type { ParseWarning } from '@sentriflow/core';

/**
 * Formats parser warnings as one line each, for printing to stderr
 * (stdout stays clean for JSON/SARIF output).
 *
 * @param warnings Warnings from SchemaAwareParser.getWarnings()
 * @param source File path or '<stdin>' the warnings refer to
 */
export function formatParseWarnings(
  warnings: readonly ParseWarning[],
  source: string
): string[] {
  return warnings.map((warning) => `Warning: ${source}: ${warning.message}`);
}

/** Only unresolved Junos inheritance makes an otherwise completed scan partial. */
export function partialScanInfo(warnings: readonly ParseWarning[]) {
  const unresolved = warnings.filter((warning) => warning.code === 'JUNOS_INHERITANCE_UNRESOLVED');
  return unresolved.length ? { partial: true as const, warnings: unresolved } : undefined;
}
