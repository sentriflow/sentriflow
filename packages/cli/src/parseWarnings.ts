// packages/cli/src/parseWarnings.ts
// Surfaces non-fatal parser warnings (e.g. set-format lines that could not be
// structured) so a scan never silently evaluates less than the whole config.

import { isPartialScanWarning } from '@sentriflow/core';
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

/** A known unsupported format was recognized, but no rules ran. */
export function unsupportedFormatInfo(warnings: readonly ParseWarning[]) {
  const unsupported = warnings.find((warning) => warning.code === 'UNSUPPORTED_FORMAT');
  return unsupported ? { skipped: { reason: unsupported.message }, warnings: [unsupported] } : undefined;
}

export function partialScanInfo(warnings: readonly ParseWarning[]) {
  const incomplete = warnings.filter((warning) => isPartialScanWarning(warning.code));
  return incomplete.length ? { partial: true as const, warnings: incomplete } : undefined;
}
