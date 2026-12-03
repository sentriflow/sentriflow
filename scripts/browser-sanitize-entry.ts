/**
 * Browser entry of the config sanitiser for the website playground (gecko#60).
 *
 * Exported API:
 *
 *   sanitizeForShare(content: string, vendorId?: string, keepText?: boolean): SanitizeOutcome
 *
 * It is core's `sanitizeConfig`, the function the CLI's `sanitize` command
 * runs: the same text, spans and report. `SanitizeOutcome` is plain data
 * (strings, numbers, arrays and plain objects), so it survives the structured
 * clone of `postMessage`. An unknown `vendorId` throws core's SanitizeError,
 * whose message holds no input; 'auto' or no vendorId detects the platform as
 * the CLI does.
 *
 * It is bundled on its own, not into the engine worker (ruling A14: the
 * sanitiser would take the worker over its gzip budget).
 * packages/site/scripts/build-playground.ts bundles it as
 * public/play/sanitize.<hash8>.js only when an engine root has this file, so
 * its presence is the playground's capability to sanitise; the worker loads
 * it with `import()` on the first sanitise request.
 */
import { sanitizeConfig } from '../packages/core/src/sanitize/index';
import type { SanitizeOptions, SanitizeResult } from '../packages/core/src/sanitize/index';

export type SanitizeOutcome = SanitizeResult;

export function sanitizeForShare(content: string, vendorId?: string, keepText?: boolean): SanitizeOutcome {
  const options: SanitizeOptions = {};
  if (vendorId !== undefined) options.vendorId = vendorId;
  if (keepText !== undefined) options.keepText = keepText;
  return sanitizeConfig(content, options);
}
