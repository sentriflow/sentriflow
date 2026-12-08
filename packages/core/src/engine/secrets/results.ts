// packages/core/src/engine/secrets/results.ts
//
// Rule results: the message a masked result had before masking, and errors masked for engine logs. The
// results themselves are masked by the document's secret index (`secretIndex.ts`).

import type { RuleResult } from '../../types/IRule';

/** Unmasked messages of masked results, for suppression matching only (never printed). */
const unmaskedMessages = new WeakMap<RuleResult, string>();

/**
 * The message a result had before masking. Suppressions match on it, so a
 * suppression written against a message keeps working.
 * @internal
 */
export const unmaskedMessageOf = (result: RuleResult): string => unmaskedMessages.get(result) ?? result.message;

/**
 * Records that `masked` is `result` with its message masked, so `unmaskedMessageOf(masked)` gives the
 * message as the rule wrote it.
 * @internal
 */
export const rememberUnmasked = (masked: RuleResult, result: RuleResult): void => {
  unmaskedMessages.set(masked, unmaskedMessageOf(result));
};

/** A thrown value as text, each of its strings masked (an object is written as JSON). */
const stringify = (value: unknown, mask: (text: string) => string): string => {
  if (typeof value === 'string') return value;
  try {
    const json = JSON.stringify(value, (_key, v: unknown) => (typeof v === 'string' ? mask(v) : v));
    if (typeof json === 'string') return json;
  } catch {
    // a cycle or a throwing toJSON: fall back to String()
  }
  try {
    return String(value);
  } catch {
    return '[unprintable value]';
  }
};

/**
 * An error with its message and stack masked, for engine logs. A thrown
 * value that is not an `Error` (an object, a string) is turned into text and
 * masked; `null` and `undefined` are passed on as they are.
 */
export const maskError = (error: unknown, mask: (text: string) => string): unknown => {
  if (error === null || error === undefined) return error;
  if (!(error instanceof Error)) return mask(stringify(error, mask));
  const copy = new Error(mask(error.message));
  copy.name = error.name;
  if (error.stack !== undefined) copy.stack = mask(error.stack);
  return copy;
};
