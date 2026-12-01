// packages/core/src/helpers/common/internal.ts
// Internal utilities shared by helpers. Deliberately not re-exported from
// common/index.ts, so nothing here becomes a rule helper or public API.

/**
 * Escape a string so it matches literally when embedded in a RegExp source.
 * Helper arguments can come from rule authors, so they must never be
 * interpreted as regex syntax (ReDoS / unintended matches).
 */
export const escapeRegExp = (value: string): string =>
  value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Highest valid port number; port ranges are clamped to 0..MAX_PORT_NUMBER. */
export const MAX_PORT_NUMBER = 65535;

/** Maximum number of ports a port-list expansion returns (one full port space). */
export const MAX_PORT_RANGE_EXPANSION = MAX_PORT_NUMBER + 1;

/**
 * Lowercase words of an interface "description" line, without the
 * "description" keyword. Words are split at every character that is not a
 * letter or digit, so "WAN_ISP-A" gives "wan", "isp", "a". Matching against
 * these words (not substrings) keeps "isp" from matching "display".
 */
export const descriptionWords = (descriptionLine: string): string[] =>
  descriptionLine
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length > 0)
    .slice(1);
