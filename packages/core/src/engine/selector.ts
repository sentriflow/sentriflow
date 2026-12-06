// packages/core/src/engine/selector.ts

/**
 * Selector comparison shared by the engine and the declarative rule checks.
 * A selector is a case-insensitive prefix of a node id, compared word by word:
 * a run of whitespace (spaces, tabs) counts as one space on both sides, so
 * `snmp-server  community` and `snmp-server community` are the same
 * statement. Prefix semantics are kept: `ip address` matches
 * `ip address-pool`.
 */

const WHITESPACE_RUN = /\s+/g;

/** Lower case, every run of whitespace replaced by one space. */
export const selectorText = (text: string): string => text.toLowerCase().replace(WHITESPACE_RUN, ' ');

/** `selectorText(id)` starts with `selectorText(selector)`. */
export const idMatchesSelector = (id: string, selector: string): boolean =>
  selectorText(id).startsWith(selectorText(selector));
