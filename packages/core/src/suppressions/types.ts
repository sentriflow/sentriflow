// packages/core/src/suppressions/types.ts

import type { RuleResult } from '../types/IRule';

/** Inline directive keywords (`sentriflow-<kind> <IDs> [-- reason]`). */
export type InlineDirectiveKind =
  | 'disable-next-line'
  | 'disable-line'
  | 'disable'
  | 'enable'
  | 'disable-file';

/** One inline suppression directive found in a configuration comment. */
export interface InlineDirective {
  kind: InlineDirectiveKind;
  /**
   * Upper-cased rule IDs. Empty only for a bare `sentriflow-enable` (re-enables all).
   * An ID may carry a selector, `RULE:word`, which limits the directive to the
   * results of RULE whose message contains that word (see applySuppressions).
   */
  ruleIds: string[];
  /** Text after ` -- `, if any. */
  reason?: string;
  /** 0-based line of the comment carrying the directive. */
  line: number;
}

/** Result of scanning a configuration for inline directives. */
export interface ParsedInlineDirectives {
  directives: InlineDirective[];
  /**
   * Malformed, misplaced or unclosed directives (e.g. missing rule IDs, unknown
   * keyword) and, with `knownRuleIds`, unknown rule IDs; 1-based line numbers.
   */
  warnings: string[];
  /** Number of lines in the scanned text. */
  lineCount: number;
  /**
   * 0-based line → line its `disable-next-line` directives apply to.
   * Precomputed so applySuppressions does not need the source text.
   */
  nextLineTargets: Map<number, number>;
}

/** A vendor comment syntax recognised for inline directives. */
export interface CommentLeader {
  /** Opening token, e.g. `!`, `#`, `//`, `/*`. */
  open: string;
  /** Closing token for block comments, e.g. `*\/`. */
  close?: string;
}

/** One entry of `.sentriflow-suppressions.json`. */
export interface SuppressionFileEntry {
  /**
   * Rule ID to suppress (case-insensitive), or `*` for every rule (also rules
   * added later, so use it sparingly).
   */
  ruleId: string;
  /**
   * Path or glob relative to the suppression file's directory (`/` separators).
   * A backslash before `*`, `?`, `[`, `]`, `{`, `}` or another backslash makes
   * that character literal (see `escapeSuppressionPath`); any other backslash
   * is a separator.
   */
  file: string;
  /**
   * 1-based line number. With `match`, the entry applies to the one matching
   * line nearest to this line (within 20 lines), so it survives small shifts
   * without covering identical lines elsewhere.
   */
  line?: number;
  /**
   * Text of the reported line (substring, not splitting words: `Gi0/1` does
   * not match `Gi0/10`). Alone, it applies to every matching line.
   */
  match?: string;
  /**
   * A word or phrase of the finding's message (case-insensitive, whole words;
   * `-` joins words, so `www` does not match `www-ssl`). Narrows the entry to
   * one of several findings a rule reports on the same line.
   */
  message?: string;
  /** Why the finding is accepted. Required, non-empty. */
  reason: string;
  author?: string;
  /** ISO date (YYYY-MM-DD or full ISO timestamp). */
  created?: string;
  /** ISO date. The entry is ignored (with a warning) after this date. */
  expires?: string;
}

/** Top-level shape of `.sentriflow-suppressions.json`. */
export interface SuppressionFile {
  version: 1;
  suppressions: SuppressionFileEntry[];
}

/** Validated contents of a suppression file. */
export interface LoadedSuppressionFile {
  /** Active (non-expired) entries. */
  entries: SuppressionFileEntry[];
  /** Entries whose `expires` date has passed. */
  expired: SuppressionFileEntry[];
  warnings: string[];
}

/** Why a result was suppressed (maps onto SARIF `suppression` objects). */
export interface SuppressionInfo {
  /** SARIF suppression kind: inline comment vs. external suppression file. */
  kind: 'inSource' | 'external';
  justification: string;
  source: 'inline' | 'file';
  /** Inline directive that matched. */
  directive?: InlineDirective;
  /** Suppression-file entry that matched. */
  entry?: SuppressionFileEntry;
}

export interface SuppressedResult {
  result: RuleResult;
  suppression: SuppressionInfo;
}

export interface ApplySuppressionsOptions {
  /** Output of parseInlineDirectives for the scanned text. */
  inline?: ParsedInlineDirectives;
  /** Active entries from loadSuppressionFile. */
  file?: SuppressionFileEntry[];
  /**
   * Path of the scanned file relative to the suppression file's directory.
   * File entries are only applied when this is set.
   */
  filePath?: string;
  /** Source text of the scanned file; needed for entries using `match`. */
  sourceText?: string;
  /** Absolute 0-based coordinate of the first line in sourceText and inline. */
  startLine?: number;
}

export interface ApplySuppressionsResult {
  kept: RuleResult[];
  suppressed: SuppressedResult[];
}
