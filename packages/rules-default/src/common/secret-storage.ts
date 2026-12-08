// packages/rules-default/src/common/secret-storage.ts
// Shared plumbing for the secret storage rules.
//
// Each vendor's secret storage rule judges the whole configuration once, at
// its first statement, and reports one finding per offending line. A finding
// never repeats the secret: its message and nodeId carry the command with
// everything from the value to the end of the line replaced by one mask
// (`maskSecretParams` from @sentriflow/core, CWE-532), and each statement of
// a path built from the lines above or beside it masked by its own reading
// (`maskedPath`). The engine masks every result of every rule again on the
// way out, so this is the first of two layers, not the only one.

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { documentOf, isPlaceholderValue, locOf, maskSecretParams, maskSecretText, scanWordsOpeningEveryQuote, secretsOf } from '@sentriflow/core';

export { maskSecretParams, maskSecretText, SECRET_MASK } from '@sentriflow/core';

/** One offending line found by a secret storage rule. */
export interface SecretFinding {
  node: ConfigNode;
  level: RuleResult['level'];
  /** Message without the secret value. */
  message: string;
  /** The offending command with the secret masked; becomes the result's nodeId. */
  masked: string;
}

/** A word allowed after a secret value: a keyword (lower case) or a pattern for an argument. */
export type TrailerWord = string | RegExp;

/**
 * Words that may follow a secret value (`port 1812`, `hash2`). Used only to
 * find where a value ends, for the placeholder, storage-type and leaf checks;
 * a finding never shows them (the mask runs to the end of the line).
 */
export type Trailer = readonly TrailerWord[];

/** Any one word, as the argument of a trailing keyword. */
export const ANY_WORD: RegExp = /^/;

/** A decimal number, as the argument of a trailing keyword. */
export const NUMBER: RegExp = /^\d+$/;

const wordMatches = (pattern: TrailerWord, word: string | undefined): boolean =>
  word !== undefined && (typeof pattern === 'string' ? word.toLowerCase() === pattern : pattern.test(word));

/**
 * End (exclusive) of a secret value that starts at `params[from]`, for
 * detection only: the value runs to the end of the statement, except for
 * trailing words that match one of `trailers` (taken off the end one after
 * another, longest first). The value always keeps at least one word.
 */
export const secretValueEnd = (params: readonly string[], from: number, trailers: readonly Trailer[] = []): number => {
  const sorted = trailers.filter((t) => t.length > 0).sort((a, b) => b.length - a.length);
  let end = params.length;
  for (;;) {
    const trailer = sorted.find(
      (t) => end - t.length > from && t.every((w, i) => wordMatches(w, params[end - t.length + i]))
    );
    if (!trailer) return end;
    end -= trailer.length;
  }
};

/**
 * `quoted(i)` for a statement's path: whether word `i` (one of the
 * statement's own words, from `own`) was written in quotes, read from the
 * node's words (an empty quoted word, `""`, is not a parameter). The line is
 * read both ways, as secret masking does: when its words do not line up with
 * the parameters, or a reading where every quote opens a string splits it
 * otherwise (a quote inside a word, `it's`), or a word holds a character
 * some readers split at (U+1680, U+2028, U+2029, U+FEFF), every word counts
 * as quoted, so a value runs to the end of the line.
 */
export const quotedOwnWords = (node: ConfigNode, own: number): ((i: number) => boolean) => {
  const flags = (node.words ?? []).filter((w) => w.text !== '').map((w) => w.quoted);
  const other = scanWordsOpeningEveryQuote(node.id).filter((w) => w.text !== '').length;
  const aligned =
    flags.length === node.params.length && other === flags.length && !/[\u1680\u2028\u2029\ufeff]/.test(node.id);
  return (i) => !aligned || (flags[i - own] ?? false);
};

/**
 * `node.id` with any secret masked, read from the document's secret index
 * when the rule's context carries one, else masked from the text alone (see
 * `secretsOf` and `maskSecretText` in @sentriflow/core).
 */
export const maskSecretLine = (node: ConfigNode, context: Context | undefined): string =>
  secretsOf(context)?.maskedId(node) ?? maskSecretText(node.id);

/** A word of a statement as a finding's path shows it: in quotes when it is empty or holds whitespace. */
const pathWord = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * The statements of a finding's path (`nodes`, outermost first), each masked by its own reading: its id
 * with any secret masked (`maskSecretLine`), or, when that reading masks nothing, its words as the path
 * shows them. A community or a key on a statement above or beside the offending line is masked as that
 * statement's own line masks it, never shown because the path joins it to other words.
 */
export const maskedPath = (nodes: readonly ConfigNode[], context: Context | undefined): string[] =>
  nodes.map((node) => {
    const masked = maskSecretLine(node, context);
    return masked === node.id ? node.params.map(pathWord).join(' ') : masked;
  });

/**
 * The offending statement as the last part of a finding's path: its words from `skip` on, masked from
 * `params[from]` (the value the rule found) to the end of the line, and from an earlier word on where
 * the statement's own reading finds a secret there (`SecretIndex.secretWords`). When its words cannot
 * be matched with its parameters, a reading that masks anything leaves only its first word shown.
 */
export const maskedOwnLine = (node: ConfigNode, from: number, context: Context | undefined, skip = 0): string => {
  const params = node.params.slice(skip);
  let at = from - skip;
  if (maskSecretLine(node, context) !== node.id) {
    const index = secretsOf(context);
    // the parameters are the non-empty words, in order
    const paramOf = new Map<number, number>();
    node.words.forEach((w, i) => {
      if (w.text !== '') paramOf.set(i, paramOf.size);
    });
    if (index && paramOf.size === node.params.length) {
      for (const word of index.secretWords(node)) {
        const param = paramOf.get(word);
        if (param !== undefined) at = Math.min(at, param - skip);
      }
    } else {
      at = Math.min(at, 1);
    }
  }
  return maskSecretParams(params, Math.max(at, 0));
};

/**
 * True when a secret value is a template variable or a placeholder left by a
 * sanitiser or exporter (`<removed>`, `{{ key }}`, `******`), not a secret.
 */
export const isPlaceholderSecret = (value: string): boolean => {
  return isPlaceholderValue(value);
};

/**
 * Visits every statement (comments and synthetic wrappers skipped) with its
 * ancestors, outermost first.
 */
export const walkStatements = (
  nodes: readonly ConfigNode[],
  visit: (node: ConfigNode, ancestors: readonly ConfigNode[]) => void
): void => {
  const ancestors: ConfigNode[] = [];
  const walk = (list: readonly ConfigNode[]): void => {
    for (const node of list) {
      if (node.type === 'comment') continue;
      if (node.type === 'virtual_root') {
        walk(node.children);
        continue;
      }
      visit(node, ancestors);
      ancestors.push(node);
      walk(node.children);
      ancestors.pop();
    }
  };
  walk(nodes);
};

/** What a judge is told about the configuration it judges. */
export interface JudgeScope {
  /**
   * The input is a snippet (an editor selection): settings that live
   * elsewhere in the configuration cannot be checked for absence.
   */
  snippet: boolean;
}

/**
 * Check of a secret storage rule: runs on every node (no selector), judges
 * the whole configuration once at its first statement (the document's
 * `firstStatement()`: not a comment, not a synthetic wrapper) and returns
 * one failed result per finding, or a single pass at the first statement.
 */
export const judgeWholeConfig =
  (ruleId: string, passMessage: string, judge: (ast: ConfigNode[], scope: JudgeScope, context: Context) => SecretFinding[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const doc = documentOf(context);
    if (!doc || doc.firstStatement() !== node) return [];
    const findings = judge(doc.roots, { snippet: node.source === 'snippet' }, context);
    if (findings.length === 0) {
      // The anchor can itself be a secret line (a type 6 key, a hashed password)
      return { passed: true, message: passMessage, ruleId, nodeId: maskSecretLine(node, context), level: 'info', loc: locOf(node) };
    }
    return findings.map((f) => ({
      passed: false,
      message: f.message,
      ruleId,
      nodeId: f.masked,
      level: f.level,
      loc: locOf(f.node),
    }));
  };
