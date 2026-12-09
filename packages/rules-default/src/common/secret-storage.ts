// packages/rules-default/src/common/secret-storage.ts
// Shared plumbing for the secret storage rules.
//
// Each vendor's secret storage rule judges the whole configuration once, at
// its first statement, and reports one finding per offending line. A finding
// never repeats the secret: its message and nodeId carry the command with
// everything from the value to the end of the line replaced by one mask
// (`maskSecretParams` from @sentriflow/core, CWE-532), and each statement of
// a path built from the lines above or beside it masked by its own reading
// (`maskedFindingPath`). The engine masks every result of every rule again on the
// way out, so this is the first of two layers, not the only one.

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { documentOf, isPlaceholderValue, locOf, maskSecretParams, maskSecretText, scanWordsOpeningEveryQuote, SECRET_MASK, secretsOf } from '@sentriflow/core';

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
 * shows them. A value its own line masks (an SNMP community inside an SNMP section, a key) is masked
 * here too; a value no reading of its line takes for a secret (a community outside an SNMP section with
 * no secret or access statement below it) is shown as that line shows it. `maskedFindingPath` builds a
 * finding's path from these and never masks less than the path read as one line.
 */
export const maskedPath = (nodes: readonly ConfigNode[], context: Context | undefined): string[] =>
  nodes.map((node) => {
    const masked = maskSecretLine(node, context);
    return masked === node.id ? node.params.map(pathWord).join(' ') : masked;
  });

/**
 * The first parameter of `node` that its own reading finds secret (`SecretIndex.secretWords`):
 * undefined when the reading masks nothing, null when it masks something but the node's words cannot
 * be matched with its parameters.
 */
const firstSecretParam = (node: ConfigNode, context: Context | undefined): number | null | undefined => {
  if (maskSecretLine(node, context) === node.id) return undefined;
  const index = secretsOf(context);
  // the parameters are the non-empty words, in order
  const paramOf = new Map<number, number>();
  node.words.forEach((w, i) => {
    if (w.text !== '') paramOf.set(i, paramOf.size);
  });
  if (!index || paramOf.size !== node.params.length) return null;
  let first: number | undefined;
  for (const word of index.secretWords(node)) {
    const param = paramOf.get(word);
    if (param !== undefined && (first === undefined || param < first)) first = param;
  }
  return first;
};

/**
 * The offending statement as the last part of a finding's path: its words from `skip` on, masked from
 * `params[from]` (the value the rule found) to the end of the line, and from an earlier word on where
 * the statement's own reading finds a secret there (`SecretIndex.secretWords`). When its words cannot
 * be matched with its parameters, a reading that masks anything leaves only its first word shown.
 */
export const maskedOwnLine = (node: ConfigNode, from: number, context: Context | undefined, skip = 0): string =>
  ownLineMasked(node, from, skip, firstSecretParam(node, context));

/** `maskedOwnLine` with the node's `firstSecretParam` given. */
const ownLineMasked = (node: ConfigNode, from: number, skip: number, first: number | null | undefined): string => {
  const at = Math.min(from, first === null ? skip + 1 : (first ?? from)) - skip;
  return maskSecretParams(node.params.slice(skip), Math.max(at, 0));
};

/**
 * `shown` (a statement as `maskedPath` gives it) without its first `count` words, `params[0..count)`
 * as written or in quotes; null when it does not start with them.
 */
const withoutLeadingWords = (shown: string, params: readonly string[], count: number): string | null => {
  let rest = shown;
  for (const param of params.slice(0, count)) {
    const word = [param, `"${param}"`].find((w) => rest.startsWith(w) && (rest.length === w.length || /\s/.test(rest[w.length] ?? '')));
    if (word === undefined) return null;
    rest = rest.slice(word.length).trimStart();
  }
  return rest;
};

/** The words a masked text shows, lower case and without quotes: each run between spaces and masks. */
const shownWords = (text: string): string[] =>
  text
    .split(/\s+/)
    .flatMap((word) => word.split(SECRET_MASK))
    .map((part) => part.replace(/"/g, '').toLowerCase())
    .filter((part) => part !== '');

/** True when `text` shows no word, or part of a word, more often than `than` does. */
const showsNoMore = (text: string, than: string): boolean => {
  const base = shownWords(than);
  const counts = new Map<string, number>();
  for (const part of shownWords(text)) counts.set(part, (counts.get(part) ?? 0) + 1);
  for (const [part, n] of counts) if (n > base.filter((w) => w.includes(part)).length) return false;
  return true;
};

/**
 * The masked path of a finding on the last statement of `path` (the statements whose words the path
 * shows, outermost first), leaving out its first `skip` words; `value` is the index of the secret value
 * in the words that remain. Each statement is masked by its own reading (`maskedPath`, and
 * `maskedOwnLine` for the offending one), but never less than the path masked from its value to the end
 * of the line (as this rule masked it before) and that path as the engine masks a result: where that
 * reading of the whole path hides more, the path is masked from an earlier word to the end of the line.
 * When no statement above the offending one is masked, the path is the old one masked from the same
 * word or an earlier one, and is not compared again.
 */
export const maskedFindingPath = (path: readonly ConfigNode[], skip: number, value: number, context: Context | undefined): string => {
  const node = path[path.length - 1];
  if (!node) return SECRET_MASK;
  const words: string[] = [];
  const parts: string[] = [];
  let earliest = value;
  /** Whether the reading of a statement above the offending one masks anything. */
  let aboveMasked = false;
  let at = 0;
  for (const statement of path) {
    const cut = Math.max(0, skip - at);
    // where the statement's kept words start in `words`
    const start = at + cut - skip;
    at += statement.params.length;
    if (cut >= statement.params.length) continue;
    words.push(...statement.params.slice(cut));
    const first = firstSecretParam(statement, context);
    if (first !== undefined) {
      earliest = Math.min(earliest, Math.max(0, start + (first ?? cut) - cut));
      if (statement !== node) aboveMasked = true;
    }
    if (statement === node) {
      parts.push(ownLineMasked(statement, value - start + cut, cut, first));
    } else {
      const shown = maskedPath([statement], context)[0] ?? '';
      parts.push(cut > 0 ? (withoutLeadingWords(shown, statement.params, cut) ?? statement.params.slice(cut).map(pathWord).join(' ')) : shown);
    }
  }
  const composed = parts.filter((part) => part !== '').join(' ');
  // the words above as before, then the offending line's words masked from its value or earlier
  if (!aboveMasked) return composed;
  const before = maskSecretParams(words, value);
  const index = secretsOf(context);
  const anchor = documentOf(context)?.firstStatement();
  const asResult = (text: string): RuleResult => {
    const result: RuleResult = { ruleId: '', passed: false, level: 'error', message: `"${text}"`, nodeId: text, loc: locOf(node) };
    return index && anchor ? index.maskResult(result, anchor) : { ...result, message: maskSecretText(result.message), nodeId: maskSecretText(text) };
  };
  let engineBefore: RuleResult | undefined;
  const noLess = (text: string): boolean => {
    if (!showsNoMore(text, before)) return false;
    engineBefore ??= asResult(before);
    const engine = asResult(text);
    return showsNoMore(engine.nodeId, engineBefore.nodeId) && showsNoMore(engine.message, engineBefore.message);
  };
  if (noLess(composed)) return composed;
  for (let from = Math.min(earliest, value); from > 0; from--) {
    const masked = maskSecretParams(words, from);
    if (noLess(masked)) return masked;
  }
  return SECRET_MASK;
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
