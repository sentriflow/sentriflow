// packages/rules-default/src/common/secret-storage.ts
// Shared plumbing for the secret storage rules (gecko#60).
//
// Each vendor's secret storage rule judges the whole configuration once, at
// its first statement, and reports one finding per offending line. A finding
// never repeats the secret: its message and nodeId carry the command with
// everything from the value to the end of the line replaced by one mask
// (`maskSecretParams` from @sentriflow/core, CWE-532). The engine masks every
// result of every rule again on the way out (gecko#85), so this is the first
// of two layers, not the only one.

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { locOf, maskSecretText } from '@sentriflow/core';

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
 * statement's own words, from `own`) was written in quotes. When the
 * statement's text does not split into its parameters, every word counts as
 * quoted, so a value is masked to the end of the line.
 */
export const quotedOwnWords = (node: ConfigNode, own: number): ((i: number) => boolean) => {
  const flags = quotedParams(node.id);
  const aligned = flags.length === node.params.length;
  return (i) => !aligned || (flags[i - own] ?? false);
};

/** `node.id` with any secret masked (see `maskSecretText` in @sentriflow/core). */
export const maskSecretLine = (node: ConfigNode): string => maskSecretText(node.id);

/**
 * For each parameter of `text`, whether it starts with a quote. Splits the
 * text as the parser's `parseParameters` does (quotes group words, no
 * escapes), so index `i` matches `node.params[i]`.
 */
export const quotedParams = (text: string): boolean[] => {
  const out: boolean[] = [];
  let length = 0;
  let quotedStart = false;
  let quote = '';
  for (const ch of text) {
    if (quote === '' && (ch === '"' || ch === "'")) {
      if (length === 0) quotedStart = true;
      quote = ch;
    } else if (quote !== '' && ch === quote) {
      quote = '';
    } else if (quote === '' && /\s/.test(ch)) {
      if (length > 0) out.push(quotedStart);
      length = 0;
      quotedStart = false;
    } else {
      length++;
    }
  }
  if (length > 0) out.push(quotedStart);
  return out;
};

const PLACEHOLDERS: readonly RegExp[] = [
  /^<[^<>]*>$/, // <RADIUS_SECRET>, <secret hidden>, <removed>
  /^\{\{.*\}\}$/, // Jinja / Go template variable
  /^\{%.*%\}$/,
  /^\$\{[^}]*\}$/, // ${VAR}
  /^\$[A-Z_][A-Z0-9_]*$/, // $VAR (a Junos $9$/$8$ value starts with a digit)
  /^\*+$/, // masked by the exporter: ******
  /^x{3,}$/i, // xxxx
  /^(?:redacted|removed|hidden|sanitized|sanitised)$/i,
  /^%[A-Z_]+%$/, // %CENSORED%
];

/**
 * True when a secret value is a template variable or a placeholder left by a
 * sanitiser or exporter (`<removed>`, `{{ key }}`, `******`), not a secret.
 */
export const isPlaceholderSecret = (value: string): boolean => {
  const v = value.trim();
  return v === '' || PLACEHOLDERS.some((re) => re.test(v));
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

const firstStatements = new WeakMap<ConfigNode[], ConfigNode | null>();

/** First configuration statement (not a comment, not a synthetic wrapper). */
const firstStatementOf = (ast: ConfigNode[]): ConfigNode | null => {
  const cached = firstStatements.get(ast);
  if (cached !== undefined) return cached;
  let first: ConfigNode | null = null;
  const find = (nodes: readonly ConfigNode[]): boolean => {
    for (const node of nodes) {
      if (node.type === 'comment') continue;
      if (node.type === 'virtual_root') {
        if (find(node.children)) return true;
        continue;
      }
      first = node;
      return true;
    }
    return false;
  };
  find(ast);
  firstStatements.set(ast, first);
  return first;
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
 * the whole configuration once at its first statement and returns one failed
 * result per finding, or a single pass at the first statement.
 */
export const judgeWholeConfig =
  (ruleId: string, passMessage: string, judge: (ast: ConfigNode[], scope: JudgeScope) => SecretFinding[]) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const ast = context.getAst?.();
    if (!ast || firstStatementOf(ast) !== node) return [];
    const findings = judge(ast, { snippet: node.source === 'snippet' });
    if (findings.length === 0) {
      // The anchor can itself be a secret line (a type 6 key, a hashed password)
      return { passed: true, message: passMessage, ruleId, nodeId: maskSecretLine(node), level: 'info', loc: locOf(node) };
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
