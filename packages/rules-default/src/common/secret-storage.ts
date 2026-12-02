// packages/rules-default/src/common/secret-storage.ts
// Shared plumbing for the secret storage rules (gecko#60).
//
// Each vendor's secret storage rule judges the whole configuration once, at
// its first statement, and reports one finding per offending line. A finding
// never repeats the secret: its message and nodeId carry the command with the
// value replaced by a mask (CWE-532). Masking fails closed: the mask runs to
// the end of the statement, and only allowlisted trailing options stay
// visible (`secretValueEnd`).

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { locOf, parseParameters } from '@sentriflow/core';

/** Replaces a secret value in messages and node ids. */
export const SECRET_MASK = '****';

/** One offending line found by a secret storage rule. */
export interface SecretFinding {
  node: ConfigNode;
  level: RuleResult['level'];
  /** Message without the secret value. */
  message: string;
  /** The offending command with the secret masked; becomes the result's nodeId. */
  masked: string;
}

const shown = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * The command `params` with `params[from..to)` replaced by one mask. A
 * parameter that contains whitespace (a quoted value) is shown in quotes.
 */
export const maskParams = (params: readonly string[], from: number, to: number = params.length): string =>
  [...params.slice(0, from).map(shown), SECRET_MASK, ...params.slice(to).map(shown)].join(' ');

/** A word allowed after a secret value: a keyword (lower case) or a pattern for an argument. */
export type TrailerWord = string | RegExp;

/** Words allowed after a secret value (`port 1812`, `hash2`); they stay visible in a finding. */
export type Trailer = readonly TrailerWord[];

/** Any one word, as the argument of a trailing keyword. */
export const ANY_WORD: RegExp = /^/;

/** A decimal number, as the argument of a trailing keyword. */
export const NUMBER: RegExp = /^\d+$/;

const wordMatches = (pattern: TrailerWord, word: string | undefined): boolean =>
  word !== undefined && (typeof pattern === 'string' ? word.toLowerCase() === pattern : pattern.test(word));

/**
 * End (exclusive) of a secret value that starts at `params[from]`. Fails
 * closed: the value runs to the end of the statement, except for trailing
 * words that match one of `trailers` (taken off the end one after another,
 * longest first). The value always keeps at least one word, so a word that
 * is not on the allowlist, such as the second half of a value split by an
 * escaped quote, is masked with it.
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

/** Keywords followed by a secret (after an optional storage type), on any vendor. */
const SECRET_KEYWORDS: ReadonlySet<string> = new Set([
  'password',
  'secret',
  'key',
  'key-string',
  'key-value',
  'shared-key',
  'pre-shared-key',
  'authentication-key',
  'hello-authentication-key',
  'server-key',
  'community',
  'cak',
  'auth',
  'priv',
  'authentication-mode',
  'encrypted-key',
  'encrypted-password',
  'encrypted-secret',
  'authentication-password',
  'privacy-password',
]);

/** Storage types and options that may sit between a secret keyword and its value. */
const STORAGE_WORDS: ReadonlySet<string> = new Set([
  '0',
  '5',
  '6',
  '7',
  '8',
  '9',
  '8a',
  'level',
  'sha512',
  'sha256',
  'sha',
  'sha1',
  'md5',
  'simple',
  'plain',
  'plaintext',
  'cipher',
  'irreversible-cipher',
  'encrypted',
]);

/**
 * A statement's text with everything after its first secret keyword masked
 * (`username admin password 0 ****`, `snmp-server community ****`), for the
 * nodeId of rules that report or pass on lines that may hold a secret
 * without parsing where the value is. Fails closed: the value runs to the
 * end of the line. Text without a secret keyword is returned as is.
 */
export const maskSecretText = (text: string): string => {
  const params = parseParameters(text);
  const lower = params.map((w) => w.toLowerCase());
  const k = lower.findIndex((w) => SECRET_KEYWORDS.has(w));
  if (k < 0 || k + 1 >= params.length) return text;
  let from = k + 1;
  // Skip "0", "7", "sha512", "level 15" ... while a value still follows
  while (from + 1 < params.length) {
    const w = lower[from] ?? '';
    if (STORAGE_WORDS.has(w)) from++;
    else if (/^\d+$/.test(w) && lower[from - 1] === 'level') from++;
    else break;
  }
  return maskParams(params, from);
};

/** `node.id` with any secret masked (see `maskSecretText`). */
export const maskSecretLine = (node: ConfigNode): string => maskSecretText(node.id);

/** The result(s) with each nodeId passed through `maskSecretText`. */
export const maskNodeIds = (result: RuleCheckResult): RuleCheckResult => {
  const mask = (r: RuleResult): RuleResult => ({ ...r, nodeId: maskSecretText(r.nodeId) });
  return Array.isArray(result) ? result.map(mask) : mask(result);
};

/** `params` with the secret value that starts at `params[from]` masked (see `secretValueEnd`). */
export const maskValue = (params: readonly string[], from: number, trailers: readonly Trailer[] = []): string =>
  maskParams(params, from, secretValueEnd(params, from, trailers));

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
