// packages/rules-default/src/common/secret-storage.ts
// Shared plumbing for the secret storage rules (gecko#60).
//
// Each vendor's secret storage rule judges the whole configuration once, at
// its first statement, and reports one finding per offending line. A finding
// never repeats the secret: its message and nodeId carry the command with the
// value replaced by a mask (CWE-532).

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { locOf } from '@sentriflow/core';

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
      return { passed: true, message: passMessage, ruleId, nodeId: node.id, level: 'info', loc: locOf(node) };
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
