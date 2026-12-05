// packages/rules-default/src/common/whole-config.ts
// Checks that judge a setting for the whole configuration.
// Not rules: nothing here is an IRule.
//
// The engine runs a rule on the nodes its selector matches, so a rule with a
// selector says nothing when no line matches: a configuration that lacks the
// setting entirely passes. A check built with `judgeOnce` has no selector: the
// engine runs it on every node, and it judges the configuration once, at its
// first statement, so an absent setting is reported once per configuration.
//
// A fragment (one stanza linted in the editor, an editor selection, a file
// with no hostname line) is not evidence that a setting is missing from the device:
// `judgeOnce` turns its absent findings into a single pass, and keeps findings
// about lines that are there.
//
// The Aruba (`configWide` in aruba/ported-shared.ts), EXOS and VOSS
// (`judgedOnce`) rules carry their own copies of this idea.

import type { ConfigNode, Context, RuleCheckResult, RuleResult } from '@sentriflow/core';
import { locOf } from '@sentriflow/core';
import { maskSecretLine } from './secret-storage';

/**
 * Judges the whole configuration. `statements` are its top-level statements
 * in order, with the parser's virtual_root groups flattened (sections keep
 * their children; the parsers keep no comment lines); `anchor` is the first
 * of them.
 */
export type WholeConfigJudge = (
  statements: readonly ConfigNode[],
  anchor: ConfigNode,
  context: Context
) => RuleCheckResult;

export interface JudgeOnceOptions {
  /**
   * A top-level statement that only a whole configuration has. Default: a
   * `hostname`, `sysname`, `switchname` or `version` line.
   */
  wholeMarker?: RegExp;
  /**
   * Look for the marker in nested statements too. A platform that prints its
   * global lines indented (Huawei VRP after a `[V200R003C00]` banner) gets
   * them nested under the line before, so `sysname` is not a top-level
   * statement there. A marker found in any section, an interface included,
   * makes the input whole.
   */
  searchNested?: boolean;
  /**
   * With `searchNested`: the marker counts only as a direct child of a
   * statement whose text matches this. SR OS has a `name` leaf in policies and
   * cipher lists, so only `system` > `name` marks a whole configuration.
   * Needs `searchNested`: a top-level statement has no parent, so without it
   * no input would be whole.
   */
  markerParent?: RegExp;
  /**
   * More statements that also make the input whole, each a marker with its
   * parent and, optionally, the parent's parent (needs `searchNested`). Use
   * when a platform's exports have no one line that all of them carry.
   */
  alsoMarkers?: readonly AlsoMarker[];
  /**
   * The pass message that stands in for dropped absent findings. Default: a
   * message saying the input is a fragment. A rule whose marker is a platform
   * marker rather than a whole-configuration line says so here.
   */
  notWholeMessage?: string;
}

/** A marker statement, the statement it must sit directly under, and optionally that statement's own parent. */
export interface AlsoMarker {
  marker: RegExp;
  parent: RegExp;
  grandparent?: RegExp;
}

const DEFAULT_WHOLE_MARKER = /^(?:hostname|sysname|switchname|version)\s+\S/i;

interface WholeConfigIndex {
  statements: ConfigNode[];
  anchor: ConfigNode | undefined;
}

const indexCache = new WeakMap<ConfigNode[], WholeConfigIndex>();

const indexOf = (ast: ConfigNode[]): WholeConfigIndex => {
  const cached = indexCache.get(ast);
  if (cached) return cached;
  const statements: ConfigNode[] = [];
  for (const node of ast) {
    if (node.type === 'virtual_root') statements.push(...node.children);
    else statements.push(node);
  }
  const index = { statements, anchor: statements[0] };
  indexCache.set(ast, index);
  return index;
};

/** Whether the statements are a whole configuration rather than a fragment or an editor snippet. */
const hasMarker = (
  nodes: readonly ConfigNode[],
  marker: RegExp,
  nested: boolean,
  parent?: RegExp,
  also: readonly AlsoMarker[] = []
): boolean => {
  type Item = { node: ConfigNode; up: ConfigNode | undefined; upUp: ConfigNode | undefined };
  const stack: Item[] = nodes.map((node) => ({ node, up: undefined, upUp: undefined }));
  while (stack.length > 0) {
    const item = stack.pop();
    if (!item) continue;
    const { node, up, upUp } = item;
    if (marker.test(node.id.trim()) && (parent === undefined || (up !== undefined && parent.test(up.id.trim())))) return true;
    if (
      up !== undefined &&
      also.some(
        (a) =>
          a.marker.test(node.id.trim()) &&
          a.parent.test(up.id.trim()) &&
          (a.grandparent === undefined || (upUp !== undefined && a.grandparent.test(upUp.id.trim())))
      )
    ) {
      return true;
    }
    if (nested) for (const child of node.children) stack.push({ node: child, up: node, upUp: up });
  }
  return false;
};

const isWhole = (
  index: WholeConfigIndex,
  marker: RegExp,
  nested: boolean,
  parent?: RegExp,
  also?: readonly AlsoMarker[]
): boolean =>
  index.anchor !== undefined && index.anchor.source !== 'snippet' && hasMarker(index.statements, marker, nested, parent, also);

const FRAGMENT_MESSAGE =
  'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.';

/**
 * Check of a rule that judges the whole configuration. The rule has no
 * selector; the check returns [] for every node except the first statement of
 * the configuration, where it returns `judge`'s results. Without an AST in the
 * context it returns []. For a fragment, absent findings are dropped, and a
 * pass at the anchor stands in for them when nothing else is left.
 */
export const judgeOnce =
  (judge: WholeConfigJudge, options: JudgeOnceOptions = {}) =>
  (node: ConfigNode, context: Context): RuleCheckResult => {
    const ast = context?.getAst?.();
    if (!ast) return [];
    const index = indexOf(ast);
    const anchor = index.anchor;
    if (anchor === undefined || anchor !== node) return [];
    const judged = judge(index.statements, anchor, context);
    if (isWhole(index, options.wholeMarker ?? DEFAULT_WHOLE_MARKER, options.searchNested === true, options.markerParent, options.alsoMarkers)) return judged;
    const results = Array.isArray(judged) ? judged : [judged];
    const kept = results.filter((r) => r.absent !== true);
    if (kept.length > 0 || results.length === 0) return kept;
    const first = results[0];
    return [
      {
        passed: true,
        message: options.notWholeMessage ?? FRAGMENT_MESSAGE,
        ruleId: first?.ruleId ?? '',
        nodeId: maskSecretLine(anchor),
        level: 'info',
        loc: locOf(anchor),
      },
    ];
  };

/**
 * A failed result for a setting that is absent: anchored on `anchor` (the
 * first statement), marked absent. The anchor can be a credential line, so its
 * nodeId is masked.
 */
export const absentFinding = (
  ruleId: string,
  anchor: ConfigNode,
  level: 'error' | 'warning' | 'info',
  message: string
): RuleResult => ({
  passed: false,
  message,
  ruleId,
  nodeId: maskSecretLine(anchor),
  level,
  loc: locOf(anchor),
  absent: true,
});

/** Top-level statements whose text matches `pattern`. */
export const statementsMatching = (statements: readonly ConfigNode[], pattern: RegExp): ConfigNode[] =>
  statements.filter((s) => pattern.test(s.id.trim()));
