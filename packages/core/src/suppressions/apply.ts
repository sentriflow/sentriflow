// packages/core/src/suppressions/apply.ts

import type { RuleResult } from '../types/IRule';
import { unmaskedMessageOf } from '../engine/secrets/results';
import { matchSuppressionGlob } from './glob';
import { idsClosedByEnable } from './inline';
import type {
  ApplySuppressionsOptions,
  ApplySuppressionsResult,
  InlineDirective,
  ParsedInlineDirectives,
  SuppressedResult,
  SuppressionFileEntry,
  SuppressionInfo,
} from './types';

interface Range {
  start: number;
  end: number;
  directive: InlineDirective;
}

interface InlineIndex {
  fileWide: Map<string, InlineDirective>;
  /** `${line}\u0000${RULE}` → directive */
  byLine: Map<string, InlineDirective>;
  ranges: Map<string, Range[]>;
  /** RULE → its `RULE:word` directive IDs, for results whose message names the word. */
  selectors: Map<string, Array<{ id: string; word: string }>>;
}

function lineKey(line: number, ruleId: string): string {
  return `${line}\u0000${ruleId}`;
}

function buildInlineIndex(inline: ParsedInlineDirectives | undefined, startLine = 0): InlineIndex | undefined {
  if (!inline || inline.directives.length === 0) return undefined;
  const fileWide = new Map<string, InlineDirective>();
  const byLine = new Map<string, InlineDirective>();
  const ranges = new Map<string, Range[]>();
  const open = new Map<string, { start: number; directive: InlineDirective }>();
  const selectors = new Map<string, Array<{ id: string; word: string }>>();
  const seen = new Set<string>();
  for (const d of inline.directives) {
    for (const id of d.ruleIds) {
      const colon = id.indexOf(':');
      if (colon <= 0 || seen.has(id)) continue;
      seen.add(id);
      const rule = id.slice(0, colon);
      selectors.set(rule, [...(selectors.get(rule) ?? []), { id, word: id.slice(colon + 1) }]);
    }
  }

  const close = (ruleId: string, end: number): void => {
    const o = open.get(ruleId);
    if (!o) return;
    const list = ranges.get(ruleId) ?? [];
    list.push({ start: o.start, end, directive: o.directive });
    ranges.set(ruleId, list);
    open.delete(ruleId);
  };

  const sorted = [...inline.directives].sort((a, b) => a.line - b.line);
  for (const relative of sorted) {
    // Directive parsing indexes the supplied text. Results have absolute
    // document coordinates, including offsets for editor snippets.
    const d = startLine ? { ...relative, line: relative.line + startLine } : relative;
    switch (d.kind) {
      case 'disable-file':
        for (const id of d.ruleIds) if (!fileWide.has(id)) fileWide.set(id, d);
        break;
      case 'disable-line':
        for (const id of d.ruleIds) byLine.set(lineKey(d.line, id), d);
        break;
      case 'disable-next-line': {
        const target = inline.nextLineTargets.get(relative.line) ?? -1;
        if (target >= 0) for (const id of d.ruleIds) byLine.set(lineKey(target + startLine, id), d);
        break;
      }
      case 'disable':
        for (const id of d.ruleIds) if (!open.has(id)) open.set(id, { start: d.line, directive: d });
        break;
      case 'enable': {
        for (const id of idsClosedByEnable(d.ruleIds, open.keys())) close(id, d.line);
        break;
      }
    }
  }
  for (const id of [...open.keys()]) close(id, Number.POSITIVE_INFINITY);
  return { fileWide, byLine, ranges, selectors };
}

function inlineInfo(d: InlineDirective): SuppressionInfo {
  return {
    kind: 'inSource',
    source: 'inline',
    justification:
      d.reason ?? `Suppressed by inline sentriflow-${d.kind} comment on line ${d.line + 1}`,
    directive: d,
  };
}

/**
 * True when `message` contains `name` as whole words, ignoring case. Letters,
 * digits, `_` and `-` form words, so `www` does not name `www-ssl`.
 */
function messageNames(message: string, name: string): boolean {
  const hay = message.toLowerCase();
  const needle = name.trim().toLowerCase();
  if (needle.length === 0) return false;
  const first = needle[0];
  const last = needle[needle.length - 1];
  for (let idx = hay.indexOf(needle); idx !== -1; idx = hay.indexOf(needle, idx + 1)) {
    const startOk = !(isNameChar(first) && isNameChar(hay[idx - 1]));
    const endOk = !(isNameChar(last) && isNameChar(hay[idx + needle.length]));
    if (startOk && endOk) return true;
  }
  return false;
}

/**
 * The directive that suppresses `result`, if any. A directive ID is either the
 * rule ID, which covers every result of the rule, or `RULE:word`, which covers
 * only the results of RULE whose message names `word` (one service of several
 * a rule reports on the same line, for example).
 */
function matchInline(result: RuleResult, index: InlineIndex): InlineDirective | undefined {
  const id = result.ruleId.toUpperCase();
  const ids = [
    id,
    ...(index.selectors.get(id) ?? [])
      .filter((s) => messageNames(unmaskedMessageOf(result), s.word))
      .map((s) => s.id),
  ];
  for (const k of ids) {
    const fileWide = index.fileWide.get(k);
    if (fileWide) return fileWide;
  }
  if (!result.loc) return undefined;
  const line = result.loc.startLine;
  for (const k of ids) {
    const onLine = index.byLine.get(lineKey(line, k));
    if (onLine) return onLine;
  }
  for (const k of ids) {
    const inRange = index.ranges.get(k)?.find((r) => line > r.start && line < r.end)?.directive;
    if (inRange) return inRange;
  }
  return undefined;
}

const WORD_CHAR = /[A-Za-z0-9_]/;

function isWordChar(c: string | undefined): boolean {
  return c !== undefined && WORD_CHAR.test(c);
}

const NAME_CHAR = /[a-z0-9_-]/;

function isNameChar(c: string | undefined): boolean {
  return c !== undefined && NAME_CHAR.test(c);
}

/**
 * Substring test that does not split a word: `interface Gi0/1` does not match
 * `interface Gi0/10`. A boundary is only required where the needle itself
 * starts or ends with a word character, so `uplink` matches `"uplink"`.
 */
function containsAtWordBoundary(line: string, needle: string): boolean {
  if (needle.length === 0) return false;
  const first = needle[0];
  const last = needle[needle.length - 1];
  for (let idx = line.indexOf(needle); idx !== -1; idx = line.indexOf(needle, idx + 1)) {
    const startOk = !(isWordChar(first) && isWordChar(line[idx - 1]));
    const endOk = !(isWordChar(last) && isWordChar(line[idx + needle.length]));
    if (startOk && endOk) return true;
  }
  return false;
}

/**
 * How far (in lines) an entry with both `match` and `line` looks for its line
 * when the configuration has shifted.
 */
const LINE_MATCH_WINDOW = 20;

/**
 * The line an entry with both `match` and `line` refers to: the line whose text
 * matches that is nearest to `line`, at most LINE_MATCH_WINDOW lines away;
 * -1 if none. A tie goes to the later line, since lines are more often added
 * above a finding than removed.
 */
function nearestMatchingLine(lines: string[], match: string, line: number): number {
  const target = line - 1;
  for (let d = 0; d <= LINE_MATCH_WINDOW; d++) {
    for (const l of d === 0 ? [target] : [target + d, target - d]) {
      const text = lines[l];
      if (text !== undefined && containsAtWordBoundary(text, match)) return l;
    }
  }
  return -1;
}

function matchFileEntry(
  result: RuleResult,
  entries: SuppressionFileEntry[],
  lines: string[] | undefined,
  anchors: Map<SuppressionFileEntry, number>,
  startLine = 0
): SuppressionFileEntry | undefined {
  const id = result.ruleId.toUpperCase();
  return entries.find((e) => {
    // `*` matches every rule; the rest of the entry narrows it as usual.
    if (e.ruleId.trim() !== '*' && e.ruleId.toUpperCase() !== id) return false;
    if (e.message !== undefined && !messageNames(unmaskedMessageOf(result), e.message)) return false;
    if (e.match !== undefined) {
      if (!result.loc || !lines) return false;
      if (e.line !== undefined) {
        let anchor = anchors.get(e);
        if (anchor === undefined) {
          anchor = nearestMatchingLine(lines, e.match, e.line - startLine);
          anchors.set(e, anchor);
        }
        return anchor >= 0 && anchor + startLine === result.loc.startLine;
      }
      return containsAtWordBoundary(lines[result.loc.startLine - startLine] ?? '', e.match);
    }
    if (e.line !== undefined) {
      return !!result.loc && result.loc.startLine + 1 === e.line;
    }
    return true;
  });
}

/**
 * Splits rule results into kept and suppressed ones. Only failed results can
 * be suppressed; passed results are always kept. Inline directives are checked
 * before suppression-file entries. Relative order is preserved in both lists.
 * Messages are matched as the rule wrote them, before the engine masked their
 * secrets, so a suppression keeps matching (the output stays masked).
 */
function applySuppressionMatches(
  results: RuleResult[],
  index: InlineIndex | undefined,
  matchExternal?: (result: RuleResult) => SuppressionInfo | undefined
): ApplySuppressionsResult {
  if (!index && !matchExternal) return { kept: results, suppressed: [] };
  const kept: RuleResult[] = [];
  const suppressed: SuppressedResult[] = [];
  for (const result of results) {
    if (result.passed) {
      kept.push(result);
      continue;
    }
    const directive = index ? matchInline(result, index) : undefined;
    const suppression = directive ? inlineInfo(directive) : matchExternal?.(result);
    if (suppression) suppressed.push({ result, suppression });
    else kept.push(result);
  }
  return { kept, suppressed };
}

/** Applies the inline directives for a host without suppression files. */
export function applyInlineSuppressions(
  results: RuleResult[],
  options: Pick<ApplySuppressionsOptions, 'inline' | 'startLine'>
): ApplySuppressionsResult {
  return applySuppressionMatches(results, buildInlineIndex(options.inline, options.startLine));
}

/** Applies inline directives and suppression-file entries, with inline precedence. */
export function applySuppressions(
  results: RuleResult[],
  options: ApplySuppressionsOptions
): ApplySuppressionsResult {
  const index = buildInlineIndex(options.inline, options.startLine);
  const entries =
    options.filePath !== undefined && options.file
      ? options.file.filter((e) => matchSuppressionGlob(e.file, options.filePath ?? ''))
      : [];
  if (entries.length === 0) return applySuppressionMatches(results, index);

  const lines = options.sourceText?.split('\n');
  const anchors = new Map<SuppressionFileEntry, number>();
  return applySuppressionMatches(results, index, (result) => {
    const entry = matchFileEntry(result, entries, lines, anchors, options.startLine);
    return entry && { kind: 'external', source: 'file', justification: entry.reason, entry };
  });
}
