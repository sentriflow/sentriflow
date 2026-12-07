// packages/core/src/suppressions/inline.ts
//
// Inline suppression directives written as vendor comments, e.g.
//   ! sentriflow-disable-next-line NET-DOC-001 -- documented elsewhere
//   # sentriflow-disable NET-IP-001,NET-IP-002
//   /* sentriflow-disable-file JUN-SYS-003 */
//   hostname r1 ! sentriflow-disable-line NET-DOC-001

import type { VendorSchema } from '../parser/VendorSchema';
import { sanitizeText } from '../parser/Sanitizer';
import { SchemaAwareParser } from '../parser/SchemaAwareParser';
import { buildLineTable, type LineTable } from '../parser/lines';
import { freeTextOf } from '../parser/freeText';
import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import { MAX_LINE_LENGTH } from '../constants';
import { SentriflowError } from '../errors';
import type {
  CommentLeader,
  InlineDirective,
  InlineDirectiveKind,
  ParsedInlineDirectives,
} from './types';

/** Prefix shared by all inline directives. */
export const INLINE_DIRECTIVE_PREFIX = 'sentriflow-';

const DIRECTIVE_KINDS: ReadonlySet<string> = new Set<InlineDirectiveKind>([
  'disable-next-line',
  'disable-line',
  'disable',
  'enable',
  'disable-file',
]);

/** Comment syntaxes we know how to strip. Order: longest opening token first. */
const CANDIDATE_LEADERS: readonly CommentLeader[] = [
  { open: '/*', close: '*/' },
  { open: '//' },
  { open: '!' },
  { open: '#' },
  { open: ';' },
];

const RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/;

const leaderCache = new WeakMap<VendorSchema, CommentLeader[]>();

/**
 * Comment syntaxes usable for inline directives with this vendor. Derived from
 * `vendor.commentPatterns`: a syntax qualifies when the vendor's parser would
 * treat `<open> sentriflow-... [close]` as a comment line, so a directive never
 * changes how the configuration itself is parsed.
 */
export function getCommentLeaders(vendor: VendorSchema): CommentLeader[] {
  const cached = leaderCache.get(vendor);
  if (cached) return cached;
  const leaders = CANDIDATE_LEADERS.filter((leader) => {
    const sample = `${leader.open} ${INLINE_DIRECTIVE_PREFIX}disable-next-line X${
      leader.close ? ` ${leader.close}` : ''
    }`;
    return vendor.commentPatterns.some((p) => {
      p.lastIndex = 0;
      return p.test(sample);
    });
  });
  leaderCache.set(vendor, leaders);
  return leaders;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

/** Strips the comment leader (and block-comment closer) from a comment line. */
function stripLeader(sanitized: string, leaders: CommentLeader[]): string | null {
  for (const leader of leaders) {
    if (!sanitized.startsWith(leader.open)) continue;
    let body = sanitized;
    while (body.startsWith(leader.open)) body = body.slice(leader.open.length);
    body = body.trim();
    if (leader.close && body.endsWith(leader.close)) {
      body = body.slice(0, -leader.close.length).trim();
    }
    return body;
  }
  return null;
}

/** Options for {@link parseInlineDirectives}. */
export interface ParseInlineDirectivesOptions {
  /**
   * The parsed document of the same text and vendor (its `text` set). Directives are only honoured
   * on the lines its line table calls comments; pass the document you already have to avoid parsing
   * twice (the text is parsed here otherwise).
   */
  document?: ConfigDocument;
  /**
   * Upper-case ids of every rule the caller can run. When given, each rule id
   * of a directive whose base id (before `:word`) is not in the set gets the
   * warning `line N: unknown rule ID "<id>" in sentriflow-<kind>`: the
   * directive is still returned, but that id matches nothing, so it is most
   * likely a typo or a rule that is not loaded.
   */
  knownRuleIds?: ReadonlySet<string>;
}

/**
 * The tree to read and its line table: the document's, or those of a parse of `text` as a whole file.
 * The table is the document's own fact when the document has its vendor.
 */
function readLines(text: string, vendor: VendorSchema, document: ConfigDocument | undefined): { roots: readonly ConfigNode[]; table: LineTable } {
  if (document) {
    const table = document.lineTable() ?? buildLineTable(document.roots, document.lines(), vendor, document.startLine);
    return { roots: document.roots, table };
  }
  const parser = new SchemaAwareParser({ vendor });
  const roots = parser.parse(text);
  return { roots, table: buildLineTable(roots, text.split(/\r?\n/), parser.getVendor(), 0) };
}

/**
 * Lines (numbered from the table's first line) where a node starts whose parsed text still holds
 * directive text: the vendor keeps the "comment" as part of the command.
 */
function directiveInCommand(roots: readonly ConfigNode[], first: number): Set<number> {
  const lines = new Set<number>();
  const stack = [...roots];
  for (let node = stack.pop(); node; node = stack.pop()) {
    if (node.id.toLowerCase().includes(INLINE_DIRECTIVE_PREFIX)) lines.add(node.loc.startLine - first);
    for (const child of node.children) stack.push(child);
  }
  return lines;
}

/**
 * Whether directive text on the line of a one-line free-text block stands outside the block's text
 * (after an empty banner's closing delimiter, say): it is then read as the rest of the statement.
 */
function outsideOneLineBlock(opener: ConfigNode): boolean {
  if (opener.loc.endLine !== opener.loc.startLine) return false;
  return !(freeTextOf(opener) ?? '').toLowerCase().includes(INLINE_DIRECTIVE_PREFIX);
}

/** @internal */
export type DirectiveParse =
  | { ok: true; kind: InlineDirectiveKind; ruleIds: string[]; reason?: string }
  | { ok: false; error: string };

/**
 * Parses `sentriflow-<kind> <IDs> [-- reason]` (comment leader already removed). The sanitiser uses
 * it to tell a real directive from a comment that only starts with `sentriflow-`.
 * @internal
 */
export function parseDirectiveBody(body: string): DirectiveParse {
  const m = /^sentriflow-(\S+)(.*)$/i.exec(body);
  if (!m?.[1]) return { ok: false, error: 'not a directive' };
  const kind = m[1].toLowerCase();
  if (!DIRECTIVE_KINDS.has(kind)) {
    return { ok: false, error: `unknown directive "sentriflow-${m[1]}"` };
  }
  const rest = m[2] ?? '';
  const sep = /(?:^|\s)--(?:\s|$)/.exec(rest);
  const idPart = sep ? rest.slice(0, sep.index) : rest;
  const reasonText = sep ? rest.slice(sep.index + sep[0].length).trim() : '';
  const ruleIds = idPart
    .split(/[\s,]+/)
    .filter((s) => s.length > 0)
    .map((s) => s.toUpperCase());
  // `RULE:word` targets one result (see applySuppressions); the word is required.
  const bad = ruleIds.find((id) => !RULE_ID_RE.test(id) || id.endsWith(':'));
  if (bad !== undefined) {
    return { ok: false, error: `invalid rule ID "${bad}" in sentriflow-${kind}` };
  }
  if (ruleIds.length === 0 && kind !== 'enable') {
    return { ok: false, error: `sentriflow-${kind} needs at least one rule ID` };
  }
  return {
    ok: true,
    kind: kind as InlineDirectiveKind,
    ruleIds,
    ...(reasonText && { reason: reasonText }),
  };
}

/**
 * The open range IDs a `sentriflow-enable` closes: every open ID when it names
 * none; otherwise each named ID, and for a bare rule ID also that rule's open
 * `RULE:word` IDs. An enable `RULE:word` closes only that word's range.
 */
export function idsClosedByEnable(enableIds: readonly string[], openIds: Iterable<string>): string[] {
  const open = [...openIds];
  if (enableIds.length === 0) return open;
  const closed = new Set<string>();
  for (const id of enableIds) {
    if (open.includes(id)) closed.add(id);
    if (!id.includes(':')) for (const o of open) if (o.startsWith(`${id}:`)) closed.add(o);
  }
  return [...closed];
}

/** The rule id of a directive id: `RULE` of `RULE:word`. */
function baseRuleId(id: string): string {
  const colon = id.indexOf(':');
  return colon === -1 ? id : id.slice(0, colon);
}

/** `line N: unknown rule ID ...` for each rule id of `d` outside `known`, once per id. */
function unknownIdWarnings(
  d: Pick<InlineDirective, 'kind' | 'ruleIds' | 'line'>,
  known: ReadonlySet<string> | undefined
): string[] {
  if (known === undefined) return [];
  const unknown = new Set<string>();
  for (const id of d.ruleIds) {
    const base = baseRuleId(id);
    if (!known.has(base)) unknown.add(base);
  }
  return [...unknown].map((id) => `line ${d.line + 1}: unknown rule ID "${id}" in sentriflow-${d.kind}`);
}

/**
 * Warns about `sentriflow-disable` without `sentriflow-enable` and vice
 * versa. Every id takes part in the matching, as without `known`; ids
 * outside `known` are only left out of the warnings, which report them as
 * unknown already.
 */
function rangeWarnings(directives: readonly InlineDirective[], known: ReadonlySet<string> | undefined): string[] {
  const warnings: string[] = [];
  const open = new Map<string, InlineDirective>();
  const reported = (ids: readonly string[]): string[] =>
    known === undefined ? [...ids] : ids.filter((id) => known.has(baseRuleId(id)));
  for (const d of directives) {
    if (d.kind === 'disable') {
      for (const id of d.ruleIds) if (!open.has(id)) open.set(id, d);
    } else if (d.kind === 'enable') {
      const ids = idsClosedByEnable(d.ruleIds, open.keys());
      const unmatched = d.ruleIds.filter((id) => idsClosedByEnable([id], open.keys()).length === 0);
      const named = reported(unmatched);
      // a bare enable that closes nothing, or named ids that close nothing
      const bareAlone = d.ruleIds.length === 0 && ids.length === 0;
      if (bareAlone || named.length > 0) {
        const what = named.length > 0 ? ` ${named.join(', ')}` : '';
        warnings.push(`line ${d.line + 1}: sentriflow-enable${what} has no matching sentriflow-disable`);
      }
      for (const id of ids) open.delete(id);
    }
  }
  const unclosed = new Map<InlineDirective, string[]>();
  for (const [id, d] of open) unclosed.set(d, [...(unclosed.get(d) ?? []), id]);
  for (const [d, ids] of unclosed) {
    const named = reported(ids);
    if (named.length === 0) continue;
    warnings.push(
      `line ${d.line + 1}: sentriflow-disable ${named.join(', ')} has no matching sentriflow-enable; it applies to the end of the file`
    );
  }
  return warnings;
}

/**
 * Finds inline suppression directives in a configuration.
 *
 * A directive is only recognised inside one of the vendor's comment syntaxes
 * (see {@link getCommentLeaders}), on a line the document's line table calls a
 * comment: not inside a banner or other free-text block (a guessed banner's
 * lines included) and not inside a value that `set` commands or an XML export
 * spread over several lines (`ConfigNode.lastLine`). Other layouts do not join
 * such values, so inside a quoted value of Junos brace text or of a FortiGate
 * `set buffer` over several lines a comment line is still read as one.
 * `sentriflow-disable-line` may also trail a configuration line, but only where
 * the vendor's parser drops trailing comments (brace-format JunOS, PAN-OS and
 * VyOS after `;`); elsewhere the text is part of the command, so it is reported
 * and not honoured. Line numbers are those of `configText.split('\n')`, 0-based
 * (a document's `startLine` is not added). Throws a `SentriflowError`
 * `SCAN_NO_TEXT` for a document without its text.
 */
export function parseInlineDirectives(
  configText: string,
  vendor: VendorSchema,
  options: ParseInlineDirectivesOptions = {}
): ParsedInlineDirectives {
  const given = options.document;
  if (given !== undefined && given.text === undefined) {
    throw new SentriflowError('SCAN_NO_TEXT', 'the document has no text for inline directives');
  }
  const lines = configText.split('\n');
  if (!configText.toLowerCase().includes(INLINE_DIRECTIVE_PREFIX)) {
    return { directives: [], warnings: [], lineCount: lines.length, nextLineTargets: new Map() };
  }
  const { roots, table } = readLines(configText, vendor, given);
  const inCommand = directiveInCommand(roots, table.first);
  const leaders = getCommentLeaders(vendor);
  const trailingRes = leaders.map(
    (l) =>
      new RegExp(
        `^(.*\\S)\\s+(?:${escapeRegExp(l.open)})+\\s*(sentriflow-\\S+.*?)\\s*${
          l.close ? `(?:${escapeRegExp(l.close)})?` : ''
        }$`,
        'i'
      )
  );
  const directives: InlineDirective[] = [];
  const warnings: string[] = [];
  // Lines that carry content findings can be reported on (not blank / comment).
  const isContent: boolean[] = new Array<boolean>(lines.length).fill(false);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? '';
    const sanitized = sanitizeText(raw);
    if (sanitized.length === 0) continue;
    const line = table.first + i;
    // A line a free-text block holds, its first line and a guessed banner's lines included: a
    // directive in text that may be a banner suppresses nothing.
    const holder = table.blockAt(line);
    // A line that continues a statement the parser joined from several lines (a quoted value).
    const owner = table.statementAt(line);
    const inValue = holder === undefined && owner !== undefined && owner.loc.startLine !== line;
    const comment = holder === undefined && table.kind(line) === 'comment';
    // Of a free-text block, only the line that opens it is where findings are
    // reported; of a joined statement, only its first line.
    isContent[i] = holder ? owner?.block !== undefined && owner.loc.startLine === line : !comment && !inValue;
    // The parser keeps over-long lines (shortened), so findings can land on
    // them; directives are not read from them.
    if (raw.length > MAX_LINE_LENGTH) continue;
    if (!sanitized.toLowerCase().includes(INLINE_DIRECTIVE_PREFIX)) continue;

    if ((holder && !outsideOneLineBlock(holder)) || inValue) {
      if (/(?:^|\s)sentriflow-\S/i.test(sanitized)) {
        warnings.push(
          holder
            ? `line ${i + 1}: directive inside a banner or other free-text block is ignored`
            : `line ${i + 1}: directive inside a value quoted over several lines is ignored`
        );
      }
      continue;
    }

    if (comment) {
      const body = stripLeader(sanitized, leaders);
      if (body === null || !/^sentriflow-/i.test(body)) continue;
      const parsed = parseDirectiveBody(body);
      if (!parsed.ok) {
        warnings.push(`line ${i + 1}: ${parsed.error}`);
        continue;
      }
      if (parsed.kind === 'disable-line') {
        warnings.push(
          `line ${i + 1}: sentriflow-disable-line must trail a configuration line; use sentriflow-disable-next-line on a comment line`
        );
        continue;
      }
      if (parsed.kind === 'disable-file' && isContent.slice(0, i).includes(true)) {
        // A file-wide directive buried after the configuration is easy to miss
        // in review; it must sit in the header.
        warnings.push(
          `line ${i + 1}: sentriflow-disable-file must come before the first configuration line; ignored`
        );
        continue;
      }
      const directive: InlineDirective = { kind: parsed.kind, ruleIds: parsed.ruleIds, reason: parsed.reason, line: i };
      directives.push(directive);
      warnings.push(...unknownIdWarnings(directive, options.knownRuleIds));
      continue;
    }

    for (const re of trailingRes) {
      const m = re.exec(sanitized);
      if (!m?.[2]) continue;
      const parsed = parseDirectiveBody(m[2]);
      if (!parsed.ok) {
        warnings.push(`line ${i + 1}: ${parsed.error}`);
      } else if (inCommand.has(i)) {
        // The parser kept the "comment" as part of the command: honouring it
        // would hide a finding on a command that now has extra parameters.
        warnings.push(
          `line ${i + 1}: trailing sentriflow-${parsed.kind} is not a comment for this vendor (it is part of the command); put sentriflow-disable-next-line on the line above`
        );
      } else if (parsed.kind !== 'disable-line') {
        warnings.push(
          `line ${i + 1}: only sentriflow-disable-line may trail a configuration line (found sentriflow-${parsed.kind})`
        );
      } else {
        const directive: InlineDirective = { kind: 'disable-line', ruleIds: parsed.ruleIds, reason: parsed.reason, line: i };
        directives.push(directive);
        warnings.push(...unknownIdWarnings(directive, options.knownRuleIds));
      }
      break;
    }
  }

  warnings.push(...rangeWarnings(directives, options.knownRuleIds));

  const nextLineTargets = new Map<number, number>();
  for (const d of directives) {
    if (d.kind !== 'disable-next-line') continue;
    let target = -1;
    for (let j = d.line + 1; j < lines.length; j++) {
      if (isContent[j]) {
        target = j;
        break;
      }
    }
    nextLineTargets.set(d.line, target);
  }

  return { directives, warnings, lineCount: lines.length, nextLineTargets };
}
