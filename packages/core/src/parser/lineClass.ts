// Line decisions shared by the full and the incremental parser: whether a line is a comment or
// configuration, which kind of block a line opens, and which kinds of block have an indented body.

import { BlockStarterIndex } from './blockDispatch';
import { sanitizeText } from './Sanitizer';
import type { VendorSchema } from './VendorSchema';

/** Whether a sanitized line is a comment by the vendor's comment patterns. */
export function isCommentLine(vendor: VendorSchema, sanitized: string): boolean {
  return vendor.commentPatterns.some((pattern) => pattern.test(sanitized));
}

/** Whether a line as written is configuration: once sanitized, neither empty nor a comment. */
export function isConfigLine(vendor: VendorSchema, raw: string): boolean {
  const sanitized = sanitizeText(raw);
  return sanitized.length > 0 && !isCommentLine(vendor, sanitized);
}

/**
 * The kind of block a sanitized line opens: the index of the first block starter definition its text
 * matches, or -1. Only the candidates of the vendor's BlockStarterIndex are tested; a caller that
 * classifies many lines passes the index it looked up once.
 */
export function blockKindOf(
  vendor: VendorSchema,
  sanitized: string,
  index: BlockStarterIndex = BlockStarterIndex.of(vendor)
): number {
  const defs = vendor.blockStarters;
  for (const i of index.candidates(sanitized)) {
    if (defs[i]?.pattern.test(sanitized)) return i;
  }
  return -1;
}

/**
 * Counts, by kind of block (blockKindOf), the configuration lines in [from, to] that open a block with
 * an indented body: a block starter (a definition of depth 0 or more) whose next configuration line is
 * indented deeper. The indentation parser reads these kinds over the whole text it parses. `configLine`
 * tells which lines are configuration (isConfigLine); a caller whose lines all are, such as the parser
 * with the lines its statements start on, passes a test that does not sanitise each line again.
 */
export function indentedKindCounts(
  vendor: VendorSchema,
  lines: readonly string[],
  from: number,
  to: number,
  configLine: (vendor: VendorSchema, raw: string) => boolean = isConfigLine
): Map<number, number> {
  const index = BlockStarterIndex.of(vendor);
  const counts = new Map<number, number>();
  let previous: string | undefined;
  for (const line of lines.slice(from, to + 1)) {
    if (!configLine(vendor, line)) continue;
    // The kind is only asked of a line followed by a deeper one
    if (previous !== undefined && line.search(/\S|$/) > previous.search(/\S|$/)) {
      const kind = blockKindOf(vendor, sanitizeText(previous), index);
      if ((vendor.blockStarters[kind]?.depth ?? -1) >= 0) counts.set(kind, (counts.get(kind) ?? 0) + 1);
    }
    previous = line;
  }
  return counts;
}
