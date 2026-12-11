// Line decisions shared by the full and the incremental parser: whether a line is a comment or
// configuration, which kind of block a line opens, which kinds of block have an indented body, and the
// per-line tests behind the layout the parser chooses (layoutOf in SchemaAwareParser.ts). This module is
// not exported from the package.

import { BlockStarterIndex } from './blockDispatch';
import { sanitizeText } from './Sanitizer';
import { classifySetLine } from './setFormat';
import type { VendorSchema } from './VendorSchema';
import type { ConfigNode } from '../types/ConfigNode';
import { isValidIPv4 } from '../ip/extractor';
import { iosBoundary } from './iosBoundary';
import { vrpNxBoundary } from './vrpNxBoundary';
import { arubaBoundary, wlcBoundary } from './wlcBoundary';
import { isIosNameBoundary } from './vendors/cisco-ios';

/** Complete one-line settings that cannot own a following flat command. */
export function isGlobalBoundary(node: ConfigNode, vendor: VendorSchema): boolean {
  return (vendor.id === 'aruba-wlc' && /^ntp server /i.test(node.id) && isValidIPv4(node.id.slice(11).replace(/ iburst$/i, ''))) ||
    (vendor.id === 'huawei-vrp' && /^(?:dhcp enable|vlan batch(?: \d+(?: to \d+)?)+)$/i.test(node.id)) ||
    (vendor.id === 'cumulus-linux' &&
      /^(?:hostname [a-z0-9][a-z0-9_.-]*|frr version \d+(?:\.\d+)+(?:\+cl\d+(?:\.\d+)*u\d+)?)$/i.test(node.id)) ||
    (vendor.id === 'cisco-ios' && isIosNameBoundary(node.id)) ||
    vendor.id === 'arista-eos' &&
    (/^aaa authentication login default local$/i.test(node.id) ||
     /^spanning-tree mode (?:mstp|rstp|rapid-pvst|backup|none)$/i.test(node.id) ||
     /^ip virtual-router mac-address (?:(?:[a-f0-9]{2}:){5}[a-f0-9]{2}|(?:[a-f0-9]{4}\.){2}[a-f0-9]{4})$/i.test(node.id));
}

/** Additional evidence for rules only. Never promote children during parsing. */
export function isRuleBoundary(node: ConfigNode, vendor: VendorSchema): boolean {
  return isGlobalBoundary(node, vendor) || vrpNxBoundary(vendor.id, node.id) ||
    arubaBoundary(vendor.id, node.id) ||
    (vendor.id === 'aruba-wlc' && wlcBoundary(node.id)) ||
    (vendor.id === 'cisco-ios' && iosBoundary(node.id)) ||
    (vendor.id === 'arista-eos' && (isMstPriority(node.id) ||
      /^aaa (?:authentication policy local allow-nopassword-remote-login|authorization exec default local)$/i.test(node.id)));
}

function isMstPriority(id: string): boolean {
  const match = /^spanning-tree mst 0 priority (0|[1-9]\d{0,4})$/i.exec(id);
  return !!match && Number(match[1]) <= 61440 && Number(match[1]) % 4096 === 0;
}

// Only promote complete commands. A copied fragment can omit its vendor
// or contain a shortened name, so keep the original broad masking guards.
export function isFlatGlobal(id: string, vendor: VendorSchema | undefined, mode: 'place' | 'recover'): boolean {
  const platform = vendor?.id;
  const iosOrEos = !platform || platform === 'cisco-ios' || platform === 'arista-eos';
  if (iosOrEos && /^(?:no )?ip routing$/i.test(id)) return true;
  if ((!platform || platform === 'huawei-vrp') && /^(?:undo )?stelnet server enable$/i.test(id)) return true;
  const name = ((iosOrEos || platform === 'aruba-wlc') && /^hostname /i.test(id)) ||
    ((!platform || platform === 'huawei-vrp') && /^sysname /i.test(id));
  return name && (mode === 'recover' || /^\S+ [a-z0-9][a-z0-9_.-]*$/i.test(id));
}

/** Whether a sanitized line is a comment by the vendor's comment patterns. */
export function isCommentLine(vendor: VendorSchema, sanitized: string): boolean {
  return vendor.commentPatterns.some((pattern) => pattern.test(sanitized));
}

/** A line's sanitized text when the line is configuration: once sanitized, neither empty nor a comment. */
export function configText(vendor: VendorSchema, raw: string): string | undefined {
  const sanitized = sanitizeText(raw);
  return sanitized.length > 0 && !isCommentLine(vendor, sanitized) ? sanitized : undefined;
}

/** Whether a line as written is configuration (configText). */
export function isConfigLine(vendor: VendorSchema, raw: string): boolean {
  return configText(vendor, raw) !== undefined;
}

/**
 * Whether a line as written is a `set` command (classifySetLine of its configText). A brace vendor's text
 * with no such line is not in set format (see isSetFormat).
 */
export function isSetCommandLine(vendor: VendorSchema, raw: string): boolean {
  const text = configText(vendor, raw);
  return text !== undefined && classifySetLine(text) === 'set';
}

/** The number of lines, as written, that are `set` commands (isSetCommandLine). */
export function countSetCommandLines(vendor: VendorSchema, lines: readonly string[]): number {
  let count = 0;
  for (const line of lines) if (isSetCommandLine(vendor, line)) count++;
  return count;
}

/** Whether a configuration line (sanitized) opens a block of the vendor's brace display (VendorSchema.braceFormatLine). */
export function opensBraceDisplayBlock(vendor: VendorSchema, sanitized: string): boolean {
  return vendor.braceFormatLine?.test(sanitized) === true;
}

/** Whether a configuration line (sanitized) closes a block of a brace display. */
export function closesBraceDisplayBlock(sanitized: string): boolean {
  return sanitized.startsWith('}');
}

/** Whether a configuration line (sanitized) is a full path (VendorSchema.flatFormatLine). */
export function isFullPathLine(vendor: VendorSchema, sanitized: string): boolean {
  return vendor.flatFormatLine?.test(sanitized) === true;
}

/** Whether a sanitized line ends a block by the vendor's block enders. */
export function isBlockEnderLine(vendor: VendorSchema, sanitized: string): boolean {
  return vendor.blockEnders.some((ender) => ender.test(sanitized));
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
 * indented deeper. By default, each line is classified and sanitised once with configText.
 * Callers with their own line classification can pass it in `configLine`.
 */
export function indentedKindCounts(
  vendor: VendorSchema,
  lines: readonly string[],
  from: number,
  to: number,
  configLine?: (vendor: VendorSchema, raw: string) => boolean
): Map<number, number> {
  function* statements() {
    for (const line of lines.slice(from, to + 1)) {
      const sanitized = configLine
        ? (configLine(vendor, line) ? sanitizeText(line) : undefined)
        : configText(vendor, line);
      if (sanitized !== undefined) yield { indent: line.search(/\S|$/), sanitized };
    }
  }
  return indentedBodies(vendor, statements());
}

/** Count the same pairs on the full parser's already classified statements. */
export function indentedBodies(
  vendor: VendorSchema,
  lines: Iterable<{ indent: number; sanitized: string }>
): Map<number, number> {
  const index = BlockStarterIndex.of(vendor);
  const counts = new Map<number, number>();
  let previous: { indent: number; sanitized: string } | undefined;
  for (const line of lines) {
    if (previous && line.indent > previous.indent) {
      const kind = blockKindOf(vendor, previous.sanitized, index);
      if ((vendor.blockStarters[kind]?.depth ?? -1) >= 0) counts.set(kind, (counts.get(kind) ?? 0) + 1);
    }
    previous = line;
  }
  return counts;
}
