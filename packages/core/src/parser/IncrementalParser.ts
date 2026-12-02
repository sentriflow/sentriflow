// packages/core/src/parser/IncrementalParser.ts

import type { ConfigNode } from '../types/ConfigNode';
import { SchemaAwareParser } from './SchemaAwareParser';
import type { ParseInputFormat, ParseWarning, ParserOptions } from './SchemaAwareParser';
import { looksLikeXml } from './xmlFormat';
import { sanitizeText } from './Sanitizer';
import type { VendorSchema } from './VendorSchema';
import { defaultVendor, detectVendor } from './vendors';
import { INCREMENTAL_PARSE_THRESHOLD } from '../constants';

/**
 * Options for the IncrementalParser.
 */
export interface IncrementalParserOptions {
  /**
   * Vendor schema to use for parsing.
   * - If not specified, defaults to auto-detection.
   * - Use 'auto' to auto-detect vendor from config content.
   * - Use a specific VendorSchema for explicit vendor selection.
   */
  vendor?: VendorSchema | 'auto';
}

/**
 * Cached document state for incremental parsing.
 */
interface DocumentCache {
  /** The parsed AST */
  ast: ConfigNode[];
  /** Lines of the parsed content, for change detection */
  lines: string[];
  /** Document version (increments on each edit) */
  version: number;
  /** Vendor used for parsing this document */
  vendor: VendorSchema;
  /** Parser warnings from the last parse (empty when the config parsed cleanly) */
  warnings: readonly ParseWarning[];
  /** Layout the parser chose for the whole document (indentation, braces, set commands) */
  inputFormat: ParseInputFormat | undefined;
  /** Indented configuration lines, counted for vendors that nest by indentation alone */
  indentedLines: number;
  /**
   * Kinds of block with an indented body in an indentation-laid-out document
   * (see countIndentedKinds), counted when first needed
   */
  indentedKinds?: Map<number, number>;
}

/**
 * The lines an edit replaced: cached lines [start, oldEnd) became new lines
 * [start, newEnd). The lines before `start` and after the two ends are equal.
 */
interface LineChange {
  start: number;
  oldEnd: number;
  newEnd: number;
}

/** Why an edit could not be applied by re-parsing a run of top-level sections. */
type FullParseReason = 'structural_changes' | 'layout_changed' | 'not_self_contained';

/**
 * Statistics about the last parse operation.
 */
export interface ParseStats {
  /** Whether a full parse was performed */
  fullParse: boolean;
  /** Number of changed line ranges detected (0, or 1: one run of lines covers every change) */
  changedRanges: number;
  /** Number of sections re-parsed (if incremental) */
  sectionsReparsed: number;
  /** Parse time in milliseconds */
  parseTimeMs: number;
  /** Reason for full parse (if applicable) */
  fullParseReason?: string;
  /** Vendor used for parsing */
  vendorId?: string;
}

/**
 * Incremental parser that caches ASTs and only re-parses changed sections.
 * Supports multiple vendors through the VendorSchema system.
 *
 * Performance characteristics:
 * - Single line edit: Only affected section re-parsed (~5-20x faster)
 * - Multi-line paste: Affected sections re-parsed (~2-10x faster)
 * - Large changes (>30%): Falls back to full re-parse
 *
 * Vendor support:
 * - Auto-detection: Analyzes config content to determine vendor
 * - Explicit vendor: Pass VendorSchema in options
 * - Cached vendor: Re-uses detected vendor for subsequent parses
 *
 * Usage:
 * ```typescript
 * const parser = new IncrementalParser();
 *
 * // First parse - auto-detects vendor, full parse, cached
 * const ast1 = parser.parse('doc1', content1, 1);
 *
 * // Edit - incremental parse if possible, same vendor
 * const ast2 = parser.parse('doc1', content2, 2);
 *
 * // Explicit vendor
 * const parser2 = new IncrementalParser({ vendor: JuniperJunOSSchema });
 * const ast3 = parser2.parse('junos-config', junosContent, 1);
 *
 * // Clear cache when document closes
 * parser.invalidate('doc1');
 * ```
 */
export class IncrementalParser {
  private cache = new Map<string, DocumentCache>();
  private lastStats: ParseStats | null = null;
  private readonly defaultVendorOption: VendorSchema | 'auto';

  constructor(options?: IncrementalParserOptions) {
    this.defaultVendorOption = options?.vendor ?? 'auto';
  }

  /**
   * Parse document content, using cached AST when possible.
   *
   * @param uri Unique identifier for the document (e.g., file URI)
   * @param content The document content to parse
   * @param version Document version number (should increment on each edit)
   * @param vendor Optional vendor override for this specific parse
   * @returns Parsed AST
   */
  public parse(
    uri: string,
    content: string,
    version: number,
    vendor?: VendorSchema | 'auto'
  ): ConfigNode[] {
    const startTime = performance.now();
    const cached = this.cache.get(uri);
    const lines = content.split('\n');

    // Determine vendor to use
    const vendorOption = vendor ?? this.defaultVendorOption;
    const resolvedVendor = this.resolveVendor(vendorOption, content, cached);

    const parseInFull = (fullParseReason: string, changedRanges: number): ConfigNode[] => {
      const parser = new SchemaAwareParser({ vendor: resolvedVendor });
      const ast = parser.parse(content);
      this.cache.set(uri, {
        ast,
        lines,
        version,
        vendor: resolvedVendor,
        warnings: [...parser.getWarnings()],
        inputFormat: parser.getInputFormat(),
        indentedLines: this.countIndentedLines(resolvedVendor, lines),
      });
      this.lastStats = {
        fullParse: true,
        changedRanges,
        sectionsReparsed: 0,
        parseTimeMs: performance.now() - startTime,
        fullParseReason,
        vendorId: resolvedVendor.id,
      };
      return ast;
    };

    // Full parse if no cache
    if (!cached) {
      return parseInFull('no_cache', 0);
    }

    // Full parse if vendor changed
    if (cached.vendor.id !== resolvedVendor.id) {
      return parseInFull('vendor_changed', 0);
    }

    // Full parse if version hasn't increased (stale request)
    if (version <= cached.version) {
      this.lastStats = {
        fullParse: false,
        changedRanges: 0,
        sectionsReparsed: 0,
        parseTimeMs: performance.now() - startTime,
        vendorId: resolvedVendor.id,
      };
      return cached.ast;
    }

    const change = this.findChange(cached.lines, lines);

    // No changes detected
    if (!change) {
      cached.version = version;
      this.lastStats = {
        fullParse: false,
        changedRanges: 0,
        sectionsReparsed: 0,
        parseTimeMs: performance.now() - startTime,
        vendorId: resolvedVendor.id,
      };
      return cached.ast;
    }

    // Full parse if too many changes or structural changes detected.
    const changedLines = Math.max(change.oldEnd, change.newEnd) - change.start;
    const changeRatio = changedLines / Math.max(lines.length, cached.lines.length);
    if (changeRatio > INCREMENTAL_PARSE_THRESHOLD) {
      return parseInFull('too_many_changes', 1);
    }
    // Set-format configs are always fully re-parsed: one top-level section
    // is assembled from set lines spread across the whole document.
    if (this.hasSetCommands(resolvedVendor, lines)) {
      return parseInFull('set_format', 1);
    }
    // XML is one document: a run of its lines is not well-formed on its own
    if (cached.inputFormat === 'xml' || (resolvedVendor.xmlFormat && looksLikeXml(content))) {
      return parseInFull('xml_format', 1);
    }
    // Full-path lines (Nokia MD-CLI `info full-context`) are rebuilt into one
    // tree: any line can add to a block that lines elsewhere opened
    if (cached.inputFormat === 'flat') {
      return parseInFull('flat_format', 1);
    }
    // A document with parser warnings is never self-contained, so it is also
    // re-parsed in full: warnings are only reported from full parses.
    if (cached.warnings.length > 0) {
      return parseInFull('parser_warnings', 1);
    }
    // Significant line count change (insertions/deletions)
    if (Math.abs(lines.length - cached.lines.length) > 10) {
      return parseInFull('structural_changes', 1);
    }

    // Incremental update
    const update = this.incrementalUpdate(cached, lines, change);
    if (typeof update === 'string') {
      return parseInFull(update, 1);
    }

    this.cache.set(uri, {
      ast: update.ast,
      lines,
      version,
      vendor: resolvedVendor,
      // Every re-parsed section was warning-free, and the cached document had none
      warnings: [],
      inputFormat: cached.inputFormat,
      indentedLines: update.indentedLines,
      indentedKinds: update.indentedKinds,
    });
    this.lastStats = {
      fullParse: false,
      changedRanges: 1,
      sectionsReparsed: update.sectionsReparsed,
      parseTimeMs: performance.now() - startTime,
      vendorId: resolvedVendor.id,
    };

    return update.ast;
  }

  /**
   * Resolve the vendor to use for parsing.
   * @param vendorOption The vendor option (VendorSchema or 'auto')
   * @param content The config content for auto-detection
   * @param cached Optional cached document for reusing vendor
   */
  private resolveVendor(
    vendorOption: VendorSchema | 'auto',
    content: string,
    cached?: DocumentCache
  ): VendorSchema {
    if (vendorOption !== 'auto') {
      return vendorOption;
    }

    // If cached and auto, reuse the detected vendor for consistency
    if (cached) {
      return cached.vendor;
    }

    // Auto-detect from content
    return detectVendor(content);
  }

  /**
   * Find the lines an edit replaced, as the run between the longest common
   * prefix and the longest common suffix of the old and new lines. Returns
   * null when the lines are equal.
   */
  private findChange(oldLines: readonly string[], newLines: readonly string[]): LineChange | null {
    const shorter = Math.min(oldLines.length, newLines.length);
    let start = 0;
    while (start < shorter && oldLines[start] === newLines[start]) start++;
    if (start === oldLines.length && start === newLines.length) return null;

    let oldEnd = oldLines.length;
    let newEnd = newLines.length;
    while (oldEnd > start && newEnd > start && oldLines[oldEnd - 1] === newLines[newEnd - 1]) {
      oldEnd--;
      newEnd--;
    }
    return { start, oldEnd, newEnd };
  }

  /**
   * Whether a brace-hierarchy document contains `set` commands, which the
   * parser assembles across the whole document (see setFormat.ts).
   */
  private hasSetCommands(vendor: VendorSchema, lines: string[]): boolean {
    return vendor.useBraceHierarchy && lines.some((line) => /^\s*set\s+\S/i.test(line));
  }

  /**
   * Re-parses the top-level sections an edit touches, keeping the others.
   *
   * A top-level section spans from its first line to the line before the next
   * top-level section (its children, closing brace or `exit`, and any blank
   * or comment lines after it), so a line inserted, deleted or changed
   * anywhere in that span re-parses the section. The run re-parsed starts at
   * the section holding the line above the edit, since that line decides
   * where an inserted or changed line belongs (an indented line joins the
   * section above it), and ends with the first section after the edit, which
   * must come out unchanged apart from its line numbers: that shows the edit
   * did not change where it starts (an unclosed brace or a missing `exit`
   * would pull it in). Sections after the run are kept, moved by the number
   * of lines inserted or deleted.
   *
   * Returns the reason a full parse is needed instead when the re-parsed
   * lines are not self-contained (parser warnings), or the edit changes a
   * layout the parser chooses for the whole document.
   */
  private incrementalUpdate(
    cached: DocumentCache,
    lines: string[],
    change: LineChange
  ):
    | {
        ast: ConfigNode[];
        sectionsReparsed: number;
        indentedLines: number;
        indentedKinds: Map<number, number> | undefined;
      }
    | FullParseReason {
    const { ast: oldAst, vendor } = cached;
    const delta = lines.length - cached.lines.length;

    const starts = oldAst.map((node) => node.loc.startLine);
    if (starts.length === 0 || starts.some((line, i) => i > 0 && line <= (starts[i - 1] ?? line))) {
      return 'structural_changes';
    }

    // Index of the top-level section whose span holds an old line, or -1
    // for the lines before the first section
    const sectionAt = (line: number): number => {
      let low = 0;
      let high = starts.length - 1;
      let found = -1;
      while (low <= high) {
        const mid = (low + high) >> 1;
        if ((starts[mid] ?? Infinity) <= line) {
          found = mid;
          low = mid + 1;
        } else {
          high = mid - 1;
        }
      }
      return found;
    };

    const { start, oldEnd, newEnd } = change;
    const first = start === 0 ? -1 : sectionAt(start - 1);
    const lastEdited = Math.max(first, sectionAt(oldEnd > start ? oldEnd - 1 : start - 1));
    // The section after the edit, re-parsed to check it is unchanged
    const resync = lastEdited + 1 < oldAst.length ? lastEdited + 1 : -1;
    const firstIndex = Math.max(first, 0);
    const lastIndex = resync >= 0 ? resync : oldAst.length - 1;
    const sectionsReparsed = lastIndex - firstIndex + 1;

    // Re-parsing most of the document costs as much as a full parse
    if (lastEdited - firstIndex + 1 > oldAst.length / 2) {
      return 'structural_changes';
    }

    // Layouts chosen for the whole document: an edit that could change them
    // changes how every section parses
    const oldChanged = cached.lines.slice(start, oldEnd);
    const newChanged = lines.slice(start, newEnd);
    if (
      vendor.braceFormatLine &&
      [...oldChanged, ...newChanged].some(
        // A closing `}` line can also switch the layout (see braceFormatLine)
        (line) => this.isBraceFormatLine(vendor, line) || line.trimStart().startsWith('}')
      )
    ) {
      return 'layout_changed';
    }
    const indentedLines =
      cached.indentedLines +
      this.countIndentedLines(vendor, newChanged) -
      this.countIndentedLines(vendor, oldChanged);
    if (vendor.nestByIndentation && indentedLines > 0 !== cached.indentedLines > 0) {
      return 'layout_changed';
    }

    const sliceStart = first < 0 ? 0 : (starts[first] ?? 0);
    const oldSliceEnd = resync >= 0 ? (starts[resync + 1] ?? cached.lines.length) : cached.lines.length;
    const sliceLines = lines.slice(sliceStart, oldSliceEnd + delta);

    const sectionParser = new SchemaAwareParser({ startLine: sliceStart, vendor });
    const reparsed = sectionParser.parse(sliceLines.join('\n'));

    // A warning (unbalanced braces, unterminated banner) means the lines are
    // not self-contained: their meaning depends on the rest of the document
    if (sectionParser.getWarnings().length > 0) {
      return 'not_self_contained';
    }
    if (
      sectionParser.getInputFormat() !== cached.inputFormat ||
      (vendor.nestByIndentation &&
        this.countIndentedLines(vendor, sliceLines) > 0 !== indentedLines > 0)
    ) {
      return 'layout_changed';
    }

    // Where the section after the edit starts in the new lines
    const resyncStart = resync >= 0 ? (starts[resync] ?? 0) + delta : lines.length;

    // The indentation parser decides where some sections end from the kinds of
    // block that have an indented body anywhere in the document: the edit must
    // not change them, and the re-parsed lines must end sections as if they saw them
    let indentedKinds: Map<number, number> | undefined;
    if (cached.inputFormat === 'indent' && !(vendor.nestByIndentation && indentedLines > 0)) {
      const oldKinds =
        cached.indentedKinds ?? this.countIndentedKinds(vendor, cached.lines, 0, cached.lines.length - 1);
      const newKinds = this.updateIndentedKinds(vendor, oldKinds, cached.lines, lines, change);
      if (
        newKinds.size !== oldKinds.size ||
        [...oldKinds.keys()].some((kind) => !newKinds.has(kind)) ||
        !this.sectionsEndAlike(vendor, reparsed, sliceLines, sliceStart, newKinds, resyncStart)
      ) {
        return 'layout_changed';
      }
      indentedKinds = newKinds;
    }

    if (resync >= 0) {
      const expected = oldAst[resync];
      const actual = reparsed.at(-1);
      if (!expected || !actual || !this.isSameNode(actual, expected, delta)) {
        return 'not_self_contained';
      }
    }

    const before = oldAst.slice(0, firstIndex);
    // Top-level commands are grouped under one virtual root up to the next
    // section, so commands that now start the re-parsed lines (e.g. a section
    // whose only child was deleted) join the commands kept before them
    const previous = before.at(-1);
    const head = reparsed[0];
    if (previous?.type === 'virtual_root' && head?.type === 'virtual_root') {
      before[before.length - 1] = {
        ...previous,
        loc: {
          startLine: previous.loc.startLine,
          endLine: Math.max(previous.loc.endLine, head.loc.endLine),
        },
        children: [...previous.children, ...head.children],
      };
      reparsed.shift();
    }

    const after = oldAst.slice(lastIndex + 1);
    const ast = [
      ...before,
      ...reparsed,
      ...(delta === 0 ? after : after.map((node) => this.moveNode(node, delta))),
    ];
    return { ast, sectionsReparsed, indentedLines, indentedKinds };
  }

  /**
   * Counts, by kind of block (the index of the first block starter definition
   * a line matches), the configuration lines in [from, to] that open a block
   * with an indented body: a block starter followed by a line indented deeper.
   * The indentation parser collects these kinds over the whole text it parses.
   */
  private countIndentedKinds(
    vendor: VendorSchema,
    lines: readonly string[],
    from: number,
    to: number
  ): Map<number, number> {
    const counts = new Map<number, number>();
    let previous: { kind: number; indent: number } | undefined;
    for (let i = from; i <= to; i++) {
      const line = lines[i] ?? '';
      if (!this.isConfigLine(vendor, line)) continue;
      const indent = line.search(/\S|$/);
      if (previous && previous.kind >= 0 && indent > previous.indent) {
        counts.set(previous.kind, (counts.get(previous.kind) ?? 0) + 1);
      }
      previous = { kind: this.blockKind(vendor, sanitizeText(line)), indent };
    }
    return counts;
  }

  /**
   * Whether the edited sections, re-parsed on their own, end where they would
   * in the whole document. The indentation parser ends a section that has no
   * indented body at an unindented command depending on the kinds of block
   * with an indented body in the text (see countIndentedKinds). A section of
   * a kind the re-parsed lines judge differently from the document only ends
   * alike when the kinds are not asked: it has no children, and it is
   * indented or the next line is a block starter or a block ender.
   *
   * Sections from `resyncStart` on (the unchanged section after the edit) are
   * not checked: they are compared with the cached parse instead.
   */
  private sectionsEndAlike(
    vendor: VendorSchema,
    nodes: readonly ConfigNode[],
    sliceLines: readonly string[],
    sliceStart: number,
    documentKinds: ReadonlyMap<number, number>,
    resyncStart: number
  ): boolean {
    const sliceKinds = this.countIndentedKinds(vendor, sliceLines, 0, sliceLines.length - 1);
    const anyKindDiffers = sliceKinds.size > 0 !== documentKinds.size > 0;
    const sections: ConfigNode[] = [];
    const sectionLines = new Set<number>();
    const collect = (list: readonly ConfigNode[]): void => {
      for (const node of list) {
        if (node.type === 'section') {
          if (node.loc.startLine < resyncStart) sections.push(node);
          sectionLines.add(node.loc.startLine);
        }
        collect(node.children);
      }
    };
    collect(nodes);

    return sections.every((section) => {
      const kind = this.blockKind(vendor, section.id);
      if (!anyKindDiffers && sliceKinds.has(kind) === documentKinds.has(kind)) return true;
      // A free-text block never holds the lines after it
      if (section.loc.endLine !== section.loc.startLine) return true;
      if (section.children.length > 0) return false;
      // An indented section without children ends at the next line not
      // indented deeper, whatever the kinds
      if (section.indent > 0) return true;
      let next = section.loc.endLine + 1 - sliceStart;
      while (next < sliceLines.length && !this.isConfigLine(vendor, sliceLines[next] ?? '')) next++;
      const nextLine = sliceLines[next];
      // The edit reaches the end of the document
      if (nextLine === undefined) return true;
      const sanitized = sanitizeText(nextLine);
      return (
        sectionLines.has(sliceStart + next) ||
        vendor.blockEnders.some((ender) => ender.test(sanitized))
      );
    });
  }

  /** Index of the first block starter definition a sanitized line matches, or -1. */
  private blockKind(vendor: VendorSchema, sanitizedLine: string): number {
    return vendor.blockStarters.findIndex((def) => def.pattern.test(sanitizedLine));
  }

  /**
   * The kinds of block with an indented body after an edit, from the counts
   * before it: only pairs of configuration lines next to or within the
   * changed lines can differ, so those are counted again.
   */
  private updateIndentedKinds(
    vendor: VendorSchema,
    counts: ReadonlyMap<number, number>,
    oldLines: readonly string[],
    newLines: readonly string[],
    change: LineChange
  ): Map<number, number> {
    // The configuration lines on either side of the edit, which are unchanged
    let from = change.start - 1;
    while (from > 0 && !this.isConfigLine(vendor, oldLines[from] ?? '')) from--;
    let oldTo = change.oldEnd;
    while (oldTo < oldLines.length - 1 && !this.isConfigLine(vendor, oldLines[oldTo] ?? '')) oldTo++;
    from = Math.max(from, 0);
    const newTo = oldTo + newLines.length - oldLines.length;

    const updated = new Map(counts);
    const adjust = (pairs: Map<number, number>, sign: number): void => {
      for (const [kind, count] of pairs) {
        const total = (updated.get(kind) ?? 0) + sign * count;
        if (total > 0) updated.set(kind, total);
        else updated.delete(kind);
      }
    };
    adjust(this.countIndentedKinds(vendor, oldLines, from, oldTo), -1);
    adjust(this.countIndentedKinds(vendor, newLines, from, newTo), 1);
    return updated;
  }

  /**
   * Whether `actual` is `expected` moved down by `delta` lines.
   */
  private isSameNode(actual: ConfigNode, expected: ConfigNode, delta: number): boolean {
    return (
      actual.id === this.movedId(expected, delta) &&
      actual.type === expected.type &&
      actual.rawText === expected.rawText &&
      actual.source === expected.source &&
      actual.indent === expected.indent &&
      actual.blockDepth === expected.blockDepth &&
      actual.loc.startLine === expected.loc.startLine + delta &&
      actual.loc.endLine === expected.loc.endLine + delta &&
      actual.params.length === expected.params.length &&
      actual.params.every((param, i) => param === expected.params[i]) &&
      actual.children.length === expected.children.length &&
      actual.children.every((child, i) => {
        const expectedChild = expected.children[i];
        return expectedChild !== undefined && this.isSameNode(child, expectedChild, delta);
      })
    );
  }

  /**
   * A copy of a node and its descendants moved down by `delta` lines.
   */
  private moveNode(node: ConfigNode, delta: number): ConfigNode {
    return {
      ...node,
      id: this.movedId(node, delta),
      loc: { startLine: node.loc.startLine + delta, endLine: node.loc.endLine + delta },
      children: node.children.map((child) => this.moveNode(child, delta)),
    };
  }

  /**
   * The id of a node moved by `delta` lines: a virtual root is named after
   * its first line (`virtual_root_line_<n>`); other ids are the line text.
   */
  private movedId(node: ConfigNode, delta: number): string {
    const lineId = `virtual_root_line_${node.loc.startLine}`;
    return node.type === 'virtual_root' && node.id === lineId
      ? `virtual_root_line_${node.loc.startLine + delta}`
      : node.id;
  }

  /**
   * Whether a line is in the vendor's alternative brace display, which the
   * parser switches the whole document to (see VendorSchema.braceFormatLine).
   */
  private isBraceFormatLine(vendor: VendorSchema, line: string): boolean {
    const sanitized = sanitizeText(line);
    return (
      vendor.braceFormatLine !== undefined &&
      sanitized.length > 0 &&
      !this.isComment(vendor, sanitized) &&
      vendor.braceFormatLine.test(sanitized)
    );
  }

  /**
   * Indented configuration lines, for a vendor that nests by indentation
   * alone when any line is indented (see VendorSchema.nestByIndentation).
   * Zero for other vendors.
   */
  private countIndentedLines(vendor: VendorSchema, lines: readonly string[]): number {
    if (!vendor.nestByIndentation) return 0;
    let count = 0;
    for (const line of lines) {
      if (/^\s/.test(line) && this.isConfigLine(vendor, line)) count++;
    }
    return count;
  }

  /** Whether a line is configuration: neither blank nor a comment. */
  private isConfigLine(vendor: VendorSchema, line: string): boolean {
    const sanitized = sanitizeText(line);
    return sanitized.length > 0 && !this.isComment(vendor, sanitized);
  }

  private isComment(vendor: VendorSchema, sanitizedLine: string): boolean {
    return vendor.commentPatterns.some((pattern) => pattern.test(sanitizedLine));
  }

  /**
   * Get statistics about the last parse operation.
   */
  public getLastStats(): ParseStats | null {
    return this.lastStats;
  }

  /**
   * Get the vendor used for a cached document.
   *
   * @param uri The document URI
   * @returns The VendorSchema or undefined if not cached
   */
  public getCachedVendor(uri: string): VendorSchema | undefined {
    return this.cache.get(uri)?.vendor;
  }

  /**
   * Get the parser warnings for a cached document (e.g. unbalanced braces,
   * unterminated banners). Empty when the document parsed cleanly or is not cached.
   *
   * @param uri The document URI
   */
  public getWarnings(uri: string): readonly ParseWarning[] {
    return this.cache.get(uri)?.warnings ?? [];
  }

  /**
   * Clear cache for a specific document.
   *
   * @param uri The document URI to invalidate
   */
  public invalidate(uri: string): void {
    this.cache.delete(uri);
  }

  /**
   * Clear all cached documents.
   */
  public clearAll(): void {
    this.cache.clear();
  }

  /**
   * Get the number of cached documents.
   */
  public getCacheSize(): number {
    return this.cache.size;
  }

  /**
   * Check if a document is cached.
   *
   * @param uri The document URI to check
   */
  public isCached(uri: string): boolean {
    return this.cache.has(uri);
  }

  /**
   * Get cached document version.
   *
   * @param uri The document URI
   * @returns The cached version or -1 if not cached
   */
  public getCachedVersion(uri: string): number {
    return this.cache.get(uri)?.version ?? -1;
  }
}
