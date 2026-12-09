// packages/core/src/parser/SchemaAwareParser.ts

import type { ConfigNode, NodeType } from '../types/ConfigNode';
import type { VendorSchema, BlockStarterDef, FlatPathHints } from './VendorSchema';
import { defaultVendor } from './vendors';
import { sanitizeText } from './Sanitizer';
import { hasControlChar, isControlChar } from './controlChars';
import { collapseSpacing, lexLine, paramsOf, scanParameters, type LexedLine, type Word } from './lexLine';
import {
  MAX_LINE_LENGTH,
  MAX_CONFIG_SIZE,
  MAX_NESTING_DEPTH,
  MAX_LINE_COUNT,
} from '../constants';
import { SentriflowParseError, SentriflowSizeLimitError } from '../errors';
import {
  buildSetHierarchy,
  classifySetLine,
  endsInOpenQuote,
  isSetFormat,
  QuotedValueScanner,
  type SetFormatStatement,
  type SetSourceLine,
} from './setFormat';
import { buildXmlStatements, looksLikeXml, parseXml, type XmlBodyCapture, type XmlTextCapture } from './xmlFormat';
import { buildFlatPathHierarchy } from './flatPathFormat';
import { BlockStarterIndex } from './blockDispatch';
import { LineSearch } from './lineSearch';
import { readFreeTextBlock, type FreeTextBlock } from './freeText';
import {
  blockKindOf,
  closesBraceDisplayBlock,
  configText,
  indentedKindCounts,
  isBlockEnderLine,
  isCommentLine,
  isConfigLine,
  isFullPathLine,
  opensBraceDisplayBlock,
} from './lineClass';

/**
 * Options for the SchemaAwareParser.
 */
export interface ParserOptions {
  /**
   * The starting line number for the input text, useful for snippets.
   * @default 0
   */
  startLine?: number;
  /**
   * Whether the input is a full configuration ('base') or a partial snippet ('snippet').
   * @default 'base'
   */
  source?: 'base' | 'snippet';
  /**
   * Vendor schema to use for parsing. If not specified, defaults to Cisco IOS.
   * Use detectVendor() to auto-detect the vendor from config content.
   */
  vendor?: VendorSchema;
}

/**
 * Layout of the parsed text.
 * - 'indent': indentation-based hierarchy (Cisco style)
 * - 'brace': brace-based hierarchy (JunOS/VyOS/PAN-OS display format)
 * - 'set': flat `set` commands, rebuilt into the brace hierarchy
 * - 'xml': an XML export (PAN-OS), rebuilt into the brace hierarchy
 * - 'flat': full-path lines (Nokia SR OS MD-CLI `/configure ...`), rebuilt
 *   into the brace hierarchy
 */
export type ParseInputFormat = 'indent' | 'brace' | 'set' | 'xml' | 'flat';

/**
 * A non-fatal problem found while parsing. Callers (e.g. the CLI) should
 * surface these, since they mean part of the configuration may not be
 * structured the way rules expect.
 */
export interface ParseWarning {
  /**
   * - SET_FORMAT_UNSTRUCTURED_LINES: set-format input contained lines that are
   *   neither `set` commands nor `delete` / `deactivate` / `activate` lines
   *   that could be applied (e.g. `rename`, or a `deactivate` of a path that
   *   is not configured); they were kept as top-level commands and are not
   *   evaluated as configuration hierarchy.
   * - SET_LINES_IN_BRACE_FORMAT: brace-format input contained top-level `set`
   *   commands (`set` followed by a path, outside any block; a `set { }` block
   *   is not one); they were kept as flat top-level commands.
   * - UNBALANCED_BRACES: brace-format input has a `{` that is never closed or
   *   a `}` that closes nothing (e.g. a truncated configuration).
   * - UNTERMINATED_BLOCK: a free-text block (e.g. a delimited banner) has no
   *   end delimiter; the lines after its first line were parsed as configuration.
   * - LINE_TOO_LONG: configuration lines were longer than MAX_LINE_LENGTH even
   *   without trailing whitespace; they were kept, but shortened (see
   *   boundLine()), so rules may not see their end.
   * - FLAT_FORMAT_UNSTRUCTURED_LINES: lines in a flat, full-path form
   *   (Nokia SR OS MD-CLI `/configure ...`, see VendorSchema.flatFormatLine)
   *   that were not rebuilt into a hierarchy (mixed with other lines, or the
   *   lines of a block not together); they were kept as top-level commands.
   * - XML_MALFORMED: XML input is not well-formed (mismatched or unclosed
   *   tags, an unterminated comment, text outside the root element); the
   *   parser recovered, but the hierarchy around those lines may be wrong.
   * - XML_DTD_IGNORED: XML input has a DOCTYPE declaration. It is skipped
   *   without being processed: entities it declares are not expanded and
   *   nothing it references is loaded.
   * - UNSUPPORTED_FORMAT: the input looks like a format of this vendor that the
   *   parser does not read (see VendorSchema.unsupportedFormats, e.g. Cumulus
   *   Linux NVUE startup.yaml), so rules do not read its settings. Reported
   *   once, at the first matching line.
   */
  code:
    | 'SET_FORMAT_UNSTRUCTURED_LINES'
    | 'FLAT_FORMAT_UNSTRUCTURED_LINES'
    | 'SET_LINES_IN_BRACE_FORMAT'
    | 'UNBALANCED_BRACES'
    | 'UNTERMINATED_BLOCK'
    | 'LINE_TOO_LONG'
    | 'XML_MALFORMED'
    | 'XML_DTD_IGNORED'
    | 'UNSUPPORTED_FORMAT';
  message: string;
  /** Affected line numbers (same numbering as ConfigNode.loc). */
  lines: number[];
}

/**
 * Represents a line processed during parsing, including its content and indentation level.
 */
interface ParsedLine {
  original: string;
  /** `lexed.sanitized`. */
  sanitized: string;
  /**
   * The statement lexed once: the node's `id`, `params` and `words` come
   * from it. Word offsets index `original` (its first line), or the
   * statement's text for one rebuilt from set or XML input.
   */
  lexed: LexedLine;
  lineNumber: number;
  indent: number;
  isBlockStarter: boolean;
  blockStarterDepth: number;
  isBlockEnder: boolean;
  hasBraceOpen: boolean;
  hasBraceClose: boolean;
  /** Last line of a multi-line node (defaults to lineNumber). */
  endLineNumber?: number;
  /** The free-text block the line opens (see parser/freeText.ts): its node never has children. */
  block?: FreeTextBlock;
  /** A blank or comment line (IOS `!`) comes right before this line. */
  afterSeparator?: boolean;
  /**
   * An unindented section delimiter line that ends every open block comes
   * before this line (see VendorSchema.delimiterEndsBlocks).
   */
  afterDelimiter?: boolean;
}

/** The parsers whose most recent parse() opened a brace block that holds no node (see opensAnonymousBlocks()). */
const anonymousBlockParses = new WeakSet<SchemaAwareParser>();

/**
 * @internal
 * Whether the most recent parse() of `parser` opened a brace block that holds
 * no node: a `{` with no statement before it on its line, or after a `;` or
 * `}`. The blocks after it stay at the top level while its brace is open, so
 * the incremental parser cannot re-parse them on their own. Not exported from
 * the package root.
 */
export function opensAnonymousBlocks(parser: SchemaAwareParser): boolean {
  return anonymousBlockParses.has(parser);
}

const xmlTextCaptures = new WeakMap<SchemaAwareParser, XmlTextCapture>();

/** @internal Parses normally, collecting selected XML ranges before their columns are discarded. */
export function parseWithXmlTextCapture(parser: SchemaAwareParser, text: string, capture: XmlTextCapture): ConfigNode[] {
  xmlTextCaptures.set(parser, capture);
  try {
    return parser.parse(text);
  } finally {
    xmlTextCaptures.delete(parser);
  }
}

interface XmlPasswordBodyRange {
  readonly kind: 'text' | 'cdata';
  readonly start: number;
  readonly end: number;
}

const xmlPasswordBodies = new WeakMap<readonly ConfigNode[], {
  text: string;
  startLine: number;
  ranges: readonly XmlPasswordBodyRange[];
}>();
type XmlPasswordTags = readonly [openName: number, closeName: number, closeEnd: number];
const xmlPasswordTags = new WeakMap<XmlPasswordBodyRange, XmlPasswordTags>();

/**
 * Absolute UTF-16 bounds of complete multiline PAN-OS password bodies directly under `config`.
 * The same roots, raw text and parser start line must still describe the document.
 * @internal
 */
export function xmlPasswordBodyRangesOf(
  roots: readonly ConfigNode[],
  text: string | undefined,
  startLine: number
): readonly XmlPasswordBodyRange[] | undefined {
  if (text === undefined) return undefined;
  const known = xmlPasswordBodies.get(roots);
  return known?.text === text && known.startLine === startLine ? known.ranges : undefined;
}

/** The raw tag boundaries of a proved CDATA body. @internal */
export const xmlPasswordTagsOf = (range: XmlPasswordBodyRange): XmlPasswordTags | undefined => xmlPasswordTags.get(range);

/** The section each deactivated statement (getInactive()) was written in; none for one at the top level. */
const inactiveSections = new WeakMap<ConfigNode, ConfigNode>();

/**
 * @internal
 * The section of the tree that a deactivated statement (one of a parser's
 * getInactive()) was written in: undefined at the top level, and for any
 * other node. The secret index reads the statement in that section's scope.
 * Not exported from the package root.
 */
export function inactiveSectionOf(node: ConfigNode): ConfigNode | undefined {
  return inactiveSections.get(node);
}

/**
 * Implements a permissive parser that can interpret hierarchical configuration
 * structures even from flattened text or snippets, using both indentation
 * and schema-aware block starters.
 *
 * Supports both indentation-based hierarchy (Cisco IOS) and brace-based
 * hierarchy (Juniper JunOS) through the VendorSchema system.
 */
export class SchemaAwareParser {
  private readonly options: Required<Omit<ParserOptions, 'vendor'>>;
  private readonly vendor: VendorSchema;
  private warnings: ParseWarning[] = [];
  /** Shortened configuration lines seen by the current parse (see boundLine()). */
  private longLines: number[] = [];
  /** Set input: the line where a value quoted over several lines ends, by the line of its command. */
  private setValueEnds: ReadonlyMap<number, number> = new Map();
  private inputFormat: ParseInputFormat | undefined;
  /** The deactivated statements of the current parse (see getInactive()). */
  private inactive: ConfigNode[] = [];
  /**
   * The vendor's block starters by literal prefix (BlockStarterIndex.of), looked up on the first use in
   * each parse(), so a schema without usable block starters fails where it always did.
   */
  private starters: BlockStarterIndex | undefined;

  constructor(options?: ParserOptions) {
    this.options = {
      startLine: options?.startLine ?? 0,
      source: options?.source ?? 'base',
    };
    this.vendor = options?.vendor ?? defaultVendor;
  }

  /**
   * Get the vendor schema being used by this parser instance.
   */
  public getVendor(): VendorSchema {
    return this.vendor;
  }

  /**
   * Warnings produced by the most recent parse() call.
   */
  public getWarnings(): readonly ParseWarning[] {
    return this.warnings;
  }

  /**
   * Layout detected by the most recent parse() call (undefined before parsing).
   */
  public getInputFormat(): ParseInputFormat | undefined {
    return this.inputFormat;
  }

  /**
   * The statements the most recent parse() found deactivated (JunOS
   * `inactive:` in the brace layout), in line order: each is parsed like an
   * active statement, the mark in its id, with the statements of its block
   * below it, and is kept out of the tree parse() returns, so no rule sees
   * it. They are for masking the secrets they hold
   * (`ConfigDocument.inactive`). Empty for a vendor without the mark.
   */
  public getInactive(): readonly ConfigNode[] {
    return this.inactive;
  }

  /**
   * Parses the input configuration text into an Abstract Syntax Tree (AST) of ConfigNodes.
   * It attempts to infer hierarchy using indentation and predefined block-starting keywords.
   *
   * For brace-based vendors (Juniper), tracks brace depth to determine hierarchy.
   * Brace-based vendors also accept flat `set` command configurations, which
   * are rebuilt into the same hierarchy (see setFormat.ts).
   * For indentation-based vendors (Cisco), uses schema-defined block starters and depth.
   *
   * Security: Validates input size and bounds line lengths to prevent DoS
   * attacks. Over-long lines are shortened (see boundLine()), never dropped.
   *
   * @param configText The raw configuration text to parse.
   * @returns An array of top-level ConfigNodes representing the parsed configuration.
   * @throws SentriflowSizeLimitError if input exceeds size limits
   */
  public parse(configText: string): ConfigNode[] {
    if (configText.length > MAX_CONFIG_SIZE) {
      throw new SentriflowSizeLimitError(
        `Configuration exceeds maximum size of ${
          MAX_CONFIG_SIZE / 1024 / 1024
        }MB`
      );
    }

    const rawLines = configText.split('\n');

    if (rawLines.length > MAX_LINE_COUNT) {
      throw new SentriflowSizeLimitError(
        `Configuration exceeds maximum line count of ${MAX_LINE_COUNT}`
      );
    }

    this.warnings = [];
    this.longLines = [];
    this.setValueEnds = new Map();
    this.inactive = [];
    this.starters = undefined;
    anonymousBlockParses.delete(this);
    this.reportUnsupportedFormat(configText);

    // Over-long lines are shortened, never dropped: dropping them would hide
    // them from every rule (e.g. a line padded with trailing spaces).
    const shortened = new Set<number>();
    const lines = rawLines.map((line, i) => {
      const bounded = boundLine(line);
      if (bounded.shortened) shortened.add(i);
      return bounded.text;
    });

    const nodes = this.parseLines(lines, rawLines, shortened, configText);

    if (this.longLines.length > 0) {
      const lineNumbers = this.longLines;
      this.warnings.push({
        code: 'LINE_TOO_LONG',
        message:
          `${lineNumbers.length} line(s) longer than ${MAX_LINE_LENGTH} characters were ` +
          `shortened to that length; rules do not see the rest of them (${formatLineList(lineNumbers)})`,
        lines: lineNumbers,
      });
    }

    return nodes;
  }

  /**
   * Dispatches to the parser for the input's layout, which layoutOf() chooses.
   * `lines` are the bounded lines; `rawLines` the original ones; `shortened`
   * the indices of lines cut at MAX_LINE_LENGTH; `text` the whole configuration.
   */
  private parseLines(
    lines: string[],
    rawLines: string[],
    shortened: ReadonlySet<number>,
    text: string
  ): ConfigNode[] {
    const { format, scan, flat } = layoutOf(this.vendor, text, lines, shortened);
    this.inputFormat = format;
    const startLine = this.options.startLine;
    // XML export (PAN-OS): parsed from the raw text, not line by line
    if (format === 'xml') return this.parseXmlFormat(text, lines);
    if (scan) {
      if (format === 'set') {
        this.longLines.push(...scan.longLines.map((i) => startLine + i));
        this.setValueEnds = scan.valueEnds;
        return this.parseSetFormat(lines, mergeByLine(scan.setLines, scan.operationLines), scan.otherLines);
      }
      return this.parseBraceHierarchy(lines, shortened, new Set(scan.setLines.map((l) => l.lineIndex)));
    }
    // Full-path lines only (Nokia SR OS MD-CLI `info full-context`)
    if (flat) {
      for (const line of flat.pathLines) {
        if (shortened.has(line.lineIndex)) this.longLines.push(startLine + line.lineIndex);
      }
      return this.applyVirtualContext(
        flat.statements.map((statement) => this.statementToNode(lines, statement, 0, '', 'flat'))
      );
    }

    this.reportFlatFormatLines(lines);
    // Brace display of a vendor that is otherwise laid out by indentation
    return format === 'brace'
      ? this.parseBraceHierarchy(lines, shortened)
      : this.parseIndentationHierarchy(lines, rawLines, shortened);
  }

  /**
   * Reports the first of the vendor's unsupported formats the text matches
   * (see VendorSchema.unsupportedFormats), once, at its first matching line.
   */
  private reportUnsupportedFormat(text: string): void {
    for (const format of this.vendor.unsupportedFormats ?? []) {
      const match = format.pattern.exec(text);
      if (!match) continue;
      const lineIndex = text.slice(0, match.index).split('\n').length - 1;
      this.warnings.push({
        code: 'UNSUPPORTED_FORMAT',
        message: format.message,
        lines: [this.options.startLine + lineIndex],
      });
      return;
    }
  }

  /**
   * Reports lines in a flat, full-path form that were not rebuilt into a
   * hierarchy (see VendorSchema.flatFormatLine).
   */
  private reportFlatFormatLines(lines: string[]): void {
    if (!this.vendor.flatFormatLine) return;
    const lineNumbers: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      const text = configText(this.vendor, lines[i] ?? '');
      if (text !== undefined && isFullPathLine(this.vendor, text)) lineNumbers.push(this.options.startLine + i);
    }
    if (lineNumbers.length === 0) return;
    this.warnings.push({
      code: 'FLAT_FORMAT_UNSTRUCTURED_LINES',
      message:
        `${lineNumbers.length} line(s) in flat full-path form were kept as top-level ` +
        `commands; rules that select configuration hierarchy do not see them ` +
        `(${formatLineList(lineNumbers)})`,
      lines: lineNumbers,
    });
  }

  /**
   * Parses a set-format configuration: set commands are rebuilt into the
   * brace hierarchy (applying `delete` / `deactivate` / `activate` lines in
   * file order), then turned into nodes exactly as parseBraceHierarchy would
   * for the brace display. Nodes keep the line number and text of the set
   * command that introduced them. Other lines, and operations that cannot be
   * applied, are kept as top-level commands and reported as a warning.
   */
  private parseSetFormat(
    lines: string[],
    commandLines: SetSourceLine[],
    otherLines: number[]
  ): ConfigNode[] {
    const { statements, unapplied } = buildSetHierarchy(commandLines, this.vendor);
    const unstructured = [...unapplied, ...otherLines].sort((a, b) => a - b);
    const terminator = this.vendor.setFormat?.statementTerminator ?? '';

    const nodes = statements.map((statement) => this.statementToNode(lines, statement, 0, terminator, 'set'));

    if (unstructured.length > 0) {
      for (const lineIndex of unstructured) {
        const originalLine = lines[lineIndex] ?? '';
        const lexed = lexLine(originalLine);
        nodes.push(
          this.createConfigNode(
            {
              original: originalLine,
              sanitized: lexed.sanitized,
              lexed,
              lineNumber: this.options.startLine + lineIndex,
              indent: originalLine.search(/\S|$/),
              isBlockStarter: false,
              blockStarterDepth: -1,
              isBlockEnder: false,
              hasBraceOpen: false,
              hasBraceClose: false,
            },
            'command'
          )
        );
      }
      // Keep top-level nodes in source order
      nodes.sort((a, b) => a.loc.startLine - b.loc.startLine);

      const lineNumbers = unstructured.map((i) => this.options.startLine + i);
      this.warnings.push({
        code: 'SET_FORMAT_UNSTRUCTURED_LINES',
        message:
          `set-format detected; ${lineNumbers.length} line(s) could not be structured ` +
          `and were not evaluated as configuration hierarchy (${formatLineList(lineNumbers)})`,
        lines: lineNumbers,
      });
    }

    return this.applyVirtualContext(nodes);
  }

  /**
   * Parses an XML configuration (see xmlFormat.ts): elements are turned into
   * the statements of the brace display, then into nodes exactly as
   * parseBraceHierarchy would for that display. Nodes keep the line number
   * and text of the XML line where their element starts. `text` is the whole
   * configuration; `lines` its lines, bounded (see boundLine()).
   */
  private parseXmlFormat(text: string, lines: string[]): ConfigNode[] {
    const hints = this.vendor.xmlFormat;
    if (!hints) return [];
    let bodies: XmlPasswordBodyRange[] | undefined;
    const bodyCapture: XmlBodyCapture | undefined = this.vendor.id === 'paloalto-panos' ? {
      select: (name, parent) => name === 'password' && parent === 'config',
      add: (element, kind, start, end, openName, closeName, closeEnd) => {
        // Keep only bodies with text past the line of the opening tag's end.
        if ((element.textEndLine ?? -1) > (element.tagEndLine ?? element.line)) {
          const range = Object.freeze({ kind, start, end });
          (bodies ??= []).push(range);
          if (kind === 'cdata') xmlPasswordTags.set(range, Object.freeze([openName, closeName, closeEnd] as const));
        }
      },
    } : undefined;
    const document = parseXml(text, xmlTextCaptures.get(this), bodyCapture);
    const { statements, longLines } = buildXmlStatements(document.roots, hints);
    const terminator = this.vendor.setFormat?.statementTerminator ?? ';';
    const nodes = statements.map((statement) => this.statementToNode(lines, statement, 0, terminator, 'xml'));

    this.longLines.push(...longLines.map((i) => this.options.startLine + i));
    for (const kind of ['malformed', 'dtd'] as const) {
      const problems = document.problems.filter((p) => p.kind === kind);
      const first = problems[0];
      if (!first) continue;
      const lineNumbers = [...new Set(problems.map((p) => this.options.startLine + p.line))];
      this.warnings.push(
        kind === 'malformed'
          ? {
              code: 'XML_MALFORMED',
              message:
                `XML is not well-formed (${first.message}); the hierarchy around ` +
                `it may be wrong (${formatLineList(lineNumbers)})`,
              lines: lineNumbers,
            }
          : {
              code: 'XML_DTD_IGNORED',
              message:
                `XML DOCTYPE declaration ignored; entities it declares are not ` +
                `expanded (${formatLineList(lineNumbers)})`,
              lines: lineNumbers,
            }
      );
    }

    const roots = this.applyVirtualContext(nodes);
    if (bodies) xmlPasswordBodies.set(roots, { text, startLine: this.options.startLine, ranges: Object.freeze(bodies) });
    return roots;
  }

  /**
   * Turns a statement rebuilt from another format into a node as
   * parseBraceHierarchy would for the brace display. The node keeps the line
   * number of the line that introduced it. Its text depends on `source`:
   * - 'set': the set command's line;
   * - 'xml': the XML line where the element starts;
   * - 'flat': the statement as the brace display shows it, indented four
   *   spaces per level (SR OS rules read a statement's own text and
   *   indentation).
   * A statement joined from several lines gets `lastLine`: XML records the
   * line where it ends (`lastLineIndex`); for a set command whose quoted
   * value runs over several lines, the set reader records where the value
   * ends, and the statement read from that command's line that holds the
   * value takes it. A statement that holds such a value but is read from
   * another line (a list that gathers the values of several set commands)
   * gets none.
   */
  private statementToNode(
    lines: string[],
    statement: SetFormatStatement & { lastLineIndex?: number },
    depth: number,
    terminator: string,
    source: 'set' | 'xml' | 'flat',
    parent?: ConfigNode
  ): ConfigNode {
    // Block starters are matched as the brace parser sees the statement:
    // block headers without the brace, statements with their terminator
    // (for XML and full paths, only those allowed under the parent, as it
    // does)
    const contentLine = statement.block ? statement.text : statement.text + terminator;
    const blockStarterDepth =
      source === 'set'
        ? this.getBlockStarterDepth(contentLine)
        : (this.blockStarterDepthsUnder(contentLine, parent)[0] ?? -1);
    const isSection = statement.block || blockStarterDepth >= 0;
    const originalLine =
      source === 'flat'
        ? `${' '.repeat(depth * 4)}${statement.text}${statement.block ? ' {' : ''}`
        : (lines[statement.lineIndex] ?? statement.text);
    // The text is sanitized already and is read as given, as it always has
    // been (not trimmed again). Words of a full-path statement index its line
    // as shown (the text after the indentation); those of a set or XML
    // statement index its id (the line holds the text in another form)
    const { text } = statement;
    const id = collapseSpacing(text);
    const lexed: LexedLine =
      source === 'flat'
        ? { sanitized: text, id, words: shiftWords(scanParameters(text), (k) => k + depth * 4) }
        : { sanitized: text, id, words: scanParameters(id) };

    const node = this.createConfigNode(
      {
        original: originalLine,
        sanitized: lexed.sanitized,
        lexed,
        lineNumber: this.options.startLine + statement.lineIndex,
        indent: originalLine.search(/\S|$/),
        isBlockStarter: isSection,
        blockStarterDepth: blockStarterDepth >= 0 ? blockStarterDepth : depth,
        isBlockEnder: false,
        hasBraceOpen: statement.block,
        hasBraceClose: false,
      },
      isSection ? 'section' : 'command'
    );
    const lastIndex =
      statement.lastLineIndex ?? (source === 'set' && text.includes('\n') ? this.setValueEnds.get(statement.lineIndex) : undefined);
    if (lastIndex !== undefined && lastIndex > statement.lineIndex) node.lastLine = this.options.startLine + lastIndex;
    node.children = statement.children.map((child) =>
      this.statementToNode(lines, child, depth + 1, terminator, source, node)
    );
    return node;
  }

  /**
   * Parses configuration using brace-based hierarchy (Juniper JunOS style).
   * Tracks opening and closing braces to determine block depth.
   *
   * `setLineIndices` are the lines that look like set commands. Those that
   * start a top-level statement are reported (SET_LINES_IN_BRACE_FORMAT); one
   * inside a block is an ordinary statement of that block.
   */
  private parseBraceHierarchy(
    lines: string[],
    shortened: ReadonlySet<number>,
    setLineIndices: ReadonlySet<number> = new Set()
  ): ConfigNode[] {
    const rootNodes: ConfigNode[] = [];
    const topLevelSetLines: number[] = [];
    // One frame per open brace, so braces stay balanced whatever they open
    const frames: BraceFrame[] = [];
    const unmatchedCloses: number[] = [];
    const scan: BraceScanState = {
      inBlockComment: false,
      singleQuotes: this.vendor.setFormat?.singleQuoteStrings ?? false,
    };

    for (let i = 0; i < lines.length; i++) {
      const originalLine = lines[i];
      if (!originalLine) continue;

      const sanitizedLine = sanitizeText(originalLine);
      if (sanitizedLine.length === 0) continue;

      // Whole-line comments. Lines opening a /* comment are left to the
      // tokenizer so that a comment spanning several lines is skipped whole.
      let discardLine = false;
      if (
        !scan.inBlockComment &&
        !sanitizedLine.startsWith('/*') &&
        this.isComment(sanitizedLine)
      ) {
        // A deactivated JunOS block (`inactive: syslog {`) is ignored like an
        // inactive statement, but its braces must still be matched.
        if (!INACTIVE_STATEMENT.test(sanitizedLine)) continue;
        discardLine = true;
      }

      const lineNumber = this.options.startLine + i;
      const indent = originalLine.search(/\S|$/);
      if (shortened.has(i) && !discardLine) this.longLines.push(lineNumber);
      if (
        setLineIndices.has(i) &&
        frames.length === 0 &&
        !discardLine &&
        !scan.inBlockComment
      ) {
        topLevelSetLines.push(lineNumber);
      }

      let rawOffset: ((k: number) => number) | undefined;
      for (const token of tokenizeBraceLine(sanitizedLine, scan)) {
        if (token.kind === 'close') {
          if (frames.pop() === undefined) unmatchedCloses.push(lineNumber);
          continue;
        }

        const top = frames.at(-1);
        const inDiscarded = top?.discard ?? false;
        const discard = discardLine || inDiscarded;
        // A deactivated statement is parsed like any other, but kept out of
        // the tree: under the deactivated block that holds it, if any
        const currentParent = (discardLine && !inDiscarded ? null : top?.container) ?? null;
        const nodeDepth = top?.nodeDepth ?? 0;
        const opensBlock = token.kind === 'open';
        if (token.text.length === 0) {
          // Nothing to record; an anonymous `{` still needs its own frame
          if (opensBlock) {
            anonymousBlockParses.add(this);
            frames.push({ container: currentParent, nodeDepth, discard, line: lineNumber });
          }
          continue;
        }

        // Block starters see statements as written, with their terminator,
        // and only those allowed under the enclosing block apply
        const contentLine =
          token.kind === 'statement' && token.terminated ? `${token.text};` : token.text;
        const blockStarterDepth =
          this.blockStarterDepthsUnder(contentLine, currentParent ?? undefined)[0] ?? -1;
        const isSection = opensBlock || blockStarterDepth >= 0;
        const nodeType: NodeType = isSection ? 'section' : 'command';

        // The words index the line as written: the token is a slice of the
        // sanitized line, which drops control characters and the indentation
        const lexed = lexLine(token.text);
        rawOffset ??= rawOffsetsOf(originalLine, indent);
        const at = rawOffset;
        lexed.words = shiftWords(lexed.words, (k) => at(token.start + k));
        const newNode = this.createConfigNode(
          {
            original: originalLine,
            sanitized: lexed.sanitized,
            lexed,
            lineNumber,
            indent,
            isBlockStarter: isSection,
            blockStarterDepth:
              blockStarterDepth >= 0 ? blockStarterDepth : frames.length,
            isBlockEnder: false,
            hasBraceOpen: opensBlock,
            hasBraceClose: false,
          },
          nodeType
        );

        if (currentParent) {
          currentParent.children.push(newNode);
        } else if (discard) {
          this.inactive.push(newNode);
          // The section it was written in: the container of the innermost brace that is not deactivated
          const section = frames.findLast((frame) => !frame.discard)?.container;
          if (section) inactiveSections.set(newNode, section);
        } else {
          rootNodes.push(newNode);
        }

        if (opensBlock) {
          // Prevent excessive nesting: deeper blocks are flattened into the
          // deepest allowed parent, but their braces are still matched.
          const deep = nodeDepth >= MAX_NESTING_DEPTH;
          frames.push({
            container: deep ? currentParent : newNode,
            nodeDepth: deep ? nodeDepth : nodeDepth + 1,
            discard,
            line: lineNumber,
          });
        }
      }
    }

    if (topLevelSetLines.length > 0) {
      this.warnings.push({
        code: 'SET_LINES_IN_BRACE_FORMAT',
        message:
          `brace-format configuration contains ${topLevelSetLines.length} set command line(s) ` +
          `that could not be structured (${formatLineList(topLevelSetLines)})`,
        lines: topLevelSetLines,
      });
    }

    const unbalanced = [...unmatchedCloses, ...frames.map((frame) => frame.line)];
    if (unbalanced.length > 0) {
      unbalanced.sort((a, b) => a - b);
      this.warnings.push({
        code: 'UNBALANCED_BRACES',
        message:
          `${frames.length} unclosed '{' and ${unmatchedCloses.length} unmatched '}'; ` +
          `the hierarchy around them may be wrong (${formatLineList(unbalanced)})`,
        lines: unbalanced,
      });
    }

    return this.applyVirtualContext(rootNodes);
  }

  /**
   * Parses configuration using indentation-based hierarchy (Cisco IOS style).
   * Uses schema-defined block starters and depth for nesting.
   */
  private parseIndentationHierarchy(
    lines: string[],
    rawLines: string[],
    shortened: ReadonlySet<number>
  ): ConfigNode[] {
    const lineContexts: ParsedLine[] = [];
    // Free-text blocks are delimited on the original lines, so shortening a
    // line cannot move where a banner ends
    const search = new LineSearch(rawLines);
    const unterminated: number[] = [];
    // Unterminated banners whose text was guessed: [first line, last line]
    const guessed: Array<[number, number]> = [];
    // Last line of the latest guessed text: a banner opened inside it is not
    // guessed again, so guessed texts never nest (each would copy the rest of
    // the text, which grows with the square of its length)
    let guessedUntil = -1;
    // Where the guessed text of a banner without an end delimiter stops: a
    // blank line, a comment line, an unindented line that opens a block, or a
    // line that starts with a lowercase letter, as configuration statements do
    const endsText = (j: number): boolean => {
      const sanitized = sanitizeText(lines[j] ?? '');
      return (
        sanitized.length === 0 ||
        this.isComment(sanitized) ||
        /^\s*[a-z]/.test(sanitized) ||
        (!/^\s/.test(rawLines[j] ?? '') && this.getBlockStarterDepth(sanitized) >= 0)
      );
    };
    let afterSeparator = false;
    let afterDelimiter = false;
    const delimiter = this.vendor.delimiterEndsBlocks ? this.vendor.sectionDelimiter : undefined;

    for (let i = 0; i < lines.length; i++) {
      const originalLine = lines[i];
      if (!originalLine) {
        afterSeparator = true;
        continue;
      }

      const lexed = lexLine(originalLine);
      const sanitizedLine = lexed.sanitized;

      // Skip empty lines and comments
      if (sanitizedLine.length === 0 || this.isComment(sanitizedLine)) {
        afterSeparator = true;
        if (sanitizedLine === delimiter && !/^\s/.test(originalLine)) afterDelimiter = true;
        continue;
      }

      if (shortened.has(i)) this.longLines.push(this.options.startLine + i);
      const indent = originalLine.search(/\S|$/);
      // Banners and certificates are found here, once, and recorded on the
      // node that opens them
      const opaque = readFreeTextBlock(
        this.vendor,
        rawLines,
        i,
        indent,
        search,
        i > guessedUntil ? endsText : undefined
      );
      const block = opaque?.block;
      const endIndex = opaque && (opaque.block.terminated || opaque.block.guessed) ? opaque.endIndex : i;
      if (block?.guessed) {
        guessed.push([this.options.startLine + i, this.options.startLine + endIndex]);
        guessedUntil = endIndex;
      } else if (block?.terminated === false) {
        unterminated.push(this.options.startLine + i);
      }

      const blockStarterDepth = this.getBlockStarterDepth(sanitizedLine);
      lineContexts.push({
        original: [originalLine, ...rawLines.slice(i + 1, endIndex + 1)].join('\n'),
        sanitized: sanitizedLine,
        lexed,
        lineNumber: this.options.startLine + i,
        endLineNumber: this.options.startLine + endIndex,
        indent,
        isBlockStarter: blockStarterDepth >= 0,
        blockStarterDepth,
        isBlockEnder: this.isSchemaBlockEnder(sanitizedLine),
        hasBraceOpen: false,
        hasBraceClose: false,
        block,
        afterSeparator,
        afterDelimiter,
      });
      afterSeparator = false;
      afterDelimiter = false;
      // The text of the block is not configuration. Guessed text may be
      // configuration: its lines are also parsed as statements
      if (!block?.guessed) i = endIndex;
    }

    if (unterminated.length > 0) {
      this.warnings.push({
        code: 'UNTERMINATED_BLOCK',
        message:
          `${unterminated.length} banner or other free-text block(s) have no end delimiter; ` +
          `the lines after them were parsed as configuration (${formatLineList(unterminated)})`,
        lines: unterminated,
      });
    }
    if (guessed.length > 0) {
      this.warnings.push({
        code: 'UNTERMINATED_BLOCK',
        message:
          `${guessed.length} banner(s) whose first line holds only the delimiter have no end delimiter; ` +
          `their text was guessed to run up to the next blank line, comment line, block or line that ` +
          `starts with a lowercase letter, and those lines were also parsed as configuration ` +
          `(${formatGuessedBanners(guessed)})`,
        lines: guessed.map(([first]) => first),
      });
    }

    if (this.vendor.nestByIndentation && lineContexts.some((line) => line.indent > 0)) {
      return this.nestByIndentation(lineContexts);
    }

    const rootNodes: ConfigNode[] = [];
    const parentStack: ConfigNode[] = [];
    // Block starter definitions with an indented body somewhere in this text,
    // read over the lines that start a statement (the text of a free-text
    // block is not configuration), each of which is a configuration line
    const indentedKinds = new Set(
      indentedKindCounts(
        this.vendor,
        lineContexts.map((line) => lines[line.lineNumber - this.options.startLine] ?? ''),
        0,
        lineContexts.length - 1,
        () => true
      ).keys()
    );
    // A section without children ends at the next unindented command when the
    // text is laid out by indentation and its kind of block never has an
    // indented body here (a one-line `ntp server ...`), so its header alone is
    // all of it, unless the command continues the header (Huawei `snmp-agent`
    // then `snmp-agent community ...`, however the two words are spaced). A
    // section of any kind ends there too
    // when a blank or comment line separates it from the command (IOS
    // `interface Vlan10`, `!`, `ip default-gateway ...`). A section whose
    // kind lists the commands of its body ends at any other command, also in
    // flattened text (NX-OS `vlan 10`, see BlockStarterDef.body), and any
    // section ends at an unindented statement that exists only at the top
    // level (VendorSchema.topLevelStatements). Otherwise the flattened-text
    // rule applies (see leavesSection).
    const topLevel = this.vendor.topLevelStatements;
    const isOneLiner = (section: ConfigNode, line: ParsedLine): boolean => {
      if (topLevel && line.indent === 0 && topLevel.test(line.sanitized)) return true;
      const body = this.blockBody(section.id);
      if (body instanceof RegExp && !body.test(line.sanitized)) return true;
      return (
        indentedKinds.size > 0 &&
        !line.lexed.id.toLowerCase().startsWith(`${section.id.toLowerCase()} `) &&
        (line.afterSeparator === true || !indentedKinds.has(this.blockStarterIndex(section.id)))
      );
    };

    for (const currentLine of lineContexts) {
      // SEC-FIX: Context-aware block starter override (CUMULUS_FIX.md)
      // If a depth-0 pattern matches but the line is indented AND we're inside
      // an iface/auto block, treat it as a child command, not a new block.
      // This fixes the issue where "vrf mgmt" inside "iface eth0" was incorrectly
      // parsed as a new top-level section instead of a child command.
      let isBlockStarter = currentLine.isBlockStarter;
      let blockStarterDepth = currentLine.blockStarterDepth;

      // Block starters scoped to some parents are commands elsewhere, and only
      // the definitions allowed under the enclosing section give the depth
      let allowedDepths: number[] = [];
      if (isBlockStarter && currentLine.indent > 0) {
        allowedDepths = this.blockStarterDepthsUnder(
          currentLine.sanitized,
          enclosingSection(parentStack, currentLine.indent)
        );
        const firstAllowed = allowedDepths[0];
        if (firstAllowed === undefined) {
          isBlockStarter = false;
          blockStarterDepth = -1;
        } else {
          blockStarterDepth = firstAllowed;
        }
      }

      if (isBlockStarter && currentLine.indent > 0) {
        // The section the line is indented under, not a sibling block before it
        const sectionParent = enclosingSection(parentStack, currentLine.indent);

        if (sectionParent) {
          const parentType = sectionParent.id.split(/\s+/)[0];

          // For iface/auto blocks specifically, depth-0 patterns should be commands
          // This must be checked FIRST before multi-depth logic
          if (
            (parentType === 'iface' || parentType === 'auto') &&
            blockStarterDepth === 0
          ) {
            // Override: treat as child command, not new block
            isBlockStarter = false;
            blockStarterDepth = -1;
          } else {
            if (currentLine.indent > sectionParent.indent) {
              const uniqueDepths = [...new Set(allowedDepths)];
              const parentDepth = sectionParent.blockDepth ?? 0;
              const expectedChildDepth = parentDepth + 1;

              if (uniqueDepths.length > 1) {
                if (uniqueDepths.includes(expectedChildDepth)) {
                  blockStarterDepth = expectedChildDepth;
                } else {
                  const deeperDepth = Math.min(
                    ...uniqueDepths.filter((depth) => depth > parentDepth)
                  );
                  if (Number.isFinite(deeperDepth)) {
                    blockStarterDepth = deeperDepth;
                  } else {
                    // Deeper than every defined depth (FortiOS `config` table in
                    // a table inside an `edit`): a child of the section it is
                    // indented under, not a new top-level block
                    blockStarterDepth = expectedChildDepth;
                  }
                }
              } else if (
                sectionParent.blockDepth !== undefined &&
                blockStarterDepth <= parentDepth
              ) {
                // Support nested Fortinet config/edit tables by forcing child depth
                blockStarterDepth = expectedChildDepth;
              }
            }
          }
        }
      }

      // FLAT-CONFIG-FIX: For flat configs (indent=0) with intentional multi-depth patterns,
      // search up the parent stack to find the best valid ancestor.
      // This enables correct nesting without relying on indentation.
      // Only applies when the SAME pattern (identical regex) is defined at multiple depths.
      if (isBlockStarter && currentLine.indent === 0) {
        const multiDepthsForSamePattern =
          this.getMultiDepthsForSamePattern(currentLine.sanitized);

        if (multiDepthsForSamePattern.length > 1) {
          // Cache block type extraction (first word) for sibling detection
          // This avoids repeated regex splits on the same string
          const currentBlockType = currentLine.sanitized.split(/\s+/)[0];

          // Search stack from most recent to oldest for a valid parent
          // Limited to MAX_NESTING_DEPTH to bound worst-case iteration
          const maxSearch = Math.min(parentStack.length, MAX_NESTING_DEPTH);
          for (let i = parentStack.length - 1; i >= parentStack.length - maxSearch; i--) {
            const ancestor = parentStack[i];
            if (
              ancestor?.type === 'section' &&
              ancestor.blockDepth !== undefined
            ) {
              // Sibling detection: Skip same block types - they should be siblings, not parent/child
              // Example: address-family X and address-family Y should be siblings
              // NOTE: Uses first word only, which works for most cases but may not handle
              // commands like "router bgp" vs "router ospf" where both have "router" as first word.
              // This is acceptable as those blocks typically don't nest.
              const ancestorBlockType = ancestor.id.split(/\s+/)[0];
              if (ancestorBlockType === currentBlockType) {
                continue;
              }

              const ancestorDepth = ancestor.blockDepth;
              // Find depths that would make us a valid child of this ancestor
              const validChildDepths = multiDepthsForSamePattern.filter(
                (d) => d > ancestorDepth
              );
              if (validChildDepths.length > 0) {
                // Use the smallest valid depth (closest nesting level)
                blockStarterDepth = Math.min(...validChildDepths);
                break;
              }
            }
          }
        }
      }

      const newNodeType: NodeType = isBlockStarter ? 'section' : 'command';
      const modifiedLine: ParsedLine = {
        ...currentLine,
        isBlockStarter,
        blockStarterDepth,
      };
      const newNode = this.createConfigNode(modifiedLine, newNodeType);
      // Whether the line left a section that indentation alone would have kept it in (leavesSection)
      let leftBySchema = false;

      if (parentStack.length >= MAX_NESTING_DEPTH) {
        while (parentStack.length >= MAX_NESTING_DEPTH) {
          parentStack.pop();
        }
      }

      // An unindented command right after an unindented section delimiter
      // (VRP `#`) is top level; block starters keep their depth
      if (currentLine.afterDelimiter && currentLine.indent === 0 && !isBlockStarter) {
        parentStack.length = 0;
      }

      while (parentStack.length > 0) {
        const topOfStack = parentStack.at(-1)!;

        if (isBlockStarter) {
          if (topOfStack.type !== 'section') {
            parentStack.pop();
          } else {
            const parentDepth = topOfStack.blockDepth ?? 0;
            const currentDepth = blockStarterDepth;

            if (currentDepth > parentDepth) {
              break;
            } else {
              parentStack.pop();
            }
          }
        } else if (currentLine.isBlockEnder) {
          if (topOfStack.type === 'section') {
            parentStack.pop();
            break;
          } else {
            parentStack.pop();
          }
        } else {
          if (topOfStack.type === 'section') {
            const oneLiner = (section: ConfigNode): boolean => isOneLiner(section, currentLine);
            const left = leavesSection(topOfStack, currentLine.indent, oneLiner, indentedKinds.size > 0);
            if (!left) break;
            if (left === 'schema') leftBySchema = true;
            parentStack.pop();
          } else if (currentLine.indent <= topOfStack.indent) {
            parentStack.pop();
          } else {
            break;
          }
        }
      }

      const currentParent = parentStack.at(-1);

      // Block-starter knowledge, not indentation, placed the line: it is kept
      // in a section whose header is indented no less (flat text), or it left
      // a section that indentation would have kept it in. A block ender goes
      // where the block it closes puts it, which is syntax
      const keptFlat = currentParent !== undefined && !currentLine.isBlockEnder && currentLine.indent <= currentParent.indent;
      if (leftBySchema || keptFlat) {
        newNode.placedBy = 'schema';
      }

      if (currentParent) {
        currentParent.children.push(newNode);
      } else {
        rootNodes.push(newNode);
      }

      // A free-text block has no children, nor has a block starter that never
      // has a body (BlockStarterDef.body): following lines go to its parent
      if (!currentLine.block && !(isBlockStarter && this.blockBody(currentLine.sanitized) === false)) {
        parentStack.push(newNode);
      }
    }

    return this.applyVirtualContext(rootNodes);
  }

  /**
   * Nests indented text by indentation alone (see
   * VendorSchema.nestByIndentation): each line is a child of the closest
   * line above it indented less. A line with an indented body is a section;
   * a childless line is one when a block starter allowed under its parent
   * matches it. Block enders are not kept: the indentation of the next line
   * already says which blocks it closes, even when an `exit` is misindented
   * (e.g. with tabs).
   */
  private nestByIndentation(lineContexts: readonly ParsedLine[]): ConfigNode[] {
    const rootNodes: ConfigNode[] = [];
    const stack: ConfigNode[] = [];

    for (const line of lineContexts) {
      if (line.isBlockEnder) continue;

      while ((stack.at(-1)?.indent ?? -1) >= line.indent) stack.pop();
      while (stack.length >= MAX_NESTING_DEPTH) stack.pop();

      const parent = stack.at(-1);
      if (parent && parent.type !== 'section') {
        parent.type = 'section';
        parent.blockDepth = stack.length - 1;
      }

      const isSection =
        line.isBlockStarter && this.blockStarterDepthsUnder(line.sanitized, parent).length > 0;
      const node = this.createConfigNode(
        { ...line, isBlockStarter: isSection, blockStarterDepth: isSection ? stack.length : -1 },
        isSection ? 'section' : 'command'
      );

      if (parent) {
        parent.children.push(node);
      } else {
        rootNodes.push(node);
      }
      // A free-text block has no children: following lines go to its parent
      if (!line.block) stack.push(node);
    }

    return this.applyVirtualContext(rootNodes);
  }

  /**
   * Checks if a line is a comment according to the vendor's comment patterns.
   */
  private isComment(sanitizedLine: string): boolean {
    return isCommentLine(this.vendor, sanitizedLine);
  }

  /**
   * Returns the block starter depth for a line, or -1 if not a block starter.
   *
   * Returns the FIRST (shallowest) matching pattern. For context-aware decisions
   * (e.g., preferring depth-1 over depth-0 based on parent), see the override logic
   * in parseIndentationHierarchy().
   */
  private getBlockStarterDepth(sanitizedLine: string): number {
    return this.vendor.blockStarters[this.blockStarterIndex(sanitizedLine)]?.depth ?? -1;
  }

  /** Indexes of the block starter definitions that can match a line, ascending (BlockStarterIndex). */
  private starterCandidates(sanitizedLine: string): readonly number[] {
    return (this.starters ??= BlockStarterIndex.of(this.vendor)).candidates(sanitizedLine);
  }

  /** Index of the first block starter definition matching a line, or -1 (blockKindOf). */
  private blockStarterIndex(sanitizedLine: string): number {
    return blockKindOf(this.vendor, sanitizedLine, (this.starters ??= BlockStarterIndex.of(this.vendor)));
  }

  /** The body (BlockStarterDef.body) of the first block starter definition matching a line. */
  private blockBody(sanitizedLine: string): RegExp | false | undefined {
    const defs = this.vendor.blockStarters;
    if (!defs.some((def) => def.body !== undefined)) return undefined;
    return defs[this.blockStarterIndex(sanitizedLine)]?.body;
  }

  /**
   * Depths, in definition order, of the block starter definitions that match
   * a line and open a block under `parent` (the section it is indented under;
   * undefined at the top level): those not scoped by `parents` or allowing
   * that parent (see BlockStarterDef.parents). Empty when the line is an
   * ordinary command there.
   */
  private blockStarterDepthsUnder(sanitizedLine: string, parent: ConfigNode | undefined): number[] {
    const depths: number[] = [];
    const defs = this.vendor.blockStarters;
    for (const i of this.starterCandidates(sanitizedLine)) {
      const def = defs[i];
      if (!def?.pattern.test(sanitizedLine)) continue;
      if (!parent || !def.parents || def.parents.some((re) => re.test(parent.id))) {
        depths.push(def.depth);
      }
    }
    return depths;
  }

  /**
   * Returns depths only for patterns where the SAME regex pattern is defined
   * at multiple depth levels. This is used for flat config parsing where we need
   * to detect intentional multi-depth patterns (like address-family at depth 1 AND 2)
   * vs accidental overlaps (like vrf definition matching both vrf\s+definition and vrf\s+\S+).
   *
   * Example: address-family\s+\S+ at depth 1 AND depth 2 → returns [1, 2]
   * Example: vrf definition X matching vrf\s+definition (depth 0) AND vrf\s+\S+ (depth 2) → returns []
   */
  private getMultiDepthsForSamePattern(sanitizedLine: string): number[] {
    const patternToDepths = new Map<string, number[]>();

    const defs = this.vendor.blockStarters;
    for (const i of this.starterCandidates(sanitizedLine)) {
      const def = defs[i];
      if (def?.pattern.test(sanitizedLine)) {
        // Include regex flags in key to properly distinguish patterns
        // e.g., /pattern/i and /pattern/ are different patterns
        const key = `${def.pattern.source}|${def.pattern.flags}`;
        if (!patternToDepths.has(key)) {
          patternToDepths.set(key, []);
        }
        patternToDepths.get(key)!.push(def.depth);
      }
    }

    // Return depths for the FIRST pattern that appears at multiple depths.
    // This enables multi-depth nesting (e.g., address-family at depth 1 AND 2).
    // Note: If multiple different patterns have multi-depth definitions, only
    // the first one found is returned. This is sufficient for current use cases
    // where we just need to know IF multi-depth nesting applies.
    for (const depths of patternToDepths.values()) {
      if (depths.length > 1) {
        return depths;
      }
    }
    return [];
  }

  /**
   * Checks if a sanitized line matches any of the defined BlockEnders regexes.
   */
  private isSchemaBlockEnder(sanitizedLine: string): boolean {
    return isBlockEnderLine(this.vendor, sanitizedLine);
  }

  /**
   * Creates a ConfigNode object from a ParsedLine.
   */
  private createConfigNode(parsedLine: ParsedLine, type: NodeType): ConfigNode {
    const { words } = parsedLine.lexed;

    // `id` has each run of spaces and tabs outside quotes as one space;
    // rawText and loc keep the line as written.
    const node: ConfigNode = {
      id: parsedLine.lexed.id,
      type,
      rawText: parsedLine.original,
      params: paramsOf(words),
      words,
      children: [],
      source: this.options.source,
      loc: {
        startLine: parsedLine.lineNumber,
        endLine: parsedLine.endLineNumber ?? parsedLine.lineNumber,
      },
      indent: parsedLine.indent,
    };

    if (type === 'section' && parsedLine.blockStarterDepth >= 0) {
      node.blockDepth = parsedLine.blockStarterDepth;
    }
    if (parsedLine.block) node.block = parsedLine.block;

    return node;
  }

  /**
   * Logic to detect "Orphan" commands and wrap them in a `virtual_root`.
   */
  private applyVirtualContext(nodes: ConfigNode[]): ConfigNode[] {
    const processedNodes: ConfigNode[] = [];
    let currentVirtualRoot: ConfigNode | null = null;

    for (const node of nodes) {
      if (node.type === 'command') {
        if (!currentVirtualRoot) {
          currentVirtualRoot = {
            id: `virtual_root_line_${node.loc.startLine}`,
            type: 'virtual_root',
            rawText: 'virtual_root',
            params: ['virtual_root'],
            words: lexLine('virtual_root').words,
            children: [],
            source: this.options.source,
            loc: {
              startLine: node.loc.startLine,
              endLine: node.loc.endLine,
            },
            indent: 0,
          };
          processedNodes.push(currentVirtualRoot);
        }
        currentVirtualRoot!.children.push(node);
        currentVirtualRoot!.loc.endLine = Math.max(
          currentVirtualRoot!.loc.endLine,
          node.loc.endLine
        );
      } else {
        currentVirtualRoot = null;
        processedNodes.push(node);
      }
    }
    return processedNodes;
  }
}

/**
 * The innermost open section that a line at `indent` is indented under.
 */
function enclosingSection(parentStack: readonly ConfigNode[], indent: number): ConfigNode | undefined {
  for (let i = parentStack.length - 1; i >= 0; i--) {
    const node = parentStack[i];
    if (node?.type === 'section' && node.indent < indent) return node;
  }
  return undefined;
}

/**
 * Whether a command line at `indent` that follows `section` (or its last
 * child) is outside the section: false when it is inside, else what decided
 * it (see ConfigNode.placedBy). It is `indentation` when indentation alone
 * says so: the section's children are indented deeper than its header, the
 * header is indented, or the section has no children in text laid out by
 * indentation (`indented`). It is `schema` when the vendor's blocks decided
 * it (`oneLiner`) for a section whose body is not indented: one with
 * children, or any in flattened text.
 *
 * Flattened text (lines without indentation, see the *-flat fixtures) has
 * nothing but block starters to go by, so a section keeps the commands after
 * it until the next block starter. A section whose children are indented
 * deeper than its header is laid out by indentation, so it ends at the first
 * command indented no deeper than the header (e.g. `hostname` after an
 * `interface` block is top-level). So does a section header without children
 * that is indented (flattened text would not indent it), and a section
 * without indented children that is a `oneLiner`: in text laid out by
 * indentation, a kind of block that never has an indented body there (e.g.
 * `ntp server ...` followed by another top-level line), or any block that a
 * blank or comment line separates from the command; in any text, a block
 * whose kind lists the commands of its body and the command is not one of
 * them (BlockStarterDef.body), or a command that exists only at the top
 * level (VendorSchema.topLevelStatements).
 */
function leavesSection(
  section: ConfigNode,
  indent: number,
  oneLiner: (section: ConfigNode) => boolean,
  indented: boolean
): false | 'indentation' | 'schema' {
  if (indent > section.indent) return false;
  const firstChild = section.children[0];
  if (firstChild ? firstChild.indent > section.indent : section.indent > 0) return 'indentation';
  if (!oneLiner(section)) return false;
  return firstChild || !indented ? 'schema' : 'indentation';
}

/** The lines of a brace-vendor configuration classified by scanSetCommands. */
interface SetScan {
  isSetFormat: boolean;
  setLines: SetSourceLine[];
  /** `delete`, `deactivate`, ... lines */
  operationLines: SetSourceLine[];
  /** Indices of the remaining meaningful lines */
  otherLines: number[];
  /** Shortened lines among the meaningful ones (indices). */
  longLines: number[];
  /** The line where a value quoted over several lines ends, by the line of the command that opens it. */
  valueEnds: Map<number, number>;
}

/**
 * The layout chosen for a configuration (see detectInputFormat), with what
 * choosing it read that parsing it uses: the classified lines of a brace
 * vendor's text, and the rebuilt statements of full-path lines.
 */
interface Layout {
  format: ParseInputFormat;
  scan?: SetScan;
  flat?: { pathLines: SetSourceLine[]; statements: SetFormatStatement[] };
}

/**
 * The layout the parser reads a configuration in: for a brace vendor, XML
 * (an XML export), set (a majority of `set` and other configuration-mode
 * commands) or brace; for an indentation vendor, flat (every configuration
 * line a full path that rebuilds in line order), brace (the vendor's brace
 * display) or indent. `lines` are bounded (see boundLine()); `shortened` the
 * indices of lines cut at MAX_LINE_LENGTH.
 */
function layoutOf(
  vendor: VendorSchema,
  text: string,
  lines: readonly string[],
  shortened: ReadonlySet<number>
): Layout {
  if (vendor.useBraceHierarchy) {
    if (vendor.xmlFormat && looksLikeXml(text)) return { format: 'xml' };
    const scan = scanSetCommands(vendor, lines, shortened);
    return { format: scan.isSetFormat ? 'set' : 'brace', scan };
  }
  const pathLines = flatPathLines(vendor, lines);
  const statements = pathLines && vendor.flatFormat && flatPathStatements(pathLines, vendor.flatFormat);
  if (pathLines && statements) return { format: 'flat', flat: { pathLines, statements } };
  return { format: hasBraceFormatLine(vendor, lines) ? 'brace' : 'indent' };
}

/**
 * The layout SchemaAwareParser.parse() reads `text` in, which getInputFormat()
 * then returns: 'xml', 'set' or 'brace' for a vendor with a brace hierarchy;
 * 'flat', 'brace' (the vendor's brace display) or 'indent' for the others.
 * This is the parser's own decision, made in one place, so the incremental
 * parser can ask it of an edited document.
 */
export function detectInputFormat(vendor: VendorSchema, text: string): ParseInputFormat {
  const lines = text.split('\n');
  const bounded = lines.some((line) => line.length > MAX_LINE_LENGTH)
    ? lines.map((line) => boundLine(line).text)
    : lines;
  return layoutOf(vendor, text, bounded, new Set()).format;
}

/**
 * Classifies the meaningful lines of a brace-vendor configuration to decide
 * whether it is in set format.
 */
function scanSetCommands(
  vendor: VendorSchema,
  lines: readonly string[],
  shortened: ReadonlySet<number>
): SetScan {
  const setLines: SetSourceLine[] = [];
  const operationLines: SetSourceLine[] = [];
  const otherLines: number[] = [];
  const longLines: number[] = [];
  const valueEnds = new Map<number, number>();
  const singleQuotes = vendor.setFormat?.singleQuoteStrings ?? false;
  const quotedValues = new QuotedValueScanner(lines, MAX_LINE_LENGTH);
  let total = 0;

  for (let i = 0; i < lines.length; i++) {
    const originalLine = lines[i];
    if (!originalLine) continue;

    let sanitizedLine = sanitizeText(originalLine);
    if (sanitizedLine.length === 0 || isCommentLine(vendor, sanitizedLine)) continue;

    if (shortened.has(i)) longLines.push(i);
    total++;
    const kind = classifySetLine(sanitizedLine);
    const lineIndex = i;
    if (kind !== 'other' && endsInOpenQuote(sanitizedLine, singleQuotes)) {
      // A value quoted over several lines (a PAN-OS banner) is one command;
      // it keeps the line number of its first line.
      const end = quotedValues.end(i);
      if (end > i) {
        const continued = lines.slice(i + 1, end + 1).map((line) => line.replace(/\r$/, ''));
        sanitizedLine = sanitizeText([sanitizedLine, ...continued].join('\n'));
        for (let j = i + 1; j <= end; j++) {
          if (shortened.has(j)) longLines.push(j);
        }
        valueEnds.set(i, end);
        i = end;
      }
    }
    if (kind === 'set') {
      setLines.push({ text: sanitizedLine, lineIndex });
    } else if (kind === 'operation') {
      operationLines.push({ text: sanitizedLine, lineIndex });
    } else {
      otherLines.push(i);
    }
  }

  return {
    isSetFormat: isSetFormat({ set: setLines.length, operation: operationLines.length, total }),
    setLines,
    operationLines,
    otherLines,
    longLines,
    valueEnds,
  };
}

/**
 * The lines of a configuration in the vendor's full-path format (see
 * VendorSchema.flatFormat), or undefined when some configuration line is
 * not a full path (those are reported by reportFlatFormatLines instead).
 */
function flatPathLines(vendor: VendorSchema, lines: readonly string[]): SetSourceLine[] | undefined {
  if (!vendor.flatFormatLine || !vendor.flatFormat) return undefined;
  const pathLines: SetSourceLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    const text = configText(vendor, lines[i] ?? '');
    if (text === undefined) continue;
    if (!isFullPathLine(vendor, text)) return undefined;
    pathLines.push({ text, lineIndex: i });
  }
  return pathLines.length > 0 ? pathLines : undefined;
}

/**
 * Full-path lines rebuilt into the brace hierarchy (see
 * parser/flatPathFormat.ts). Undefined when the lines of a block are not
 * together (`info full-context` output keeps them together): read in line
 * order, the indentation of the statements would then put some of them under
 * the wrong block. Also undefined when the paths are too many and too long to
 * rebuild (MAX_PATH_NODES).
 */
function flatPathStatements(
  pathLines: readonly SetSourceLine[],
  hints: FlatPathHints
): SetFormatStatement[] | undefined {
  const statements = buildFlatPathHierarchy(pathLines, hints);
  if (!statements) return undefined;
  let last = -1;
  const inLineOrder = (list: SetFormatStatement[]): boolean =>
    list.every((statement) => {
      if (statement.lineIndex < last) return false;
      last = statement.lineIndex;
      return inLineOrder(statement.children);
    });
  return inLineOrder(statements) ? statements : undefined;
}

/**
 * Whether the text is in the vendor's alternative brace display (see
 * VendorSchema.braceFormatLine): its first non-comment line opens a block,
 * or a line that opens a block is followed by a line that closes one. A
 * lone line that happens to end in `{` does not switch the whole text.
 */
function hasBraceFormatLine(vendor: VendorSchema, lines: readonly string[]): boolean {
  if (!vendor.braceFormatLine) return false;
  let seenConfigLine = false;
  let seenOpener = false;
  for (const line of lines) {
    const text = configText(vendor, line);
    if (text === undefined) continue;
    if (opensBraceDisplayBlock(vendor, text)) {
      if (!seenConfigLine) return true;
      seenOpener = true;
    } else if (seenOpener && closesBraceDisplayBlock(text)) {
      return true;
    }
    seenConfigLine = true;
  }
  return false;
}

/**
 * @internal
 * An edit as layoutMayChange() reads it: lines [start, oldEnd) of `before`
 * became lines [start, newEnd) of `after`. `text` is the text after the edit,
 * `format` the layout the text before it was read in ('brace' or 'indent'),
 * and `setCommands` the number of lines after it that are `set` commands
 * (countSetCommandLines).
 */
export interface LayoutEdit {
  format: ParseInputFormat;
  text: string;
  before: readonly string[];
  after: readonly string[];
  start: number;
  oldEnd: number;
  newEnd: number;
  setCommands: number;
}

/**
 * @internal
 * Whether an edit can change the layout layoutOf() chooses for the text, so
 * the incremental parser asks detectInputFormat only when it can. False only
 * when the answer cannot differ:
 * - a brace vendor's text stays in the brace layout while it does not look
 *   like XML (looksLikeXml reads only its start) and no line is a `set`
 *   command (isSetFormat needs one);
 * - an indentation vendor's brace display (hasBraceFormatLine) can change
 *   only when a changed line opens or closes a block of it, or the edit
 *   reaches the first configuration line; its full-path lines (flatPathLines)
 *   only when every unchanged configuration line is a full path.
 */
export function layoutMayChange(vendor: VendorSchema, edit: LayoutEdit): boolean {
  const { format, text, before, after, start, oldEnd, newEnd, setCommands } = edit;
  if (vendor.useBraceHierarchy) {
    return format !== 'brace' || setCommands > 0 || (vendor.xmlFormat !== undefined && looksLikeXml(text));
  }
  if (vendor.braceFormatLine) {
    const changed = [...before.slice(start, oldEnd), ...after.slice(start, newEnd)];
    if (
      changed.some((line) => {
        const lineText = configText(vendor, line);
        return lineText !== undefined && (opensBraceDisplayBlock(vendor, lineText) || closesBraceDisplayBlock(lineText));
      })
    ) {
      return true;
    }
    let first = 0;
    while (first < before.length && !isConfigLine(vendor, before[first] ?? '')) first++;
    if (start <= first) return true;
  }
  if (vendor.flatFormatLine && vendor.flatFormat) {
    return !before.some((line, i) => {
      if (i >= start && i < oldEnd) return false;
      const lineText = configText(vendor, line);
      return lineText !== undefined && !isFullPathLine(vendor, lineText);
    });
  }
  return false;
}

/** Longest indentation kept when a line has to be shortened. */
const MAX_BOUNDED_INDENT = MAX_LINE_LENGTH / 2;

/**
 * Bounds a line to MAX_LINE_LENGTH characters without losing what it says.
 * Lines within the limit are returned unchanged. Otherwise trailing
 * whitespace is dropped; if the line is still too long, its indentation is
 * capped, runs of whitespace in its content are collapsed, and the content
 * is cut at the limit (`shortened: true`).
 */
function boundLine(line: string): { text: string; shortened: boolean } {
  if (line.length <= MAX_LINE_LENGTH) return { text: line, shortened: false };
  const trimmed = line.trimEnd();
  if (trimmed.length <= MAX_LINE_LENGTH) return { text: trimmed, shortened: false };

  const indent = trimmed.search(/\S/);
  const lead = trimmed.slice(0, Math.min(indent, MAX_BOUNDED_INDENT));
  const content = trimmed.slice(indent).replace(/\s{2,}/g, ' ');
  return {
    text: lead + content.slice(0, MAX_LINE_LENGTH - lead.length),
    shortened: true,
  };
}

/**
 * Merges two lists of lines, each in file order, into one in file order.
 */
function mergeByLine(a: SetSourceLine[], b: SetSourceLine[]): SetSourceLine[] {
  return [...a, ...b].sort((x, y) => x.lineIndex - y.lineIndex);
}

/**
 * Formats line numbers (0-based) for a human-readable warning (1-based).
 */
function formatLineList(lineNumbers: number[]): string {
  const MAX_LISTED = 5;
  const shown = lineNumbers.slice(0, MAX_LISTED).map((n) => n + 1).join(', ');
  const more = lineNumbers.length > MAX_LISTED ? `, +${lineNumbers.length - MAX_LISTED} more` : '';
  return `line${lineNumbers.length === 1 ? '' : 's'} ${shown}${more}`;
}

/**
 * Formats the guessed banners of an UNTERMINATED_BLOCK warning, each as its
 * first line and the lines taken as its text (1-based).
 */
function formatGuessedBanners(banners: Array<[number, number]>): string {
  const MAX_LISTED = 5;
  const shown = banners.slice(0, MAX_LISTED).map(([first, last]) => {
    if (last === first) return `line ${first + 1}, no text`;
    const text = last === first + 1 ? `line ${last + 1}` : `lines ${first + 2}-${last + 1}`;
    return `line ${first + 1}, text ${text}`;
  });
  const more = banners.length > MAX_LISTED ? `; +${banners.length - MAX_LISTED} more` : '';
  return `${shown.join('; ')}${more}`;
}

/**
 * JunOS marks a deactivated statement or block with an `inactive:` prefix.
 */
const INACTIVE_STATEMENT = /^inactive:\s/i;

/**
 * An open brace in brace-hierarchy parsing. Content of a `discard` frame
 * (a deactivated block) is kept out of the tree (see getInactive()).
 */
interface BraceFrame {
  /**
   * Node that receives the statements inside this brace: the section the
   * brace opened, or the enclosing node for a brace that opened no node of
   * its own (a `{` on its own line, or a block deeper than MAX_NESTING_DEPTH).
   * Null at the top level, and for a brace of a `discard` frame that no
   * deactivated node holds.
   */
  container: ConfigNode | null;
  /** Number of enclosing braces, this one included, that opened a node. */
  nodeDepth: number;
  discard: boolean;
  /** Line of the opening brace (same numbering as ConfigNode.loc). */
  line: number;
}

/**
 * Tokenizer state carried from one line to the next.
 */
interface BraceScanState {
  /** Inside a `/* ... *\/` comment that started on an earlier line. */
  inBlockComment: boolean;
  /** Whether single quotes delimit strings (VyOS). */
  singleQuotes: boolean;
}

/**
 * A structural token of a brace-format line, in source order.
 * - open: `text {` (text may be empty for a bare brace)
 * - statement: `text;` (terminated) or text ended by `}` or end of line
 * - close: `}`
 */
/** `words` with their offsets moved by `at` (an offset to an offset). */
const shiftWords = (words: readonly Word[], at: (k: number) => number): Word[] =>
  words.map((w) => ({ ...w, start: at(w.start), end: at(w.end - 1) + 1 }));

/**
 * Where each character of `sanitizeText(raw)` is in `raw`: `sanitizeText`
 * removes control characters, replaces Unicode spaces one for one and trims.
 * `indent`: the offset of the first character of `raw` that is not whitespace.
 */
function rawOffsetsOf(raw: string, indent: number): (k: number) => number {
  if (!hasControlChar(raw)) return (k) => k + indent;
  const kept: number[] = [];
  for (let i = 0; i < raw.length; i++) if (!isControlChar(raw.charCodeAt(i))) kept.push(i);
  const lead = kept.findIndex((i) => raw.charAt(i).trim() !== '');
  return (k) => kept[lead + k] ?? raw.length;
}

/** `start`: offset of `text` in the line. */
type BraceToken =
  | { kind: 'open'; text: string; start: number }
  | { kind: 'statement'; text: string; start: number; terminated: boolean }
  | { kind: 'close' };

/**
 * Splits one sanitized brace-format line into `{`, `;` and `}` tokens in the
 * order they appear, so several blocks or statements on one line nest the
 * same way as when they are written one per line. Braces and semicolons
 * inside quoted strings are part of the value. `#` comments and `/* *\/`
 * comments are recognized where a statement starts, so values such as
 * `www.example.com/*` are left alone.
 */
function tokenizeBraceLine(line: string, state: BraceScanState): BraceToken[] {
  const tokens: BraceToken[] = [];
  let text = '';
  // Whether `text` is only whitespace so far: tracked, not recomputed with
  // trim() for every character, which made a long line quadratic
  let blank = true;
  // Offset of the first character of `text` that is not whitespace (set at
  // any such character while `text` is blank): `text` is contiguous from
  // there, so its trimmed form is a slice of the line
  let start = 0;
  let quote: string | null = null;

  const flush = (terminated: boolean): void => {
    const statement = text.trim();
    if (statement.length > 0) {
      tokens.push({ kind: 'statement', text: statement, start, terminated });
    }
    text = '';
    blank = true;
  };

  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (char === undefined) break;
    const next = line[i + 1];

    if (state.inBlockComment) {
      if (char === '*' && next === '/') {
        state.inBlockComment = false;
        i++;
      }
      continue;
    }

    if (quote !== null) {
      text += char;
      if (char === '\\' && next !== undefined) {
        text += next;
        i++;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }

    if (blank && !/\s/.test(char)) start = i;
    if (char === '"' || (char === "'" && state.singleQuotes)) {
      quote = char;
      text += char;
      blank = false;
    } else if (blank && char === '/' && next === '*') {
      state.inBlockComment = true;
      i++;
    } else if (blank && char === '#') {
      break;
    } else if (char === '{') {
      tokens.push({ kind: 'open', text: text.trim(), start });
      text = '';
      blank = true;
    } else if (char === ';') {
      flush(true);
    } else if (char === '}') {
      flush(false);
      tokens.push({ kind: 'close' });
    } else {
      text += char;
      if (blank && !/\s/.test(char)) blank = false;
    }
  }

  flush(false);
  return tokens;
}
