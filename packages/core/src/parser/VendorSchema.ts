// packages/core/src/parser/VendorSchema.ts

/**
 * Represents a block-starting pattern with its nesting depth.
 * Depth determines where a block can appear in the hierarchy:
 * - depth 0: Top-level blocks (interface, router, vlan, system, interfaces)
 * - depth 1: Must be inside a depth-0 block (address-family inside router, ge-0/0/0 inside interfaces)
 * - depth 2: Must be inside a depth-1 block (vrf inside address-family, unit inside interface)
 * - depth 3: Deeply nested (family inet inside unit)
 */
export interface BlockStarterDef {
  pattern: RegExp;
  depth: number;
  /**
   * Restricts where an indented line matching `pattern` starts a block
   * (indentation-based vendors). The line starts a block only when the
   * section it is indented under matches one of these patterns; under any
   * other section it is an ordinary command (e.g. Nokia `port 1/1/1` defines
   * a port under `configure` but only references one under a router
   * interface). An empty list allows the block only at the top level. Lines
   * that are not indented under any section are not restricted. When several
   * definitions match an indented line, only those allowed under its section
   * set its depth (e.g. Arista `vlan 10` is a top-level block, or a depth-1
   * MAC-VRF under `router bgp`).
   */
  parents?: RegExp[];
  /**
   * What a block of this kind holds of the lines that are not indented under
   * it (flattened text, see leavesSection in SchemaAwareParser). Without it,
   * every command up to the next block starter.
   * - `false`: the statement never has a body (NX-OS `feature bgp`,
   *   `ip prefix-list ... seq ...`). It still ends the blocks before it like
   *   any block starter of its depth, but holds no lines, indented or not, so
   *   the lines after it belong to the enclosing block or the top level.
   * - a RegExp: the block holds only the commands matching it (NX-OS
   *   `vlan 10` holds `name ...`, `state ...`), and the first other command
   *   ends it. Indented children are nested by indentation as usual.
   * Read from the first definition matching the block's header, by the
   * indentation-based parse (not by `nestByIndentation`).
   */
  body?: RegExp | false;
}

/**
 * Defines a vendor's configuration syntax schema.
 * Each vendor (Cisco IOS, Juniper JunOS, etc.) has different
 * block structures, comment styles, and hierarchy rules.
 *
 * This abstraction allows the parser to handle multiple vendor
 * configuration formats using the same parsing engine.
 */
export interface VendorSchema {
  /**
   * Unique vendor identifier.
   * Used for programmatic lookup and configuration.
   * @example 'cisco-ios', 'cisco-nxos', 'juniper-junos', 'arista-eos'
   */
  id: string;

  /**
   * Human-readable display name.
   * @example 'Cisco IOS/IOS-XE', 'Juniper JunOS'
   */
  name: string;

  /**
   * Block starters with depth information for this vendor.
   * Order matters: more specific patterns should come before generic ones.
   */
  blockStarters: BlockStarterDef[];

  /**
   * Block enders (exit commands or closing braces).
   * These patterns indicate the end of a configuration block.
   * @example Cisco: /^exit$/i, /^exit-address-family$/i
   * @example Junos: /^\}$/
   */
  blockEnders: RegExp[];

  /**
   * Comment patterns for this vendor.
   * Lines matching these patterns are treated as comments and skipped.
   * @example Cisco: /^!/, Junos: /^#/, /^\/\*.*\*\/$/
   */
  commentPatterns: RegExp[];

  /**
   * Optional section delimiter character.
   * Used to separate logical sections in the configuration.
   * @example Cisco: '!', Junos: '}'
   */
  sectionDelimiter?: string;

  /**
   * Whether an unindented `sectionDelimiter` line ends every open block
   * (indentation-based vendors): the unindented command after it is top
   * level, even when no block in the text has an indented body to tell
   * (Huawei VRP `display current-configuration` separates its top-level views
   * with `#`, and an indented ` #` separates views inside `bgp`). Block
   * starters are still placed by their depth. Requires `sectionDelimiter` to
   * be a comment line.
   * @default false
   */
  delimiterEndsBlocks?: boolean;

  /**
   * Whether indentation alone gives the hierarchy of indented text
   * (indentation-based vendors whose display always indents a block's body
   * deeper than its header and closes it at the header's indentation, such
   * as Nokia SR OS classic CLI `exit`). Each line is a child of the closest
   * line above it indented less; a line with an indented body is a section;
   * block starters only make childless lines sections, and their depths are
   * not used. Block enders are not kept as nodes: the indentation of the
   * next line already closes the blocks. Text without any indentation (a
   * flattened snippet) is still nested by block starters.
   * @default false
   */
  nestByIndentation?: boolean;

  /**
   * Statements that exist only at the top level (global configuration
   * mode), each optionally negated with `no` (indentation-based vendors).
   * In text that is not laid out by indentation (flattened text, see
   * leavesSection in SchemaAwareParser) nothing else tells where a block
   * ends, so an unindented line matching this pattern ends every open block
   * that has no indented body and is top-level (NX-OS `logging server ...`
   * or `ntp server ...` after an `interface` or `router bgp` block). A
   * command that also exists inside some block (NX-OS `ip route` in
   * `vrf context`, `logging event port ...` in an interface) must not match.
   * Indented lines and blocks with an indented body are not affected.
   */
  topLevelStatements?: RegExp;

  /**
   * For an indentation-based vendor whose configuration can also be
   * displayed with braces (Nokia SR OS MD-CLI `info` and
   * `admin show configuration`): when the first non-comment line matches, or
   * a matching line is followed by a line starting with `}`, the whole text
   * is parsed like a brace-hierarchy vendor (input format 'brace'); otherwise
   * by indentation. Only used when `useBraceHierarchy` is false.
   */
  braceFormatLine?: RegExp;

  /**
   * Whether this vendor uses braces for hierarchy.
   * - true: Juniper JunOS style with { } blocks
   * - false: Cisco style with indentation-based blocks
   */
  useBraceHierarchy: boolean;

  /**
   * Optional hints for converting flat `set` command configurations
   * (e.g. JunOS `show configuration | display set`) into the same hierarchy
   * the brace format produces. Only used when `useBraceHierarchy` is true.
   * See parser/setFormat.ts.
   */
  setFormat?: SetFormatHints;

  /**
   * Present when the vendor exports its configuration as XML (PAN-OS
   * `running-config.xml`). XML input is converted into the same hierarchy
   * the brace format produces. Only used when `useBraceHierarchy` is true.
   * See parser/xmlFormat.ts.
   */
  xmlFormat?: XmlFormatHints;

  /**
   * Statements whose following lines are free text, not configuration
   * (delimited banners, certificate hex dumps). Each one becomes a single
   * node with no children: its rawText holds all of its lines and its loc
   * spans them. Only used when `useBraceHierarchy` is false.
   */
  opaqueBlocks?: OpaqueBlockDef[];

  /**
   * Lines in a flat, full-path form (Nokia SR OS MD-CLI
   * `/configure system name "pe1"`). When every configuration line has this
   * form and `flatFormat` is set, the lines are rebuilt into the hierarchy
   * (see parser/flatPathFormat.ts). Otherwise they are kept as top-level
   * commands and reported as FLAT_FORMAT_UNSTRUCTURED_LINES, because rules
   * that select hierarchy nodes do not see them. Matched against sanitized,
   * non-comment lines. Only used when `useBraceHierarchy` is false.
   */
  flatFormatLine?: RegExp;

  /**
   * How the path of a `flatFormatLine` line splits into blocks, list entries
   * and leaves. See parser/flatPathFormat.ts.
   */
  flatFormat?: FlatPathHints;

  /**
   * Formats of this vendor that the parser does not read (Cumulus Linux NVUE
   * startup.yaml). When `pattern` (no `g` flag) matches the input text, the
   * parse reports an UNSUPPORTED_FORMAT warning with `message`, at the first
   * matching line; the text is still parsed as usual. Only the first matching
   * format is reported.
   */
  unsupportedFormats?: ReadonlyArray<{ pattern: RegExp; message: string }>;
}

/**
 * Vendor knowledge used to rebuild hierarchy from full-path lines
 * (`/configure router "Base" interface "i" ipv4 primary address 10.0.0.1`).
 * A path mixes containers (`ipv4`), list entries (`router "Base"`) and a
 * final leaf (`address 10.0.0.1`), which only the vendor's data model tells
 * apart; these hints approximate it.
 */
export interface FlatPathHints {
  /** A token that names a list entry after its keyword (`"Base"`, `1`, `1/1/c1`). */
  keyToken: RegExp;
  /** Keywords whose next token is always a list key, whatever it looks like (`sap lag-1:10`). */
  keyKeywords?: readonly string[];
  /**
   * List keys of two parts: keyword to the keyword of the second part
   * (`server 192.0.2.1 router-instance "Base"`).
   */
  compoundKeys?: Readonly<Record<string, string>>;
  /** A last token that belongs to the leaf value before it (`authentication-key "k" hash2`). */
  valueSuffix?: RegExp;
}

/**
 * A statement that starts a block of free text.
 */
export interface OpaqueBlockDef {
  /** Matched against the sanitized first line. */
  pattern: RegExp;

  /**
   * How the block ends:
   * - 'delimiter': the first non-space character after the pattern match is
   *   a delimiter (`^C`, the way IOS displays Ctrl-C, counts as one), and the
   *   block ends on the line holding its next occurrence, which may be the
   *   first line (IOS `banner motd ^C ... ^C`). A letter or digit directly
   *   followed by more text is not a delimiter: the line is a one-line
   *   statement (ASA `banner motd Authorized access only`).
   * - 'delimiter-line': as 'delimiter', but the block ends on the first
   *   following line holding only the delimiter (AOS-CX `banner motd !` ...
   *   `!`), so the text may contain the delimiter.
   * - a RegExp: the block ends with the first following line that matches it,
   *   sanitized (Arista `EOF`, certificate `quit`).
   */
  end: 'delimiter' | 'delimiter-line' | RegExp;

  /**
   * With `end: 'delimiter'`: a character that escapes the one after it, so an
   * escaped delimiter does not end the block (AOS-Switch `banner motd "say
   * \"hi\""`).
   */
  escape?: string;

  /**
   * The text lines are indented deeper than the first line, so the block
   * also ends, without a warning, before the first line that is not.
   * @default false
   */
  indentedBody?: boolean;
}

/**
 * How a keyword in a `set` command path is grouped into hierarchy levels.
 *
 * - 'tag': the keyword takes a name/value argument that is part of the node
 *   label (`unit 0`, `family inet`, `rule 10`).
 * - 'tag-oneliner': like 'tag', but when the named entry holds a single
 *   statement it is displayed on one line (JunOS `route 0.0.0.0/0 next-hop X;`).
 * - 'container': always a block, even with a single statement or none
 *   (`root-authentication { ... }`, VyOS `connected { }`).
 * - 'container-oneliner': a block, unless it holds a single statement, which
 *   is then displayed on one line (JunOS `then accept;`).
 * - 'collection': a block whose children are named entries, each a block of
 *   its own (JunOS `interfaces`, PAN-OS `rules`).
 * - 'values-block': a single value is a `keyword value` statement, several
 *   values are displayed as a block of values (`file-type { exe; dll; }`).
 * - 'list': several values are displayed as a bracket list (`members [ a b ];`).
 * - 'leaf': everything after the keyword is the statement value, one
 *   statement per set line (JunOS `route-filter 10.0.0.0/8 orlonger;`).
 * - 'auto': no special handling; use the generic grouping rules (useful to
 *   override a keyword that the vendor's block starters mark as a block).
 */
export type SetKeywordKind =
  | 'tag'
  | 'tag-oneliner'
  | 'container'
  | 'container-oneliner'
  | 'collection'
  | 'values-block'
  | 'list'
  | 'leaf'
  | 'auto';

/**
 * A keyword rule: a kind, or a kind plus the number of argument tokens
 * a tag consumes (JunOS `from-zone A to-zone B` is a tag with 3 arguments).
 */
export type SetKeywordRule =
  | SetKeywordKind
  | { readonly kind: SetKeywordKind; readonly args: number };

/**
 * Vendor knowledge used to rebuild hierarchy from `set` commands.
 */
export interface SetFormatHints {
  /**
   * Keyword grouping rules. Keys are a keyword (`unit`) or a parent keyword
   * and keyword separated by a space (`from address`) for context-specific
   * rules; the contextual key wins. Keywords not listed fall back to the
   * vendor's block starters, then to the generic rules.
   */
  keywords: Readonly<Record<string, SetKeywordRule>>;

  /**
   * How several plain values of the same keyword are displayed:
   * - 'block': `name-server { 8.8.8.8; 8.8.4.4; }` (JunOS)
   * - 'repeat': `name-server 8.8.8.8` on one line per value (VyOS, PAN-OS)
   */
  multiValue: 'block' | 'repeat';

  /**
   * Statement terminator used by the brace display (`;` for JunOS/PAN-OS).
   * Needed so block-starter matching sees statements exactly as it does
   * when parsing the brace format.
   * @default ''
   */
  statementTerminator?: string;

  /**
   * Whether single-quoted strings (`'WAN link'`) are value quotes (VyOS).
   * They are unquoted, and re-quoted with double quotes when needed.
   * @default false
   */
  singleQuoteStrings?: boolean;
}

/**
 * How a vendor's XML configuration maps to its brace display.
 */
export interface XmlFormatHints {
  /**
   * Element of a named entry (`<entry name="ethernet1/1">`), displayed as a
   * block or statement labelled with its name (`ethernet1/1 { ... }`).
   */
  entryElement: string;
  /** Attribute holding an entry's name. */
  entryNameAttribute: string;
  /**
   * Element of a list item (`<member>trust</member>`). An element holding
   * only list items is one statement: `from trust;`, `from [ trust dmz ];`.
   */
  listElement: string;
  /**
   * Wrapper elements around the configuration, outermost first (an XML API
   * `<response><result>`). Each is removed when it is the only top-level
   * element left.
   */
  wrapperElements?: readonly string[];
}
