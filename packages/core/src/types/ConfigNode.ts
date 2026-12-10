// packages/core/src/types/ConfigNode.ts

import type { Word } from '../parser/lexLine';
import type { FreeTextBlock } from '../parser/freeText';

/**
 * Defines the type of a configuration node in the Abstract Syntax Tree (AST).
 * - 'section': Represents a configuration block (e.g., interface, router bgp).
 * - 'command': Represents a single configuration command within a section or globally.
 * - 'comment': Represents a comment line in the configuration.
 * - 'virtual_root': A synthetic node used to wrap orphan commands for rule validation.
 */
export type NodeType = 'section' | 'command' | 'comment' | 'virtual_root';

/**
 * Represents a node in the Abstract Syntax Tree (AST) of a configuration file.
 * This structure normalizes flattened text into a hierarchical tree.
 */
export interface ConfigNode {
    /**
     * A unique identifier for the node, typically derived from its raw text or path.
     * Example: "interface GigabitEthernet1". The parser gives a statement's
     * trimmed text with each run of spaces and tabs outside quoted strings
     * collapsed to one space; `rawText` keeps the line as written. It is the
     * lexer's `id` of the line (see `lexLine`), so it derives from the same
     * reading as `words`.
     */
    id: string;

    /**
     * The type of the configuration node.
     */
    type: NodeType;

    /**
     * The original raw text line(s) that this node represents.
     */
    rawText: string;

    /**
     * Parameters extracted from the rawText, typically the command and its arguments.
     * Example: for "interface Gi0/1", params might be ["interface", "Gi0/1"].
     * The parser gives the `text` of every non-empty word of `words`.
     */
    params: string[];

    /**
     * The words of the statement's line, as `lexLine` reads them: each with
     * its text (quotes removed), whether it was written in quotes, and its
     * offsets. Offsets index `rawText` (its first line, for a free-text
     * block); for a statement rebuilt from `set` or XML input they index `id`.
     * A `virtual_root` has one word, `virtual_root`. A rule pack that builds
     * nodes by hand sets `words` too.
     */
    words: Word[];

    /**
     * Child configuration nodes, forming the hierarchical structure.
     */
    children: ConfigNode[];

    /**
     * Critical for "Snippet Resilience": Indicates if the node originated from
     * the base configuration or a partial snippet.
     */
    source: 'base' | 'snippet';

    /**
     * Location in the original source file for error reporting and context.
     */
    loc: {
        startLine: number;
        endLine: number;
    };

    /**
     * The indentation level of the rawText (number of leading whitespace characters).
     * This is crucial for indentation-based parsing.
     */
    indent: number;

    /**
     * For section nodes, the block depth from BlockStarterDefs.
     * - 0: Top-level blocks (interface, router, vlan)
     * - 1: Nested blocks (address-family inside router)
     * - 2: Deeply nested (vrf inside address-family)
     * - undefined: For non-section nodes (commands, comments)
     */
    blockDepth?: number;

    /**
     * Set on a statement that opens a free-text block (a banner, a
     * certificate), terminated or not: how the block ends, its delimiter,
     * and where its text stands in `rawText`. `freeTextOf(node)` gives the
     * text. `rawText` holds the statement's line and the block's lines up to
     * `loc.endLine`. Absent on every other node, and on nodes a rule pack
     * builds by hand unless it sets it.
     */
    block?: FreeTextBlock;

    /**
     * `'schema'` on a statement the parser placed by its knowledge of the
     * vendor's blocks where indentation did not place it, in text read by
     * indentation: a statement kept in a section although it is indented no
     * deeper than the section's header, and a statement that left a section
     * whose body is not indented (or any section, in text with no indented
     * body) because the vendor's definition of that block does not take it,
     * the statement exists only at the top level, that kind of block never
     * has an indented body in the text, or a blank or comment line comes
     * before it. Absent where indentation, braces, `set` paths, XML or full
     * paths placed the statement, on a line that closes a block, and on a
     * statement after a section header without children in text that
     * indents elsewhere (see `ConfigDocument.uncertainTopLevel`). Bodies
     * whose syntax fixes the nesting but that are not indented (MikroTik
     * `/path` sections, Extreme VOSS bodies closed by `exit`, FortiGate or
     * SR OS text without indentation) are marked too.
     */
    placedBy?: 'schema';

    /**
     * Masking evidence on a statement detached from a one-line header.
     * A line offset from the child to its original header preserves masking
     * scope even when the tree is copied, sliced or shifted by an edit.
     * A possible child keeps the conservative reading of a loose statement.
     * A global serving profile owns lexical children only when its scope is clear.
     */
    lexicalScope?: number | 'possible' | 'serving';

    /**
     * The last line (numbered as `loc` numbers lines) of a statement the
     * parser joined from several lines of the text: a `set` command whose
     * quoted value runs over several lines, or an XML element whose text or
     * start tag runs over several lines (a `<member>` list, when one of its
     * members does). `loc` stays on
     * the statement's first line; the lines after it up to `lastLine` belong
     * to the statement (the document's line table calls them statement
     * lines). Absent on every other node, including a list that gathers the
     * values of several `set` commands and stands on another line than the
     * one that opened such a value.
     */
    lastLine?: number;
}
