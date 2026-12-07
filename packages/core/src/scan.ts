// packages/core/src/scan.ts
//
// The scan pipeline: detect the vendor, parse, run the rules, apply
// suppressions. Every product path (the CLI, the playground, the editor)
// calls scan() or scanDocument() instead of building these steps by hand.
// No platform imports: reading files and finding suppression files is the
// caller's job.

import { SchemaAwareParser } from './parser/SchemaAwareParser';
import type { ParseWarning } from './parser/SchemaAwareParser';
import type { VendorSchema } from './parser/VendorSchema';
import { detectVendorWithConfidence } from './parser/vendors';
import type { VendorDetectionResult } from './parser/vendors';
import { RuleEngine } from './engine/Runner';
import { ConfigDocument } from './engine/document';
import type { IRule, RuleResult } from './types/IRule';
import { ruleAppliesToVendor } from './validation/rule-validation';
import { applySuppressions } from './suppressions/apply';
import { parseInlineDirectives } from './suppressions/inline';
import type { ParsedInlineDirectives, SuppressedResult, SuppressionFileEntry } from './suppressions/types';
import { SentriflowError } from './errors';

/** The rules a scan runs, per vendor. */
export interface RuleSource {
  /** The rules for a vendor, in run order. Return the same array for the same vendor, so an engine keeps its index. */
  forVendor(vendorId: string): readonly IRule[];
}

/**
 * A rule list that hands out one filtered list per vendor
 * ({@link ruleAppliesToVendor}), the same array every time.
 */
export class RuleSet implements RuleSource {
  private readonly rules: readonly IRule[];
  private readonly byVendor = new Map<string, readonly IRule[]>();

  constructor(rules: readonly IRule[]) {
    this.rules = [...rules];
  }

  forVendor(vendorId: string): readonly IRule[] {
    let list = this.byVendor.get(vendorId);
    if (!list) {
      list = Object.freeze(this.rules.filter((rule) => ruleAppliesToVendor(rule, vendorId)));
      this.byVendor.set(vendorId, list);
    }
    return list;
  }
}

/** The suppressions a scan applies. */
export interface ScanSuppressions {
  /** Honour inline `sentriflow-` directives (default true). */
  inline?: boolean;
  /** Upper-case ids of every rule the caller can run; a directive naming another id gets a warning. */
  knownRuleIds?: ReadonlySet<string>;
  /** Active entries of a suppression file. */
  file?: SuppressionFileEntry[];
  /** Path of the scanned file relative to the suppression file's directory; file entries apply only when it is set. */
  filePath?: string;
}

export interface ScanOptions {
  rules: RuleSource;
  /** The vendor, or 'auto' (the default) to detect it from the text. */
  vendor?: VendorSchema | 'auto';
  /** An engine to reuse across scans (it keeps one index per rule list). */
  engine?: RuleEngine;
  /** 'snippet' for part of a configuration (an editor selection). */
  source?: 'base' | 'snippet';
  /** Line number of the text's first line (for a snippet). */
  startLine?: number;
  /** Builds the document in place of the plain parse (an incremental parser, say). */
  parse?: (text: string, vendor: VendorSchema) => ConfigDocument;
  /** The suppressions to apply (default: inline directives only); false keeps every result. */
  suppressions?: ScanSuppressions | false;
}

export interface ScanResult {
  detection: VendorDetectionResult;
  /** The parsed configuration, or null when no vendor was found. */
  document: ConfigDocument | null;
  /** The results kept, in engine order. */
  results: RuleResult[];
  suppressed: SuppressedResult[];
  /** The parser's warnings. */
  warnings: readonly ParseWarning[];
  /** Problems with inline directives (`line N: …`). */
  directiveWarnings: string[];
}

/**
 * Scans a configuration text: detects the vendor (unless given), parses,
 * runs the rules for that vendor and applies suppressions. With no vendor
 * found, `document` is null and every list is empty.
 */
export function scan(text: string, options: ScanOptions): ScanResult {
  const given = options.vendor && options.vendor !== 'auto' ? options.vendor : undefined;
  const detection: VendorDetectionResult = given
    ? { vendor: given, confidence: 'high', reason: 'vendor set by the caller' }
    : detectVendorWithConfidence(text);
  const vendor = detection.vendor;
  if (!vendor) {
    return { detection, document: null, results: [], suppressed: [], warnings: [], directiveWarnings: [] };
  }
  let document: ConfigDocument;
  if (options.parse) {
    document = options.parse(text, vendor);
  } else {
    const parser = new SchemaAwareParser({ vendor, source: options.source, startLine: options.startLine });
    document = ConfigDocument.from({
      roots: parser.parse(text),
      text,
      vendor: parser.getVendor(),
      inputFormat: parser.getInputFormat(),
      warnings: parser.getWarnings(),
    });
  }
  return { detection, ...scanDocument(document, options) };
}

/**
 * Runs the rules on a document you already hold and applies suppressions.
 * The document must have its vendor and, for inline directives, its text.
 */
export function scanDocument(
  doc: ConfigDocument,
  options: Pick<ScanOptions, 'rules' | 'engine' | 'suppressions'>
): Omit<ScanResult, 'detection'> {
  const vendor = doc.vendor;
  if (!vendor) throw new SentriflowError('SCAN_NO_VENDOR', 'scanDocument needs a document with its vendor');
  const engine = options.engine ?? new RuleEngine();
  const all = engine.run(doc, options.rules.forVendor(vendor.id));
  const warnings = doc.warnings ?? [];
  const suppressions = options.suppressions ?? {};
  if (suppressions === false) {
    return { document: doc, results: all, suppressed: [], warnings, directiveWarnings: [] };
  }
  let inline: ParsedInlineDirectives | undefined;
  if (suppressions.inline !== false) {
    if (doc.text === undefined) {
      throw new SentriflowError('SCAN_NO_TEXT', 'scanDocument needs the document text for inline directives');
    }
    inline = parseInlineDirectives(doc.text, vendor, { ast: doc.roots, knownRuleIds: suppressions.knownRuleIds });
  }
  const { kept, suppressed } = applySuppressions(all, {
    inline,
    file: suppressions.file,
    filePath: suppressions.filePath,
    sourceText: doc.text,
  });
  return {
    document: doc,
    results: kept,
    suppressed,
    warnings,
    directiveWarnings: inline ? [...inline.warnings] : [],
  };
}
