/**
 * Browser entry for the website playground (bundled by scripts/browser-bundle.ts).
 *
 * Exported API:
 *
 *   scanConfig(content: string, vendorId?: string): ScanOutcome
 *
 *   type BrowserFinding = {
 *     ruleId: string;
 *     level: 'error' | 'warning' | 'info';
 *     message: string;
 *     docsUrl?: string;  // https://www.sentriflow.com.au/rules/<RULE-ID>/, built-in rules only
 *     loc?: { startLine: number; endLine: number };  // 0-based, as in CLI `-f json`
 *   };
 *   type ParserWarning = { code: string; lines: number[] };  // lines 1-based
 *   type ScanOutcome =
 *     | { vendor: { id: string; name: string }; confidence: 'high' | 'low';
 *         parserWarnings: ParserWarning[]; findings: BrowserFinding[];
 *         suppressed?: number }
 *     | { vendor: null; confidence: 'none'; parserWarnings: []; findings: [];
 *         reason: string };   // vendor not detected
 *
 * With no vendorId the vendor is auto-detected exactly as the CLI does, and
 * `confidence` is the detection's; a vendor chosen by hand is `'high'`.
 * `parserWarnings` are SchemaAwareParser#getWarnings() with the lines made
 * 1-based (getWarnings() numbers them like ConfigNode.loc, from 0). Only
 * failed results are returned. Rule applicability and parsing mirror the CLI.
 *
 * Inline `sentriflow-disable*` comments are applied as the CLI applies them
 * (core's parseInlineDirectives and applySuppressions); there is no suppression
 * file in the browser. `suppressed` counts the findings they hid; those are
 * not listed.
 *
 * Older releases return none of `confidence`, `parserWarnings` and `suppressed`
 * (the site can build its playground from one); the playground reads a missing
 * `confidence` as 'high', missing `parserWarnings` as [] and missing
 * `suppressed` as 0.
 */
import {
  RuleEngine,
  SchemaAwareParser,
  applySuppressions,
  parseInlineDirectives,
  detectVendorWithConfidence,
  getVendor,
  ruleAppliesToVendor,
} from '../packages/core/src/index';
import { allRules, builtInRuleDocsUrl } from '../packages/rules-default/src/index';

export interface BrowserFinding {
  ruleId: string;
  level: 'error' | 'warning' | 'info';
  message: string;
  /** Rule documentation address; built-in rules only. */
  docsUrl?: string;
  loc?: { startLine: number; endLine: number };
}

/** A non-fatal parse problem; `lines` are 1-based. */
export interface ParserWarning {
  code: string;
  lines: number[];
}

export type ScanOutcome =
  | {
      vendor: { id: string; name: string };
      /** How sure auto-detection is; a vendor chosen by hand is 'high'. */
      confidence: 'high' | 'low';
      parserWarnings: ParserWarning[];
      findings: BrowserFinding[];
      /** Findings hidden by inline `sentriflow-disable*` comments. */
      suppressed?: number;
    }
  | { vendor: null; confidence: 'none'; parserWarnings: []; findings: []; suppressed?: undefined; reason: string };

export function scanConfig(content: string, vendorId?: string): ScanOutcome {
  let vendor;
  let confidence: 'high' | 'low' = 'high';
  if (vendorId && vendorId !== 'auto') {
    vendor = getVendor(vendorId);
  } else {
    const detection = detectVendorWithConfidence(content);
    if (!detection.vendor) {
      return { vendor: null, confidence: 'none', parserWarnings: [], findings: [], reason: detection.reason };
    }
    vendor = detection.vendor;
    confidence = detection.confidence === 'low' ? 'low' : 'high';
  }
  const rules = allRules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
  const parser = new SchemaAwareParser({ vendor });
  const nodes = parser.parse(content);
  const parserWarnings = parser.getWarnings().map((w) => ({ code: w.code, lines: w.lines.map((line) => line + 1) }));
  const findings: BrowserFinding[] = [];
  const inline = parseInlineDirectives(content, vendor, { ast: nodes });
  const { kept, suppressed } = applySuppressions(new RuleEngine().run(nodes, rules), { inline });
  for (const r of kept) {
    if (r.passed) continue;
    const docsUrl = builtInRuleDocsUrl(r.ruleId);
    findings.push({
      ruleId: r.ruleId,
      level: r.level,
      message: r.message,
      ...(docsUrl !== undefined ? { docsUrl } : {}),
      ...(r.loc ? { loc: { startLine: r.loc.startLine, endLine: r.loc.endLine } } : {}),
    });
  }
  return { vendor: { id: vendor.id, name: vendor.name }, confidence, parserWarnings, findings, suppressed: suppressed.length };
}
