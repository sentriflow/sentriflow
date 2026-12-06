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
 *   type ParserWarning = { code: string; message: string; lines: number[] };  // lines 1-based
 *   type DirectiveWarning = { message: string; lines: number[] };  // lines 1-based
 *   type ScanOutcome =
 *     | { vendor: { id: string; name: string }; confidence: 'high' | 'low';
 *         parserWarnings: ParserWarning[]; directiveWarnings: DirectiveWarning[];
 *         findings: BrowserFinding[]; suppressed?: number }
 *     | { vendor: null; confidence: 'none'; parserWarnings: []; directiveWarnings: [];
 *         findings: []; reason: string };   // vendor not detected
 *
 * With no vendorId the vendor is auto-detected exactly as the CLI does, and
 * `confidence` is the detection's; a vendor chosen by hand is `'high'`.
 * `parserWarnings` are SchemaAwareParser#getWarnings() with the lines made
 * 1-based (getWarnings() numbers them like ConfigNode.loc, from 0); `message`
 * is core's text, the one the CLI prints, which names lines from 1 and tells
 * the cases of one code apart (a guessed banner from another unterminated
 * block). Only
 * failed results are returned. Rule applicability and parsing mirror the CLI.
 *
 * Inline `sentriflow-disable*` comments are applied as the CLI applies them
 * (core's parseInlineDirectives and applySuppressions); there is no suppression
 * file in the browser. `suppressed` counts the findings they hid; those are
 * not listed. `directiveWarnings` are the warnings parseInlineDirectives
 * returns for malformed or misplaced directives and for rule ids that no
 * built-in rule has, the ones the CLI prints: core words each as
 * "line N: ...", split here into `lines: [N]` and the `message` that follows.
 *
 * Older releases return none of `confidence`, `parserWarnings`,
 * `directiveWarnings` and `suppressed`, nor a parser warning's `message` (the
 * site can build its playground from one); the playground reads a missing
 * `confidence` as 'high', missing `parserWarnings` and `directiveWarnings` as
 * [] and missing `suppressed` as 0, and lists a warning without `message` by
 * its lines.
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
  /** Core's text, as the CLI prints it; it names lines from 1. */
  message: string;
  lines: number[];
}

/** A malformed or misplaced inline directive; `lines` are 1-based. */
export interface DirectiveWarning {
  message: string;
  lines: number[];
}

export type ScanOutcome =
  | {
      vendor: { id: string; name: string };
      /** How sure auto-detection is; a vendor chosen by hand is 'high'. */
      confidence: 'high' | 'low';
      parserWarnings: ParserWarning[];
      directiveWarnings: DirectiveWarning[];
      findings: BrowserFinding[];
      /** Findings hidden by inline `sentriflow-disable*` comments. */
      suppressed?: number;
    }
  | { vendor: null; confidence: 'none'; parserWarnings: []; directiveWarnings: []; findings: []; suppressed?: undefined; reason: string };

/** Upper-case ids of the built-in rules, for unknown ids in inline directives. */
const KNOWN_RULE_IDS: ReadonlySet<string> = new Set(allRules.map((r) => r.id.toUpperCase()));

/** Core words every inline-directive warning "line N: message" (N 1-based). */
function directiveWarning(text: string): DirectiveWarning {
  const m = /^line (\d+): ([\s\S]*)$/.exec(text);
  return m?.[1] && m[2] !== undefined ? { message: m[2], lines: [Number(m[1])] } : { message: text, lines: [] };
}

export function scanConfig(content: string, vendorId?: string): ScanOutcome {
  let vendor;
  let confidence: 'high' | 'low' = 'high';
  if (vendorId && vendorId !== 'auto') {
    vendor = getVendor(vendorId);
  } else {
    const detection = detectVendorWithConfidence(content);
    if (!detection.vendor) {
      return { vendor: null, confidence: 'none', parserWarnings: [], directiveWarnings: [], findings: [], reason: detection.reason };
    }
    vendor = detection.vendor;
    confidence = detection.confidence === 'low' ? 'low' : 'high';
  }
  const rules = allRules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
  const parser = new SchemaAwareParser({ vendor });
  const nodes = parser.parse(content);
  const parserWarnings = parser
    .getWarnings()
    .map((w) => ({ code: w.code, message: w.message, lines: w.lines.map((line) => line + 1) }));
  const findings: BrowserFinding[] = [];
  // every built-in rule of every vendor: a directive for another platform's rule is not a typo
  const inline = parseInlineDirectives(content, vendor, { ast: nodes, knownRuleIds: KNOWN_RULE_IDS });
  const directiveWarnings = inline.warnings.map(directiveWarning);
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
  return { vendor: { id: vendor.id, name: vendor.name }, confidence, parserWarnings, directiveWarnings, findings, suppressed: suppressed.length };
}
