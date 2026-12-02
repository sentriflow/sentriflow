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
 *   type ScanOutcome =
 *     | { vendor: { id: string; name: string }; findings: BrowserFinding[] }
 *     | { vendor: null; findings: []; reason: string };   // vendor not detected
 *
 * With no vendorId the vendor is auto-detected exactly as the CLI does. Only
 * failed results are returned. Rule applicability and parsing mirror the CLI.
 */
import {
  RuleEngine,
  SchemaAwareParser,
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

export type ScanOutcome =
  | { vendor: { id: string; name: string }; findings: BrowserFinding[] }
  | { vendor: null; findings: []; reason: string };

export function scanConfig(content: string, vendorId?: string): ScanOutcome {
  let vendor;
  if (vendorId && vendorId !== 'auto') {
    vendor = getVendor(vendorId);
  } else {
    const detection = detectVendorWithConfidence(content);
    if (!detection.vendor) return { vendor: null, findings: [], reason: detection.reason };
    vendor = detection.vendor;
  }
  const rules = allRules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
  const nodes = new SchemaAwareParser({ vendor }).parse(content);
  const findings: BrowserFinding[] = [];
  for (const r of new RuleEngine().run(nodes, rules)) {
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
  return { vendor: { id: vendor.id, name: vendor.name }, findings };
}
