import { createHash } from 'node:crypto';
import type { IRule } from '@sentriflow/core';
import { ruleFingerprint } from './parallel/protocol';

interface ScanPolicy {
  cliVersion: string;
  coreVersion: string;
  bundledRulesVersion: string;
  vendor: string;
  failOn: string;
  gateRuleIds?: string[];
  configMode: 'disabled' | 'explicit' | 'discovered';
}

export interface ScanProvenance extends ScanPolicy {
  /** Identity of the selected rule IDs and severities. This does not hash their implementations. */
  ruleSelection: { count: number; sha256: string };
}

export function ruleSelectionIdentity(rules: readonly IRule[]): ScanProvenance['ruleSelection'] {
  const selection = ruleFingerprint(rules).sort();
  return {
    count: selection.length,
    sha256: createHash('sha256').update(JSON.stringify(selection)).digest('hex'),
  };
}

export function scanProvenance(policy: ScanPolicy, rules: readonly IRule[]): ScanProvenance {
  return { ...policy, ruleSelection: ruleSelectionIdentity(rules) };
}

export function withHumanProvenance(report: string, provenance: ScanProvenance | undefined): string {
  if (!provenance) return report;
  const { cliVersion, coreVersion, bundledRulesVersion, vendor, failOn, configMode, ruleSelection } = provenance;
  return report + '\n' + [
    `SentriFlow ${cliVersion} (core ${coreVersion}, bundled rules ${bundledRulesVersion})`,
    `Vendor selection: ${vendor} · Fail on: ${failOn} · Config: ${configMode}`,
    ...(provenance.gateRuleIds ? [`Enforced rule IDs: ${provenance.gateRuleIds.join(', ')}`] : []),
    `Rule selection: ${ruleSelection.count} · SHA-256: ${ruleSelection.sha256}`,
  ].join('\n');
}
