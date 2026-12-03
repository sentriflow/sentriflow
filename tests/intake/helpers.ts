// Shared by the intake tests: issue-form bodies and gitleaks reports laid out as gitleaks reports on
// the scan file (a fixed header line, the pasted config, a fixed separator line, then the canary line).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { extractSubmission } from '../../scripts/intake/extract';
import { CANARY_RULE } from '../../scripts/intake/scan-issue';

export const ROOT = join(import.meta.dir, '..', '..');
export const FIXTURES = join(ROOT, 'tests', 'fixtures', 'intake');
export const fixturePath = (name: string): string => join(FIXTURES, `${name}.json`);
export const fixtureBody = (name: string): string => {
  const event = JSON.parse(readFileSync(fixturePath(name), 'utf8')) as { issue: { body: string | null } };
  return event.issue.body ?? '';
};

export const formBody = (config: string, platform = 'Cisco IOS / IOS-XE'): string =>
  ['### Platform', '', platform, '', '### Software version', '', '17.9.4', '', '### Sanitised config', '', '```text', config, '```', '', '### Notes', '', '_No response_', '', '### Confirm', '', '- [X] ok'].join('\n');

export interface Finding {
  RuleID: string;
  StartLine: number;
  [field: string]: unknown;
}

/**
 * A gitleaks report for `body` as gitleaks writes it for the scan file: `findings` take lines of the
 * pasted config (1-based) and are moved down by the header line; the canary finding is added unless
 * `canary` is false.
 */
export function fileReport(body: string, findings: Finding[] = [], canary = true): Finding[] {
  const extracted = extractSubmission(body);
  const lines = extracted.ok ? extracted.config.split('\n').length : 0;
  const shifted = findings.map((f) => ({ ...f, StartLine: f.StartLine + 1 }));
  return canary ? [...shifted, { RuleID: CANARY_RULE, StartLine: lines + 3, Match: 'REDACTED', Secret: 'REDACTED' }] : shifted;
}
