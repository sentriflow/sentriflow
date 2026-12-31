import * as path from 'node:path';
import * as vscode from 'vscode';
import { maskSecretText } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import type { InputFile, ReportInput } from '../../../reports/src/model';
import { incompleteRuleResult, type evaluateBulkFile } from '../services/bulkEvaluation';

declare const __CORE_VERSION__: string;

const builtInRules = new Set(allRules);

type Finding = InputFile['results'][number];
type Guidance = NonNullable<ReturnType<NonNullable<ReportInput['guidance']>>>;
interface RuleDetails {
  readonly trusted: boolean;
  readonly guidance?: Guidance;
}

export interface BulkFileEvidence {
  readonly results: Finding[];
  readonly rules: Map<string, RuleDetails>;
}

function addBulkFinding(evidence: BulkFileEvidence, result: RuleResult, rule: IRule | undefined): void {
  const { passed, ruleId, message, level, absent, loc, remediation } = result;
  // The core engine masks the result before suppression and diagnostic filtering.
  // Copy only the fields the report needs.
  evidence.results.push(Object.freeze({
    passed,
    ruleId,
    message,
    level,
    absent,
    loc: loc && Object.freeze({ startLine: loc.startLine }),
    remediation,
  }));

  if (!evidence.rules.has(ruleId)) {
    const description = rule?.metadata.description;
    const title = description && maskSecretText(description);
    const recommendation = rule?.metadata.remediation;
    evidence.rules.set(ruleId, {
      trusted: rule !== undefined && builtInRules.has(rule),
      guidance: Object.freeze({
        title,
        remediation: recommendation && maskSecretText(recommendation),
      }),
    });
  }
}

export function captureBulkEvidence(
  evaluation: Pick<ReturnType<typeof evaluateBulkFile>, 'findings' | 'ruleFor'>,
  validLine: (line: number) => boolean,
): BulkFileEvidence {
  const evidence: BulkFileEvidence = { results: [], rules: new Map() };
  for (const result of evaluation.findings) {
    if (incompleteRuleResult(result)) continue;
    // Reports can keep findings whose location cannot be shown in Problems.
    const finding = result.loc && !validLine(result.loc.startLine) ? { ...result, loc: undefined } : result;
    addBulkFinding(evidence, finding, evaluation.ruleFor(result.ruleId));
  }
  return evidence;
}

function safeRelativePath(candidate: string): string | undefined {
  const normalized = candidate.replace(/\\/g, '/');
  const segments = normalized.split('/');
  if (/^[a-z][a-z\d+.-]*:/i.test(normalized) || segments.some((segment) => !segment || segment === '.' || segment === '..')) {
    return undefined;
  }
  // Remove control and direction characters from exported path labels.
  // eslint-disable-next-line no-control-regex
  return normalized.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069:]/g, '_');
}

/** A report projection owned by a single bulk scan. */
export class BulkAssessment {
  private readonly files: InputFile[] = [];
  private readonly paths = new Set<string>();
  private readonly rules = new Map<string, RuleDetails>();

  addFile(uri: vscode.Uri, details: Omit<InputFile, 'name' | 'path'>, folderPath?: string, evidence?: BulkFileEvidence): void {
    // Inside the workspace, use its root-qualified path. For external selections,
    // prefer the path within the selected folder and fall back to the filename.
    const base = safeRelativePath(vscode.workspace.asRelativePath(uri, true))
      ?? (folderPath ? safeRelativePath(folderPath) : undefined)
      ?? safeRelativePath(path.posix.basename(uri.path))
      ?? 'Configuration';
    let label = base;
    for (let i = 2; this.paths.has(label.toLowerCase()); i++) {
      const extension = path.posix.extname(base);
      label = `${base.slice(0, base.length - extension.length)} (${i})${extension}`;
    }
    this.paths.add(label.toLowerCase());
    this.files.push(Object.freeze({
      ...details,
      name: label,
      path: label,
      results: Object.freeze(details.results),
    }));

    if (evidence) {
      for (const [id, detail] of evidence.rules) {
        const previous = this.rules.get(id);
        if (!previous) {
          this.rules.set(id, detail);
        } else if (previous.trusted !== detail.trusted) {
          // A custom override and a built-in rule can share an ID across scans.
          this.rules.set(id, { trusted: false });
        }
      }
    }
  }

  finish(discoveryFailures: number, categoryFiltered: boolean, layoutExcluded = 0): ReportInput {
    const trustedRuleIds = new Set<string>();
    const guidance = new Map<string, Guidance>();
    for (const [id, details] of this.rules) {
      if (details.trusted) trustedRuleIds.add(id);
      if (details.guidance) guidance.set(id, details.guidance);
    }
    return Object.freeze({
      files: Object.freeze([...this.files]),
      generatedAt: new Date().toISOString(),
      version: typeof __CORE_VERSION__ === 'undefined' ? 'unknown' : __CORE_VERSION__,
      guidance: (id: string) => guidance.get(id),
      trustedRuleIds,
      discoveryWarnings: discoveryFailures,
      ...(layoutExcluded ? {layoutExcluded} : {}),
      categoryFiltered,
    });
  }
}
