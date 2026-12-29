import type { IRule, RuleResult, ScanOptions, ScanResult } from '@sentriflow/core';
import { isFailedEvaluation } from '../../../reports/src/evaluation';
import { getState } from '../state/context';
import { ruleSource } from './ruleManager';

export function incompleteRuleResult(result: RuleResult): boolean {
  return typeof result.passed !== 'boolean' || isFailedEvaluation(result);
}

type EvaluationOptions = Pick<ScanOptions, 'rules' | 'engine' | 'suppressions'>;

/** Evaluate either fresh text or an existing parse with the Explorer scan's active rules. */
export function evaluateBulkFile(
  run: (options: EvaluationOptions) => Omit<ScanResult, 'detection'>,
  suppressions: EvaluationOptions['suppressions'],
  categoryFilter: string | undefined,
) {
  const { engine } = getState();
  const rules = ruleSource();
  const executor = engine.getExecutor();
  let selectedRules: readonly IRule[] = [];
  let timeoutsBefore = 0;
  let hadDisabledRules = false;
  const timeoutCount = (): number => executor
    ? selectedRules.reduce((total, rule) => total + executor.getTimeoutCount(rule.id), 0)
    : 0;

  const scan = run({
    rules: {
      forVendor(vendorId) {
        selectedRules = rules.forVendor(vendorId);
        hadDisabledRules = executor !== null && selectedRules.some((rule) => executor.isDisabled(rule.id));
        // Core tracks timeouts even when a check returns a result.
        timeoutsBefore = timeoutCount();
        return selectedRules;
      },
    },
    engine,
    suppressions,
  });
  const scanRules = new Map(selectedRules.map((rule) => [rule.id, rule]));
  const matchesCategory = (rule: IRule | undefined): boolean => {
    if (!categoryFilter) return true;
    const categories = rule?.category;
    return Array.isArray(categories) ? categories.includes(categoryFilter) : categories === categoryFilter;
  };
  const evaluationIncomplete = !selectedRules.some(matchesCategory) || hadDisabledRules || timeoutCount() > timeoutsBefore
    || scan.results.some(incompleteRuleResult) || scan.suppressed.some(({ result }) => incompleteRuleResult(result));
  const ruleFor = (id: string): IRule | undefined => scanRules.get(id);
  const inScope = (result: RuleResult): boolean => !result.passed && matchesCategory(ruleFor(result.ruleId));
  return {
    ...scan,
    evaluationIncomplete,
    ruleFor,
    findings: scan.results.filter(inScope),
    suppressedFindings: scan.suppressed.filter(({ result }) => inScope(result) && !incompleteRuleResult(result)).length,
  };
}
