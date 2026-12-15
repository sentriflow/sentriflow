import { isAbortedRuleResult, type RuleResult } from '@sentriflow/core';

const abort = /^(.+:|\*{4}) (?:rule|\*{4}) (?:evaluation|\*{4}) (?:aborted|\*{4}) (?:(?:\(|\*{4})[\s\S]*(?:\);|\*{4}\)?;?)|\*{4}) (?:result|\*{4}) (?:unknown|\*{4})$/;
const runnerError = /^(?:Rule|\*{4}) (?:execution|\*{4}) (?:error:|\*{4}(?::|(?= |$)))/;
const executorError = /^(?:Rule|\*{4}) (.+) (?:failed|\*{4}) (?:to|\*{4}) (?:execute\.|\*{4}\.?) (?:Check|\*{4}) (?:rule|\*{4}) (?:implementation\.|\*{4}\.?)$/;

/** Evaluation errors describe unknown check outcomes and are excluded from finding counts. */
export function isFailedEvaluation(result: Pick<RuleResult, 'passed' | 'message' | 'ruleId' | 'level'>): boolean {
    if (result.passed !== false || result.level !== 'error') return false;
    if (isAbortedRuleResult(result) || runnerError.test(result.message)) return true;

    // The engine may mask the rule ID and message words, including adjacent punctuation.
    const abortPrefix = abort.exec(result.message)?.[1];
    if (abortPrefix === `${result.ruleId}:` || abortPrefix === '****:' || abortPrefix === '****') return true;
    const id = executorError.exec(result.message)?.[1];
    return id === result.ruleId || id === '****';
}
