// packages/core/src/json-rules/RuleErrors.ts

/**
 * Errors and results shared by the JSON rule compiler and the declarative
 * rule executor.
 */

import type { ConfigNode } from '../types/ConfigNode';
import type { RuleResult } from '../types/IRule';
import { ExpressionLimitError } from './ExpressionInterpreter';

/**
 * A rule definition that cannot be compiled: an invalid or unsafe regex, an
 * unknown helper, an invalid expression or an unknown check type. Raised at
 * load time, so authoring errors surface once instead of on every node.
 */
export class RuleCompileError extends Error {
    constructor(
        readonly ruleId: string,
        readonly path: string,
        readonly detail: string
    ) {
        super(`Rule ${ruleId}: ${path}: ${detail}`);
        this.name = 'RuleCompileError';
    }
}

/** Longest error detail copied into an aborted result's message. */
const MAX_DETAIL_LENGTH = 200;

/** Text between the rule id and the reason in an aborted result's message. */
const ABORTED_MARKER = ': rule evaluation aborted (';

/**
 * True when `result` was produced by {@link abortedRuleResult}: the rule's
 * evaluation failed and its outcome is unknown. Lets callers count aborted
 * evaluations as errors rather than as findings.
 */
export function isAbortedRuleResult(
    result: Pick<RuleResult, 'passed' | 'message' | 'ruleId'>
): boolean {
    return !result.passed && result.message.startsWith(`${result.ruleId}${ABORTED_MARKER}`);
}

/**
 * Result for a rule whose evaluation was aborted (resource limit, runtime
 * error, helper exception). The check's outcome is unknown, so it is reported
 * as an error-level failure, whatever the polarity of the enclosing
 * `and` / `or` / `not` conditions.
 */
export function abortedRuleResult(
    ruleId: string,
    node: ConfigNode,
    error: unknown,
    loc: RuleResult['loc']
): RuleResult {
    let reason: string;
    if (error instanceof ExpressionLimitError) {
        reason = 'resource limit';
    } else {
        const detail = error instanceof Error ? error.message : String(error);
        reason = `runtime error: ${detail.slice(0, MAX_DETAIL_LENGTH)}`;
    }
    return {
        passed: false,
        message: `${ruleId}${ABORTED_MARKER}${reason}); result unknown`,
        ruleId,
        nodeId: node.id,
        level: 'error',
        loc,
    };
}
