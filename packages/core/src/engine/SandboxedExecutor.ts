// packages/core/src/engine/SandboxedExecutor.ts

/**
 * SEC-001: Executor for Declarative Rules
 *
 * Evaluates declarative rules natively, without executing arbitrary
 * JavaScript. `custom` checks are evaluated with the restricted JSON-rule
 * expression language (see json-rules/ExpressionInterpreter.ts): no `vm`,
 * `eval` or `Function`, and no access to host built-ins.
 */

import type { ConfigNode } from '../types/ConfigNode';
import type { Context } from '../types/IRule';
import type { IRule, RuleResult, RuleVendor } from '../types/IRule';
import type { DeclarativeRule, DeclarativeCheck } from '../types/DeclarativeRule';
import { type ExpressionEvaluator, createExpressionEvaluator } from '../json-rules/ExpressionEvaluator';
import { compileRulePattern, testRulePattern } from '../json-rules/SafeRegex';
import { RuleCompileError, abortedRuleResult } from '../json-rules/RuleErrors';

/**
 * Compiles a DeclarativeRule into an IRule with a safe check function.
 *
 * All check types execute as native functions. `custom` checks are
 * interpreted by the restricted expression evaluator.
 */
export class SandboxedExecutor {
    private readonly evaluator: ExpressionEvaluator;
    /** Compiled patterns; an Error marks an invalid or unsafe pattern. */
    private readonly regexCache = new Map<string, RegExp | Error>();

    constructor() {
        this.evaluator = createExpressionEvaluator();
    }

    /**
     * Compiles a declarative rule into an executable IRule.
     * @throws RuleCompileError if the rule uses an invalid or unsafe regex,
     *         an invalid `custom` expression or an unknown check type
     */
    compileRule(decl: DeclarativeRule): IRule {
        this.prepareCondition(decl.check, decl.id, '/check');
        return {
            id: decl.id,
            selector: decl.selector,
            vendor: decl.vendor as RuleVendor | RuleVendor[] | undefined,
            metadata: decl.metadata,
            check: (node: ConfigNode, ctx: Context): RuleResult => {
                return this.evaluate(decl.check, node, ctx, decl);
            },
        };
    }

    /**
     * Evaluates a declarative check condition against a node.
     * A failed evaluation has no pass/fail answer: it is reported as aborted,
     * whatever the polarity of the enclosing conditions.
     */
    private evaluate(
        check: DeclarativeCheck,
        node: ConfigNode,
        ctx: Context,
        rule: DeclarativeRule
    ): RuleResult {
        let passed: boolean;
        try {
            passed = this.evaluateCondition(check, node);
        } catch (error) {
            return abortedRuleResult(rule.id, node, error, node.loc);
        }
        return {
            passed,
            message: passed
                ? `${rule.id}: Check passed`
                : `${rule.id}: Check failed - ${rule.metadata.remediation ?? 'See rule documentation'}`,
            ruleId: rule.id,
            nodeId: node.id,
            level: rule.metadata.level,
            loc: node.loc,
        };
    }

    /**
     * Get a compiled rule pattern.
     * @throws for invalid or unsafe patterns (the rejection is cached too)
     */
    private getRegex(pattern: string, flags: string | undefined): RegExp {
        const key = `${pattern}::${flags ?? ''}`;
        let regex = this.regexCache.get(key);
        if (regex === undefined) {
            try {
                regex = compileRulePattern(pattern, flags);
            } catch (error) {
                regex = error instanceof Error ? error : new Error(String(error));
            }
            this.regexCache.set(key, regex);
        }
        if (regex instanceof Error) {
            throw regex;
        }
        return regex;
    }

    /**
     * Validate everything in a condition tree that can be checked without a
     * node: regex patterns, `custom` expressions and check types.
     * @throws RuleCompileError naming the rule and the failing condition
     */
    private prepareCondition(check: DeclarativeCheck, ruleId: string, path: string): void {
        const fail = (detail: string): never => {
            throw new RuleCompileError(ruleId, path, detail);
        };
        switch (check.type) {
            case 'match':
            case 'not_match':
            case 'child_matches':
                try {
                    this.getRegex(check.pattern, check.flags);
                } catch (error) {
                    fail(`invalid or unsafe regex: ${error instanceof Error ? error.message : String(error)}`);
                }
                return;
            case 'custom':
                try {
                    this.evaluator.validate(check.code);
                } catch (error) {
                    fail(`invalid expression: ${error instanceof Error ? error.message : String(error)}`);
                }
                return;
            case 'and':
            case 'or':
                check.conditions.forEach((condition, i) => {
                    this.prepareCondition(condition, ruleId, `${path}/conditions/${i}`);
                });
                return;
            case 'not':
                this.prepareCondition(check.condition, ruleId, `${path}/condition`);
                return;
            case 'contains':
            case 'not_contains':
            case 'child_exists':
            case 'child_not_exists':
            case 'child_contains':
                return;
            default:
                fail(`unknown check type '${String((check as { type?: unknown }).type)}'`);
        }
    }

    /**
     * Recursively evaluates a declarative check condition.
     * Returns true if the condition is satisfied.
     * @throws if the evaluation fails (runtime error or resource limit)
     */
    private evaluateCondition(check: DeclarativeCheck, node: ConfigNode): boolean {
        switch (check.type) {
            case 'match':
                return testRulePattern(this.getRegex(check.pattern, check.flags), node.id);

            case 'not_match':
                return !testRulePattern(this.getRegex(check.pattern, check.flags), node.id);

            case 'contains':
                return node.id.includes(check.text);

            case 'not_contains':
                return !node.id.includes(check.text);

            case 'child_exists':
                return node.children.some(c =>
                    c.id.toLowerCase().startsWith(check.selector.toLowerCase())
                );

            case 'child_not_exists':
                return !node.children.some(c =>
                    c.id.toLowerCase().startsWith(check.selector.toLowerCase())
                );

            case 'child_matches': {
                const regex = this.getRegex(check.pattern, check.flags);
                const matchingChildren = node.children.filter(c =>
                    c.id.toLowerCase().startsWith(check.selector.toLowerCase())
                );
                return matchingChildren.some(c => testRulePattern(regex, c.id));
            }

            case 'child_contains': {
                const containsChildren = node.children.filter(c =>
                    c.id.toLowerCase().startsWith(check.selector.toLowerCase())
                );
                return containsChildren.some(c => c.id.includes(check.text));
            }

            case 'and':
                return check.conditions.every(c => this.evaluateCondition(c, node));

            case 'or':
                return check.conditions.some(c => this.evaluateCondition(c, node));

            case 'not':
                return !this.evaluateCondition(check.condition, node);

            case 'custom':
                return this.evaluator.evaluate(check.code, node);

            default:
                // Rejected at compile time; reaching this means the rule was altered
                throw new Error(`Unknown check type '${String((check as { type?: unknown }).type)}'`);
        }
    }
}

/**
 * Creates a SandboxedExecutor instance.
 * Use this for compiling declarative rules.
 */
export function createSandboxedExecutor(): SandboxedExecutor {
    return new SandboxedExecutor();
}
