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

/**
 * Compiles a DeclarativeRule into an IRule with a safe check function.
 *
 * All check types execute as native functions. `custom` checks are
 * interpreted by the restricted expression evaluator.
 */
export class SandboxedExecutor {
    private readonly evaluator: ExpressionEvaluator;

    constructor() {
        this.evaluator = createExpressionEvaluator();
    }

    /**
     * Compiles a declarative rule into an executable IRule.
     */
    compileRule(decl: DeclarativeRule): IRule {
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
     */
    private evaluate(
        check: DeclarativeCheck,
        node: ConfigNode,
        ctx: Context,
        rule: DeclarativeRule
    ): RuleResult {
        const passed = this.evaluateCondition(check, node);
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
     * Recursively evaluates a declarative check condition.
     * Returns true if the condition is satisfied.
     */
    private evaluateCondition(check: DeclarativeCheck, node: ConfigNode): boolean {
        switch (check.type) {
            case 'match':
                return new RegExp(check.pattern, check.flags).test(node.id);

            case 'not_match':
                return !new RegExp(check.pattern, check.flags).test(node.id);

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
                const matchingChildren = node.children.filter(c =>
                    c.id.toLowerCase().startsWith(check.selector.toLowerCase())
                );
                const regex = new RegExp(check.pattern, check.flags);
                return matchingChildren.some(c => regex.test(c.id));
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
                // Invalid expressions and runtime errors fail closed (false)
                return this.evaluator.evaluate(check.code, node);

            default:
                // Unknown check type - fail closed for safety
                return false;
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
