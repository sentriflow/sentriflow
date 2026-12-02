// packages/core/src/json-rules/JsonRuleCompiler.ts

/**
 * JSON Rule Compiler
 *
 * Compiles JSON rule definitions into executable IRule objects.
 * Supports all check types including helper invocation and expression evaluation.
 */

import type { ConfigNode } from '../types/ConfigNode';
import type { IRule, Context, RuleResult } from '../types/IRule';
import { isJsonLocate, type JsonRule, type JsonCheck, type JsonArgValue } from './types';
import {
    type HelperRegistry,
    type HelperFunction,
    getHelperRegistry,
    resolveHelper,
} from './HelperRegistry';
import { ExpressionEvaluator, createExpressionEvaluator } from './ExpressionEvaluator';
import { locOf } from '../helpers/common/locations';
import { compileRulePattern, testRulePattern } from './SafeRegex';
import { RuleCompileError, abortedRuleResult } from './RuleErrors';

/**
 * Options for the JSON rule compiler.
 */
export interface JsonRuleCompilerOptions {
    /** Custom helper registry (uses default if not provided) */
    registry?: HelperRegistry;
    /**
     * Parse and validate expressions at rule load time (default: true).
     * When false, an invalid expression is only detected when it runs, and
     * its result is reported as an aborted evaluation.
     */
    precompileExpressions?: boolean;
}

/** A rule's `locate`, normalised at compile time. */
interface CompiledLocate {
    /** Lower-cased selector prefix */
    selector: string;
    where?: JsonCheck;
}

/**
 * Compiles JSON rules into executable IRule objects.
 */
export class JsonRuleCompiler {
    private readonly registry: HelperRegistry;
    private readonly evaluator: ExpressionEvaluator;
    private readonly precompileExpressions: boolean;
    /** Compiled patterns; an Error marks an invalid or unsafe pattern. */
    private readonly regexCache: Map<string, RegExp | Error> = new Map();

    constructor(options: JsonRuleCompilerOptions = {}) {
        this.registry = options.registry ?? getHelperRegistry();
        this.evaluator = createExpressionEvaluator(this.registry);
        this.precompileExpressions = options.precompileExpressions ?? true;
    }

    /**
     * Get a cached regex or create and cache a new one.
     * @throws for invalid or unsafe patterns (the rejection is cached too)
     */
    private getRegex(pattern: string, flags?: string): RegExp {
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
     * Format a message template by replacing placeholders.
     */
    private formatMessage(template: string, nodeId: string, ruleId: string): string {
        return template.replaceAll('{nodeId}', nodeId).replaceAll('{ruleId}', ruleId);
    }

    /**
     * Get children matching a selector (case-insensitive prefix match).
     */
    private getMatchingChildren(node: ConfigNode, selector: string): ConfigNode[] {
        const selectorLower = selector.toLowerCase();
        return node.children.filter((child) =>
            child.id.toLowerCase().startsWith(selectorLower)
        );
    }

    /**
     * Compile a JSON rule into an executable IRule.
     *
     * @param jsonRule The JSON rule definition
     * @returns An executable IRule object
     * @throws RuleCompileError if the rule uses an invalid or unsafe regex,
     *         an unknown helper, an invalid expression or an unknown check type
     */
    compile(jsonRule: JsonRule): IRule {
        this.prepareCheck(jsonRule.check, jsonRule.id, '/check');
        const locate = this.prepareLocate(jsonRule);

        return {
            id: jsonRule.id,
            selector: jsonRule.selector,
            vendor: jsonRule.vendor,
            category: jsonRule.category,
            metadata: jsonRule.metadata,
            check: (node: ConfigNode, _ctx: Context): RuleResult => {
                // Check defines failure conditions - invert to get pass status.
                // A failed evaluation has no pass/fail answer: report it as
                // aborted, whatever the polarity of the enclosing conditions.
                // A failure is reported at the located descendant, if any.
                let passed: boolean;
                let reported = node;
                try {
                    passed = !this.evaluateCheck(jsonRule.check, node);
                    if (!passed && locate) {
                        reported = this.locateNode(node, locate) ?? node;
                    }
                } catch (error) {
                    return abortedRuleResult(jsonRule.id, node, error, locOf(node));
                }

                // Format message with placeholders
                const template = passed
                    ? (jsonRule.successMessage ?? `${jsonRule.id}: Check passed`)
                    : (jsonRule.failureMessage ?? jsonRule.metadata.description ?? `${jsonRule.id}: Check failed`);
                const message = this.formatMessage(template, node.id, jsonRule.id);

                return {
                    passed,
                    message,
                    ruleId: jsonRule.id,
                    nodeId: reported.id,
                    level: passed ? 'info' : jsonRule.metadata.level,
                    loc: locOf(reported),
                    remediation: passed ? undefined : jsonRule.metadata.remediation,
                };
            },
        };
    }

    /**
     * Compile multiple JSON rules.
     *
     * @param jsonRules Array of JSON rule definitions
     * @returns Array of executable IRule objects
     */
    compileAll(jsonRules: JsonRule[]): IRule[] {
        return jsonRules.map((rule) => this.compile(rule));
    }

    /**
     * Validate and normalise a rule's `locate` field.
     * @throws RuleCompileError for a malformed locate or an invalid `where` check
     */
    private prepareLocate(jsonRule: JsonRule): CompiledLocate | undefined {
        const locate: unknown = jsonRule.locate;
        if (locate === undefined) return undefined;
        if (!isJsonLocate(locate)) {
            throw new RuleCompileError(
                jsonRule.id,
                '/locate',
                'expected a non-empty selector string without leading or trailing whitespace, or { selector, where? }'
            );
        }
        if (typeof locate === 'string') {
            return { selector: locate.toLowerCase() };
        }
        if (locate.where !== undefined) {
            this.prepareCheck(locate.where, jsonRule.id, '/locate/where');
        }
        return { selector: locate.selector.toLowerCase(), where: locate.where };
    }

    /**
     * Find the first descendant of `node` (depth-first, document order) whose
     * id starts with the locate selector and, with `where`, satisfies it.
     */
    private locateNode(node: ConfigNode, locate: CompiledLocate): ConfigNode | undefined {
        const stack: ConfigNode[] = [...node.children].reverse();
        let candidate = stack.pop();
        while (candidate) {
            if (
                candidate.id.toLowerCase().startsWith(locate.selector) &&
                (locate.where === undefined || this.evaluateCheck(locate.where, candidate))
            ) {
                return candidate;
            }
            for (let i = candidate.children.length - 1; i >= 0; i--) {
                const child = candidate.children[i];
                if (child) stack.push(child);
            }
            candidate = stack.pop();
        }
        return undefined;
    }

    /**
     * Compile and validate everything in a check tree that can be checked
     * without a node: regex patterns, helper names, expressions (when
     * precompileExpressions is set) and check types.
     * @throws RuleCompileError naming the rule and the failing check
     */
    private prepareCheck(check: JsonCheck, ruleId: string, path: string): void {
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
            case 'helper':
                if (!resolveHelper(this.registry, check.helper)) {
                    fail(`unknown helper '${check.helper}'`);
                }
                return;
            case 'expr':
                if (this.precompileExpressions) {
                    try {
                        this.evaluator.validate(check.expr);
                    } catch (error) {
                        fail(`invalid expression: ${error instanceof Error ? error.message : String(error)}`);
                    }
                }
                return;
            case 'and':
            case 'or':
                check.conditions.forEach((condition, i) => {
                    this.prepareCheck(condition, ruleId, `${path}/conditions/${i}`);
                });
                return;
            case 'not':
                this.prepareCheck(check.condition, ruleId, `${path}/condition`);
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
     * Evaluate a check condition against a node.
     */
    private evaluateCheck(check: JsonCheck, node: ConfigNode): boolean {
        switch (check.type) {
            case 'match':
                return this.evaluateMatch(check.pattern, check.flags, node);

            case 'not_match':
                return !this.evaluateMatch(check.pattern, check.flags, node);

            case 'contains':
                return node.id.toLowerCase().includes(check.text.toLowerCase());

            case 'not_contains':
                return !node.id.toLowerCase().includes(check.text.toLowerCase());

            case 'child_exists':
                return this.hasMatchingChild(node, check.selector);

            case 'child_not_exists':
                return !this.hasMatchingChild(node, check.selector);

            case 'child_matches':
                return this.childMatches(node, check.selector, check.pattern, check.flags);

            case 'child_contains':
                return this.childContains(node, check.selector, check.text);

            case 'helper':
                return this.evaluateHelper(check, node);

            case 'expr':
                return this.evaluator.evaluate(check.expr, node);

            case 'and':
                return check.conditions.every((c) => this.evaluateCheck(c, node));

            case 'or':
                return check.conditions.some((c) => this.evaluateCheck(c, node));

            case 'not':
                return !this.evaluateCheck(check.condition, node);

            default:
                // Rejected at load time; reaching this means the rule was altered
                throw new Error(`Unknown check type '${String((check as { type?: unknown }).type)}'`);
        }
    }

    /**
     * Evaluate a regex match on node.id.
     */
    private evaluateMatch(pattern: string, flags: string | undefined, node: ConfigNode): boolean {
        return testRulePattern(this.getRegex(pattern, flags), node.id);
    }

    /**
     * Check if node has a child matching the selector (case-insensitive prefix).
     */
    private hasMatchingChild(node: ConfigNode, selector: string): boolean {
        return this.getMatchingChildren(node, selector).length > 0;
    }

    /**
     * Check if any matching child's id matches the pattern.
     */
    private childMatches(
        node: ConfigNode,
        selector: string,
        pattern: string,
        flags?: string
    ): boolean {
        const matchingChildren = this.getMatchingChildren(node, selector);
        const regex = this.getRegex(pattern, flags);
        return matchingChildren.some((child) => testRulePattern(regex, child.id));
    }

    /**
     * Check if any matching child's id contains the text.
     */
    private childContains(node: ConfigNode, selector: string, text: string): boolean {
        const textLower = text.toLowerCase();
        const matchingChildren = this.getMatchingChildren(node, selector);
        return matchingChildren.some((child) =>
            child.id.toLowerCase().includes(textLower)
        );
    }

    /**
     * Evaluate a helper function check.
     */
    private evaluateHelper(
        check: { type: 'helper'; helper: string; args?: JsonArgValue[]; negate?: boolean },
        node: ConfigNode
    ): boolean {
        const helperFn = resolveHelper(this.registry, check.helper);
        if (!helperFn) {
            // Rejected at load time; reaching this means the registry changed
            throw new Error(`Unknown helper '${check.helper}'`);
        }

        // Resolve arguments
        const args = (check.args ?? []).map((arg) => this.resolveArg(arg, node));

        // A throwing helper propagates: the rule's result is then unknown
        const result = (helperFn as HelperFunction)(...args);
        const boolResult = Boolean(result);
        return check.negate ? !boolResult : boolResult;
    }

    /**
     * Resolve an argument value, handling $ref references.
     */
    private resolveArg(arg: JsonArgValue, node: ConfigNode): unknown {
        if (arg === null) return null;
        if (typeof arg !== 'object') return arg;

        if ('$ref' in arg) {
            switch (arg.$ref) {
                case 'node':
                    return node;
                case 'node.id':
                    return node.id;
                case 'node.type':
                    return node.type;
                case 'node.children':
                    return node.children;
                case 'node.params':
                    return node.params;
                case 'node.rawText':
                    return node.rawText;
                default:
                    return undefined;
            }
        }

        return arg;
    }
}

/**
 * Create a new JSON rule compiler.
 */
export function createJsonRuleCompiler(options?: JsonRuleCompilerOptions): JsonRuleCompiler {
    return new JsonRuleCompiler(options);
}

// Default singleton compiler for convenience
let defaultCompiler: JsonRuleCompiler | null = null;

/**
 * Get the default JSON rule compiler (singleton).
 */
export function getJsonRuleCompiler(): JsonRuleCompiler {
    if (!defaultCompiler) {
        defaultCompiler = new JsonRuleCompiler();
    }
    return defaultCompiler;
}

/**
 * Compile a JSON rule to IRule using the default compiler.
 */
export function compileJsonRule(jsonRule: JsonRule): IRule {
    return getJsonRuleCompiler().compile(jsonRule);
}

/**
 * Compile multiple JSON rules to IRule array using the default compiler.
 */
export function compileJsonRules(jsonRules: JsonRule[]): IRule[] {
    return getJsonRuleCompiler().compileAll(jsonRules);
}

/**
 * Clear the default compiler (useful for testing).
 */
export function clearJsonRuleCompiler(): void {
    defaultCompiler = null;
}
