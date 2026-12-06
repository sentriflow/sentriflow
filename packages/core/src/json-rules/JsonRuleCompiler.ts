// packages/core/src/json-rules/JsonRuleCompiler.ts

/**
 * JSON Rule Compiler
 *
 * Compiles JSON rule definitions into executable IRule objects.
 * Supports all check types including helper invocation and expression evaluation.
 */

import type { ConfigNode } from '../types/ConfigNode';
import type { IRule, Context, RuleCheckResult } from '../types/IRule';
import { isJsonLocate, isJsonNotUnder, type JsonRule, type JsonCheck, type JsonArgValue } from './types';
import {
    type HelperRegistry,
    type HelperFunction,
    getHelperRegistry,
    resolveHelper,
} from './HelperRegistry';
import { ExpressionEvaluator, createExpressionEvaluator } from './ExpressionEvaluator';
import { locOf } from '../helpers/common/locations';
import { ancestorsOf } from '../engine/ancestors';
import { selectorText } from '../engine/selector';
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
    /** Selector prefix in selector form ({@link selectorText}) */
    selector: string;
    where?: JsonCheck;
}

/**
 * Whether one of the `names` matches a trimmed block id, both in selector form
 * ({@link selectorText}: lower case, each run of whitespace as one space): the
 * id equals the name, or begins with the name and a space (`router bgp`
 * matches `router  bgp 65000`, `groups` matches `groups g1` but not
 * `groups-x`). Plain string operations; no pattern is built from a name.
 */
function nameMatchesBlock(names: Set<string>, id: string): boolean {
    for (const name of names) {
        if (id === name || (id.startsWith(name) && /\s/.test(id.charAt(name.length)))) return true;
    }
    return false;
}

/** A rule's `topLevelOnly` and `notUnder`, normalised at compile time. */
interface CompiledScope {
    topLevelOnly: boolean;
    /** Names of the blocks whose content is not judged, in selector form (see {@link nameMatchesBlock}) */
    notUnder: Set<string>;
}

/**
 * The top-level statements of a configuration: the AST roots, with the
 * content of virtual roots (statements the parser grouped without a block
 * header) in their place. The statements a selector picks, and the answer of
 * each top-level check, do not depend on the node being checked, so both are
 * kept for the AST.
 */
class TopLevelStatements {
    private readonly nodes: ConfigNode[] = [];
    /** Each node's id in selector form (same index as `nodes`). */
    private readonly texts: string[] = [];
    private readonly bySelector = new Map<string, readonly ConfigNode[]>();
    /** Answers of top-level checks, by a key naming the check. */
    private readonly answers = new Map<string, boolean>();

    constructor(ast: readonly ConfigNode[]) {
        const add = (nodes: readonly ConfigNode[]): void => {
            for (const node of nodes) {
                if (node.type === 'virtual_root') {
                    add(node.children);
                } else {
                    this.nodes.push(node);
                    this.texts.push(selectorText(node.id));
                }
            }
        };
        add(ast);
    }

    /** Statements whose id starts with `selector`, compared like a child selector (`idMatchesSelector` in engine/selector.ts). */
    matching(selector: string): readonly ConfigNode[] {
        const prefix = selectorText(selector);
        let found = this.bySelector.get(prefix);
        if (!found) {
            const picked: ConfigNode[] = [];
            this.texts.forEach((text, i) => {
                const node = this.nodes[i];
                if (node && text.startsWith(prefix)) picked.push(node);
            });
            found = picked;
            this.bySelector.set(prefix, found);
        }
        return found;
    }

    /** The answer of the check named by `key`, computed on the first call. */
    answer(key: string, compute: () => boolean): boolean {
        let found = this.answers.get(key);
        if (found === undefined) {
            found = compute();
            this.answers.set(key, found);
        }
        return found;
    }
}

/**
 * The top-level statements of each AST, computed once per AST and keyed by
 * the root array. Contract: a configuration's root array, and the nodes in
 * it, must not be changed in place between runs; a changed configuration is
 * a new array (as every parse, full or incremental, returns), or its
 * statements and answers are stale.
 */
const topLevelCache = new WeakMap<readonly ConfigNode[], TopLevelStatements>();

function topLevelStatements(ast: readonly ConfigNode[]): TopLevelStatements {
    let statements = topLevelCache.get(ast);
    if (!statements) {
        statements = new TopLevelStatements(ast);
        topLevelCache.set(ast, statements);
    }
    return statements;
}

/** Whether a check tree holds a top-level check. */
function usesTopLevel(check: JsonCheck): boolean {
    switch (check.type) {
        case 'top_level_exists':
        case 'top_level_not_exists':
        case 'top_level_matches':
        case 'top_level_contains':
            return true;
        case 'and':
        case 'or':
            return check.conditions.some(usesTopLevel);
        case 'not':
            return usesTopLevel(check.condition);
        default:
            return false;
    }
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
     * Get children matching a selector (case-insensitive prefix match; a run
     * of whitespace counts as one space).
     */
    private getMatchingChildren(node: ConfigNode, selector: string): ConfigNode[] {
        const prefix = selectorText(selector);
        return node.children.filter((child) => selectorText(child.id).startsWith(prefix));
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
        const scope = this.prepareScope(jsonRule);
        const readsTopLevel =
            usesTopLevel(jsonRule.check) || (locate?.where !== undefined && usesTopLevel(locate.where));

        return {
            id: jsonRule.id,
            selector: jsonRule.selector,
            vendor: jsonRule.vendor,
            category: jsonRule.category,
            metadata: jsonRule.metadata,
            check: (node: ConfigNode, ctx: Context): RuleCheckResult => {
                // A node outside the rule's scope gets no result at all.
                if (scope && !this.inScope(node, scope, ctx)) return [];

                // Check defines failure conditions - invert to get pass status.
                // A failed evaluation has no pass/fail answer: report it as
                // aborted, whatever the polarity of the enclosing conditions.
                // A failure is reported at the located descendant, if any.
                let passed: boolean;
                let reported = node;
                try {
                    const ast = readsTopLevel ? ctx?.getAst?.() : undefined;
                    const statements = ast ? topLevelStatements(ast) : undefined;
                    passed = !this.evaluateCheck(jsonRule.check, node, statements);
                    if (!passed && locate) {
                        reported = this.locateNode(node, locate, statements) ?? node;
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
            return { selector: selectorText(locate) };
        }
        if (locate.where !== undefined) {
            this.prepareCheck(locate.where, jsonRule.id, '/locate/where');
        }
        return { selector: selectorText(locate.selector), where: locate.where };
    }

    /**
     * Validate and normalise a rule's `topLevelOnly` and `notUnder` fields.
     * @returns undefined when the rule runs on every matching node
     * @throws RuleCompileError for a malformed field
     */
    private prepareScope(jsonRule: JsonRule): CompiledScope | undefined {
        const topLevelOnly: unknown = jsonRule.topLevelOnly;
        const notUnder: unknown = jsonRule.notUnder;
        if (topLevelOnly !== undefined && typeof topLevelOnly !== 'boolean') {
            throw new RuleCompileError(jsonRule.id, '/topLevelOnly', 'expected true or false');
        }
        if (notUnder !== undefined && !isJsonNotUnder(notUnder)) {
            throw new RuleCompileError(
                jsonRule.id,
                '/notUnder',
                'expected a non-empty list of block ids, each a non-empty string without leading or trailing whitespace'
            );
        }
        if (!topLevelOnly && notUnder === undefined) return undefined;
        return {
            topLevelOnly: topLevelOnly === true,
            notUnder: new Set((notUnder ?? []).map(selectorText)),
        };
    }

    /**
     * Whether a scoped rule judges `node`. Without the AST there is no way to
     * tell where the node lies, so a check called outside the engine judges
     * the node it is given.
     */
    private inScope(node: ConfigNode, scope: CompiledScope, ctx: Context | undefined): boolean {
        const ast = ctx?.getAst?.();
        if (!ast) return true;
        if (scope.topLevelOnly) return ast.includes(node);
        const enclosing = ancestorsOf(ast, node) ?? [];
        return !enclosing.some((block) => nameMatchesBlock(scope.notUnder, selectorText(block.id.trim())));
    }

    /**
     * Find the first descendant of `node` (depth-first, document order) whose
     * id starts with the locate selector (compared as in {@link getMatchingChildren})
     * and, with `where`, satisfies it.
     */
    private locateNode(
        node: ConfigNode,
        locate: CompiledLocate,
        statements: TopLevelStatements | undefined
    ): ConfigNode | undefined {
        const stack: ConfigNode[] = [...node.children].reverse();
        let candidate = stack.pop();
        while (candidate) {
            if (
                selectorText(candidate.id).startsWith(locate.selector) &&
                (locate.where === undefined || this.evaluateCheck(locate.where, candidate, statements))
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
            case 'top_level_matches':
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
            case 'top_level_exists':
            case 'top_level_not_exists':
            case 'top_level_contains':
                return;
            default:
                fail(`unknown check type '${String((check as { type?: unknown }).type)}'`);
        }
    }

    /**
     * Evaluate a check condition against a node.
     *
     * @param statements The configuration's top-level statements, or
     *        undefined when the check runs without the AST (a top-level check
     *        then throws, so the result is reported as aborted)
     */
    private evaluateCheck(
        check: JsonCheck,
        node: ConfigNode,
        statements: TopLevelStatements | undefined
    ): boolean {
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

            case 'top_level_exists':
                return this.topLevel(check, statements).matching(check.selector).length > 0;

            case 'top_level_not_exists':
                return this.topLevel(check, statements).matching(check.selector).length === 0;

            case 'top_level_matches': {
                const top = this.topLevel(check, statements);
                const key = JSON.stringify([check.type, check.selector, check.pattern, check.flags ?? '']);
                return top.answer(key, () => {
                    const regex = this.getRegex(check.pattern, check.flags);
                    return top.matching(check.selector).some((s) => testRulePattern(regex, s.id));
                });
            }

            case 'top_level_contains': {
                const top = this.topLevel(check, statements);
                const key = JSON.stringify([check.type, check.selector, check.text]);
                return top.answer(key, () => {
                    const textLower = check.text.toLowerCase();
                    return top.matching(check.selector).some((s) => s.id.toLowerCase().includes(textLower));
                });
            }

            case 'helper':
                return this.evaluateHelper(check, node);

            case 'expr':
                return this.evaluator.evaluate(check.expr, node);

            case 'and':
                return check.conditions.every((c) => this.evaluateCheck(c, node, statements));

            case 'or':
                return check.conditions.some((c) => this.evaluateCheck(c, node, statements));

            case 'not':
                return !this.evaluateCheck(check.condition, node, statements);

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
     * The top-level statements a top-level check reads.
     * @throws when they are not known (no AST in the context)
     */
    private topLevel(check: { type: string }, statements: TopLevelStatements | undefined): TopLevelStatements {
        if (!statements) {
            throw new Error(`'${check.type}' needs the configuration's top-level statements, which only the engine provides`);
        }
        return statements;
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
