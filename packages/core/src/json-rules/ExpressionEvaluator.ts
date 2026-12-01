// packages/core/src/json-rules/ExpressionEvaluator.ts

/**
 * Expression Evaluator for JSON Rules
 *
 * Evaluates `expr` checks with a restricted expression language (see
 * ExpressionInterpreter.ts). Expressions are parsed and interpreted directly;
 * no JavaScript is compiled or executed, and no host built-ins are exposed.
 */

import type { ConfigNode } from '../types/ConfigNode';
import { type HelperRegistry, getHelperRegistry } from './HelperRegistry';
import {
    type ExprNode,
    MAX_EXPR_LENGTH,
    parseExpression,
    validateExpressionAst,
    evaluateExpressionAst,
} from './ExpressionInterpreter';

/** Upper bound on cached parse results, to keep memory bounded. */
const MAX_CACHE_ENTRIES = 5000;

/**
 * Parse cache shared by all evaluators (parsing is registry-independent).
 * `null` marks an expression that failed to parse.
 */
const parseCache = new Map<string, ExprNode | null>();

function parseCached(expr: string): ExprNode | null {
    const cached = parseCache.get(expr);
    if (cached !== undefined) {
        return cached;
    }
    let ast: ExprNode | null;
    try {
        ast = parseExpression(expr);
    } catch {
        ast = null;
    }
    if (parseCache.size >= MAX_CACHE_ENTRIES) {
        parseCache.clear();
    }
    parseCache.set(expr, ast);
    return ast;
}

function checkExpression(expr: string, registry: HelperRegistry): ExprNode | null {
    if (expr.length > MAX_EXPR_LENGTH) {
        return null;
    }
    const ast = parseCached(expr);
    if (!ast) {
        return null;
    }
    try {
        validateExpressionAst(ast, registry);
        return ast;
    } catch {
        return null;
    }
}

/**
 * Validate an expression.
 *
 * Returns true if the expression parses under the expression grammar and only
 * references `node`, known helpers and allowlisted methods.
 *
 * @param expr The expression to check
 * @param registry Helper registry to resolve helper names against (default: global registry)
 */
export function isValidExpression(expr: string, registry?: HelperRegistry): boolean {
    return checkExpression(expr, registry ?? getHelperRegistry()) !== null;
}

/**
 * Expression Evaluator class with pre-compilation and caching.
 */
export class ExpressionEvaluator {
    private readonly registry: HelperRegistry;
    /** Validated ASTs for this evaluator's registry (null = invalid). */
    private readonly compiled = new Map<string, ExprNode | null>();

    constructor(registry?: HelperRegistry) {
        this.registry = registry ?? getHelperRegistry();
    }

    private compile(expr: string): ExprNode | null {
        const cached = this.compiled.get(expr);
        if (cached !== undefined) {
            return cached;
        }
        const ast = checkExpression(expr, this.registry);
        if (this.compiled.size >= MAX_CACHE_ENTRIES) {
            this.compiled.clear();
        }
        this.compiled.set(expr, ast);
        return ast;
    }

    /**
     * Pre-compile (parse and validate) an expression for later evaluation.
     * Call this at rule load time for performance.
     *
     * @param expr The expression to compile
     * @returns true if the expression is valid
     */
    precompile(expr: string): boolean {
        return this.compile(expr) !== null;
    }

    /**
     * Evaluate an expression against a node.
     * Invalid expressions and runtime errors evaluate to false (fail closed).
     *
     * @param expr The expression to evaluate
     * @param node The ConfigNode to evaluate against
     * @returns The evaluation result as a boolean
     */
    evaluate(expr: string, node: ConfigNode): boolean {
        const ast = this.compile(expr);
        if (!ast) {
            return false;
        }
        try {
            return Boolean(evaluateExpressionAst(ast, { node, registry: this.registry }));
        } catch {
            return false;
        }
    }

    /**
     * Clear the shared parse cache (useful for testing).
     */
    static clearCache(): void {
        parseCache.clear();
    }
}

/**
 * Create a new ExpressionEvaluator instance.
 * The evaluator can be reused across multiple rule evaluations.
 */
export function createExpressionEvaluator(registry?: HelperRegistry): ExpressionEvaluator {
    return new ExpressionEvaluator(registry);
}

// Default singleton evaluator for convenience
let defaultEvaluator: ExpressionEvaluator | null = null;

/**
 * Get the default expression evaluator (singleton).
 */
export function getExpressionEvaluator(): ExpressionEvaluator {
    if (!defaultEvaluator) {
        defaultEvaluator = new ExpressionEvaluator();
    }
    return defaultEvaluator;
}

/**
 * Clear the default evaluator (useful for testing).
 */
export function clearExpressionEvaluator(): void {
    defaultEvaluator = null;
    ExpressionEvaluator.clearCache();
}
