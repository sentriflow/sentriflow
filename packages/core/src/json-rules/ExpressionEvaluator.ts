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
    ExpressionError,
    MAX_EXPR_LENGTH,
    parseExpression,
    validateExpressionAst,
    evaluateExpressionAst,
} from './ExpressionInterpreter';

/** Upper bound on cached parse results, to keep memory bounded. */
const MAX_CACHE_ENTRIES = 5000;

/**
 * Parse cache shared by all evaluators (parsing is registry-independent).
 * An ExpressionError marks an expression that failed to parse.
 */
const parseCache = new Map<string, ExprNode | ExpressionError>();

function toExpressionError(error: unknown): ExpressionError {
    return error instanceof ExpressionError ? error : new ExpressionError(String(error));
}

function parseCached(expr: string): ExprNode | ExpressionError {
    const cached = parseCache.get(expr);
    if (cached !== undefined) {
        return cached;
    }
    let ast: ExprNode | ExpressionError;
    try {
        ast = parseExpression(expr);
    } catch (error) {
        ast = toExpressionError(error);
    }
    if (parseCache.size >= MAX_CACHE_ENTRIES) {
        parseCache.clear();
    }
    parseCache.set(expr, ast);
    return ast;
}

/** Parse and validate; returns the AST, or the error explaining why the expression is invalid. */
function checkExpression(expr: string, registry: HelperRegistry): ExprNode | ExpressionError {
    if (expr.length > MAX_EXPR_LENGTH) {
        return new ExpressionError(`Expression exceeds ${MAX_EXPR_LENGTH} characters`);
    }
    const ast = parseCached(expr);
    if (ast instanceof ExpressionError) {
        return ast;
    }
    try {
        validateExpressionAst(ast, registry);
        return ast;
    } catch (error) {
        return toExpressionError(error);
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
    return !(checkExpression(expr, registry ?? getHelperRegistry()) instanceof ExpressionError);
}

/**
 * Expression Evaluator class with pre-compilation and caching.
 */
export class ExpressionEvaluator {
    private readonly registry: HelperRegistry;
    /** Validated ASTs for this evaluator's registry (an error = invalid). */
    private readonly compiled = new Map<string, ExprNode | ExpressionError>();

    constructor(registry?: HelperRegistry) {
        this.registry = registry ?? getHelperRegistry();
    }

    private compile(expr: string): ExprNode | ExpressionError {
        // Never cache over-long input: each distinct string would pin memory.
        if (expr.length > MAX_EXPR_LENGTH) {
            return new ExpressionError(`Expression exceeds ${MAX_EXPR_LENGTH} characters`);
        }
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
        return !(this.compile(expr) instanceof ExpressionError);
    }

    /**
     * Parse and validate an expression for later evaluation.
     * @throws ExpressionError explaining why the expression is invalid
     */
    validate(expr: string): void {
        const ast = this.compile(expr);
        if (ast instanceof ExpressionError) {
            throw ast;
        }
    }

    /**
     * Evaluate an expression against a node.
     *
     * Failures are never turned into `true` or `false`: the result of a failed
     * evaluation is unknown, and callers must report it as such.
     *
     * @param expr The expression to evaluate
     * @param node The ConfigNode to evaluate against
     * @returns The evaluation result as a boolean
     * @throws ExpressionError if the expression is invalid or fails at run time;
     *         ExpressionLimitError if it exceeds its evaluation budget. Errors
     *         thrown by a helper propagate unchanged.
     */
    evaluate(expr: string, node: ConfigNode): boolean {
        const ast = this.compile(expr);
        if (ast instanceof ExpressionError) {
            throw ast;
        }
        return Boolean(evaluateExpressionAst(ast, { node, registry: this.registry }));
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
