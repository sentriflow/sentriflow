// packages/core/src/json-rules/ExpressionInterpreter.ts

/**
 * Restricted expression language for JSON rule `expr` checks.
 *
 * Expressions are tokenized, parsed into a small AST and evaluated by a
 * tree-walking interpreter. Nothing is ever handed to `eval`, `Function` or
 * `vm`, and no host built-in (Object, String, Function, globalThis, ...) is
 * reachable from an expression.
 *
 * Grammar (highest precedence last):
 *
 *   expression  := conditional
 *   conditional := or ( "?" conditional ":" conditional )?
 *   or          := and ( "||" and )*
 *   and         := equality ( "&&" equality )*
 *   equality    := relational ( ( "===" | "!==" | "==" | "!=" ) relational )*
 *   relational  := additive ( ( "<" | "<=" | ">" | ">=" ) additive )*
 *   additive    := multiplicative ( ( "+" | "-" ) multiplicative )*
 *   multiplicative := unary ( ( "*" | "/" | "%" ) unary )*
 *   unary       := ( "!" | "-" | "+" ) unary | postfix
 *   postfix     := primary ( "." IDENT | "[" expression "]" | "(" args? ")" )*
 *   primary     := NUMBER | STRING | "true" | "false" | "null" | "undefined"
 *                | IDENT | "(" expression ")"
 *
 * Scope:
 *   - `node`: the ConfigNode being checked (read-only; there is no assignment).
 *   - Helper functions from the HelperRegistry, callable only:
 *     `hasChildCommand(node, "x")`, `cisco.isTrunkPort(node)`.
 *
 * Member access reads only own data properties of plain objects and arrays,
 * plus `length` and index access on strings. `__proto__`, `constructor` and
 * `prototype` are always rejected. Function-valued properties are never
 * returned. Method calls are limited to an allowlist of non-mutating String and
 * Array methods with primitive arguments.
 */

import type { HelperFunction, HelperRegistry } from './HelperRegistry';
import { VENDOR_NAMESPACES } from './HelperRegistry';

/** Maximum expression length to prevent DoS */
export const MAX_EXPR_LENGTH = 1000;

/** Maximum syntactic nesting depth (parentheses, calls, unary chains, ...) */
export const MAX_EXPR_DEPTH = 64;

/**
 * Error raised for any expression that fails to tokenize, parse, validate or
 * evaluate. Callers treat it as "check fails closed".
 */
export class ExpressionError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ExpressionError';
    }
}

// ============================================================================
// Tokenizer
// ============================================================================

type Token =
    | { kind: 'num'; value: number; pos: number }
    | { kind: 'str'; value: string; pos: number }
    | { kind: 'ident'; value: string; pos: number }
    | { kind: 'punct'; value: string; pos: number }
    | { kind: 'eof'; pos: number };

/** Punctuators, longest first so that greedy matching works. */
const PUNCTUATORS: readonly string[] = [
    '===', '!==',
    '==', '!=', '<=', '>=', '&&', '||',
    '(', ')', '[', ']', '.', ',', '?', ':', '!', '<', '>', '+', '-', '*', '/', '%',
];

const IDENT_START = /[A-Za-z_$]/;
const IDENT_PART = /[A-Za-z0-9_$]/;
const DIGIT = /[0-9]/;
const NUMBER_RE = /^(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?/;

function readString(src: string, start: number): { value: string; end: number } {
    const quote = src[start];
    let i = start + 1;
    let out = '';
    while (i < src.length) {
        const ch = src[i];
        if (ch === quote) {
            return { value: out, end: i + 1 };
        }
        if (ch === '\n' || ch === '\r') {
            break;
        }
        if (ch === '\\') {
            const esc = src[i + 1];
            if (esc === undefined) break;
            switch (esc) {
                case 'n': out += '\n'; i += 2; continue;
                case 't': out += '\t'; i += 2; continue;
                case 'r': out += '\r'; i += 2; continue;
                case 'b': out += '\b'; i += 2; continue;
                case 'f': out += '\f'; i += 2; continue;
                case 'v': out += '\v'; i += 2; continue;
                case '0': out += '\0'; i += 2; continue;
                case 'x': {
                    const hex = src.slice(i + 2, i + 4);
                    if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
                        throw new ExpressionError(`Invalid \\x escape at ${i}`);
                    }
                    out += String.fromCharCode(parseInt(hex, 16));
                    i += 4;
                    continue;
                }
                case 'u': {
                    const hex = src.slice(i + 2, i + 6);
                    if (!/^[0-9A-Fa-f]{4}$/.test(hex)) {
                        throw new ExpressionError(`Invalid \\u escape at ${i}`);
                    }
                    out += String.fromCharCode(parseInt(hex, 16));
                    i += 6;
                    continue;
                }
                case '\n':
                case '\r':
                    throw new ExpressionError(`Line continuation not supported at ${i}`);
                default:
                    out += esc;
                    i += 2;
                    continue;
            }
        }
        out += ch;
        i++;
    }
    throw new ExpressionError(`Unterminated string starting at ${start}`);
}

function tokenize(src: string): Token[] {
    const tokens: Token[] = [];
    let i = 0;
    outer: while (i < src.length) {
        const ch = src[i];
        if (ch === undefined) break;

        if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
            i++;
            continue;
        }

        if (DIGIT.test(ch) || (ch === '.' && DIGIT.test(src[i + 1] ?? ''))) {
            const m = NUMBER_RE.exec(src.slice(i));
            if (!m) throw new ExpressionError(`Invalid number at ${i}`);
            const text = m[0];
            const next = src[i + text.length];
            if (next !== undefined && IDENT_PART.test(next)) {
                throw new ExpressionError(`Invalid number at ${i}`);
            }
            tokens.push({ kind: 'num', value: Number(text), pos: i });
            i += text.length;
            continue;
        }

        if (ch === '"' || ch === "'") {
            const { value, end } = readString(src, i);
            tokens.push({ kind: 'str', value, pos: i });
            i = end;
            continue;
        }

        if (IDENT_START.test(ch)) {
            let j = i + 1;
            while (j < src.length && IDENT_PART.test(src[j] ?? '')) j++;
            tokens.push({ kind: 'ident', value: src.slice(i, j), pos: i });
            i = j;
            continue;
        }

        for (const p of PUNCTUATORS) {
            if (src.startsWith(p, i)) {
                // `?.` and `??` are not part of the grammar
                tokens.push({ kind: 'punct', value: p, pos: i });
                i += p.length;
                continue outer;
            }
        }

        throw new ExpressionError(`Unexpected character '${ch}' at ${i}`);
    }
    tokens.push({ kind: 'eof', pos: src.length });
    return tokens;
}

// ============================================================================
// AST + Parser
// ============================================================================

type BinaryOp = '===' | '!==' | '==' | '!=' | '<' | '<=' | '>' | '>=' | '+' | '-' | '*' | '/' | '%';

export type ExprNode =
    | { type: 'literal'; value: string | number | boolean | null | undefined }
    | { type: 'identifier'; name: string }
    | { type: 'member'; object: ExprNode; property: ExprNode; computed: boolean }
    | { type: 'call'; callee: ExprNode; args: ExprNode[] }
    | { type: 'unary'; op: '!' | '-' | '+'; argument: ExprNode }
    | { type: 'binary'; op: BinaryOp; left: ExprNode; right: ExprNode }
    | { type: 'logical'; op: '&&' | '||'; left: ExprNode; right: ExprNode }
    | { type: 'conditional'; test: ExprNode; consequent: ExprNode; alternate: ExprNode };

const KEYWORD_LITERALS: ReadonlyMap<string, null | boolean | undefined> = new Map<string, null | boolean | undefined>([
    ['true', true],
    ['false', false],
    ['null', null],
    ['undefined', undefined],
]);

class Parser {
    private pos = 0;
    private depth = 0;

    constructor(private readonly tokens: readonly Token[]) {}

    parse(): ExprNode {
        const expr = this.conditional();
        const tok = this.peek();
        if (tok.kind !== 'eof') {
            throw new ExpressionError(`Unexpected token at ${tok.pos}`);
        }
        return expr;
    }

    private peek(): Token {
        const tok = this.tokens[this.pos];
        if (!tok) throw new ExpressionError('Unexpected end of expression');
        return tok;
    }

    private next(): Token {
        const tok = this.peek();
        this.pos++;
        return tok;
    }

    private isPunct(value: string): boolean {
        const tok = this.peek();
        return tok.kind === 'punct' && tok.value === value;
    }

    private eatPunct(...values: string[]): string | undefined {
        const tok = this.peek();
        if (tok.kind === 'punct' && values.includes(tok.value)) {
            this.pos++;
            return tok.value;
        }
        return undefined;
    }

    private expectPunct(value: string): void {
        if (!this.eatPunct(value)) {
            throw new ExpressionError(`Expected '${value}' at ${this.peek().pos}`);
        }
    }

    private enter(): void {
        this.depth++;
        if (this.depth > MAX_EXPR_DEPTH) {
            throw new ExpressionError('Expression nested too deeply');
        }
    }

    private leave(): void {
        this.depth--;
    }

    /** Every nested sub-expression passes through here, so depth is counted once per level. */
    private conditional(): ExprNode {
        this.enter();
        const test = this.or();
        let result = test;
        if (this.eatPunct('?')) {
            const consequent = this.conditional();
            this.expectPunct(':');
            const alternate = this.conditional();
            result = { type: 'conditional', test, consequent, alternate };
        }
        this.leave();
        return result;
    }

    private or(): ExprNode {
        let left = this.and();
        while (this.eatPunct('||')) {
            left = { type: 'logical', op: '||', left, right: this.and() };
        }
        return left;
    }

    private and(): ExprNode {
        let left = this.equality();
        while (this.eatPunct('&&')) {
            left = { type: 'logical', op: '&&', left, right: this.equality() };
        }
        return left;
    }

    private equality(): ExprNode {
        let left = this.relational();
        let op: string | undefined;
        while ((op = this.eatPunct('===', '!==', '==', '!='))) {
            left = { type: 'binary', op: op as BinaryOp, left, right: this.relational() };
        }
        return left;
    }

    private relational(): ExprNode {
        let left = this.additive();
        let op: string | undefined;
        while ((op = this.eatPunct('<', '<=', '>', '>='))) {
            left = { type: 'binary', op: op as BinaryOp, left, right: this.additive() };
        }
        return left;
    }

    private additive(): ExprNode {
        let left = this.multiplicative();
        let op: string | undefined;
        while ((op = this.eatPunct('+', '-'))) {
            left = { type: 'binary', op: op as BinaryOp, left, right: this.multiplicative() };
        }
        return left;
    }

    private multiplicative(): ExprNode {
        let left = this.unary();
        let op: string | undefined;
        while ((op = this.eatPunct('*', '/', '%'))) {
            left = { type: 'binary', op: op as BinaryOp, left, right: this.unary() };
        }
        return left;
    }

    private unary(): ExprNode {
        const op = this.eatPunct('!', '-', '+');
        if (op === '!' || op === '-' || op === '+') {
            this.enter();
            const argument = this.unary();
            this.leave();
            return { type: 'unary', op, argument };
        }
        return this.postfix();
    }

    private postfix(): ExprNode {
        let expr = this.primary();
        for (;;) {
            if (this.eatPunct('.')) {
                const tok = this.next();
                if (tok.kind !== 'ident') {
                    throw new ExpressionError(`Expected property name at ${tok.pos}`);
                }
                expr = { type: 'member', object: expr, property: { type: 'literal', value: tok.value }, computed: false };
            } else if (this.eatPunct('[')) {
                const property = this.conditional();
                this.expectPunct(']');
                expr = { type: 'member', object: expr, property, computed: true };
            } else if (this.eatPunct('(')) {
                const args: ExprNode[] = [];
                if (!this.isPunct(')')) {
                    do {
                        args.push(this.conditional());
                    } while (this.eatPunct(','));
                }
                this.expectPunct(')');
                expr = { type: 'call', callee: expr, args };
            } else {
                return expr;
            }
        }
    }

    private primary(): ExprNode {
        const tok = this.next();
        switch (tok.kind) {
            case 'num':
                return { type: 'literal', value: tok.value };
            case 'str':
                return { type: 'literal', value: tok.value };
            case 'ident':
                if (KEYWORD_LITERALS.has(tok.value)) {
                    return { type: 'literal', value: KEYWORD_LITERALS.get(tok.value) };
                }
                return { type: 'identifier', name: tok.value };
            case 'punct':
                if (tok.value === '(') {
                    const expr = this.conditional();
                    this.expectPunct(')');
                    return expr;
                }
                throw new ExpressionError(`Unexpected '${tok.value}' at ${tok.pos}`);
            case 'eof':
                throw new ExpressionError('Unexpected end of expression');
        }
    }
}

/**
 * Parse an expression into an AST. Throws ExpressionError on any syntax error.
 */
export function parseExpression(src: string): ExprNode {
    if (src.length > MAX_EXPR_LENGTH) {
        throw new ExpressionError(`Expression exceeds ${MAX_EXPR_LENGTH} characters`);
    }
    return new Parser(tokenize(src)).parse();
}

// ============================================================================
// Scope, property and method policy
// ============================================================================

/** Property names that are never readable, whatever the receiver. */
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

type Primitive = string | number | boolean | null | undefined;
type NativeMethod = (this: unknown, ...args: Primitive[]) => unknown;

function nativeMethods(entries: ReadonlyArray<readonly [string, unknown]>): ReadonlyMap<string, NativeMethod> {
    return new Map(entries.map(([name, fn]) => [name, fn as NativeMethod]));
}

/** Non-mutating String.prototype methods callable on string values. */
const STRING_METHODS = nativeMethods([
    ['includes', String.prototype.includes],
    ['startsWith', String.prototype.startsWith],
    ['endsWith', String.prototype.endsWith],
    ['indexOf', String.prototype.indexOf],
    ['lastIndexOf', String.prototype.lastIndexOf],
    ['toLowerCase', String.prototype.toLowerCase],
    ['toUpperCase', String.prototype.toUpperCase],
    ['trim', String.prototype.trim],
    ['trimStart', String.prototype.trimStart],
    ['trimEnd', String.prototype.trimEnd],
    ['split', String.prototype.split],
    ['slice', String.prototype.slice],
    ['substring', String.prototype.substring],
    ['charAt', String.prototype.charAt],
]);

/** Non-mutating Array.prototype methods callable on array values. */
const ARRAY_METHODS = nativeMethods([
    ['includes', Array.prototype.includes],
    ['indexOf', Array.prototype.indexOf],
    ['lastIndexOf', Array.prototype.lastIndexOf],
    ['join', Array.prototype.join],
    ['slice', Array.prototype.slice],
]);

function isPrimitive(value: unknown): value is Primitive {
    return value === null || value === undefined ||
        typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (typeof value !== 'object' || value === null) return false;
    if (Array.isArray(value)) return true;
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

function isVendorNamespace(name: string): boolean {
    return (VENDOR_NAMESPACES as readonly string[]).includes(name);
}

function lookupHelper(registry: HelperRegistry, name: string): HelperFunction | undefined {
    if (FORBIDDEN_KEYS.has(name) || !Object.hasOwn(registry, name)) return undefined;
    const value = registry[name];
    return typeof value === 'function' ? value : undefined;
}

function lookupNamespacedHelper(registry: HelperRegistry, ns: string, name: string): HelperFunction | undefined {
    if (!isVendorNamespace(ns) || FORBIDDEN_KEYS.has(name) || !Object.hasOwn(registry, ns)) return undefined;
    const helpers = registry[ns];
    if (typeof helpers !== 'object' || helpers === null || !Object.hasOwn(helpers, name)) return undefined;
    const value = helpers[name];
    return typeof value === 'function' ? value : undefined;
}

function propertyKey(key: unknown): string {
    if (typeof key === 'string') return key;
    if (typeof key === 'number') return String(key);
    throw new ExpressionError('Property key must be a string or number');
}

/**
 * Read a property under the expression policy: own data properties of plain
 * objects/arrays, `length`/index on strings, never forbidden keys, never
 * functions.
 */
function getProperty(target: unknown, rawKey: unknown): unknown {
    const key = propertyKey(rawKey);
    if (FORBIDDEN_KEYS.has(key)) {
        throw new ExpressionError(`Access to '${key}' is not allowed`);
    }

    if (typeof target === 'string') {
        if (key === 'length') return target.length;
        if (/^(?:0|[1-9]\d*)$/.test(key)) return target[Number(key)];
        throw new ExpressionError(`Property '${key}' is not readable on strings`);
    }

    if (!isPlainObject(target)) {
        throw new ExpressionError(`Cannot read '${key}' of ${target === null ? 'null' : typeof target}`);
    }

    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (!desc) return undefined;
    if (!('value' in desc)) {
        throw new ExpressionError(`Accessor property '${key}' is not readable`);
    }
    if (typeof desc.value === 'function') {
        throw new ExpressionError(`Function property '${key}' is not readable`);
    }
    return desc.value;
}

// ============================================================================
// Static validation
// ============================================================================

/**
 * Check an AST against the scope and policy without evaluating it.
 * Throws ExpressionError describing the first problem found.
 */
export function validateExpressionAst(ast: ExprNode, registry: HelperRegistry): void {
    switch (ast.type) {
        case 'literal':
            return;
        case 'identifier':
            if (ast.name !== 'node') {
                throw new ExpressionError(`Unknown identifier '${ast.name}'`);
            }
            return;
        case 'member':
            validateMember(ast, registry);
            return;
        case 'call':
            validateCall(ast, registry);
            return;
        case 'unary':
            validateExpressionAst(ast.argument, registry);
            return;
        case 'binary':
        case 'logical':
            validateExpressionAst(ast.left, registry);
            validateExpressionAst(ast.right, registry);
            return;
        case 'conditional':
            validateExpressionAst(ast.test, registry);
            validateExpressionAst(ast.consequent, registry);
            validateExpressionAst(ast.alternate, registry);
            return;
    }
}

function staticKey(property: ExprNode): string | undefined {
    if (property.type !== 'literal') return undefined;
    const v = property.value;
    return typeof v === 'string' || typeof v === 'number' ? String(v) : undefined;
}

function validateMember(ast: Extract<ExprNode, { type: 'member' }>, registry: HelperRegistry): void {
    const key = staticKey(ast.property);
    if (key !== undefined && FORBIDDEN_KEYS.has(key)) {
        throw new ExpressionError(`Access to '${key}' is not allowed`);
    }
    validateExpressionAst(ast.object, registry);
    if (ast.computed) {
        validateExpressionAst(ast.property, registry);
    }
}

function validateCall(ast: Extract<ExprNode, { type: 'call' }>, registry: HelperRegistry): void {
    const callee = ast.callee;
    if (callee.type === 'identifier') {
        if (!lookupHelper(registry, callee.name)) {
            throw new ExpressionError(`Unknown helper '${callee.name}'`);
        }
    } else if (callee.type === 'member' && !callee.computed) {
        const name = staticKey(callee.property) ?? '';
        if (callee.object.type === 'identifier' && callee.object.name !== 'node') {
            if (!lookupNamespacedHelper(registry, callee.object.name, name)) {
                throw new ExpressionError(`Unknown helper '${callee.object.name}.${name}'`);
            }
        } else {
            if (!STRING_METHODS.has(name) && !ARRAY_METHODS.has(name)) {
                throw new ExpressionError(`Method '${name}' is not allowed`);
            }
            validateExpressionAst(callee.object, registry);
        }
    } else {
        throw new ExpressionError('Only helpers and allowlisted methods can be called');
    }
    for (const arg of ast.args) {
        validateExpressionAst(arg, registry);
    }
}

// ============================================================================
// Evaluation
// ============================================================================

export interface ExpressionScope {
    readonly node: unknown;
    readonly registry: HelperRegistry;
}

/**
 * Evaluate a parsed expression. Throws ExpressionError on any policy
 * violation or runtime error. Callers should validate the AST first; the
 * evaluator re-checks every policy at runtime regardless.
 */
export function evaluateExpressionAst(ast: ExprNode, scope: ExpressionScope): unknown {
    switch (ast.type) {
        case 'literal':
            return ast.value;

        case 'identifier':
            if (ast.name === 'node') return scope.node;
            throw new ExpressionError(`Unknown identifier '${ast.name}'`);

        case 'member': {
            const target = evaluateExpressionAst(ast.object, scope);
            const key = evaluateExpressionAst(ast.property, scope);
            return getProperty(target, key);
        }

        case 'call':
            return evaluateCall(ast, scope);

        case 'unary': {
            const value = evaluateExpressionAst(ast.argument, scope);
            if (ast.op === '!') return !value;
            if (!isPrimitive(value)) {
                throw new ExpressionError(`Operator '${ast.op}' requires a primitive operand`);
            }
            return ast.op === '-' ? -Number(value) : Number(value);
        }

        case 'logical': {
            const left = evaluateExpressionAst(ast.left, scope);
            if (ast.op === '&&') return left ? evaluateExpressionAst(ast.right, scope) : left;
            return left ? left : evaluateExpressionAst(ast.right, scope);
        }

        case 'conditional':
            return evaluateExpressionAst(ast.test, scope)
                ? evaluateExpressionAst(ast.consequent, scope)
                : evaluateExpressionAst(ast.alternate, scope);

        case 'binary':
            return evaluateBinary(
                ast.op,
                evaluateExpressionAst(ast.left, scope),
                evaluateExpressionAst(ast.right, scope)
            );
    }
}

function evaluateBinary(op: BinaryOp, left: unknown, right: unknown): unknown {
    if (op === '===') return left === right;
    if (op === '!==') return left !== right;

    // Every other operator would coerce objects via valueOf/toString; only
    // primitives are accepted (loose equality on objects falls back to identity).
    const bothPrimitive = isPrimitive(left) && isPrimitive(right);
    if (op === '==' || op === '!=') {
        const equal = bothPrimitive ? left == right : left === right;
        return op === '==' ? equal : !equal;
    }
    if (!isPrimitive(left) || !isPrimitive(right)) {
        throw new ExpressionError(`Operator '${op}' requires primitive operands`);
    }

    switch (op) {
        case '+':
            return typeof left === 'string' || typeof right === 'string'
                ? String(left) + String(right)
                : Number(left) + Number(right);
        case '-': return Number(left) - Number(right);
        case '*': return Number(left) * Number(right);
        case '/': return Number(left) / Number(right);
        case '%': return Number(left) % Number(right);
        case '<':
        case '<=':
        case '>':
        case '>=': {
            if (typeof left === 'string' && typeof right === 'string') {
                return compare(op, left, right);
            }
            return compare(op, Number(left), Number(right));
        }
    }
}

function compare<T extends string | number>(op: '<' | '<=' | '>' | '>=', a: T, b: T): boolean {
    switch (op) {
        case '<': return a < b;
        case '<=': return a <= b;
        case '>': return a > b;
        case '>=': return a >= b;
    }
}

function evaluateArgs(args: readonly ExprNode[], scope: ExpressionScope): unknown[] {
    return args.map(arg => evaluateExpressionAst(arg, scope));
}

function evaluateCall(ast: Extract<ExprNode, { type: 'call' }>, scope: ExpressionScope): unknown {
    const callee = ast.callee;

    if (callee.type === 'identifier') {
        const helper = lookupHelper(scope.registry, callee.name);
        if (!helper) throw new ExpressionError(`Unknown helper '${callee.name}'`);
        return Reflect.apply(helper, undefined, evaluateArgs(ast.args, scope));
    }

    if (callee.type !== 'member' || callee.computed) {
        throw new ExpressionError('Only helpers and allowlisted methods can be called');
    }

    const name = staticKey(callee.property) ?? '';

    // Vendor-namespaced helper: cisco.isTrunkPort(node)
    if (callee.object.type === 'identifier' && callee.object.name !== 'node') {
        const helper = lookupNamespacedHelper(scope.registry, callee.object.name, name);
        if (!helper) throw new ExpressionError(`Unknown helper '${callee.object.name}.${name}'`);
        return Reflect.apply(helper, undefined, evaluateArgs(ast.args, scope));
    }

    // Allowlisted method on a string or array value
    const receiver = evaluateExpressionAst(callee.object, scope);
    const method = typeof receiver === 'string'
        ? STRING_METHODS.get(name)
        : Array.isArray(receiver) ? ARRAY_METHODS.get(name) : undefined;
    if (!method) {
        throw new ExpressionError(`Method '${name}' is not allowed on this value`);
    }

    const args = evaluateArgs(ast.args, scope);
    const primitiveArgs: Primitive[] = [];
    for (const arg of args) {
        if (!isPrimitive(arg)) {
            throw new ExpressionError(`Method '${name}' only accepts primitive arguments`);
        }
        primitiveArgs.push(arg);
    }
    return Reflect.apply(method, receiver, primitiveArgs);
}
