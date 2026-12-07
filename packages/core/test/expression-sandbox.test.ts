// packages/core/test/expression-sandbox.test.ts
//
// Regression tests for JSON-rule `expr` evaluation. Expressions are interpreted
// by a restricted grammar; they must never be able to reach host objects,
// globals, or the Function constructor.

import { describe, expect, test, afterEach } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { ConfigNode } from '../src/types/ConfigNode';
import type { Context } from '../src/types/IRule';
import { toRuleResults } from '../src/types/IRule';
import {
    createExpressionEvaluator,
    isValidExpression,
    clearExpressionEvaluator,
} from '../src/json-rules/ExpressionEvaluator';
import { ExpressionError } from '../src/json-rules/ExpressionInterpreter';
import { RuleCompileError } from '../src/json-rules/RuleErrors';
import { compileJsonRule } from '../src/json-rules/JsonRuleCompiler';
import { validateJsonRule } from '../src/json-rules/JsonRuleValidator';
import { resolveHelper, createHelperRegistry } from '../src/json-rules/HelperRegistry';

const parser = new SchemaAwareParser();

function firstNode(config: string): ConfigNode {
    const node = parser.parse(config)[0];
    if (!node) throw new Error('parser returned no nodes');
    // Top-level commands are wrapped in a virtual root
    if (node.type === 'virtual_root') {
        const command = node.children[0];
        if (!command) throw new Error('virtual root has no children');
        return command;
    }
    return node;
}

const HOST_PROBE = '__sentriflowExprProbe';

function probeReached(): boolean {
    return (globalThis as Record<string, unknown>)[HOST_PROBE] !== undefined;
}

afterEach(() => {
    delete (globalThis as Record<string, unknown>)[HOST_PROBE];
});

/** Expressions that try to escape to the host realm. */
const ESCAPE_ATTEMPTS: readonly string[] = [
    // Original PoC: computed property name defeats a substring blocklist
    "String['constr'+'uctor']('return typeof proc'+'ess.versions.bun')() === 'string'",
    `String['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
    `node.id['constr'+'uctor']['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
    `node.params['constr'+'uctor']['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
    `node['__pro'+'to__']['constr'+'uctor']['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
    `hasChildCommand['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
    `node.id["\\u0063onstructor"]["\\u0063onstructor"]('globalThis.${HOST_PROBE} = 1')()`,
    'node.constructor',
    'node.id.constructor',
    "node['constructor']",
    'node.__proto__',
    "node['__proto__']",
    'node.prototype',
    "hasChildCommand['constructor']",
    'hasChildCommand.call(null, node, "x")',
    'hasChildCommand.apply(null, [])',
    'cisco.constructor',
    "cisco['constructor']",
    'this',
    'this.constructor',
    'globalThis',
    'globalThis.process',
    'process',
    'process.exit(1)',
    'require("fs")',
    'Function("return 1")()',
    'eval("1")',
    'Object.keys(node)',
    'String.fromCharCode(65)',
    'JSON.stringify(node)',
    'Math.max(1, 2)',
    'Reflect.ownKeys(node)',
    'arguments[0]',
    '(() => 1)()',
    'function f() {}',
    'new Error("x")',
    'typeof node',
    'node.id = "x"',
    'node.id += "x"',
    '`${node.id}`',
    'import("fs")',
    'node.id.toString()',
    'node.id.valueOf()',
    'node.children.map(hasChildCommand)',
    'node.children.constructor',
    "node.id['includes']('x')",
];

describe('Expression sandbox: escape attempts', () => {
    const node = firstNode('interface GigabitEthernet1\n switchport mode trunk');

    for (const expr of ESCAPE_ATTEMPTS) {
        test(`rejects: ${expr}`, () => {
            expect(isValidExpression(expr)).toBe(false);

            const evaluator = createExpressionEvaluator();
            expect(evaluator.precompile(expr)).toBe(false);
            expect(() => evaluator.evaluate(expr, node)).toThrow(ExpressionError);
            expect(probeReached()).toBe(false);
        });
    }

    test('original PoC no longer reaches the host realm', () => {
        const poc = "String['constr'+'uctor']('return typeof proc'+'ess.versions.bun')() === 'string'";
        const evaluator = createExpressionEvaluator();
        expect(() => evaluator.evaluate(poc, node)).toThrow(ExpressionError);
        expect(probeReached()).toBe(false);
    });

    test('runtime guard blocks forbidden keys built from data (not only statically)', () => {
        // The key is computed at runtime from node data, so no static check can see it.
        const n = firstNode('constructor x');
        const evaluator = createExpressionEvaluator();
        expect(isValidExpression('node[node.params[0]]')).toBe(true);
        expect(() => evaluator.evaluate('node[node.params[0]]', n)).toThrow(/not allowed/);
        expect(() => evaluator.evaluate('node.id[node.params[0]] !== undefined', n)).toThrow(/not allowed/);
    });

    test('JSON rule using an escape attempt is rejected by the validator', () => {
        const result = validateJsonRule({
            id: 'TEST-ESCAPE',
            metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
            check: { type: 'expr', expr: ESCAPE_ATTEMPTS[0] ?? '' },
        });
        expect(result.valid).toBe(false);
    });

    test('JSON rule with an escape attempt is rejected at load time', () => {
        expect(() => compileJsonRule({
            id: 'TEST-ESCAPE-RUN',
            metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
            check: { type: 'expr', expr: `String['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()` },
        })).toThrow(RuleCompileError);
        expect(probeReached()).toBe(false);
    });

    test('JSON rule whose escape attempt only fails at run time never reaches the host', () => {
        const rule = compileJsonRule({
            id: 'TEST-ESCAPE-RUNTIME',
            metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
            check: { type: 'expr', expr: 'node[node.params[0]] !== undefined' },
        });
        const [result] = toRuleResults(rule.check(firstNode(`constructor globalThis.${HOST_PROBE}=1`), {} as Context));
        expect(result).toMatchObject({ passed: false, level: 'error' });
        expect(result?.message).toContain('rule evaluation aborted');
        expect(probeReached()).toBe(false);
    });
});

describe('Expression sandbox: host globals are not modified', () => {
    test('constructing evaluators and compiling rules does not freeze host built-ins', () => {
        clearExpressionEvaluator();
        const evaluator = createExpressionEvaluator();
        evaluator.evaluate('node.id.includes("x")', firstNode('interface Gi1'));
        compileJsonRule({
            id: 'TEST-FROZEN',
            metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
            check: { type: 'expr', expr: 'node.id.includes("x")' },
        });

        expect(Object.isFrozen(Object)).toBe(false);
        expect(Object.isFrozen(String)).toBe(false);
        expect(Object.isFrozen(Array)).toBe(false);
        expect(Object.isFrozen(Number)).toBe(false);
        expect(Object.isFrozen(Boolean)).toBe(false);
        expect(Object.isFrozen(RegExp)).toBe(false);
        expect(Object.isFrozen(JSON)).toBe(false);
        expect(Object.isFrozen(Math)).toBe(false);
    });
});

describe('Expression grammar: supported features', () => {
    const node = firstNode('interface GigabitEthernet1\n description Uplink\n switchport mode trunk');
    const evaluator = createExpressionEvaluator();
    const run = (expr: string): boolean => evaluator.evaluate(expr, node);

    test('literals', () => {
        expect(run('true')).toBe(true);
        expect(run('false')).toBe(false);
        expect(run('null')).toBe(false);
        expect(run('undefined')).toBe(false);
        expect(run('1')).toBe(true);
        expect(run('0')).toBe(false);
        expect(run('1.5e2 === 150')).toBe(true);
        expect(run("'a' === \"a\"")).toBe(true);
        expect(run("'it\\'s' === \"it's\"")).toBe(true);
        expect(run("'\\u0041' === 'A'")).toBe(true);
    });

    test('node properties', () => {
        expect(run('node.id === "interface GigabitEthernet1"')).toBe(true);
        expect(run('node.type === "section"')).toBe(true);
        expect(run('node.params[1] === "GigabitEthernet1"')).toBe(true);
        expect(run('node.params.length === 2')).toBe(true);
        expect(run('node.children.length === 2')).toBe(true);
        expect(run('node.children[0].id === "description Uplink"')).toBe(true);
        expect(run('node.loc.startLine >= 0')).toBe(true);
        expect(run('node.params[99] === undefined')).toBe(true);
        expect(run('node.missing === undefined')).toBe(true);
        expect(run('node.id.length > 5')).toBe(true);
        expect(run('node.id[0] === "i"')).toBe(true);
    });

    test('allowlisted string methods', () => {
        expect(run('node.id.includes("Gigabit")')).toBe(true);
        expect(run('node.id.startsWith("interface")')).toBe(true);
        expect(run('node.id.endsWith("1")')).toBe(true);
        expect(run('node.id.toLowerCase().includes("gigabit")')).toBe(true);
        expect(run('node.id.toUpperCase().startsWith("INTERFACE")')).toBe(true);
        expect(run('"  x ".trim() === "x"')).toBe(true);
        expect(run('node.id.split(" ")[1] === "GigabitEthernet1"')).toBe(true);
        expect(run('node.id.split(" ").length === 2')).toBe(true);
        expect(run('node.id.indexOf("Gig") === 10')).toBe(true);
        expect(run('node.id.slice(0, 9) === "interface"')).toBe(true);
    });

    test('allowlisted array methods', () => {
        expect(run('node.params.includes("interface")')).toBe(true);
        expect(run('node.params.indexOf("GigabitEthernet1") === 1')).toBe(true);
        expect(run('node.params.join("-") === "interface-GigabitEthernet1"')).toBe(true);
        expect(run('node.params.slice(1).length === 1')).toBe(true);
    });

    test('operators and precedence', () => {
        expect(run('!false')).toBe(true);
        expect(run('!!node')).toBe(true);
        expect(run('true && false || true')).toBe(true);
        expect(run('true && (false || false)')).toBe(false);
        expect(run('1 + 2 * 3 === 7')).toBe(true);
        expect(run('(1 + 2) * 3 === 9')).toBe(true);
        expect(run('7 % 4 === 3 && 8 / 2 === 4 && 5 - 7 === -2')).toBe(true);
        expect(run('"a" + 1 === "a1"')).toBe(true);
        expect(run('1 == "1" && 1 != 2 && 1 !== "1"')).toBe(true);
        expect(run('1 < 2 && 2 <= 2 && 3 > 2 && 3 >= 3')).toBe(true);
        expect(run('"a" < "b"')).toBe(true);
        expect(run('node.params.length > 1 ? true : false')).toBe(true);
        expect(run('false ? true : node.id.includes("Fast")')).toBe(false);
        expect(run('-node.params.length === -2')).toBe(true);
    });

    test('short-circuit avoids evaluating the right-hand side', () => {
        // node.missing.x would throw; short-circuit must skip it
        expect(run('false && node.missing.x')).toBe(false);
        expect(run('true || node.missing.x')).toBe(true);
    });

    test('helper calls (common and vendor namespaced)', () => {
        expect(run('hasChildCommand(node, "switchport mode")')).toBe(true);
        expect(run('hasChildCommand(node, "shutdown")')).toBe(false);
        expect(run('!isShutdown(node)')).toBe(true);
        expect(run('cisco.isTrunkPort(node)')).toBe(true);
        expect(run('getChildCommand(node, "description").id === "description Uplink"')).toBe(true);
    });

    test('runtime errors are raised, never turned into true or false', () => {
        expect(() => run('node.missing.x')).toThrow(ExpressionError);
        expect(() => run('null.x')).toThrow(ExpressionError);
        expect(() => run('node.children + 1')).toThrow(ExpressionError);
        expect(() => run('node.id.repeat(2)')).toThrow(ExpressionError);
    });

    test('rejects malformed input', () => {
        for (const expr of [
            '', '   ', '(', 'node.', 'node..id', '1 +', 'a b', 'node.id;', '{}', '[1, 2]',
            '"unterminated', 'node.id ? 1', '1 = 1', 'node?.id', 'a ?? b', 'x++', '/re/.test(node.id)',
            '#', '@x', '\\u0061',
        ]) {
            expect(isValidExpression(expr)).toBe(false);
        }
    });

    test('rejects unknown identifiers and unknown helpers', () => {
        expect(isValidExpression('foo')).toBe(false);
        expect(isValidExpression('notAHelper(node)')).toBe(false);
        expect(isValidExpression('cisco.notAHelper(node)')).toBe(false);
        expect(isValidExpression('cisco')).toBe(false);
        expect(isValidExpression('hasChildCommand')).toBe(false);
    });

    test('rejects excessive nesting', () => {
        const deep = '('.repeat(200) + '1' + ')'.repeat(200);
        expect(isValidExpression(deep)).toBe(false);
    });
});

describe('Expression sandbox: pass conditions written with not', () => {
    const node = firstNode('interface GigabitEthernet1\n switchport mode trunk');
    const ctx = {} as Context;
    const metadata = { level: 'warning' as const, obu: 'Net', owner: 'Me' };

    test('a pass condition is evaluated with the restricted expression grammar', () => {
        const rule = compileJsonRule({
            id: 'TEST-CUSTOM',
            metadata,
            check: { type: 'not', condition: { type: 'expr', expr: 'node.id.includes("Gigabit")' } },
        });
        expect(rule.check(node, ctx)).toMatchObject({ passed: true });

        const failing = compileJsonRule({
            id: 'TEST-CUSTOM-2',
            metadata,
            check: { type: 'not', condition: { type: 'expr', expr: 'node.id.includes("Fast")' } },
        });
        expect(failing.check(node, ctx)).toMatchObject({ passed: false });
    });

    test('a pass condition cannot escape to the host', () => {
        for (const expr of [
            `return String['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
            `String['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
            `node.id['constr'+'uctor']['constr'+'uctor']('globalThis.${HOST_PROBE} = 1')()`,
        ]) {
            expect(() => compileJsonRule({
                id: 'TEST-CUSTOM-ESCAPE',
                metadata,
                check: { type: 'not', condition: { type: 'expr', expr } },
            })).toThrow(RuleCompileError);
            expect(probeReached()).toBe(false);
        }

        const runtime = compileJsonRule({
            id: 'TEST-CUSTOM-ESCAPE-RUNTIME',
            metadata,
            check: { type: 'not', condition: { type: 'expr', expr: 'node[node.params[0]] !== undefined' } },
        });
        expect(runtime.check(firstNode(`constructor globalThis.${HOST_PROBE}=1`), ctx))
            .toMatchObject({ passed: false, level: 'error' });
        expect(probeReached()).toBe(false);
    });
});

describe('HelperRegistry: prototype keys never resolve', () => {
    test('resolveHelper ignores inherited Object.prototype members', () => {
        const registry = createHelperRegistry();
        expect(resolveHelper(registry, 'constructor')).toBeUndefined();
        expect(resolveHelper(registry, 'toString')).toBeUndefined();
        expect(resolveHelper(registry, 'hasOwnProperty')).toBeUndefined();
        expect(resolveHelper(registry, 'cisco.constructor')).toBeUndefined();
        expect(resolveHelper(registry, 'constructor.constructor')).toBeUndefined();
        expect(resolveHelper(registry, 'hasChildCommand')).toBeDefined();
        expect(resolveHelper(registry, 'cisco.isTrunkPort')).toBeDefined();
    });
});
