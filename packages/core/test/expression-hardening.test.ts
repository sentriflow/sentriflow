// packages/core/test/expression-hardening.test.ts
//
// Resource limits and helper hardening for JSON-rule `expr` evaluation,
// declarative rule regexes and the helpers callable from rules.
//
// Every denial-of-service test is bounded: it asserts that a guard trips on a
// small input, and never runs an unbounded workload.

import { describe, expect, test } from 'bun:test';
import { lexLine } from '../src';
import type { ConfigNode } from '../src/types/ConfigNode';
import type { Context, RuleCheckResult } from '../src/types/IRule';
import { toRuleResults } from '../src/types/IRule';
import {
    ExpressionError,
    ExpressionLimitError,
    MAX_ARRAY_LENGTH,
    MAX_EVAL_STEPS,
    MAX_EXPR_LENGTH,
    MAX_STRING_LENGTH,
    evaluateExpressionAst,
    parseExpression,
    type ExprNode,
} from '../src/json-rules/ExpressionInterpreter';
import { createExpressionEvaluator, isValidExpression } from '../src/json-rules/ExpressionEvaluator';
import {
    createHelperRegistry,
    getHelperRegistry,
    resolveHelper,
    type HelperRegistry,
} from '../src/json-rules/HelperRegistry';
import { compileJsonRule, JsonRuleCompiler } from '../src/json-rules/JsonRuleCompiler';
import { RuleCompileError } from '../src/json-rules/RuleErrors';
import type { DeclarativeCheck } from '../src/types/DeclarativeRule';
import type { JsonCheck } from '../src/json-rules/types';
import { validateJsonRule } from '../src/json-rules/JsonRuleValidator';
import { compileRulePattern, testRulePattern, UnsafePatternError } from '../src/json-rules/SafeRegex';
import { createSandboxedExecutor } from '../src/engine/SandboxedExecutor';
import {
    aruba,
    cisco,
    extreme,
    fortinet,
    getVendorModule,
    mikrotik,
    parsePortRange,
    type VendorNamespace,
} from '../src/helpers';

const metadata = { level: 'warning' as const, obu: 'Net', owner: 'Me' };
const ctx = {} as Context;

function fakeNode(id: string, extra: Record<string, unknown> = {}): ConfigNode {
    return {
        id,
        type: 'command',
        rawText: id,
        params: id.split(' '),
        words: lexLine(id).words,
        children: [],
        source: 'base',
        loc: { startLine: 1, endLine: 1 },
        indent: 0,
        ...extra,
    } as ConfigNode;
}

/** Evaluate without the fail-closed wrapper, so the reason for a failure is visible. */
function raw(expr: string, node: unknown, registry: HelperRegistry = getHelperRegistry()): unknown {
    return evaluateExpressionAst(parseExpression(expr), { node, registry });
}

describe('Expression budget: string and array amplification', () => {
    const node = fakeNode('interface Gi0/1');
    const A = '"aaaaaaaaaaaaaaaaaaaa"'; // 20 characters
    const S = `.split("").join(${A})`;

    test('chained split/join stays usable below the limits', () => {
        // 20 -> 400 -> 8380 characters
        expect(raw(`${A}${S}${S}.length`, node)).toBe(8380);
    });

    test('chained split/join is stopped before it builds an oversized string', () => {
        // The third step would join 8380 items into ~170k characters
        const expr = `${A}${S}${S}${S}.length > 0`;
        expect(() => raw(expr, node)).toThrow(ExpressionError);
        expect(() => raw(expr, node)).toThrow(/String result exceeds/);

        // The time limit of this evaluation (under 1 s) is checked in the
        // serial timing job (expression-hardening.timing.test.ts).
        const evaluator = createExpressionEvaluator();
        expect(() => evaluator.evaluate(expr, node)).toThrow(ExpressionLimitError);
    });

    test('an oversized join is refused before it runs', () => {
        // Deterministic twin of the time limit above (whose run is timed in
        // the serial timing job): count the items read from the array being
        // joined. The size check stops at the item that crosses the limit; a
        // join that ran would read all 10,000.
        let reads = 0;
        const items = Array.from({ length: 10_000 }, () => 'a'.repeat(20));
        const params = new Proxy(items, {
            get(target, key, receiver) {
                if (typeof key === 'string' && /^\d+$/.test(key)) reads++;
                return Reflect.get(target, key, receiver);
            },
        });
        const evaluator = createExpressionEvaluator();
        expect(() => evaluator.evaluate('node.params.join("").length > 0', fakeNode('x', { params }))).toThrow(ExpressionLimitError);
        expect(reads).toBeGreaterThan(0);
        expect(reads).toBeLessThanOrEqual(Math.ceil(MAX_STRING_LENGTH / 20) + 1);
    });

    test('string concatenation is capped', () => {
        const big = fakeNode('a'.repeat(MAX_STRING_LENGTH / 2 + 1));
        expect(() => raw('node.id + node.id', big)).toThrow(/String result exceeds/);
        expect(raw('(node.id + "x").length', big)).toBe(MAX_STRING_LENGTH / 2 + 2);
    });

    test('split results are capped', () => {
        const atLimit = fakeNode('a'.repeat(MAX_ARRAY_LENGTH));
        expect(raw('node.id.split("").length', atLimit)).toBe(MAX_ARRAY_LENGTH);

        const overLimit = fakeNode('a'.repeat(MAX_ARRAY_LENGTH + 1));
        expect(() => raw('node.id.split("")', overLimit)).toThrow(/Array result exceeds/);
        // An explicit limit keeps working, including absurd ones
        expect(raw('node.id.split("", 5).length', overLimit)).toBe(5);
        expect(() => raw('node.id.split("", 4294967295)', overLimit)).toThrow(/Array result exceeds/);
        expect(() => raw('node.id.split("", -1)', overLimit)).toThrow(/Array result exceeds/);
    });

    test('join length is checked before joining', () => {
        const many = fakeNode('x', { params: new Array<string>(1000).fill('a') });
        // 1000 items + 999 separators of 100 characters: ~100k characters
        expect(() => raw(`node.params.join("${'s'.repeat(100)}")`, many)).toThrow(/String result exceeds/);
        expect(raw('node.params.join("").length', many)).toBe(1000);
    });

    test('join accepts only arrays of primitives', () => {
        const parent = fakeNode('interface Gi0/1', { children: [fakeNode('shutdown')] });
        expect(() => raw('node.children.join(",")', parent)).toThrow(/primitive/);
        expect(raw('node.params.join("-")', parent)).toBe('interface-Gi0/1');
    });

    test('searches are charged by receiver length times needle length', () => {
        const node2 = fakeNode('a'.repeat(20_000), { params: ['a'.repeat(999) + 'b'] });
        // 20,000 x 1,000 exceeds the work budget: rejected before searching
        expect(() => raw('node.id.includes(node.params[0])', node2)).toThrow(/work budget/);
        expect(() => raw('node.id.indexOf(node.params[0])', node2)).toThrow(/work budget/);
        expect(() => raw('node.id.split(node.params[0])', node2)).toThrow(/work budget/);
        // Ordinary searches are far below the budget
        expect(raw('node.id.includes("b")', node2)).toBe(false);
        expect(raw('node.params[0].endsWith("b")', node2)).toBe(true);
    });
});

describe('Expression budget: evaluation steps', () => {
    /** A balanced tree of `1 + 1 + ...` with 2^depth leaves (2^(depth+1) - 1 nodes). */
    function sumTree(depth: number): ExprNode {
        if (depth === 0) return { type: 'literal', value: 1 };
        return { type: 'binary', op: '+', left: sumTree(depth - 1), right: sumTree(depth - 1) };
    }
    const node = fakeNode('x');
    const registry = getHelperRegistry();

    test('ASTs within the step budget evaluate', () => {
        // 8191 nodes
        expect(evaluateExpressionAst(sumTree(12), { node, registry })).toBe(4096);
    });

    test('ASTs over the step budget are rejected', () => {
        // 16383 nodes
        expect(2 ** 14 * 2 - 1).toBeGreaterThan(MAX_EVAL_STEPS);
        expect(() => evaluateExpressionAst(sumTree(13), { node, registry })).toThrow(/evaluation steps/);
    });

    test('the budget is per evaluation, not per evaluator', () => {
        const evaluator = createExpressionEvaluator();
        const n = fakeNode('interface Gi0/1');
        for (let i = 0; i < 20_000; i++) {
            if (!evaluator.evaluate('node.id.startsWith("interface")', n)) {
                throw new Error(`evaluation ${i} failed`);
            }
        }
    });

    test('over-long expressions are rejected and never cached', () => {
        const evaluator = createExpressionEvaluator();
        const long = `${'1 + '.repeat(MAX_EXPR_LENGTH / 4)}1`;
        expect(long.length).toBeGreaterThan(MAX_EXPR_LENGTH);
        expect(evaluator.precompile(long)).toBe(false);
        expect(() => evaluator.evaluate(long, node)).toThrow(/exceeds/);
        const cache = (evaluator as unknown as { compiled: Map<string, unknown> }).compiled;
        expect(cache.has(long)).toBe(false);
    });
});

describe('Helper boundary', () => {
    test('module-level utilities are not rule helpers', () => {
        const registry = createHelperRegistry();
        for (const name of ['getVendorModule', 'getAllVendorModules', 'VENDOR_NAMESPACES']) {
            expect(Object.hasOwn(registry, name)).toBe(false);
            expect(resolveHelper(registry, name)).toBeUndefined();
        }
        expect(isValidExpression('getVendorModule("cisco")')).toBe(false);
        expect(isValidExpression('getAllVendorModules()')).toBe(false);
    });

    test('a JSON helper check cannot call getVendorModule', () => {
        const rule = {
            id: 'TEST-HELPER-VM',
            metadata,
            check: { type: 'helper' as const, helper: 'getVendorModule', args: ['constructor'] },
        };
        expect(validateJsonRule(rule).valid).toBe(false);
        expect(() => compileJsonRule(rule)).toThrow(RuleCompileError);
    });

    test('getVendorModule only resolves own vendor namespaces', () => {
        expect(() => getVendorModule('constructor' as VendorNamespace)).toThrow(/Unknown vendor namespace/);
        expect(() => getVendorModule('__proto__' as VendorNamespace)).toThrow(/Unknown vendor namespace/);
        expect(getVendorModule('cisco')).toBe(cisco);
    });

    const node = fakeNode('interface Gi0/1');
    const registry = {
        returnsFunction: () => () => 1,
        returnsMap: () => new Map(),
        returnsRegExp: () => /x/,
        returnsObjectPrototype: () => Object.prototype,
        returnsArrayPrototype: () => Array.prototype,
        returnsNullProtoTagged: () => Object.assign(Object.create(null), { [Symbol.toStringTag]: 'Module' }),
        returnsData: () => ({ a: 1, list: [1, 2] }),
        returnsNode: () => node,
        returnsNodes: () => [node, node],
        typeOf: (value: unknown) => typeof value,
    } as unknown as HelperRegistry;

    test('helpers may return only primitives and plain data', () => {
        for (const name of [
            'returnsFunction', 'returnsMap', 'returnsRegExp',
            'returnsObjectPrototype', 'returnsArrayPrototype', 'returnsNullProtoTagged',
        ]) {
            expect(() => raw(`${name}()`, node, registry)).toThrow(/not plain data/);
        }
        expect(raw('returnsData().a', node, registry)).toBe(1);
        expect(raw('returnsData().list.length', node, registry)).toBe(2);
        expect(raw('returnsNode().id', node, registry)).toBe('interface Gi0/1');
        expect(raw('returnsNodes()[1].params[0]', node, registry)).toBe('interface');
    });

    test('helpers accept only primitives and plain data as arguments', () => {
        const odd = fakeNode('x', { map: new Map(), proto: Object.prototype });
        expect(() => raw('typeOf(node.map)', odd, registry)).toThrow(/only accepts primitives and plain data/);
        expect(() => raw('typeOf(node.proto)', odd, registry)).toThrow(/only accepts primitives and plain data/);
        expect(raw('typeOf(node)', odd, registry)).toBe('object');
        expect(raw('typeOf(node.children)', odd, registry)).toBe('object');
        expect(raw('typeOf(node.id)', odd, registry)).toBe('string');
    });

    test('Object.prototype is never treated as plain data', () => {
        const odd = fakeNode('x', { proto: Object.prototype });
        expect(() => raw('node.proto.hasOwnProperty', odd)).toThrow(ExpressionError);
        expect(() => raw('node.proto.toString', odd)).toThrow(ExpressionError);
    });
});

describe('Helpers: bounded port range expansion', () => {
    test('common parsePortRange keeps ordinary behaviour', () => {
        expect(parsePortRange('1-3,5')).toEqual([1, 2, 3, 5]);
        expect(parsePortRange('80, 443')).toEqual([80, 443]);
        expect(parsePortRange('')).toEqual([]);
    });

    test('common parsePortRange clamps to 0-65535 and caps the expansion', () => {
        const huge = parsePortRange('1-4294967295');
        expect(huge.length).toBe(65535);
        expect(huge[huge.length - 1]).toBe(65535);
        expect(parsePortRange('80,443,99999')).toEqual([80, 443]);
        expect(parsePortRange('0-65535,0-65535,0-65535').length).toBe(65536);
    });

    test('aruba parsePortRange is bounded the same way', () => {
        expect(aruba.parsePortRange('1-4')).toEqual([1, 2, 3, 4]);
        expect(aruba.parsePortRange('1-4294967295').length).toBe(65535);
    });

    test('aruba VLAN port lists are bounded across all parts', () => {
        const vlan = fakeNode('vlan 10', {
            type: 'section',
            children: [fakeNode(`tagged ${Array<string>(8).fill('1-65535').join(',')},trk1`)],
        });
        const ports = aruba.getVlanTaggedPorts(vlan);
        expect(ports.length).toBeLessThanOrEqual(65536);
        expect(aruba.getVlanTaggedPorts(fakeNode('vlan 10', {
            type: 'section',
            children: [fakeNode('tagged 1-3,trk2')],
        }))).toEqual([1, 2, 3, 'trk2']);
    });

    test('expressions can still use parsePortRange', () => {
        expect(raw('parsePortRange("1-1000000").length', fakeNode('x'))).toBe(65535);
    });
});

describe('Helpers: caller-supplied names are matched literally', () => {
    test('mikrotik parseProperty / hasProperty escape the property name', () => {
        expect(mikrotik.parseProperty('axb=2 a.b=1', 'a.b')).toBe('1');
        expect(mikrotik.parseProperty('name=foo', '(a+)+')).toBeUndefined();
        expect(mikrotik.parseProperty('name=foo', 'name')).toBe('foo');
        expect(mikrotik.hasProperty('x=1', '.')).toBe(false);
        expect(mikrotik.hasProperty('x=1', 'x')).toBe(true);
    });

    test('fortinet getSetValue / getSetValues escape the parameter name', () => {
        const section = fakeNode('config system interface', {
            type: 'section',
            children: [fakeNode('set allowaccess ping https'), fakeNode('set a.b 1')],
        });
        expect(fortinet.getSetValue(section, '.*')).toBeUndefined();
        expect(fortinet.getSetValue(section, 'a.b')).toBe('1');
        expect(fortinet.getSetValue(section, 'axb')).toBeUndefined();
        expect(fortinet.getSetValues(section, '.+')).toEqual([]);
        expect(fortinet.getSetValues(section, 'allowaccess')).toEqual(['ping', 'https']);
    });

    test('extreme VLAN I-SID helpers escape the VLAN id', () => {
        const ast = [fakeNode('vlan i-sid 10 20010')];
        expect(extreme.hasVossVlanIsid(ast, 10)).toBe(true);
        expect(extreme.getVossVlanIsid(ast, 10)).toBe(20010);
        expect(extreme.hasVossVlanIsid(ast, '\\d+' as unknown as number)).toBe(false);
        expect(extreme.getVossVlanIsid(ast, '.*' as unknown as number)).toBeUndefined();
    });
});

describe('Rule regex patterns: length and nested-quantifier guard', () => {
    test('compileRulePattern rejects long and nested-quantifier patterns', () => {
        for (const pattern of ['(a+)+$', '(a*)*', '(?:a+)+', '((a+))+', '(a+){2,}', '(a{1,})+', '(\\w+\\s?)+$']) {
            expect(() => compileRulePattern(pattern)).toThrow(UnsafePatternError);
        }
        expect(() => compileRulePattern('a'.repeat(501))).toThrow(UnsafePatternError);
        expect(compileRulePattern('^interface\\s+(\\S+)', 'i').test('Interface Gi0/1')).toBe(true);
        expect(compileRulePattern('(\\d+\\.){3}\\d+').test('10.0.0.1')).toBe(true);
    });

    test('the JSON rule validator applies the same guard', () => {
        const rule = {
            id: 'TEST-REDOS-BOUNDED',
            metadata,
            check: { type: 'match' as const, pattern: '(a+){2,}$' },
        };
        expect(validateJsonRule(rule).valid).toBe(false);
    });

    test('rules with unsafe patterns are rejected at load time', () => {
        const executor = createSandboxedExecutor();
        for (const check of [
            { type: 'match' as const, pattern: '(a+)+$' },
            { type: 'not_match' as const, pattern: '(a+)+$' },
            { type: 'child_matches' as const, selector: 'a', pattern: '(a+)+$' },
        ]) {
            expect(() => compileJsonRule({ id: 'TEST-REDOS-RUN', metadata, check }))
                .toThrow(/TEST-REDOS-RUN.*unsafe regex/);
            expect(() => executor.compileRule({ id: 'TEST-DECL-REDOS', metadata, check }))
                .toThrow(/TEST-DECL-REDOS.*unsafe regex/);
        }
        // Nested inside and/or/not, the path names the failing condition
        expect(() => compileJsonRule({
            id: 'TEST-REDOS-NESTED',
            metadata,
            check: { type: 'and', conditions: [{ type: 'contains', text: 'x' }, { type: 'not', condition: { type: 'match', pattern: '(a+)+' } }] },
        })).toThrow('Rule TEST-REDOS-NESTED: /check/conditions/1/condition: invalid or unsafe regex');
    });

    test('g and y flags are rejected; allowed flags still work', () => {
        for (const flags of ['g', 'y', 'gi', 'iy', 'x']) {
            expect(() => compileRulePattern('shutdown', flags)).toThrow(UnsafePatternError);
            expect(validateJsonRule({ id: 'TEST-FLAGS', metadata, check: { type: 'match', pattern: 'x', flags } }).valid)
                .toBe(false);
            expect(() => compileJsonRule({ id: 'TEST-FLAGS', metadata, check: { type: 'match', pattern: 'x', flags } }))
                .toThrow(RuleCompileError);
            expect(() => createSandboxedExecutor().compileRule({
                id: 'TEST-FLAGS', metadata, check: { type: 'match', pattern: 'x', flags },
            })).toThrow(RuleCompileError);
        }
        expect(compileRulePattern('shutdown', 'imsu').test('SHUTDOWN')).toBe(true);
    });

    test('a cached pattern finds every match on consecutive lines', () => {
        const rule = compileJsonRule({
            id: 'TEST-CONSECUTIVE',
            metadata,
            check: { type: 'match', pattern: 'community public', flags: 'i' },
        });
        for (const id of ['snmp-server community public RO', 'snmp-server community public RW', 'snmp-server community PUBLIC RW']) {
            expect(rule.check(fakeNode(id), ctx)).toMatchObject({ passed: false });
        }
        const executor = createSandboxedExecutor();
        const decl = executor.compileRule({ id: 'TEST-DECL-CONSECUTIVE', metadata, check: { type: 'match', pattern: 'shutdown' } });
        expect(decl.check(fakeNode('shutdown'), ctx)).toMatchObject({ passed: true });
        expect(decl.check(fakeNode('shutdown'), ctx)).toMatchObject({ passed: true });

        // testRulePattern always tests from the start, even for a stateful regex
        const stateful = /shutdown/g;
        expect(stateful.test('shutdown')).toBe(true);
        expect(testRulePattern(stateful, 'shutdown')).toBe(true);
    });
});

describe('Rule authoring errors fail at load time', () => {
    const cases: [string, JsonCheck, RegExp][] = [
        ['invalid regex', { type: 'match', pattern: '(' }, /invalid or unsafe regex/],
        ['unknown helper', { type: 'helper', helper: 'noSuchHelper' }, /unknown helper 'noSuchHelper'/],
        ['invalid expression', { type: 'expr', expr: 'node.id.repeat(2)' }, /invalid expression: Method 'repeat'/],
        ['unknown check type', { type: 'nope' } as unknown as JsonCheck, /unknown check type 'nope'/],
    ];
    for (const [label, check, message] of cases) {
        test(`JSON rule: ${label}`, () => {
            expect(() => compileJsonRule({ id: 'TEST-LOAD', metadata, check })).toThrow(RuleCompileError);
            expect(() => compileJsonRule({ id: 'TEST-LOAD', metadata, check })).toThrow(message);
        });
    }

    test('declarative rule: invalid custom expression and unknown check type', () => {
        const executor = createSandboxedExecutor();
        expect(() => executor.compileRule({ id: 'TEST-LOAD', metadata, check: { type: 'custom', code: 'process.exit(1)' } }))
            .toThrow(/TEST-LOAD.*invalid expression/);
        expect(() => executor.compileRule({ id: 'TEST-LOAD', metadata, check: { type: 'nope' } as unknown as DeclarativeCheck }))
            .toThrow(/unknown check type 'nope'/);
    });
});

describe('Aborted evaluations are reported, never passed or failed silently', () => {
    // A section with more children than an expression may copy into an array
    const children = Array.from({ length: MAX_ARRAY_LENGTH + 50 }, (_, i) => fakeNode(`neighbor 10.1.0.${i % 256} description x`));
    children.unshift(fakeNode('neighbor 10.0.0.1 remote-as 1'));
    const big = fakeNode('router bgp 65000', { type: 'section', children });
    const small = fakeNode('router bgp 65000', { type: 'section', children: children.slice(0, 5) });
    // Failure condition (JSON): the first neighbor uses remote-as 1
    const violation = "node.children.slice(0, node.children.length).length > 0 && node.children[0].id.includes('remote-as 1')";

    function expectAborted(output: RuleCheckResult, reason: string): void {
        const results = toRuleResults(output);
        expect(results).toHaveLength(1);
        const result = results[0];
        if (!result) return;
        expect(result).toMatchObject({ passed: false, level: 'error' });
        expect(result.message).toContain(`rule evaluation aborted (${reason}`);
        expect(result.message).toContain('result unknown');
    }

    test('the violation is found when the expression fits the budget', () => {
        const rule = compileJsonRule({ id: 'TEST-EVADE', metadata, check: { type: 'expr', expr: violation } });
        expect(rule.check(small, ctx)).toMatchObject({ passed: false, level: 'warning' });
    });

    const jsonChecks: [string, JsonCheck][] = [
        ['expr', { type: 'expr', expr: violation }],
        ['not(expr)', { type: 'not', condition: { type: 'expr', expr: violation } }],
        ['not(not(expr))', { type: 'not', condition: { type: 'not', condition: { type: 'expr', expr: violation } } }],
        ['or(expr, contains)', { type: 'or', conditions: [{ type: 'expr', expr: violation }, { type: 'contains', text: 'bgp' }] }],
    ];
    for (const [label, check] of jsonChecks) {
        test(`JSON ${label} over the budget is aborted`, () => {
            expectAborted(compileJsonRule({ id: 'TEST-EVADE', metadata, check }).check(big, ctx), 'resource limit');
        });
    }

    const declChecks: [string, DeclarativeCheck][] = [
        ['custom', { type: 'custom', code: `!(${violation})` }],
        ['not(custom)', { type: 'not', condition: { type: 'custom', code: violation } }],
        ['and(custom, contains)', { type: 'and', conditions: [{ type: 'contains', text: 'bgp' }, { type: 'custom', code: violation }] }],
    ];
    for (const [label, check] of declChecks) {
        test(`declarative ${label} over the budget is aborted`, () => {
            const rule = createSandboxedExecutor().compileRule({ id: 'TEST-EVADE-DECL', metadata, check });
            expectAborted(rule.check(big, ctx), 'resource limit');
        });
    }

    test('helper exceptions abort the rule (JSON helper check and expressions)', () => {
        const registry = {
            ...getHelperRegistry(),
            boom: () => { throw new TypeError('bad input'); },
        } as HelperRegistry;
        const compiler = new JsonRuleCompiler({ registry });
        for (const check of [
            { type: 'helper', helper: 'boom' },
            { type: 'helper', helper: 'boom', negate: true },
            { type: 'not', condition: { type: 'helper', helper: 'boom' } },
            { type: 'expr', expr: 'boom()' },
            { type: 'not', condition: { type: 'expr', expr: '!boom()' } },
        ] as JsonCheck[]) {
            expectAborted(compiler.compile({ id: 'TEST-BOOM', metadata, check }).check(fakeNode('x'), ctx), 'runtime error: bad input');
        }
    });

    test('ordinary runtime errors in expressions abort the rule', () => {
        const rule = compileJsonRule({ id: 'TEST-RT', metadata, check: { type: 'expr', expr: 'node.children[0].id === "x"' } });
        expectAborted(rule.check(fakeNode('x'), ctx), 'runtime error');
        expect(rule.check(fakeNode('x', { children: [fakeNode('x')] }), ctx)).toMatchObject({ passed: false, level: 'warning' });
    });
});

describe('Expression budget: helper calls and non-string needles are charged', () => {
    // Sparse arrays: large length, almost no memory
    const huge = new Array<unknown>(2_000_000);
    const registry = { ...getHelperRegistry(), huge: () => huge } as HelperRegistry;
    const node = fakeNode('x');

    test('helper results are charged by size', () => {
        const four = Array<string>(4).fill('huge().length').join(' + ');
        expect(raw(four, node, registry)).toBe(8_000_000);
        const six = Array<string>(6).fill('huge().length').join(' + ');
        expect(() => raw(six, node, registry)).toThrow(ExpressionLimitError);
    });

    test('helper string arguments are charged by length', () => {
        // Built as an AST: more calls than fit in MAX_EXPR_LENGTH characters
        const call = parseExpression('equalsIgnoreCase(node.id, node.id)');
        const chain = (n: number): ExprNode =>
            n === 1 ? call : { type: 'logical', op: '&&', left: call, right: chain(n - 1) };
        const long = { node: fakeNode('a'.repeat(50_000)), registry: getHelperRegistry() };
        // Each call is charged 100 + 2 x 50,000 units
        expect(evaluateExpressionAst(chain(90), long)).toBe(true);
        expect(() => evaluateExpressionAst(chain(110), long)).toThrow(ExpressionLimitError);
    });

    test('number needles are charged by their string length', () => {
        const many = fakeNode('x', { params: new Array<string>(500_000) });
        expect(raw('node.params.includes("x")', many)).toBe(false);
        // 500,000 x 23 characters exceeds the work budget
        expect(() => raw('node.params.includes(1.2345678901234567e-300)', many)).toThrow(ExpressionLimitError);
    });
});
