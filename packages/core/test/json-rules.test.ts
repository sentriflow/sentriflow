// packages/core/test/json-rules.test.ts

import { describe, expect, test, beforeEach } from 'bun:test';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { RuleEngine } from '../src/engine/Runner';
import type { ConfigNode } from '../src/types/ConfigNode';
import { CiscoIOSSchema, JuniperJunOSSchema } from '../src/parser/vendors';
import { RuleCompileError } from '../src/json-rules/RuleErrors';
import Ajv from 'ajv';
import ruleSchema from '../src/json-rules/schema.json';

// Types
import {
    isJsonCheck,
    isJsonRule,
    isJsonRuleFile,
    isJsonArgValue,
    isJsonNotUnder,
    type JsonRule,
    type JsonCheck,
    type JsonRuleFile,
} from '../src/json-rules/types';

// Helper Registry
import {
    createHelperRegistry,
    resolveHelper,
    getAvailableHelpers,
    hasHelper,
    clearHelperRegistryCache,
} from '../src/json-rules/HelperRegistry';

// Expression Evaluator
import {
    ExpressionEvaluator,
    createExpressionEvaluator,
    isValidExpression,
} from '../src/json-rules/ExpressionEvaluator';

// JSON Rule Compiler
import {
    JsonRuleCompiler,
    createJsonRuleCompiler,
    compileJsonRule,
    compileJsonRules,
    clearJsonRuleCompiler,
} from '../src/json-rules/JsonRuleCompiler';

// JSON Rule Validator
import {
    validateJsonRuleFile,
    validateJsonRule,
    formatValidationResult,
} from '../src/json-rules/JsonRuleValidator';

describe('JSON Rules - Type Guards', () => {
    describe('isJsonArgValue', () => {
        test('accepts string values', () => {
            expect(isJsonArgValue('test')).toBe(true);
        });

        test('accepts number values', () => {
            expect(isJsonArgValue(42)).toBe(true);
        });

        test('accepts boolean values', () => {
            expect(isJsonArgValue(true)).toBe(true);
            expect(isJsonArgValue(false)).toBe(true);
        });

        test('accepts null', () => {
            expect(isJsonArgValue(null)).toBe(true);
        });

        test('accepts valid $ref objects', () => {
            expect(isJsonArgValue({ $ref: 'node' })).toBe(true);
            expect(isJsonArgValue({ $ref: 'node.id' })).toBe(true);
            expect(isJsonArgValue({ $ref: 'node.children' })).toBe(true);
            expect(isJsonArgValue({ $ref: 'node.params' })).toBe(true);
        });

        test('rejects invalid $ref values', () => {
            expect(isJsonArgValue({ $ref: 'invalid' })).toBe(false);
            expect(isJsonArgValue({ $ref: 123 })).toBe(false);
        });

        test('rejects objects without $ref', () => {
            expect(isJsonArgValue({ foo: 'bar' })).toBe(false);
        });
    });

    describe('isJsonCheck', () => {
        test('accepts match check', () => {
            expect(isJsonCheck({ type: 'match', pattern: '^interface' })).toBe(true);
            expect(isJsonCheck({ type: 'match', pattern: 'test', flags: 'i' })).toBe(true);
        });

        test('accepts contains check', () => {
            expect(isJsonCheck({ type: 'contains', text: 'description' })).toBe(true);
        });

        test('accepts child_exists check', () => {
            expect(isJsonCheck({ type: 'child_exists', selector: 'switchport' })).toBe(true);
        });

        test('accepts helper check', () => {
            expect(isJsonCheck({
                type: 'helper',
                helper: 'cisco.isTrunkPort',
                args: [{ $ref: 'node' }]
            })).toBe(true);
        });

        test('accepts expr check', () => {
            expect(isJsonCheck({ type: 'expr', expr: 'node.id.includes("Gi")' })).toBe(true);
        });

        test('accepts logical combinators', () => {
            expect(isJsonCheck({
                type: 'and',
                conditions: [
                    { type: 'contains', text: 'interface' },
                    { type: 'child_exists', selector: 'description' }
                ]
            })).toBe(true);

            expect(isJsonCheck({
                type: 'or',
                conditions: [
                    { type: 'contains', text: 'interface' },
                    { type: 'contains', text: 'vlan' }
                ]
            })).toBe(true);

            expect(isJsonCheck({
                type: 'not',
                condition: { type: 'contains', text: 'shutdown' }
            })).toBe(true);
        });

        test('rejects invalid check types', () => {
            expect(isJsonCheck({ type: 'invalid' })).toBe(false);
            expect(isJsonCheck({ type: 'match' })).toBe(false); // missing pattern
            expect(isJsonCheck(null)).toBe(false);
            expect(isJsonCheck('string')).toBe(false);
        });
    });

    describe('isJsonRule', () => {
        const validRule: JsonRule = {
            id: 'TEST-001',
            selector: 'interface',
            vendor: 'cisco-ios',
            metadata: {
                level: 'warning',
                obu: 'Network',
                owner: 'NetOps',
                description: 'Test rule'
            },
            check: { type: 'contains', text: 'interface' }
        };

        test('accepts valid rule', () => {
            expect(isJsonRule(validRule)).toBe(true);
        });

        test('accepts rule without selector', () => {
            const rule = { ...validRule, selector: undefined };
            expect(isJsonRule(rule)).toBe(true);
        });

        test('accepts rule without vendor', () => {
            const rule = { ...validRule, vendor: undefined };
            expect(isJsonRule(rule)).toBe(true);
        });

        test('rejects rule without id', () => {
            const rule = { ...validRule, id: undefined };
            expect(isJsonRule(rule)).toBe(false);
        });

        test('rejects rule with invalid metadata', () => {
            const rule = { ...validRule, metadata: { level: 'invalid' } };
            expect(isJsonRule(rule)).toBe(false);
        });
    });

    describe('isJsonRuleFile', () => {
        test('accepts valid rule file', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'test' }
                }]
            };
            expect(isJsonRuleFile(file)).toBe(true);
        });

        test('accepts rule file with meta', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                meta: {
                    name: 'Test Rules',
                    description: 'Test description',
                    author: 'Test Author'
                },
                rules: []
            };
            expect(isJsonRuleFile(file)).toBe(true);
        });

        test('rejects wrong version', () => {
            expect(isJsonRuleFile({ version: '2.0', rules: [] })).toBe(false);
        });
    });
});

describe('JSON Rules - Helper Registry', () => {
    beforeEach(() => {
        clearHelperRegistryCache();
    });

    test('creates registry with common helpers', () => {
        const registry = createHelperRegistry();
        expect(typeof registry.hasChildCommand).toBe('function');
        expect(typeof registry.parseIp).toBe('function');
        expect(typeof registry.isShutdown).toBe('function');
    });

    test('creates registry with vendor namespaces', () => {
        const registry = createHelperRegistry();
        expect(typeof registry.cisco).toBe('object');
        expect(typeof registry.juniper).toBe('object');
        expect(typeof registry.cisco.isTrunkPort).toBe('function');
    });

    test('resolves common helper', () => {
        const registry = createHelperRegistry();
        const helper = resolveHelper(registry, 'hasChildCommand');
        expect(helper).toBeDefined();
        expect(typeof helper).toBe('function');
    });

    test('resolves namespaced helper', () => {
        const registry = createHelperRegistry();
        const helper = resolveHelper(registry, 'cisco.isTrunkPort');
        expect(helper).toBeDefined();
        expect(typeof helper).toBe('function');
    });

    test('returns undefined for unknown helper', () => {
        const registry = createHelperRegistry();
        expect(resolveHelper(registry, 'unknownHelper')).toBeUndefined();
        expect(resolveHelper(registry, 'cisco.unknownHelper')).toBeUndefined();
    });

    test('hasHelper returns correct values', () => {
        const registry = createHelperRegistry();
        expect(hasHelper(registry, 'hasChildCommand')).toBe(true);
        expect(hasHelper(registry, 'cisco.isTrunkPort')).toBe(true);
        expect(hasHelper(registry, 'unknownHelper')).toBe(false);
    });

    test('getAvailableHelpers returns sorted list', () => {
        const registry = createHelperRegistry();
        const helpers = getAvailableHelpers(registry);
        expect(helpers.length).toBeGreaterThan(0);
        expect(helpers).toContain('hasChildCommand');
        expect(helpers.some(h => h.startsWith('cisco.'))).toBe(true);
    });
});

describe('JSON Rules - Expression Evaluator', () => {
    describe('isValidExpression', () => {
        test('accepts valid expressions', () => {
            expect(isValidExpression('node.id')).toBe(true);
            expect(isValidExpression('node.params[0]')).toBe(true);
            expect(isValidExpression('node.id.includes("test")')).toBe(true);
        });

        test('rejects dangerous patterns', () => {
            expect(isValidExpression('require("fs")')).toBe(false);
            expect(isValidExpression('process.exit()')).toBe(false);
            expect(isValidExpression('global.something')).toBe(false);
            expect(isValidExpression('__proto__')).toBe(false);
            expect(isValidExpression('constructor')).toBe(false);
        });

        test('rejects template literals with expressions', () => {
            expect(isValidExpression('`${node.id}`')).toBe(false);
        });

        test('rejects assignment operators', () => {
            expect(isValidExpression('x = 5')).toBe(false);
        });

        test('rejects overly long expressions', () => {
            const longExpr = 'a'.repeat(1001);
            expect(isValidExpression(longExpr)).toBe(false);
        });
    });

    describe('ExpressionEvaluator', () => {
        const parser = new SchemaAwareParser();

        test('runs property access expression', () => {
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);
            const node = nodes[0]!;

            const exprEval = createExpressionEvaluator();
            expect(exprEval.evaluate('node.id.includes("Gigabit")', node)).toBe(true);
            expect(exprEval.evaluate('node.id.includes("Fast")', node)).toBe(false);
        });

        test('runs expression with helper functions', () => {
            const config = `
interface GigabitEthernet1
 switchport mode trunk
            `;
            const nodes = parser.parse(config);
            const node = nodes[0]!;

            const exprEval = createExpressionEvaluator();
            expect(exprEval.evaluate('hasChildCommand(node, "switchport mode")', node)).toBe(true);
            expect(exprEval.evaluate('hasChildCommand(node, "shutdown")', node)).toBe(false);
        });

        test('precompiles expressions', () => {
            const exprEval = createExpressionEvaluator();
            expect(exprEval.precompile('node.id')).toBe(true);
            expect(exprEval.precompile('require("fs")')).toBe(false);
        });

        test('throws for invalid expressions', () => {
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);
            const node = nodes[0]!;

            const exprEval = createExpressionEvaluator();
            expect(() => exprEval.evaluate('invalid syntax {{', node)).toThrow();
            expect(() => exprEval.evaluate('require("fs")', node)).toThrow();
        });
    });
});

describe('JSON Rules - Compiler', () => {
    const parser = new SchemaAwareParser();

    beforeEach(() => {
        clearJsonRuleCompiler();
    });

    describe('basic check types', () => {
        test('compiles match check', () => {
            // Check defines failure condition: fail if node.id matches pattern
            const jsonRule: JsonRule = {
                id: 'TEST-MATCH',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: { type: 'match', pattern: '^interface Gigabit' }
            };

            const rule = compileJsonRule(jsonRule);
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Node matches pattern → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('compiles contains check', () => {
            // Check defines failure condition: fail if node.id contains text
            const jsonRule: JsonRule = {
                id: 'TEST-CONTAINS',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: { type: 'contains', text: 'Gigabit' }
            };

            const rule = compileJsonRule(jsonRule);
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Node contains text → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('compiles child_exists check', () => {
            // Check defines failure condition: fail if child exists
            const jsonRule: JsonRule = {
                id: 'TEST-CHILD',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: { type: 'child_exists', selector: 'description' }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 description Uplink
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Child exists → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('compiles child_not_exists check', () => {
            // Check defines failure condition: fail if child is missing
            const jsonRule: JsonRule = {
                id: 'TEST-NO-CHILD',
                selector: 'interface',
                metadata: { level: 'error', obu: 'Net', owner: 'Me' },
                check: { type: 'child_not_exists', selector: 'shutdown' }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 description Active
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Child 'shutdown' doesn't exist → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });
    });

    describe('helper check', () => {
        test('calls helper with node reference', () => {
            // Check defines failure condition: fail if helper returns true
            const jsonRule: JsonRule = {
                id: 'TEST-HELPER',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'helper',
                    helper: 'hasChildCommand',
                    args: [{ $ref: 'node' }, 'switchport mode trunk']
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 switchport mode trunk
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Helper returns true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('supports negate option', () => {
            // Check defines failure condition: fail if NOT shutdown (negate: true)
            const jsonRule: JsonRule = {
                id: 'TEST-NEGATE',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'helper',
                    helper: 'isShutdown',
                    args: [{ $ref: 'node' }],
                    negate: true
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 description Active
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // isShutdown returns false, negated → true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('rejects an unknown helper at load time', () => {
            const jsonRule: JsonRule = {
                id: 'TEST-UNKNOWN',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'helper',
                    helper: 'unknownHelper',
                    args: [{ $ref: 'node' }]
                }
            };

            expect(() => compileJsonRule(jsonRule)).toThrow(/TEST-UNKNOWN.*unknown helper 'unknownHelper'/);
        });
    });

    describe('expr check', () => {
        test('runs simple expression', () => {
            // Check defines failure condition: fail if expression returns true
            const jsonRule: JsonRule = {
                id: 'TEST-EXPR',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'expr',
                    expr: 'node.id.toLowerCase().includes("gigabit")'
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Expression returns true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });
    });

    describe('logical combinators', () => {
        test('compiles AND check', () => {
            // Check: fail if contains 'Gigabit' AND has description child
            const jsonRule: JsonRule = {
                id: 'TEST-AND',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'and',
                    conditions: [
                        { type: 'contains', text: 'Gigabit' },
                        { type: 'child_exists', selector: 'description' }
                    ]
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 description Uplink
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Both conditions true → AND true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('compiles OR check', () => {
            // Check: fail if contains 'Fast' OR contains 'Gigabit'
            const jsonRule: JsonRule = {
                id: 'TEST-OR',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'or',
                    conditions: [
                        { type: 'contains', text: 'Fast' },
                        { type: 'contains', text: 'Gigabit' }
                    ]
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // Contains 'Gigabit' → OR true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });

        test('compiles NOT check', () => {
            // Check: fail if NOT has shutdown child (i.e., fail if shutdown missing)
            const jsonRule: JsonRule = {
                id: 'TEST-NOT',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: {
                    type: 'not',
                    condition: { type: 'child_exists', selector: 'shutdown' }
                }
            };

            const rule = compileJsonRule(jsonRule);
            const config = `
interface GigabitEthernet1
 description Active
            `;
            const nodes = parser.parse(config);

            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            // No shutdown → child_exists false → NOT true → failure condition met → passed = false
            expect(results[0]?.passed).toBe(false);
        });
    });

    describe('compileJsonRules', () => {
        test('compiles multiple rules', () => {
            const jsonRules: JsonRule[] = [
                {
                    id: 'TEST-001',
                    selector: 'interface',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'Gigabit' }
                },
                {
                    id: 'TEST-002',
                    selector: 'interface',
                    metadata: { level: 'error', obu: 'Net', owner: 'Me' },
                    check: { type: 'child_exists', selector: 'description' }
                }
            ];

            const rules = compileJsonRules(jsonRules);
            expect(rules).toHaveLength(2);
            expect(rules[0]?.id).toBe('TEST-001');
            expect(rules[1]?.id).toBe('TEST-002');
        });
    });
});

describe('JSON Rules - Validator', () => {
    describe('validateJsonRuleFile', () => {
        test('validates correct rule file', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'test' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(true);
            expect(result.errors).toHaveLength(0);
        });

        test('detects invalid version', () => {
            const file = { version: '2.0', rules: [] };
            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.path === '/version')).toBe(true);
        });

        test('detects invalid rule ID format', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'invalid-lowercase',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'test' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Invalid rule ID'))).toBe(true);
        });

        test('detects unknown vendor', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    vendor: 'unknown-vendor' as any,
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'test' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Unknown vendor'))).toBe(true);
        });

        test('detects unknown helper', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'helper', helper: 'unknownHelper' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Unknown helper'))).toBe(true);
        });

        test('detects unsafe expression', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'expr', expr: 'require("fs")' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('unsafe expression'))).toBe(true);
        });

        test('detects invalid regex', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'match', pattern: '[invalid' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Invalid regex'))).toBe(true);
        });

        test('detects duplicate rule IDs', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [
                    {
                        id: 'TEST-001',
                        metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                        check: { type: 'contains', text: 'test' }
                    },
                    {
                        id: 'TEST-001',
                        metadata: { level: 'error', obu: 'Net', owner: 'Me' },
                        check: { type: 'contains', text: 'other' }
                    }
                ]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Duplicate rule ID'))).toBe(true);
        });

        test('warns about missing description', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-001',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'contains', text: 'test' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.warnings.some(w => w.message.includes('description'))).toBe(true);
        });
    });

    describe('validateJsonRule', () => {
        test('validates single rule', () => {
            const rule: JsonRule = {
                id: 'TEST-001',
                metadata: {
                    level: 'warning',
                    obu: 'Net',
                    owner: 'Me',
                    description: 'Test rule'
                },
                check: { type: 'contains', text: 'test' }
            };

            const result = validateJsonRule(rule);
            expect(result.valid).toBe(true);
        });
    });

    describe('formatValidationResult', () => {
        test('formats passing result', () => {
            const result = { valid: true, errors: [], warnings: [] };
            const formatted = formatValidationResult(result);
            expect(formatted).toContain('Validation passed');
        });

        test('formats failing result', () => {
            const result = {
                valid: false,
                errors: [{ path: '/rules/0/id', message: 'Invalid ID', severity: 'error' as const }],
                warnings: []
            };
            const formatted = formatValidationResult(result);
            expect(formatted).toContain('Validation failed');
            expect(formatted).toContain('Invalid ID');
        });
    });
});

describe('JSON Rules - Security Hardening', () => {
    describe('ReDoS Protection', () => {
        test('rejects patterns with nested quantifiers', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-REDOS',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'match', pattern: '(a+)+$' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('ReDoS'))).toBe(true);
        });

        test('rejects patterns exceeding length limit', () => {
            const longPattern = 'a'.repeat(501);
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-LONG',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'match', pattern: longPattern }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('too long'))).toBe(true);
        });

        test('accepts safe patterns within limit', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-SAFE',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'match', pattern: '^interface\\s+\\w+$' }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(true);
        });
    });

    describe('Empty Conditions Validation', () => {
        test('rejects empty AND conditions', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-EMPTY-AND',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'and', conditions: [] }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Empty conditions'))).toBe(true);
        });

        test('rejects empty OR conditions', () => {
            const file: JsonRuleFile = {
                version: '1.0',
                rules: [{
                    id: 'TEST-EMPTY-OR',
                    metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                    check: { type: 'or', conditions: [] }
                }]
            };

            const result = validateJsonRuleFile(file);
            expect(result.valid).toBe(false);
            expect(result.errors.some(e => e.message.includes('Empty conditions'))).toBe(true);
        });
    });

    describe('Expression Blocked Patterns', () => {
        test('rejects "arguments" keyword', () => {
            expect(isValidExpression('arguments[0]')).toBe(false);
        });

        test('rejects "this" keyword', () => {
            expect(isValidExpression('this.something')).toBe(false);
        });

        test('rejects "with" keyword', () => {
            expect(isValidExpression('with(obj) { x }')).toBe(false);
        });
    });

    describe('Message Template replaceAll', () => {
        const parser = new SchemaAwareParser();

        test('replaces all occurrences of placeholders', () => {
            const jsonRule: JsonRule = {
                id: 'TEST-MSG',
                selector: 'interface',
                metadata: { level: 'warning', obu: 'Net', owner: 'Me' },
                check: { type: 'match', pattern: 'GigabitEthernet' },
                failureMessage: 'Rule {ruleId} failed for {nodeId}. See {ruleId} docs.'
            };

            const rule = compileJsonRule(jsonRule);
            const config = 'interface GigabitEthernet1';
            const nodes = parser.parse(config);
            const engine = new RuleEngine();
            const results = engine.run(nodes, [rule]);

            expect(results).toHaveLength(1);
            const message = results[0]?.message ?? '';
            // Both {ruleId} occurrences should be replaced
            expect(message).toContain('TEST-MSG');
            expect(message).not.toContain('{ruleId}');
            expect(message.match(/TEST-MSG/g)?.length).toBe(2);
        });
    });
});

describe('JSON Rules - Integration', () => {
    const parser = new SchemaAwareParser();

    test('end-to-end: JSON rule file to results', () => {
        const ruleFile: JsonRuleFile = {
            version: '1.0',
            meta: {
                name: 'Test Rules',
                author: 'Test'
            },
            rules: [
                {
                    id: 'JSON-TEST-001',
                    selector: 'interface',
                    vendor: 'cisco-ios',
                    metadata: {
                        level: 'warning',
                        obu: 'Network',
                        owner: 'NetOps',
                        description: 'Interface must have description',
                        remediation: 'Add description command'
                    },
                    check: {
                        type: 'not',
                        condition: { type: 'child_exists', selector: 'description' }
                    },
                    failureMessage: 'Interface {nodeId} is missing a description'
                }
            ]
        };

        // Validate
        const validation = validateJsonRuleFile(ruleFile);
        expect(validation.valid).toBe(true);

        // Compile
        const rules = compileJsonRules(ruleFile.rules);

        // Run
        const config = `
interface GigabitEthernet1
 no description
interface GigabitEthernet2
 description Uplink to core
        `;
        const nodes = parser.parse(config);

        const engine = new RuleEngine();
        const results = engine.run(nodes, rules);

        // Check semantics: fail if NOT(child_exists(description))
        // i.e., fail if description is missing
        expect(results).toHaveLength(2);

        const gi1Result = results.find(r => r.nodeId.includes('GigabitEthernet1'));
        const gi2Result = results.find(r => r.nodeId.includes('GigabitEthernet2'));

        // Gi1 has no description → NOT(false) = true → failure condition met → passed = false
        expect(gi1Result?.passed).toBe(false);
        // Gi2 has description → NOT(true) = false → failure condition NOT met → passed = true
        expect(gi2Result?.passed).toBe(true);
    });
});

describe('JSON Rules - locate (gecko#63)', () => {
    const junos = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
    const base = {
        metadata: { level: 'warning' as const, obu: 'Net', owner: 'Me' },
    };
    const failingAt = (rule: JsonRule, config: string, parser = junos) =>
        new RuleEngine()
            .run(parser.parse(config), [compileJsonRule(rule)])
            .filter((r) => !r.passed);
    const lineOf = (config: string, needle: string): number =>
        config.split('\n').findIndex((l) => l.includes(needle));

    beforeEach(() => {
        clearJsonRuleCompiler();
    });

    describe('type guard', () => {
        const rule = (locate: unknown) => ({
            id: 'TEST-LOC',
            ...base,
            check: { type: 'contains', text: 'x' },
            locate,
        });

        test('accepts a selector string and a { selector, where } object', () => {
            expect(isJsonRule(rule('protocol-version'))).toBe(true);
            expect(isJsonRule(rule({ selector: 'area' }))).toBe(true);
            expect(isJsonRule(rule({ selector: 'area', where: { type: 'contains', text: '0.0.0.1' } }))).toBe(true);
        });

        test('rejects empty, blank and non-string selectors, unknown keys and invalid where checks', () => {
            for (const bad of ['', '   ', 42, null, [], ['area'], {}, { selector: '' }, { selector: 7 },
                { selector: 'area', where: { type: 'bogus' } }, { selector: 'area', were: { type: 'contains', text: 'x' } }]) {
                expect(isJsonRule(rule(bad))).toBe(false);
            }
        });

        test('rejects a selector with leading or trailing whitespace', () => {
            for (const bad of [' telnet', 'telnet ', '\ttelnet', { selector: ' area' }, { selector: 'area\n' }]) {
                expect(isJsonRule(rule(bad))).toBe(false);
            }
            expect(isJsonRule(rule('ip ssh'))).toBe(true);
        });
    });

    describe('validator', () => {
        const file = (locate: unknown) => ({
            version: '1.0',
            rules: [{ id: 'TEST-LOC', ...base, metadata: { ...base.metadata, description: 'd', remediation: 'r' }, check: { type: 'contains', text: 'x' }, locate }],
        });

        test('accepts a valid locate', () => {
            expect(validateJsonRuleFile(file('protocol-version')).valid).toBe(true);
            expect(validateJsonRuleFile(file({ selector: 'area', where: { type: 'match', pattern: '^area\\s' } })).valid).toBe(true);
        });

        test('reports an invalid locate at /rules/N/locate', () => {
            for (const bad of ['', 3, { selector: '' }, ' telnet', 'telnet ', { selector: ' area' }]) {
                const result = validateJsonRuleFile(file(bad));
                expect(result.valid).toBe(false);
                expect(result.errors.some((e) => e.path === '/rules/0/locate')).toBe(true);
            }
        });

        test('validates the where check like any other check', () => {
            const badRegex = validateJsonRuleFile(file({ selector: 'area', where: { type: 'match', pattern: '(a+)+' } }));
            expect(badRegex.errors.map((e) => e.path)).toContain('/rules/0/locate/where/pattern');
            const badHelper = validateJsonRuleFile(file({ selector: 'area', where: { type: 'helper', helper: 'juniper.noSuchHelper' } }));
            expect(badHelper.errors.map((e) => e.path)).toContain('/rules/0/locate/where/helper');
        });
    });

    describe('compiler', () => {
        test('rejects an invalid locate at compile time', () => {
            const bad = { id: 'TEST-LOC', ...base, check: { type: 'contains', text: 'x' }, locate: '' } as JsonRule;
            expect(() => compileJsonRule(bad)).toThrow(RuleCompileError);
            const padded = { id: 'TEST-LOC', ...base, check: { type: 'contains', text: 'x' }, locate: ' telnet' } as JsonRule;
            expect(() => compileJsonRule(padded)).toThrow(RuleCompileError);
            const badWhere = {
                id: 'TEST-LOC', ...base, check: { type: 'contains', text: 'x' },
                locate: { selector: 'area', where: { type: 'helper', helper: 'nope.nothing' } },
            } as JsonRule;
            expect(() => compileJsonRule(badWhere)).toThrow(/locate\/where/);
        });

        const sshV1 = `system {
    host-name r1;
    services {
        ssh {
            root-login deny;
            protocol-version v1;
        }
    }
}`;
        const sshRule: JsonRule = {
            id: 'TEST-LOC-SSH',
            selector: 'system',
            ...base,
            check: { type: 'expr', expr: "juniper.findStanza(juniper.findStanza(node, 'services'), 'ssh') !== undefined" },
            locate: 'Protocol-Version',
            failureMessage: '{nodeId} has SSH',
        };

        test('reports at the first descendant matching the selector (case-insensitive prefix)', () => {
            const results = failingAt(sshRule, sshV1);
            expect(results).toHaveLength(1);
            const line = lineOf(sshV1, 'protocol-version v1');
            expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
            expect(results[0]?.nodeId).toBe('protocol-version v1');
            // Message placeholders still name the node the rule matched
            expect(results[0]?.message).toBe('system has SSH');
        });

        test('falls back to the matched node when nothing matches', () => {
            const config = 'system {\n    services {\n        ssh;\n    }\n}';
            const results = failingAt(sshRule, config);
            expect(results).toHaveLength(1);
            expect(results[0]?.loc).toEqual({ startLine: 0, endLine: 0 });
            expect(results[0]?.nodeId).toBe('system');
        });

        test('passing results keep the matched node', () => {
            const rule: JsonRule = { ...sshRule, check: { type: 'contains', text: 'no-such-text' } };
            const results = new RuleEngine().run(junos.parse(sshV1), [compileJsonRule(rule)]);
            expect(results).toHaveLength(1);
            expect(results[0]?.passed).toBe(true);
            expect(results[0]?.loc).toEqual({ startLine: 0, endLine: 0 });
        });

        test('searches depth-first in document order', () => {
            const config = `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$9$x";
                }
            }
        }
        area 0.0.0.1 {
            interface ge-0/0/1.0;
        }
    }
}`;
            const rule: JsonRule = {
                id: 'TEST-LOC-DFS', selector: 'ospf', ...base,
                check: { type: 'match', pattern: '^ospf$' },
                locate: 'interface',
            };
            const results = failingAt(rule, config);
            const line = lineOf(config, 'interface ge-0/0/0.0');
            expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
        });

        test('where picks the first descendant the check holds for', () => {
            const config = `protocols {
    ospf {
        area 0.0.0.0 {
            area-range 10.0.0.0/8;
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$9$x";
                }
            }
        }
        area 0.0.0.1 {
            interface ge-0/0/1.0;
        }
    }
}`;
            const rule: JsonRule = {
                id: 'TEST-LOC-WHERE', selector: 'ospf', ...base,
                check: { type: 'match', pattern: '^ospf$' },
                locate: {
                    selector: 'area',
                    where: {
                        type: 'and',
                        conditions: [
                            { type: 'match', pattern: '^area\\s' },
                            { type: 'helper', helper: 'juniper.hasOspfAreaAuth', args: [{ $ref: 'node' }], negate: true },
                        ],
                    },
                },
            };
            const results = failingAt(rule, config);
            expect(results).toHaveLength(1);
            const line = lineOf(config, 'area 0.0.0.1');
            expect(results[0]?.loc).toEqual({ startLine: line, endLine: line });
            expect(results[0]?.nodeId).toBe('area 0.0.0.1');
        });

        test('a where check that throws aborts the result like the main check', () => {
            const rule: JsonRule = {
                ...sshRule,
                id: 'TEST-LOC-THROW',
                locate: { selector: 'protocol-version', where: { type: 'expr', expr: 'node.missing.deeper' } },
            };
            const results = new RuleEngine().run(junos.parse(sshV1), [compileJsonRule(rule)]);
            expect(results).toHaveLength(1);
            expect(results[0]?.passed).toBe(false);
            expect(results[0]?.message).toContain('aborted');
        });
    });
});

describe('JSON Rules - schema.json locate (gecko#63)', () => {
    const validate = new Ajv({ strict: false, allErrors: true }).compile(ruleSchema);
    const file = (extra: Record<string, unknown>) => ({
        version: '1.0',
        rules: [{ id: 'TEST-LOC', metadata: { level: 'info', obu: 'Net', owner: 'Me' }, check: { type: 'contains', text: 'x' }, ...extra }],
    });

    test('accepts a selector string, a { selector, where } object and a category', () => {
        expect(validate(file({ locate: 'protocol-version' }))).toBe(true);
        expect(validate(file({ locate: { selector: 'area', where: { type: 'match', pattern: '^area\\s' } } }))).toBe(true);
        expect(validate(file({ category: ['Routing'] }))).toBe(true);
    });

    test('rejects a blank selector, a missing selector and unknown keys', () => {
        for (const locate of ['', '  ', 5, {}, { selector: '' }, { selector: 'area', were: { type: 'contains', text: 'x' } },
            ' telnet', 'telnet ', { selector: 'area ' }, { selector: '\tarea' }]) {
            expect(validate(file({ locate }))).toBe(false);
        }
    });
});

describe('JSON Rules - topLevelOnly and notUnder (gecko#60)', () => {
    const junos = new SchemaAwareParser({ vendor: JuniperJunOSSchema });
    const base = {
        metadata: { level: 'warning' as const, obu: 'Net', owner: 'Me' },
    };
    // Fails on a `system` stanza without `ntp`, and on an `ospf` stanza without `area`.
    const noNtp: JsonRule = { id: 'TEST-TOP', ...base, selector: 'system', check: { type: 'child_not_exists', selector: 'ntp' } };
    const noArea: JsonRule = { id: 'TEST-UNDER', ...base, selector: 'ospf', check: { type: 'child_not_exists', selector: 'area' } };
    const resultsOf = (rule: JsonRule, config: string) =>
        new RuleEngine().run(junos.parse(config), [compileJsonRule(rule)]);

    const nestedSystem = [
        'groups {',
        '    g1 {',
        '        system {',
        '            host-name r1;',
        '        }',
        '    }',
        '}',
        'system {',
        '    domain-name example.net;',
        '}',
    ].join('\n');

    const nestedOspf = [
        'groups {',
        '    g1 {',
        '        protocols {',
        '            ospf {',
        '                traffic-engineering;',
        '            }',
        '        }',
        '    }',
        '}',
        'routing-instances {',
        '    RED {',
        '        protocols {',
        '            ospf {',
        '                reference-bandwidth 10g;',
        '            }',
        '        }',
        '    }',
        '}',
    ].join('\n');

    beforeEach(() => {
        clearJsonRuleCompiler();
    });

    describe('topLevelOnly', () => {
        test('without it a rule runs on every matching node, at any depth', () => {
            const failed = resultsOf(noNtp, nestedSystem).filter((r) => !r.passed);
            expect(failed.map((r) => r.loc?.startLine)).toEqual([2, 7]);
        });

        test('with it a rule gives a result for the top-level node only', () => {
            const results = resultsOf({ ...noNtp, topLevelOnly: true }, nestedSystem);
            expect(results).toHaveLength(1);
            expect(results[0]?.passed).toBe(false);
            expect(results[0]?.loc?.startLine).toBe(7);
        });

        test('false behaves like an absent field', () => {
            expect(resultsOf({ ...noNtp, topLevelOnly: false }, nestedSystem)).toHaveLength(2);
        });

        test('set-form input is judged the same way', () => {
            const config = ['set groups g1 system host-name r1', 'set system domain-name example.net'].join('\n');
            const results = resultsOf({ ...noNtp, topLevelOnly: true }, config);
            expect(results).toHaveLength(1);
            expect(results[0]?.loc?.startLine).toBe(1);
        });

        test('a check called without the engine judges the node it is given', () => {
            const nodes = junos.parse(nestedSystem);
            const nested = nodes[0]?.children[0]?.children[0];
            expect(nested?.id).toBe('system');
            if (!nested) return;
            const rule = compileJsonRule({ ...noNtp, topLevelOnly: true });
            const direct = rule.check(nested, {});
            expect(Array.isArray(direct) ? direct : [direct]).toHaveLength(1);
        });
    });

    describe('notUnder', () => {
        test('skips a node inside a block with one of the names, at any depth', () => {
            const all = resultsOf(noArea, nestedOspf).filter((r) => !r.passed);
            expect(all.map((r) => r.loc?.startLine)).toEqual([3, 12]);

            const results = resultsOf({ ...noArea, notUnder: ['groups'] }, nestedOspf);
            expect(results).toHaveLength(1);
            expect(results[0]?.loc?.startLine).toBe(12);
        });

        test('a name is compared without case and does not match inside a word', () => {
            expect(resultsOf({ ...noArea, notUnder: ['GROUPS'] }, nestedOspf)).toHaveLength(1);
            // "group" ends inside "groups", "g" inside "g1": neither is followed by a space
            expect(resultsOf({ ...noArea, notUnder: ['group', 'g'] }, nestedOspf)).toHaveLength(2);
            expect(resultsOf({ ...noArea, notUnder: ['groups', 'routing-instances'] }, nestedOspf)).toHaveLength(0);
        });

        test('a name matches a block whose id is the name followed by an argument', () => {
            const zoned = [
                'security {',
                '    zones {',
                '        security-zone INSIDE {',
                '            ospf {',
                '                traffic-engineering;',
                '            }',
                '        }',
                '    }',
                '}',
            ].join('\n');
            expect(resultsOf(noArea, zoned).filter((r) => !r.passed)).toHaveLength(1);
            // the id of the block is `security-zone INSIDE`: equal to the name, or the name and a space
            expect(resultsOf({ ...noArea, notUnder: ['security-zone'] }, zoned)).toHaveLength(0);
            expect(resultsOf({ ...noArea, notUnder: ['SECURITY-ZONE INSIDE'] }, zoned)).toHaveLength(0);
            // a name that stops inside a word does not match
            expect(resultsOf({ ...noArea, notUnder: ['security'] }, zoned)).toHaveLength(0); // `security` block encloses it
            expect(resultsOf({ ...noArea, notUnder: ['security-zon', 'secu'] }, zoned)).toHaveLength(1);
        });

        test('a name of several words matches the start of a longer id', () => {
            const instance = [
                'routing-instances {',
                '    RED {',
                '        protocols {',
                '            ospf {',
                '                traffic-engineering;',
                '            }',
                '        }',
                '    }',
                '}',
            ].join('\n');
            const spaced = (name: string) => resultsOf({ ...noArea, notUnder: [name] }, instance);
            expect(spaced('red')).toHaveLength(0);
            expect(spaced('routing-instances')).toHaveLength(0);
            expect(spaced('routing-instances red')).toHaveLength(1);
        });

        test('a name does not match a longer word or a hyphenated id', () => {
            const named = (id: string) =>
                [`${id} {`, '    protocols {', '        ospf {', '            traffic-engineering;', '        }', '    }', '}'].join('\n');
            expect(resultsOf({ ...noArea, notUnder: ['groups'] }, named('groups'))).toHaveLength(0);
            expect(resultsOf({ ...noArea, notUnder: ['groups'] }, named('groups-x'))).toHaveLength(1);
            expect(resultsOf({ ...noArea, notUnder: ['groups'] }, named('group-a'))).toHaveLength(1);
            expect(resultsOf({ ...noArea, notUnder: ['groups'] }, named('groups g1'))).toHaveLength(0);
            expect(resultsOf({ ...noArea, notUnder: ['GROUPS'] }, named('Groups G1'))).toHaveLength(0);
        });

        test('a name matches a Cisco block named by its first words', () => {
            const ios = new SchemaAwareParser({ vendor: CiscoIOSSchema });
            const config = ['router bgp 65000', ' neighbor 192.0.2.1 remote-as 65001', ' neighbor 192.0.2.1 shutdown'].join('\n');
            const rule: JsonRule = { id: 'TEST-IOS', ...base, selector: 'neighbor', check: { type: 'contains', text: 'zzz' } };
            const run = (extra: Partial<JsonRule>) => new RuleEngine().run(ios.parse(config), [compileJsonRule({ ...rule, ...extra })]);
            expect(run({}).length).toBeGreaterThan(0);
            expect(run({ notUnder: ['router bgp'] })).toHaveLength(0);
            expect(run({ notUnder: ['router bgp 65000'] })).toHaveLength(0);
            expect(run({ notUnder: ['router'] })).toHaveLength(0);
            expect(run({ notUnder: ['router bg'] }).length).toBeGreaterThan(0);
        });

        test('the matched node itself is not an ancestor', () => {
            expect(resultsOf({ ...noNtp, notUnder: ['system'] }, nestedSystem)).toHaveLength(2);
        });

        test('combines with topLevelOnly', () => {
            expect(resultsOf({ ...noNtp, topLevelOnly: true, notUnder: ['groups'] }, nestedSystem)).toHaveLength(1);
        });
    });

    describe('type guard, validator and compiler', () => {
        const rule = (extra: Record<string, unknown>) => ({ id: 'TEST-TOP', ...base, check: { type: 'contains', text: 'x' }, ...extra });
        const file = (extra: Record<string, unknown>) => ({
            version: '1.0',
            rules: [{ ...rule(extra), metadata: { ...base.metadata, description: 'd', remediation: 'r' } }],
        });
        const badTopLevelOnly = ['yes', 1, null, []];
        const badNotUnder = ['groups', [], [''], ['  '], [' groups'], ['groups', 7], {}, null];

        test('accepts a boolean topLevelOnly and a list of names for notUnder', () => {
            expect(isJsonRule(rule({ topLevelOnly: true }))).toBe(true);
            expect(isJsonRule(rule({ topLevelOnly: false }))).toBe(true);
            expect(isJsonRule(rule({ notUnder: ['groups'] }))).toBe(true);
            expect(isJsonRule(rule({ notUnder: ['template', 'template-stack'] }))).toBe(true);
            expect(validateJsonRuleFile(file({ topLevelOnly: true, notUnder: ['groups'] })).valid).toBe(true);
        });

        test('rejects a name with a line break, as the schema does', () => {
            for (const name of ['a\nb', 'a\rb', 'a\r\nb']) {
                expect(isJsonNotUnder([name])).toBe(false);
                expect(isJsonRule(rule({ notUnder: [name] }))).toBe(false);
                expect(validateJsonRuleFile(file({ notUnder: [name] })).valid).toBe(false);
            }
            expect(isJsonNotUnder(['router bgp'])).toBe(true);
        });

        test('rejects other values, naming the field', () => {
            for (const topLevelOnly of badTopLevelOnly) {
                expect(isJsonRule(rule({ topLevelOnly }))).toBe(false);
                const result = validateJsonRuleFile(file({ topLevelOnly }));
                expect(result.valid).toBe(false);
                expect(result.errors.map((e) => e.path)).toContain('/rules/0/topLevelOnly');
            }
            for (const notUnder of badNotUnder) {
                expect(isJsonRule(rule({ notUnder }))).toBe(false);
                const result = validateJsonRuleFile(file({ notUnder }));
                expect(result.valid).toBe(false);
                expect(result.errors.map((e) => e.path)).toContain('/rules/0/notUnder');
            }
        });

        test('the compiler rejects them too', () => {
            expect(() => compileJsonRule(rule({ topLevelOnly: 'yes' }) as unknown as JsonRule)).toThrow(RuleCompileError);
            expect(() => compileJsonRule(rule({ topLevelOnly: 'yes' }) as unknown as JsonRule)).toThrow(/topLevelOnly/);
            expect(() => compileJsonRule(rule({ notUnder: [] }) as unknown as JsonRule)).toThrow(/notUnder/);
        });
    });

    describe('schema.json', () => {
        const validate = new Ajv({ strict: false, allErrors: true }).compile(ruleSchema);
        const file = (extra: Record<string, unknown>) => ({
            version: '1.0',
            rules: [{ id: 'TEST-TOP', metadata: { level: 'info', obu: 'Net', owner: 'Me' }, check: { type: 'contains', text: 'x' }, ...extra }],
        });

        test('accepts both fields', () => {
            expect(validate(file({ topLevelOnly: true }))).toBe(true);
            expect(validate(file({ notUnder: ['groups', 'logical-systems'] }))).toBe(true);
        });

        test('rejects other values', () => {
            for (const topLevelOnly of ['yes', 1, null]) expect(validate(file({ topLevelOnly }))).toBe(false);
            for (const notUnder of ['groups', [], [''], ['  '], [' groups'], ['groups', 7]]) {
                expect(validate(file({ notUnder }))).toBe(false);
            }
        });
    });
});
