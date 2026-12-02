// packages/core/test/engine.test.ts

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '../src/engine/Runner';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { toRuleResults } from '../src/types/IRule';
import type { IRule, RuleResult, Context } from '../src/types/IRule';
import type { ConfigNode } from '../src/types/ConfigNode';

describe('RuleEngine', () => {
    const parser = new SchemaAwareParser();

    test('should run a simple passing rule', () => {
        const config = `
interface GigabitEthernet1
 description Uplink
        `;
        const nodes = parser.parse(config);

        const rule: IRule = {
            id: 'TEST-001',
            selector: 'interface',
            metadata: { level: 'error', obu: 'network', owner: 'me' },
            check: (node: ConfigNode, ctx: Context): RuleResult => {
                return {
                    passed: true,
                    message: 'Interface found',
                    ruleId: 'TEST-001',
                    nodeId: node.id,
                    level: 'info'
                };
            }
        };

        const engine = new RuleEngine();
        const results = engine.run(nodes, [rule]);

        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(true);
        expect(results[0]?.nodeId).toBe('interface GigabitEthernet1');
    });

    test('should run a simple failing rule', () => {
        const config = `
interface GigabitEthernet1
 no description
        `;
        const nodes = parser.parse(config);

        const rule: IRule = {
            id: 'TEST-002',
            selector: 'interface',
            metadata: { level: 'error', obu: 'network', owner: 'me' },
            check: (node: ConfigNode, ctx: Context): RuleResult => {
                const hasDescription = node.children.some(c => c.rawText.trim().startsWith('description'));
                if (hasDescription) {
                     return { passed: true, message: 'OK', ruleId: 'TEST-002', nodeId: node.id, level: 'info' };
                }
                return {
                    passed: false,
                    message: 'Interface missing description',
                    ruleId: 'TEST-002',
                    nodeId: node.id,
                    level: 'error'
                };
            }
        };

        const engine = new RuleEngine();
        const results = engine.run(nodes, [rule]);

        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(false);
        expect(results[0]?.message).toBe('Interface missing description');
    });

    test('should respect selectors', () => {
        const config = `
interface GigabitEthernet1
 description Link 1
router bgp 65000
 bgp router-id 1.1.1.1
        `;
        const nodes = parser.parse(config);

        const rule: IRule = {
            id: 'TEST-003',
            selector: 'router bgp',
            metadata: { level: 'error', obu: 'network', owner: 'me' },
            check: (node: ConfigNode, ctx: Context): RuleResult => {
                return {
                    passed: true,
                    message: 'BGP Router found',
                    ruleId: 'TEST-003',
                    nodeId: node.id,
                    level: 'info'
                };
            }
        };

        const engine = new RuleEngine();
        const results = engine.run(nodes, [rule]);

        expect(results).toHaveLength(1); // Should only match router bgp, not interface
        expect(results[0]?.nodeId).toBe('router bgp 65000');
    });

    test('should traverse children and apply rules recursively', () => {
        const config = `
interface GigabitEthernet1
 description Uplink
 ip address 10.0.0.1 255.255.255.0
        `;
        const nodes = parser.parse(config);

        const rule: IRule = {
            id: 'TEST-004',
            selector: 'ip address', // Selector matches the child command
            metadata: { level: 'error', obu: 'network', owner: 'me' },
            check: (node: ConfigNode, ctx: Context): RuleResult => {
                return {
                    passed: true,
                    message: 'IP Address found',
                    ruleId: 'TEST-004',
                    nodeId: node.id,
                    level: 'info'
                };
            }
        };

        const engine = new RuleEngine();
        const results = engine.run(nodes, [rule]);

        expect(results).toHaveLength(1);
        expect(results[0]?.nodeId).toContain('ip address 10.0.0.1');
    });

    test('should handle rule execution errors', () => {
         const config = `interface Loopback0`;
         const nodes = parser.parse(config);

         const rule: IRule = {
             id: 'TEST-CRASH',
             selector: 'interface',
             metadata: { level: 'error', obu: 'test', owner: 'me' },
             check: () => { throw new Error('Boom'); }
         };

         const engine = new RuleEngine();
         const results = engine.run(nodes, [rule]);

         expect(results).toHaveLength(1);
         expect(results[0]?.passed).toBe(false);
         expect(results[0]?.message).toContain('Rule execution error: Boom');
    });
});

// gecko#62: a check may return one result per finding.
describe('RuleEngine: rules returning several results', () => {
    const parser = new SchemaAwareParser();
    const config = `
interface GigabitEthernet1
 description Uplink
interface GigabitEthernet2
interface GigabitEthernet3
`;

    const fail = (node: ConfigNode, ruleId: string): RuleResult => ({
        passed: false,
        message: `${node.id} is bad`,
        ruleId,
        nodeId: node.id,
        level: 'warning',
        loc: { startLine: node.loc.startLine, endLine: node.loc.startLine },
    });

    // One "aggregate" rule on a virtual parent: reports each child separately.
    const aggregate: IRule = {
        id: 'TEST-MULTI',
        metadata: { level: 'warning', obu: 'network', owner: 'me' },
        selector: 'interface GigabitEthernet1',
        check: (node: ConfigNode, ctx: Context): RuleResult[] =>
            (ctx.getAst?.() ?? [])
                .filter((n) => n.id.startsWith('interface') && n.children.length === 0)
                .map((n) => fail(n, 'TEST-MULTI')),
    };

    test('flattens an array of results in order', () => {
        const results = new RuleEngine().run(parser.parse(config), [aggregate]);
        expect(results.map((r) => r.nodeId)).toEqual([
            'interface GigabitEthernet2',
            'interface GigabitEthernet3',
        ]);
        expect(results.map((r) => r.loc?.startLine)).toEqual([3, 4]);
    });

    test('an empty array adds no result', () => {
        const none: IRule = { ...aggregate, id: 'TEST-NONE', check: () => [] };
        expect(new RuleEngine().run(parser.parse(config), [none])).toEqual([]);
    });

    test('single and array results mix', () => {
        const single: IRule = {
            id: 'TEST-SINGLE',
            selector: 'interface',
            metadata: { level: 'info', obu: 'network', owner: 'me' },
            check: (node) => ({ passed: true, message: 'ok', ruleId: 'TEST-SINGLE', nodeId: node.id, level: 'info' }),
        };
        const results = new RuleEngine().run(parser.parse(config), [single, aggregate]);
        expect(results.filter((r) => r.ruleId === 'TEST-SINGLE')).toHaveLength(3);
        expect(results.filter((r) => r.ruleId === 'TEST-MULTI')).toHaveLength(2);
    });

    test('with timeout protection the executor flattens too', () => {
        const engine = new RuleEngine({ enableTimeoutProtection: true });
        const results = engine.run(parser.parse(config), [aggregate]);
        expect(results).toHaveLength(2);
        expect(results.every((r) => r.ruleId === 'TEST-MULTI' && !r.passed)).toBe(true);
    });

    test('toRuleResults normalises single, array and missing outputs', () => {
        const r = fail(parser.parse(config)[0]!, 'X');
        expect(toRuleResults(r)).toEqual([r]);
        expect(toRuleResults([r, r])).toEqual([r, r]);
        expect(toRuleResults([])).toEqual([]);
        expect(toRuleResults(null)).toEqual([]);
        expect(toRuleResults(undefined)).toEqual([]);
    });
});

describe('RuleEngine: rules with several selectors', () => {
    const config = [
        'service pad',
        'ip finger',
        'ipv6 unicast-routing',
        'boot network tftp://192.0.2.1/x',
        'hostname r1',
        'interface Gi1',
        ' ip address 192.0.2.1 255.255.255.0',
    ].join('\n');
    const nodes = new SchemaAwareParser().parse(config);
    const seenBy = (rule: Omit<IRule, 'check'>): string[] => {
        const seen: string[] = [];
        const full: IRule = {
            ...rule,
            check: (node: ConfigNode): RuleResult[] => {
                seen.push(node.id);
                return [];
            },
        };
        const engine = new RuleEngine();
        engine.run(nodes, [full]);
        return seen;
    };
    const metadata = { level: 'error' as const, obu: 'x', owner: 'y' };

    test('a rule runs only on nodes matching one of its selectors', () => {
        expect(seenBy({ id: 'T-1', selectors: ['service', 'IP finger', 'boot network'], metadata })).toEqual([
            'service pad',
            'ip finger',
            'boot network tftp://192.0.2.1/x',
        ]);
    });

    test('selectors sharing a first word run the check once per node', () => {
        expect(seenBy({ id: 'T-2', selectors: ['ip', 'ip finger'], metadata })).toEqual([
            'ip finger',
            'ip address 192.0.2.1 255.255.255.0',
        ]);
    });

    test('selector and selectors combine', () => {
        expect(seenBy({ id: 'T-3', selector: 'hostname', selectors: ['boot'], metadata })).toEqual([
            'boot network tftp://192.0.2.1/x',
            'hostname r1',
        ]);
    });

    test('an empty selectors list leaves the rule global', () => {
        expect(seenBy({ id: 'T-4', selectors: [], metadata })).toEqual(seenBy({ id: 'T-5', metadata }));
    });
});
