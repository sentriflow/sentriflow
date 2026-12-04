// packages/rules-default/test/whole-config.test.ts
// judgeOnce: a check that judges the whole configuration once, at its first
// statement, and reports no absent setting for a fragment.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { absentFinding, judgeOnce, type WholeConfigJudge } from '../src/common/whole-config';
import { parseExample } from '../examples';

const THREE = 'hostname sw1\nntp server 192.0.2.1\nlogging host 192.0.2.10\n';

const ruleWith = (judge: WholeConfigJudge): IRule => ({
    id: 'TEST-WHOLE-001',
    vendor: 'arista-eos',
    metadata: { level: 'warning', obu: 'Test', owner: 'Test' },
    check: judgeOnce(judge),
});

const run = (judge: WholeConfigJudge, text: string): RuleResult[] =>
    new RuleEngine().run(parseExample('arista', text), [ruleWith(judge)]);

const contextOf = (ast: ConfigNode[] | undefined): Context => ({ getAst: () => ast }) as unknown as Context;

describe('judgeOnce', () => {
    test('calls its judge exactly once for a three-statement configuration', () => {
        const ast = parseExample('arista', THREE);
        const statements = ast.flatMap((n) => (n.type === 'virtual_root' ? n.children : [n]));
        expect(statements.length).toBe(3);
        let calls = 0;
        const check = judgeOnce((_s, anchor) => {
            calls++;
            return absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing');
        });
        const results = statements.map((node) => check(node, contextOf(ast)));
        expect(calls).toBe(1);
        expect(results[1]).toEqual([]);
        expect(results[2]).toEqual([]);
        expect(results[0]).toMatchObject({ passed: false, absent: true, loc: { startLine: 0 } });
    });

    test('gives the judge the statements without comments or virtual_root, and the first as anchor', () => {
        let seen: string[] = [];
        let anchorId = '';
        run((statements, anchor) => {
            seen = statements.map((s) => s.id);
            anchorId = anchor.id;
            return [];
        }, `! comment\n${THREE}`);
        expect(seen).toEqual(['hostname sw1', 'ntp server 192.0.2.1', 'logging host 192.0.2.10']);
        expect(anchorId).toBe('hostname sw1');
    });

    test('returns [] when the context has no AST', () => {
        const [node] = parseExample('arista', THREE).flatMap((n) => (n.type === 'virtual_root' ? n.children : [n]));
        if (!node) throw new Error('no node');
        let calls = 0;
        const check = judgeOnce(() => {
            calls++;
            return [];
        });
        expect(check(node, contextOf(undefined))).toEqual([]);
        expect(check(node, {} as Context)).toEqual([]);
        expect(calls).toBe(0);
    });

    test('reports at the first statement once in the engine', () => {
        const results = run((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing'), THREE);
        expect(results.map((r) => [r.passed, r.absent, r.loc?.startLine, r.nodeId])).toEqual([[false, true, 0, 'hostname sw1']]);
    });

    test('a fragment (no hostname line) gets a pass instead of an absent finding', () => {
        const fragment = 'interface Ethernet1\n   description access\n';
        const results = run((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing'), fragment);
        expect(results.length).toBe(1);
        expect(results[0]).toMatchObject({ passed: true, level: 'info', loc: { startLine: 0 } });
        expect(results[0]?.absent).toBeUndefined();
    });

    test('a fragment keeps findings that are not about an absent setting', () => {
        const fragment = 'interface Ethernet1\n   description access\n';
        const results = run(
            (_s, anchor) => [
                absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing'),
                { passed: false, ruleId: 'TEST-WHOLE-001', nodeId: anchor.id, level: 'warning', message: 'present but wrong', loc: anchor.loc },
            ],
            fragment
        );
        expect(results.map((r) => [r.passed, r.message])).toEqual([[false, 'present but wrong']]);
    });

    test('an editor snippet is never a whole configuration', () => {
        const ast = parseExample('arista', THREE);
        const mark = (nodes: ConfigNode[]): void => {
            for (const n of nodes) {
                n.source = 'snippet';
                mark(n.children);
            }
        };
        mark(ast);
        const results = new RuleEngine().run(ast, [ruleWith((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing'))]);
        expect(results.map((r) => r.passed)).toEqual([true]);
    });
});

describe('absentFinding', () => {
    test('masks a secret on the anchor line', () => {
        const [node] = parseExample('arista', 'username admin privilege 15 secret 0 Cleartext1\n').flatMap((n) =>
            n.type === 'virtual_root' ? n.children : [n]
        );
        if (!node) throw new Error('no node');
        const r = absentFinding('TEST-WHOLE-001', node, 'info', 'missing');
        expect(r).toMatchObject({ passed: false, absent: true, level: 'info', message: 'missing', ruleId: 'TEST-WHOLE-001' });
        expect(r.nodeId).not.toContain('Cleartext1');
    });
});
