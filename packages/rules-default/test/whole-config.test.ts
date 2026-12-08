// packages/rules-default/test/whole-config.test.ts
// judgeOnce: a check that judges the whole configuration once, at its first
// statement, and reports no absent setting for a fragment.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult } from '@sentriflow/core';
import { absentFinding, judgeOnce, type WholeConfigJudge } from '../src/common/whole-config';

const FRAGMENT_MESSAGE =
    'Not judged: this is not a whole configuration (a fragment or an editor selection), so a setting it does not contain is not reported as missing.';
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
            return absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        });
        const results = statements.map((node) => check(node, contextOf(ast)));
        expect(calls).toBe(1);
        expect(results[1]).toEqual([]);
        expect(results[2]).toEqual([]);
        expect(results[0]).toMatchObject({ passed: false, absent: true, loc: { startLine: 0 } });
    });

    test('gives the judge the top-level statements with virtual_root flattened, and the first as anchor', () => {
        let seen: string[] = [];
        let anchorId = '';
        run((statements, anchor) => {
            seen = statements.map((s) => s.id);
            anchorId = anchor.id;
            return [];
        }, `${THREE}interface Ethernet1\n   description x\n`);
        expect(seen).toEqual(['hostname sw1', 'ntp server 192.0.2.1', 'logging host 192.0.2.10', 'interface Ethernet1']);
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
        const results = run((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined), THREE);
        expect(results.map((r) => [r.passed, r.absent, r.loc?.startLine, r.nodeId])).toEqual([[false, true, 0, 'hostname sw1']]);
    });

    test('a fragment (no hostname line) gets a pass instead of an absent finding', () => {
        const fragment = 'interface Ethernet1\n   description access\n';
        const results = run((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined), fragment);
        expect(results).toEqual([
            {
                passed: true,
                message: FRAGMENT_MESSAGE,
                ruleId: 'TEST-WHOLE-001',
                nodeId: 'interface Ethernet1',
                level: 'info',
                loc: { startLine: 0, endLine: 0 },
            },
        ]);
    });

    test('a marker line needs a value: a bare "hostname" does not make a whole configuration', () => {
        const results = run((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined), 'hostname\ninterface Ethernet1\n');
        expect(results.map((r) => [r.passed, r.message])).toEqual([[true, FRAGMENT_MESSAGE]]);
    });

    test('the stand-in pass message can be set per rule', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const rule: IRule = { ...ruleWith(judge), check: judgeOnce(judge, { wholeMarker: /^sysname\s+\S/i, notWholeMessage: 'no platform marker' }) };
        const results = new RuleEngine().run(parseExample('arista', 'hostname sw1\n'), [rule]);
        expect(results.map((r) => [r.passed, r.level, r.message])).toEqual([[true, 'info', 'no platform marker']]);
    });

    test('the marker can be set per rule', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const rule: IRule = { ...ruleWith(judge), check: judgeOnce(judge, { wholeMarker: /^sysname\s+\S/i }) };
        const engine = new RuleEngine();
        expect(engine.run(parseExample('arista', 'sysname sw1\n'), [rule]).map((r) => r.passed)).toEqual([false]);
        expect(engine.run(parseExample('arista', 'hostname sw1\n'), [rule]).map((r) => r.passed)).toEqual([true]);
    });

    test('searchNested finds a marker that the parser nested under the line before', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const nested: IRule = {
            ...ruleWith(judge),
            check: judgeOnce(judge, { wholeMarker: /^sysname\s+\S/i, searchNested: true }),
        };
        const top: IRule = { ...ruleWith(judge), check: judgeOnce(judge, { wholeMarker: /^sysname\s+\S/i }) };
        const text = '[V200R003C00]\n#\n sysname R1\n';
        const engine = new RuleEngine();
        expect(engine.run(parseExample('huawei', text), [top]).map((r) => r.passed)).toEqual([true]);
        expect(engine.run(parseExample('huawei', text), [nested]).map((r) => r.passed)).toEqual([false]);
        expect(engine.run(parseExample('huawei', 'interface Vlanif1\n ip address 192.0.2.1 255.255.255.0\n'), [nested]).map((r) => r.passed)).toEqual([true]);
    });

    test('markerParent: the marker counts only directly under a matching statement (needs searchNested)', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const rule = (options: Parameters<typeof judgeOnce>[1]): IRule => ({
            ...ruleWith(judge),
            vendor: 'nokia-sros',
            check: judgeOnce(judge, options),
        });
        const withParent = rule({ wholeMarker: /^name\s+\S/i, markerParent: /^system$/i, searchNested: true });
        const noNested = rule({ wholeMarker: /^name\s+\S/i, markerParent: /^system$/i });
        const underSystem = 'configure {\n    system {\n        name "R1"\n    }\n}';
        const underPolicy = 'configure {\n    router "Base" {\n        policy {\n            name "P1"\n        }\n    }\n}';
        const passed = (r: IRule, text: string) => new RuleEngine().run(parseExample('nokia', text), [r]).map((x) => x.passed);
        expect(passed(withParent, underSystem)).toEqual([false]);
        expect(passed(withParent, underPolicy)).toEqual([true]);
        // A top-level statement has no parent: without searchNested nothing is whole
        expect(passed(noNested, underSystem)).toEqual([true]);
    });

    test('alsoMarkers: any one marker with its parent makes the input whole', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const rule: IRule = {
            ...ruleWith(judge),
            vendor: 'nokia-sros',
            check: judgeOnce(judge, {
                wholeMarker: /^name\s+\S/i,
                markerParent: /^system$/i,
                alsoMarkers: [{ marker: /^user-params$/i, parent: /^security$/i }],
                searchNested: true,
            }),
        };
        const passed = (text: string) => new RuleEngine().run(parseExample('nokia', text), [rule]).map((x) => x.passed);
        expect(passed('configure {\n    system {\n        security {\n            user-params {\n            }\n        }\n    }\n}')).toEqual([false]);
        expect(passed('configure {\n    system {\n        name "R1"\n    }\n}')).toEqual([false]);
        expect(passed('configure {\n    system {\n        user-params {\n        }\n    }\n}')).toEqual([true]);
    });

    test('alsoMarkers: a grandparent, when given, must hold the parent', () => {
        const judge: WholeConfigJudge = (_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined);
        const rule: IRule = {
            ...ruleWith(judge),
            vendor: 'nokia-sros',
            check: judgeOnce(judge, {
                wholeMarker: /^name\s+\S/i,
                markerParent: /^system$/i,
                alsoMarkers: [{ marker: /^user-params$/i, parent: /^security$/i, grandparent: /^system$/i }],
                searchNested: true,
            }),
        };
        const passed = (text: string) => new RuleEngine().run(parseExample('nokia', text), [rule]).map((x) => x.passed);
        expect(passed('configure {\n    system {\n        security {\n            user-params {\n            }\n        }\n    }\n}')).toEqual([false]);
        expect(passed('configure {\n    router "Base" {\n        security {\n            user-params {\n            }\n        }\n    }\n}')).toEqual([true]);
        // At the top level the parent has no parent of its own
        expect(passed('security {\n    user-params {\n    }\n}')).toEqual([true]);
    });

    test('a fragment keeps findings that are not about an absent setting', () => {
        const fragment = 'interface Ethernet1\n   description access\n';
        const results = run(
            (_s, anchor) => [
                absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined),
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
        const results = new RuleEngine().run(ast, [ruleWith((_s, anchor) => absentFinding('TEST-WHOLE-001', anchor, 'warning', 'missing', undefined))]);
        expect(results.map((r) => r.passed)).toEqual([true]);
    });
});

describe('absentFinding', () => {
    test('masks a secret on the anchor line', () => {
        const [node] = parseExample('arista', 'username admin privilege 15 secret 0 Cleartext1\n').flatMap((n) =>
            n.type === 'virtual_root' ? n.children : [n]
        );
        if (!node) throw new Error('no node');
        const r = absentFinding('TEST-WHOLE-001', node, 'info', 'missing', undefined);
        expect(r).toMatchObject({ passed: false, absent: true, level: 'info', message: 'missing', ruleId: 'TEST-WHOLE-001' });
        expect(r.nodeId).not.toContain('Cleartext1');
    });
});
