// Nokia SR OS rules judge a statement written with two spaces or a tab between
// its words as they judge it written with one: they read the statement's words
// (`id`), not the line as written (`rawText`).

import { describe, expect, test } from 'bun:test';
import { NokiaSROSSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES } from '../examples';
import { allNokiaRules } from '../src/nokia/sros-rules';
import { respace, type RespaceMode } from '../../../scripts/corpus/respace';

type Row = [ruleId: string, passed: boolean, level: string, startLine: number | null];

const rows = (results: RuleResult[]): Row[] =>
    results.map((r) => [r.ruleId, r.passed, r.level, r.loc?.startLine ?? null]);

const parse = (text: string) => new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(text);

const MODES: readonly RespaceMode[] = ['double', 'tab'];

const examples = Object.entries(RULE_EXAMPLES).filter(([, example]) => example.vendor === 'nokia');

/** `classic` (indentation and `exit`) or `md-cli` (braces), as the parser reads the text. */
const formOf = (text: string): string => {
    const parser = new SchemaAwareParser({ vendor: NokiaSROSSchema });
    parser.parse(text);
    return parser.getInputFormat() === 'brace' ? 'md-cli' : 'classic';
};

describe('Nokia rule examples, respaced', () => {
    test('the examples cover both the classic and the MD-CLI form', () => {
        const forms = new Set(examples.flatMap(([, e]) => [formOf(e.fail), formOf(e.pass)]));
        expect([...forms].sort()).toEqual(['classic', 'md-cli']);
        expect(examples.length).toBeGreaterThanOrEqual(29);
    });

    for (const [ruleId, example] of examples) {
        const rule = allNokiaRules.find((r) => r.id === ruleId);
        for (const kind of ['fail', 'pass'] as const) {
            const text = example[kind];
            for (const mode of MODES) {
                test(`${ruleId} ${kind} (${formOf(text)}), respaced ${mode}`, () => {
                    expect(rule).toBeDefined();
                    if (!rule) return;
                    const respaced = respace(text, mode);
                    expect(respaced).not.toBe(text);
                    const run = (config: string) => rows(new RuleEngine().run(parse(config), [rule]));
                    const asWritten = run(text);
                    expect(asWritten.length).toBeGreaterThan(0);
                    expect(run(respaced)).toEqual(asWritten);
                });
            }
        }
    }
});

// Statements whose words and raw line differ by more than spacing: a quoted
// value holding `{` before the block's own `{`, and the body lines of a quoted
// message (each its own node). Every Nokia rule gives what 0.16.0 gave.
describe('Nokia statements whose raw line differs from their words', () => {
    const QUOTED_BRACE = [
        'configure {',
        '    port 1/1/1 {',
        '        description "a  {"  {',
        '        }',
        '        ethernet {',
        '            mode network',
        '        }',
        '    }',
        '    router "Base" {',
        '        interface "core  {"  {',
        '            port 1/1/1',
        '        }',
        '        ospf 0 {',
        '            area 0.0.0.0 {',
        '                interface "core  {"  {',
        '                }',
        '            }',
        '        }',
        '    }',
        '}',
        '',
    ].join('\n');

    const MESSAGE_BODY = [
        'configure {',
        '    system {',
        '        security {',
        '            pre-login-message "Authorized use only',
        '            tacplus  server 1 is the message, not a server',
        '            all sessions are tacacs logged',
        '            "',
        '        }',
        '    }',
        '}',
        '',
    ].join('\n');

    // Results of every Nokia rule at 0.16.0 (c8e333c).
    const REL: Record<string, Row[]> = {
        QUOTED_BRACE: [
            ['NOKIA-SYS-003', true, 'info', 0],
            ['NOKIA-SEC-003', true, 'info', 0],
            ['NOKIA-PORT-001', true, 'info', 1],
            ['NOKIA-PORT-002', false, 'info', 1],
            ['NOKIA-IF-001', false, 'warning', 9],
            ['NOKIA-IF-002', false, 'warning', 9],
            ['NOKIA-CPM-002', false, 'info', 9],
            ['NOKIA-DATA-001', false, 'info', 9],
            ['NOKIA-URPF-001', false, 'info', 9],
            ['NOKIA-PORT-001', true, 'info', 10],
            ['NOKIA-PORT-002', true, 'info', 10],
            ['NOKIA-OSPF-001', false, 'info', 12],
            ['NOKIA-CTRL-001', true, 'info', 12],
            ['NOKIA-OSPF-002', true, 'info', 13],
            ['NOKIA-IF-001', true, 'info', 14],
            ['NOKIA-IF-002', true, 'info', 14],
        ],
        MESSAGE_BODY: [
            ['NOKIA-SYS-003', true, 'info', 0],
            ['NOKIA-SEC-003', true, 'info', 0],
            ['NOKIA-SYS-001', false, 'warning', 1],
            ['NOKIA-SEC-001', true, 'info', 2],
            ['NOKIA-SEC-002', true, 'info', 2],
            ['NOKIA-MGMT-001', true, 'info', 2],
            ['NOKIA-MGMT-002', false, 'warning', 2],
            ['NOKIA-MGMT-005', false, 'warning', 2],
            ['NOKIA-CPM-001', false, 'warning', 2],
        ],
    };

    // A block written on one line. Its own statement is its `id` (`ospf 0`), so
    // an empty `ospf 0 { }` is read as an OSPF instance; 0.16.0 read the line
    // `ospf 0 { }` and judged no OSPF instance here. Statements written after
    // the `{` are not split by the parser (`admin-state enable lacp`), so the
    // administrative state of such a block is read from the line, as before.
    test('a block written on one line', () => {
        const text = [
            'configure {',
            '    lag "lag-1" { admin-state enable lacp { mode active } }',
            '    router "Base" {',
            '        ospf 0 { }',
            '    }',
            '}',
            '',
        ].join('\n');
        const found = rows(new RuleEngine().run(parse(text), allNokiaRules)).filter(
            ([id]) => id === 'NOKIA-LAG-002' || id === 'NOKIA-CTRL-001'
        );
        expect(found).toEqual([
            ['NOKIA-LAG-002', true, 'info', 1],
            ['NOKIA-CTRL-001', true, 'info', 3],
        ]);
    });

    // In indentation input `id` keeps a trailing `{`; the rules read the
    // statement without it, as 0.16.0 did.
    test('a trailing { in indentation input', () => {
        const text = [
            'configure',
            '    router',
            '        ospf 0 {',
            '            area 0.0.0.0',
            '                interface "to-pe2" {',
            '                exit',
            '            exit',
            '            no shutdown',
            '        exit',
            '    exit',
            'exit',
            '',
        ].join('\n');
        expect(formOf(text)).toBe('classic');
        expect(rows(new RuleEngine().run(parse(text), allNokiaRules))).toEqual([
            ['NOKIA-SYS-003', true, 'info', 0],
            ['NOKIA-SEC-003', true, 'info', 0],
            ['NOKIA-OSPF-001', true, 'info', 2],
            ['NOKIA-CTRL-001', false, 'warning', 4],
            ['NOKIA-OSPF-002', true, 'info', 3],
            ['NOKIA-IF-001', true, 'info', 4],
            ['NOKIA-IF-002', true, 'info', 4],
        ]);
    });

    for (const [name, text] of [['QUOTED_BRACE', QUOTED_BRACE], ['MESSAGE_BODY', MESSAGE_BODY]] as const) {
        test(`${name}: as written, the results of 0.16.0`, () => {
            expect(rows(new RuleEngine().run(parse(text), allNokiaRules))).toEqual(REL[name] ?? []);
        });

        for (const mode of MODES) {
            test(`${name}: respaced ${mode}, the same results`, () => {
                expect(rows(new RuleEngine().run(parse(respace(text, mode)), allNokiaRules))).toEqual(REL[name] ?? []);
            });
        }
    }
});
