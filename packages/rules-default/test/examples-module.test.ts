import { readFileSync } from 'fs';
import { join } from 'path';
import { expect, test } from 'bun:test';
import { RULE_EXAMPLES, runExample } from '../examples';
import { allRules } from '../src/index';

test('examples are importable outside bun:test and keyed by real rule ids', () => {
    const ids = new Set(allRules.map((r) => r.id));
    expect(Object.keys(RULE_EXAMPLES).filter((id) => !ids.has(id))).toEqual([]);
    expect(Object.keys(RULE_EXAMPLES).length).toBeGreaterThan(380);
});

test("runExample returns only the rule's own results", () => {
    const rule = allRules.find((r) => r.id === 'CISCO-SEC-001')!;
    const ex = RULE_EXAMPLES['CISCO-SEC-001']!;
    const results = runExample(rule, ex.vendor, ex.fail);
    expect(results.every((r) => r.ruleId === 'CISCO-SEC-001')).toBe(true);
    expect(results.filter((r) => !r.passed)).toHaveLength(3);
});

test('the examples module does not import bun:test', () => {
    const source = readFileSync(join(import.meta.dir, '../examples/index.ts'), 'utf8');
    expect(source).not.toMatch(/bun:test/);
});
