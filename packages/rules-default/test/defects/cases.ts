// packages/rules-default/test/defects/cases.ts
// Test harness for the rule defect fixes: a case names a rule, a vendor, a
// configuration and what the rule must report for it. Each vendor file calls
// `defectSuite` with its table.

import { describe, expect, test } from 'bun:test';
import type { IRule, RuleResult } from '@sentriflow/core';
import { allJsonRules, allRules } from '../../src/index';
import { runExample, type ExampleVendor } from '../../examples';

export type Expect =
    | 'pass' // at least one result, none failed
    | 'silent' // no result
    | 'no-failure' // no failed result (silent or pass)
    | { pass: true; message?: RegExp; notMessage?: RegExp } // at least one result, none failed, message checks on the passes
    | {
          fail: number;
          level?: 'error' | 'warning' | 'info';
          absent?: boolean;
          message?: RegExp;
          /** 0-based `loc.startLine` of the failures, in result order. */
          lines?: number[];
          /** Total result count. */
          results?: number;
      };

export interface DefectCase {
    rule: string;
    vendor: ExampleVendor;
    name: string;
    config: string;
    expect: Expect;
}

const ruleById = (id: string): IRule | undefined =>
    allRules.find((r) => r.id === id) ?? allJsonRules.find((r) => r.id === id);

const describeResults = (results: readonly RuleResult[]): string =>
    JSON.stringify(
        results.map((r) => ({
            passed: r.passed,
            level: r.level,
            absent: r.absent,
            line: r.loc?.startLine,
            message: r.message,
        }))
    );

/** Runs the case's rule on its configuration and asserts the expectation. */
export function checkCase(c: DefectCase): void {
    const rule = ruleById(c.rule);
    if (!rule) throw new Error(`Rule ${c.rule} is not in allRules or allJsonRules`);
    const results = runExample(rule, c.vendor, c.config);
    const failed = results.filter((r) => !r.passed);
    const passed = results.filter((r) => r.passed);
    const got = describeResults(results);
    const e = c.expect;
    if (e === 'silent') {
        expect(results.length, got).toBe(0);
        return;
    }
    if (e === 'no-failure') {
        expect(failed.length, got).toBe(0);
        return;
    }
    if (e === 'pass') {
        expect(results.length, got).toBeGreaterThan(0);
        expect(failed.length, got).toBe(0);
        return;
    }
    if ('pass' in e) {
        expect(results.length, got).toBeGreaterThan(0);
        expect(failed.length, got).toBe(0);
        for (const r of passed) {
            if (e.message) expect(r.message, got).toMatch(e.message);
            if (e.notMessage) expect(r.message, got).not.toMatch(e.notMessage);
        }
        return;
    }
    expect(failed.length, got).toBe(e.fail);
    if (e.results !== undefined) expect(results.length, got).toBe(e.results);
    for (const r of failed) {
        if (e.level) expect(r.level, got).toBe(e.level);
        if (e.absent !== undefined) expect(r.absent === true, got).toBe(e.absent);
        if (e.message) expect(r.message, got).toMatch(e.message);
    }
    if (e.lines) expect(failed.map((r) => r.loc?.startLine), got).toEqual(e.lines);
}

/** One test per case, named `${rule} ${name}`, under `describe(title)`. */
export function defectSuite(title: string, cases: readonly DefectCase[]): void {
    describe(title, () => {
        for (const c of cases) {
            test(`${c.rule} ${c.name}`, () => checkCase(c));
        }
    });
}
