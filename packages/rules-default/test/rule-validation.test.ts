// packages/rules-default/test/rule-validation.test.ts
//
// The built-in rules never pass through a rule loader, so nothing else checks
// them against validateRule (selectors, scope, anchor, at, vendor, metadata).

import { describe, expect, test } from 'bun:test';
import { validateRule } from '@sentriflow/core';
import { allRules } from '../src';

describe('built-in rules', () => {
  test('every built-in rule passes validateRule', () => {
    expect(allRules.length).toBeGreaterThan(500);
    const problems = allRules.map((rule) => validateRule(rule)).filter((problem) => problem !== null);
    expect(problems).toEqual([]);
  });
});
