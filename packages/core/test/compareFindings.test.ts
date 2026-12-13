import { describe, expect, test } from 'bun:test';
import { compareFindings, type ScopedFinding } from '../src/compareFindings';

function finding(fields: Partial<ScopedFinding> = {}): ScopedFinding {
  return {
    scope: 'router',
    objectIdentity: 'interface Gi0/1',
    ruleId: 'POLICY-001',
    message: 'Review the filter',
    level: 'warning',
    passed: false,
    ...fields,
  };
}

describe('compareFindings', () => {
  test('matches findings across line shifts, object order, and message layout changes', () => {
    const baseline = [
      { ...finding(), loc: { startLine: 4, endLine: 4 } },
      { ...finding({ objectIdentity: 'interface Gi0/2' }), loc: { startLine: 7, endLine: 7 } },
    ];
    const candidate = [
      { ...finding({ objectIdentity: 'interface Gi0/2' }), loc: { startLine: 12, endLine: 12 } },
      { ...finding({ message: ' Review\n  the filter ' }), loc: { startLine: 20, endLine: 20 } },
    ];

    expect(compareFindings(baseline, candidate)).toEqual({
      introduced: [],
      resolved: [],
      unchanged: [{ baseline: 1, candidate: 0 }, { baseline: 0, candidate: 1 }],
    });
  });

  test('keeps scopes, rules, messages and severity distinct', () => {
    const baseline = [finding({ level: 'info' }), finding({ objectIdentity: 'interface Gi0/2' })];
    const candidate = [
      finding(),
      finding({ scope: 'other router' }),
      finding({ ruleId: 'POLICY-002' }),
      finding({ objectIdentity: 'interface Gi0/2', message: 'Review the route policy' }),
    ];

    expect(compareFindings(baseline, candidate)).toEqual({
      introduced: [0, 1, 2, 3],
      resolved: [0, 1],
      unchanged: [],
    });
  });

  test('preserves repeated findings and excludes successful checks', () => {
    const baseline = [finding({ passed: true }), finding(), finding()];
    const candidate = [finding(), finding({ passed: true }), finding(), finding()];
    expect(compareFindings(baseline, candidate)).toEqual({
      introduced: [3],
      resolved: [],
      unchanged: [{ baseline: 1, candidate: 0 }, { baseline: 2, candidate: 2 }],
    });
    expect(compareFindings(baseline, candidate.slice(0, 1)).resolved).toEqual([2]);
  });

  test('distinguishes absence from a present setting and returns positions only', () => {
    const result = compareFindings(
      [finding({ objectIdentity: 'private-object-canary', absent: true })],
      [finding({ objectIdentity: 'private-object-canary' })],
    );
    expect(result).toEqual({ introduced: [0], resolved: [0], unchanged: [] });
    expect(JSON.stringify(result)).not.toContain('private-object-canary');
  });
});
