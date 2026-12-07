import { describe, expect, test } from 'bun:test';
import { join } from 'path';
import { candidates, ruleCalls } from '../../scripts/corpus/rule-calls';
import { fixtureFiles, loadEngine, REPO_ROOT } from '../../scripts/corpus/full-results';

const FILES = join(REPO_ROOT, 'packages', 'core', 'test', 'fixtures', 'cisco-ios');

const result = (ruleId: string, nodeId: string) => ({
  passed: false,
  message: 'x',
  ruleId,
  nodeId,
  level: 'info' as const,
});

describe('rule calls', () => {
  test('counts every call and every empty return', async () => {
    const stats = await ruleCalls(REPO_ROOT, { files: FILES });
    expect(stats.files).toBeGreaterThan(0);
    expect(stats.total.calls).toBeGreaterThan(0);
    expect(stats.total.empty).toBeLessThanOrEqual(stats.total.calls);
    const sum = Object.values(stats.perRule).reduce((n, r) => n + r.calls, 0);
    expect(sum).toBe(stats.total.calls);
    expect(stats.withSelector.calls + stats.selectorLess.calls + stats.configScope.calls).toBe(stats.total.calls);
  });

  test('a rule that answers from two nodes is not a candidate', async () => {
    const everyInterface = {
      id: 'T-EVERY',
      check: (node: { id: string }) => (node.id.toLowerCase().startsWith('interface') ? result('T-EVERY', node.id) : null),
    };
    const firstOnly = {
      id: 'T-FIRST',
      check: (node: { id: string }, ctx: { getAst?: () => Array<{ id: string }> }) =>
        ctx.getAst?.()[0] === node ? result('T-FIRST', node.id) : null,
    };
    const stats = await ruleCalls(REPO_ROOT, { files: FILES }, { rules: [everyInterface, firstOnly] });
    expect(stats.perRule['T-EVERY']?.maxNodesWithResults).toBeGreaterThan(1);
    expect(candidates(stats)).toEqual(['T-FIRST']);
  });

  test('counting does not change results', async () => {
    const engine = await loadEngine(REPO_ROOT);
    const rules = engine.rulesByVendor.get('cisco-ios') ?? [];
    const plain: string[] = [];
    for (const file of fixtureFiles((id) => id === 'cisco-ios')) {
      const ast = new engine.core.SchemaAwareParser({ vendor: engine.core.getVendor('cisco-ios') }).parse(file.text);
      for (const r of new engine.core.RuleEngine().run(ast, rules)) plain.push(JSON.stringify(r));
    }
    const counted: string[] = [];
    await ruleCalls(REPO_ROOT, { files: FILES }, { results: counted });
    expect(plain.length).toBeGreaterThan(0);
    expect(counted).toEqual(plain);
  });
});
