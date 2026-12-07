import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { candidates, ruleCalls, scopeEquivalence, scopeEquivalenceReport } from '../../scripts/corpus/rule-calls';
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

  const tiny = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'rule-calls-'));
    mkdirSync(join(dir, 'cisco-ios'));
    writeFileSync(join(dir, 'cisco-ios', 'a.txt'), 'hostname r1\ninterface Gi0/1\n description x\n');
    return dir;
  };
  type Node = { id: string };
  const hostRule = { id: 'T-A', selector: 'hostname', check: (n: Node) => result('T-A', n.id) };
  const quiet = { id: 'T-B', check: () => null };
  const second = {
    id: 'T-C',
    check: (n: Node, ctx: { getAst?: () => Node[] }) => (ctx.getAst?.()[1] === n ? result('T-C', n.id) : null),
  };

  test('exact counts on a four-node file', async () => {
    const stats = await ruleCalls(REPO_ROOT, { files: tiny() }, { rules: [hostRule, quiet, second] });
    expect(stats.files).toBe(1);
    expect(stats.skipped).toBe(0);
    expect(stats.nodes).toBe(4);
    // The four nodes are a virtual root, its hostname line, the interface and its child.
    // T-A: one hostname node, one result. T-B and T-C: every node, T-B never answers, T-C answers once.
    expect(stats.total).toEqual({ calls: 9, empty: 7 });
    expect(stats.withSelector).toEqual({ calls: 1, empty: 0 });
    expect(stats.selectorLess).toEqual({ calls: 8, empty: 7 });
    expect(stats.configScope).toEqual({ calls: 0, empty: 0 });
    expect(stats.byVendor).toEqual({ 'cisco-ios': { calls: 9, empty: 7 } });
    expect(stats.perRule['T-A']).toMatchObject({ kind: 'selector', calls: 1, empty: 0, maxNodesWithResults: 1, onlyAtFirstStatement: true });
    expect(stats.perRule['T-B']).toMatchObject({ kind: 'selector-less', calls: 4, empty: 4, maxNodesWithResults: 0 });
    expect(stats.perRule['T-C']).toMatchObject({ kind: 'selector-less', calls: 4, empty: 3, maxNodesWithResults: 1, onlyAtFirstStatement: false });
    expect(candidates(stats)).toEqual(['T-B', 'T-C']);
  });

  // The engine at this base ignores `scope`; a rule that reads its own `scope` stands in for one it honours.
  const viaScope = (answers: boolean) => ({
    id: 'T-S',
    scope: 'config',
    check(this: { scope?: string }, n: Node) {
      return n.id.startsWith('hostname') && (answers || this.scope !== 'config') ? result('T-S', n.id) : null;
    },
  });

  test('equivalence passes for an equivalent scoped rule and fails for a different one', async () => {
    const dir = tiny();
    const same = await scopeEquivalenceReport(REPO_ROOT, { files: dir }, { rules: [viaScope(true)] });
    expect(same).toEqual({ differences: [], rules: 1, files: 1 });
    const diff = await scopeEquivalence(REPO_ROOT, { files: dir }, { rules: [viaScope(false)] });
    expect(diff).toEqual(['fixtures:cisco-ios/a.txt T-S']);
  });

  test('equivalence compares results whose ruleId is not the rule id', async () => {
    const odd = {
      id: 'T-ODD',
      scope: 'config',
      check(this: { scope?: string }, n: Node) {
        return n.id.startsWith('hostname') && this.scope !== 'config' ? result('SOMETHING-ELSE', n.id) : null;
      },
    };
    expect(await scopeEquivalence(REPO_ROOT, { files: tiny() }, { rules: [odd] })).toEqual(['fixtures:cisco-ios/a.txt T-ODD']);
  });

  test('equivalence reports a config-scope rule whose anchor is wrong', async () => {
    const wrongAnchor = { ...second, id: 'T-W', scope: 'config' as const };
    const found = await scopeEquivalence(REPO_ROOT, { files: tiny() }, { rules: [wrongAnchor] });
    expect(found).toEqual(['fixtures:cisco-ios/a.txt T-W']);
  });

  test('config-scope calls are counted apart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'rule-calls-'));
    mkdirSync(join(dir, 'cisco-ios'));
    for (const name of ['a.txt', 'b.txt', 'c.txt']) {
      writeFileSync(join(dir, 'cisco-ios', name), 'hostname r1\ninterface Gi0/1\n description x\n');
    }
    const once = {
      id: 'T-ONCE',
      scope: 'config' as const,
      check: (n: Node, ctx: { getAst?: () => Node[] }) => (ctx.getAst?.()[0] === n ? result('T-ONCE', n.id) : null),
    };
    const stats = await ruleCalls(REPO_ROOT, { files: dir }, { rules: [once] });
    expect(stats.files).toBe(3);
    expect(stats.configScope.calls).toBe(stats.files);
    expect(stats.selectorLess.calls).toBe(0);
    expect(stats.withSelector.calls).toBe(0);
    expect(stats.perRule['T-ONCE']).toMatchObject({ kind: 'config-scope', calls: 3 });
  });
});
