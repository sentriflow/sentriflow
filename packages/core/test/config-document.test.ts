// packages/core/test/config-document.test.ts

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  ConfigDocument,
  CiscoIOSSchema,
  IncrementalParser,
  JuniperJunOSSchema,
  RuleEngine,
  SchemaAwareParser,
  ancestorsOf,
  defineFact,
  documentOf,
  extractConsistency,
  getVendor,
  isValidVendor,
} from '../src';
import type { ConfigNode, Context, Fact, IRule } from '../src';
import { countingTree, expectLinearWork } from './helpers/work-counter';

const parseIos = (text: string): ConfigNode[] => new SchemaAwareParser({ vendor: CiscoIOSSchema }).parse(text);

/** Every fixture under test/fixtures/<vendor>/, parsed with that vendor. */
function fixtureTrees(): { name: string; roots: ConfigNode[] }[] {
  const dir = join(import.meta.dir, 'fixtures');
  const out: { name: string; roots: ConfigNode[] }[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory() || !isValidVendor(entry.name)) continue;
    const parser = new SchemaAwareParser({ vendor: getVendor(entry.name) });
    for (const file of readdirSync(join(dir, entry.name), { withFileTypes: true })) {
      if (!file.isFile()) continue;
      const text = readFileSync(join(dir, entry.name, file.name), 'utf8');
      out.push({ name: `${entry.name}/${file.name}`, roots: parser.parse(text) });
    }
  }
  return out;
}

/** Every node with its parent (null for a root) and its enclosing blocks, by a plain walk. */
function walk(roots: ConfigNode[]): { node: ConfigNode; parent: ConfigNode | null; path: ConfigNode[] }[] {
  const out: { node: ConfigNode; parent: ConfigNode | null; path: ConfigNode[] }[] = [];
  const visit = (node: ConfigNode, path: ConfigNode[]): void => {
    out.push({ node, parent: path.at(-1) ?? null, path });
    for (const child of node.children) visit(child, [...path, node]);
  };
  for (const root of roots) visit(root, []);
  return out;
}

const FIXTURES = fixtureTrees();

/** An IOS configuration of about 1,000 nodes. */
const bigIos = (sections: number): string =>
  ['hostname r1', ...Array.from({ length: sections }, (_, i) => `interface Gi0/${i}\n description port ${i}\n shutdown`)].join('\n');

describe('ConfigDocument', () => {
  test('the fixtures are read', () => {
    expect(FIXTURES.length).toBeGreaterThan(20);
  });

  test('topLevel flattens virtual roots and firstStatement is its first', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1\ninterface Gi0/1\n shutdown\n'));
    expect(doc.roots[0]?.type).toBe('virtual_root');
    expect(doc.topLevel().map((n) => n.id)).toEqual(['hostname r1', 'interface Gi0/1']);
    expect(doc.firstStatement()).toBe(doc.topLevel()[0]);
    expect(doc.isTopLevel(doc.topLevel()[1] ?? doc.roots[0]!)).toBe(true);
    expect(doc.isTopLevel(doc.roots[0]!)).toBe(false);
    expect(doc.isTopLevel(doc.statements().find((n) => n.id === 'shutdown')!)).toBe(false);
  });

  test('parentOf, enclosing and ancestors agree with the tree', () => {
    for (const { name, roots } of FIXTURES) {
      const doc = ConfigDocument.of(roots);
      const nodes = walk(roots);
      const topLevel = new Set(doc.topLevel());
      for (const { node, parent, path } of nodes) {
        expect(doc.parentOf(node), name).toBe(parent);
        expect(doc.enclosing(node)?.type, name).not.toBe('virtual_root');
        expect(doc.enclosing(node), name).toBe(path.filter((n) => n.type !== 'virtual_root').at(-1));
        expect(doc.ancestors(node), name).toEqual(path);
        expect(ancestorsOf(roots, node), name).toEqual(path);
        expect(doc.isTopLevel(node), name).toBe(topLevel.has(node));
      }
      expect(doc.statements(), name).toEqual(nodes.map((n) => n.node).filter((n) => n.type !== 'virtual_root'));
      expect(doc.parentOf(parseIos('hostname other')[0]!)).toBeUndefined();
    }
  });

  test('no fixture tree holds a comment node', () => {
    for (const { name, roots } of FIXTURES) {
      expect(walk(roots).filter(({ node }) => node.type === 'comment').map(({ node }) => node.id), name).toEqual([]);
    }
  });

  test('lines and the parser fields come from the parse', () => {
    const parser = new IncrementalParser();
    const text = 'hostname r1\r\ninterface Gi0/1\r\n shutdown';
    const doc = parser.parseDocument('file:///lines', text, 1, CiscoIOSSchema);
    expect(doc.text).toBe(text);
    expect(doc.lines()).toEqual(['hostname r1', 'interface Gi0/1', ' shutdown']);
    expect(doc.vendor).toBe(CiscoIOSSchema);
    expect(doc.inputFormat).toBe('indent');
    expect(doc.warnings).toEqual([]);
    expect(ConfigDocument.of(parseIos('hostname r1')).lines()).toEqual([]);
  });

  test('a fact is computed once', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1'));
    let calls = 0;
    const fact = defineFact('test/count', (d) => {
      calls++;
      return d.statements().length;
    });
    expect(doc.memo(fact)).toBe(1);
    expect(doc.memo(fact)).toBe(1);
    expect(calls).toBe(1);

    // Two rules reading one fact through the engine, on a tree of about 1,000 nodes.
    const roots = parseIos(bigIos(333));
    expect(walk(roots).length).toBeGreaterThanOrEqual(1000);
    let computed = 0;
    const interfaces = defineFact('test/interfaces', (d) => {
      computed++;
      return d.byFirstWord('interface').length;
    });
    const reader = (id: string): IRule => ({
      id,
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (node, context) =>
        context.doc?.memo(interfaces) === 333 && node === context.doc.firstStatement()
          ? { passed: true, message: 'ok', ruleId: id, nodeId: node.id, level: 'info' }
          : [],
    });
    const results = new RuleEngine().run(roots, [reader('TEST-A'), reader('TEST-B')]);
    expect(results.map((r) => r.ruleId)).toEqual(['TEST-A', 'TEST-B']);
    expect(computed).toBe(1);
    expect(ConfigDocument.of(roots).computedFacts().get('test/interfaces')).toBe(1);
  });

  test('one document per root array', () => {
    const roots = parseIos('hostname r1');
    expect(ConfigDocument.of(roots)).toBe(ConfigDocument.of(roots));
    expect(ConfigDocument.of([...roots])).not.toBe(ConfigDocument.of(roots));

    const doc = new IncrementalParser().parseDocument('file:///one', 'hostname r1\ninterface Gi0/1\n shutdown', 1);
    const seen = new Set<ConfigDocument | undefined>();
    const rule: IRule = {
      id: 'TEST-DOC',
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (_node, context) => {
        seen.add(context.doc);
        return [];
      },
    };
    const engine = new RuleEngine();
    engine.run(doc.roots, [rule]);
    engine.run(doc, [rule]);
    expect([...seen]).toEqual([doc]);
  });

  test('rule evaluation and VTY consistency reuse the same ACL definitions', () => {
    const doc = ConfigDocument.of(parseIos('line vty 0 4\n access-class 20 in\n!\naccess-list 20 permit any'));
    new RuleEngine().run(doc, [{
      id: 'TEST-SYMBOLS',
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (_node, context) => {
        context.getSymbols?.();
        return [];
      },
    }]);
    expect(doc.computedFacts().get('cisco-ios/symbols')).toBe(1);
    const profile = extractConsistency(doc, 'cisco-ios');
    expect(profile?.managementAcl?.values).toEqual(['vty 0-4 ipv4 20']);
    expect(profile?.vtyIssues).toBeUndefined();
    expect(doc.computedFacts().get('cisco-ios/symbols')).toBe(1);
  });

  test('a second run of one root array reuses its facts', () => {
    const roots = parseIos(bigIos(10));
    let computed = 0;
    const fact = defineFact('test/rerun', () => ++computed);
    const rule: IRule = {
      id: 'TEST-RERUN',
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (_node, context) => {
        context.doc?.memo(fact);
        context.getSymbols?.();
        return [];
      },
    };
    const engine = new RuleEngine();
    engine.run(roots, [rule]);
    engine.run(roots, [rule]);
    expect(computed).toBe(1);
    expect(ConfigDocument.of(roots).computedFacts().get('cisco-ios/symbols')).toBe(1);
  });

  test('a new text is a new document', () => {
    const parser = new IncrementalParser();
    const lines = ['hostname r1', ...Array.from({ length: 30 }, (_, i) => `interface Gi0/${i}\n description port ${i}`)];
    const first = parser.parseDocument('file:///edit', lines.join('\n'), 1, CiscoIOSSchema);
    first.topLevel();
    first.statements();
    expect(first.computedFacts().size).toBe(2);

    lines[5] = 'interface Gi0/4\n description edited';
    const text = lines.join('\n');
    const second = parser.parseDocument('file:///edit', text, 2, CiscoIOSSchema);
    expect(parser.getLastStats()?.fullParse).toBe(false);
    expect(second).not.toBe(first);
    expect(second.roots).not.toBe(first.roots);
    expect(second.computedFacts().size).toBe(0);
    expect(second.text).toBe(text);

    // The same text again, or a stale version, is the cached tree's document.
    expect(parser.parseDocument('file:///edit', text, 3, CiscoIOSSchema)).toBe(second);
    const stale = parser.parseDocument('file:///edit', 'hostname other', 3, CiscoIOSSchema);
    expect(stale).toBe(second);
    expect(stale.text).toBe(text);
  });

  test('a fact is identified by its object, not its name', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1'));
    const a = defineFact('test/same', () => 'a');
    const b = defineFact('test/same', () => 'b');
    expect([doc.memo(a), doc.memo(b)]).toEqual(['a', 'b']);
  });

  test('a fact that throws is computed once and throws again', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1'));
    let calls = 0;
    const failing = defineFact('test/throws', () => {
      calls++;
      throw new Error('broken fact');
    });
    expect(() => doc.memo(failing)).toThrow('broken fact');
    expect(() => doc.memo(failing)).toThrow('broken fact');
    expect(calls).toBe(1);
    expect(doc.computedFacts().get('test/throws')).toBe(1);
  });

  test('a fact that asks for itself fails at the first re-entry', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1'));
    let calls = 0;
    const cyclic: Fact<number> = defineFact('test/cycle', (d) => {
      calls++;
      return d.memo(cyclic) + 1;
    });
    expect(() => doc.memo(cyclic)).toThrow('Fact test/cycle asks for itself');
    expect(() => doc.memo(cyclic)).toThrow('Fact test/cycle asks for itself');
    expect(calls).toBe(1);
  });

  test('comment nodes are left out of the statements', () => {
    const node = (id: string, type: ConfigNode['type'], children: ConfigNode[] = []): ConfigNode => ({
      id,
      type,
      rawText: id,
      params: id.split(' '),
      words: [],
      children,
      source: 'base',
      indent: 0,
      loc: { startLine: 0, endLine: 0 },
    });
    const inner = node('! inner note', 'comment');
    const top = node('! top note', 'comment');
    const grouped = node('! grouped note', 'comment');
    const hostname = node('hostname r1', 'command');
    const roots = [top, node('virtual_root_line_1', 'virtual_root', [grouped, hostname]), node('interface Gi0/1', 'section', [inner])];
    const doc = ConfigDocument.of(roots);
    expect(doc.topLevel().map((n) => n.id)).toEqual(['hostname r1', 'interface Gi0/1']);
    expect(doc.statements().map((n) => n.id)).toEqual(['hostname r1', 'interface Gi0/1']);
    expect([top, grouped, inner].map((n) => doc.isTopLevel(n))).toEqual([false, false, false]);
    expect(doc.byFirstWord('!')).toEqual([]);
    expect(doc.firstStatement()).toBe(hostname);
  });

  test('the shared values cannot be changed', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1\ninterface Gi0/1\n shutdown'));
    expect(Object.isFrozen(doc.topLevel())).toBe(true);
    expect(Object.isFrozen(doc.statements())).toBe(true);
    expect(Object.isFrozen(doc.byFirstWord('interface'))).toBe(true);
    expect(() => {
      (doc.topLevel() as ConfigNode[]).length = 0;
    }).toThrow();
    expect(doc.firstStatement()?.id).toBe('hostname r1');
    const parsed = new IncrementalParser().parseDocument('file:///frozen', 'hostname r1', 1, CiscoIOSSchema);
    expect(Object.isFrozen(parsed.warnings)).toBe(true);
    expect(Object.isFrozen(ConfigDocument.from({ roots: parseIos('x'), warnings: [] }).warnings)).toBe(true);
    (doc.computedFacts() as Map<string, number>).clear();
    expect(doc.computedFacts().size).toBeGreaterThan(0);
  });

  test('the symbol table is shared across runs and cannot be changed', () => {
    const roots = parseIos('ip access-list standard X\n permit any\ninterface Gi0/1\n ip access-group X in');
    const seen: string[] = [];
    const rule = (id: string, write: boolean): IRule => ({
      id,
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (node, context) => {
        if (node !== context.doc?.firstStatement()) return [];
        const def = context.getSymbols?.().definitionsOf('acl')[0];
        if (!def) return [];
        if (write) {
          expect(Object.isFrozen(def) && Object.isFrozen(def.loc)).toBe(true);
          expect(() => {
            (def as { name: string }).name = 'MUTATED';
          }).toThrow(TypeError);
          expect(() => {
            (def.loc as { startLine: number }).startLine = 99;
          }).toThrow(TypeError);
        }
        seen.push(`${def.name}@${def.loc.startLine}`);
        return [];
      },
    });
    const engine = new RuleEngine();
    engine.run(roots, [rule('TEST-WRITE', true)]);
    engine.run(roots, [rule('TEST-READ', false)]);
    expect(seen).toEqual(['X@0', 'X@0']);
  });

  test('a changed text arrives as a new array; a tree changed in place keeps its facts', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const text = 'hostname r1\ninterface Gi0/1';
    const first = parser.parse(text);
    expect(parser.parse(text)).not.toBe(first);
    expect(new IncrementalParser().parseDocument('file:///a', text, 1, CiscoIOSSchema).roots).not.toBe(first);

    // The contract: a tree is not changed in place. One that is keeps the facts already computed.
    const doc = ConfigDocument.of(first);
    expect(doc.byFirstWord('interface').length).toBe(1);
    first.push(...parser.parse('interface Gi0/2'));
    expect(doc.byFirstWord('interface').length).toBe(1);
    expect(ConfigDocument.of(first)).toBe(doc);
  });

  test('a stale version gives the text of the cached tree', () => {
    const parser = new IncrementalParser();
    parser.parse('file:///stale', 'hostname a', 1, CiscoIOSSchema);
    const doc = parser.parseDocument('file:///stale', 'hostname b', 1, CiscoIOSSchema);
    expect(doc.text).toBe('hostname a');
    expect(doc.firstStatement()?.id).toBe('hostname a');
  });

  test('documentOf reads a bare context', () => {
    const roots = parseIos('hostname r1');
    const doc = ConfigDocument.of(roots);
    expect(documentOf({ getAst: () => roots })).toBe(doc);
    const other = ConfigDocument.of(parseIos('hostname r2'));
    expect(documentOf({ doc: other, getAst: () => roots })).toBe(other);
    expect(documentOf({} as Context)).toBeUndefined();
    expect(documentOf(undefined)).toBeUndefined();

    // A rule reading a fact gives the same answer through the engine and from a bare context.
    const fact = defineFact('test/hostname', (d) => d.byFirstWord('hostname')[0]?.id);
    const rule: IRule = {
      id: 'TEST-BARE',
      metadata: { level: 'info', obu: 'test', owner: 'test' },
      check: (node, context) => {
        const d = documentOf(context);
        const name = d?.memo(fact);
        return name && node === d?.firstStatement() ? { passed: true, message: name, ruleId: 'TEST-BARE', nodeId: node.id, level: 'info' } : [];
      },
    };
    const node = doc.firstStatement();
    if (!node) throw new Error('no node');
    const all = new RuleEngine().run(roots, [rule]);
    expect(all.length).toBe(1);
    const viaEngine = all[0];
    expect(rule.check(node, { getAst: () => roots })).toEqual(viaEngine as never);
  });

  test('ancestorsOf reads a changed tree again', () => {
    const ast = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse('system {\n    host-name r1;\n}');
    const system = ast[0];
    const hostName = system?.children[0];
    if (!system || !hostName) throw new Error('no node');
    expect(ancestorsOf(ast, hostName)?.map((n) => n.id)).toEqual(['system']);

    const [added] = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse('location lab;');
    if (!added) throw new Error('no node');
    system.children.push(added);
    expect(ancestorsOf(ast, added)?.map((n) => n.id)).toEqual(['system']);
    expect(ancestorsOf(ast, hostName)?.map((n) => n.id)).toEqual(['system']);
  });

  test('a miss reads the parents again on the same document', () => {
    const parser = new IncrementalParser();
    const doc = parser.parseDocument('file:///miss', 'hostname r1\ninterface Gi0/1\n shutdown', 1, CiscoIOSSchema);
    doc.topLevel();
    const foreign = parseIos('hostname other')[0];
    if (!foreign) throw new Error('no node');
    expect(ancestorsOf(doc.roots, foreign)).toBeUndefined();
    expect(ConfigDocument.of(doc.roots)).toBe(doc);
    expect(doc.text).toBe('hostname r1\ninterface Gi0/1\n shutdown');
    expect(doc.computedFacts().get('document/top-level')).toBe(1);
    expect(doc.computedFacts().get('document/parents')).toBe(1);
  });

  test('parent lookups are linear', () => {
    expectLinearWork((n) => {
      const counted = countingTree(parseIos(bigIos(n)));
      const doc = ConfigDocument.of(counted.nodes);
      const nodes: ConfigNode[] = [];
      const stack = [...counted.nodes];
      for (let node = stack.pop(); node; node = stack.pop()) {
        nodes.push(node);
        stack.push(...node.children);
      }
      const before = counted.reads();
      for (const node of nodes) expect(doc.parentOf(node)).not.toBeUndefined();
      return counted.reads() - before;
    }, 200);
  });

  test('byFirstWord compares in lower case and skips virtual roots', () => {
    const doc = ConfigDocument.of(parseIos('hostname r1\nInterface Gi0/1\n shutdown\ninterface Gi0/2\n'));
    expect(doc.byFirstWord('INTERFACE').map((n) => n.id)).toEqual(['Interface Gi0/1', 'interface Gi0/2']);
    expect(doc.byFirstWord('shutdown').map((n) => n.id)).toEqual(['shutdown']);
    const virtual = doc.roots.find((n) => n.type === 'virtual_root');
    expect(virtual).toBeDefined();
    const firstWord = virtual?.id.toLowerCase().split(/\s+/)[0] ?? '';
    expect(doc.byFirstWord(firstWord)).toEqual([]);
    expect(doc.byFirstWord('missing')).toEqual([]);
  });
});
