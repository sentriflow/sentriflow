// packages/core/test/scan.test.ts
//
// scan(): vendor detection, parsing, rules and suppressions in one call give
// what the hand-built pipeline gives.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import {
  ConfigDocument,
  RuleEngine,
  RuleSet,
  SchemaAwareParser,
  applySuppressions,
  detectVendorWithConfidence,
  getVendor,
  isValidVendor,
  parseInlineDirectives,
  ruleAppliesToVendor,
  scan,
  scanDocument,
} from '../src';
import type { IRule, VendorSchema } from '../src';

const fixturesDir = join(import.meta.dir, 'fixtures');
const rules = new RuleSet(allRules);

/** Every fixture of every vendor directory, with the vendor it is scanned as. */
function fixtures(): { name: string; text: string; vendor: VendorSchema }[] {
  const out: { name: string; text: string; vendor: VendorSchema }[] = [];
  for (const dir of readdirSync(fixturesDir, { withFileTypes: true })) {
    if (!dir.isDirectory() || dir.name === 'sanitize') continue;
    for (const file of readdirSync(join(fixturesDir, dir.name)).sort()) {
      if (!file.endsWith('.txt')) continue;
      const text = readFileSync(join(fixturesDir, dir.name, file), 'utf-8');
      const vendor = isValidVendor(dir.name) ? getVendor(dir.name) : detectVendorWithConfidence(text).vendor;
      if (vendor) out.push({ name: `${dir.name}/${file}`, text, vendor });
    }
  }
  return out;
}

/** The pipeline as callers built it by hand before scan(). */
function byHand(text: string, vendor: VendorSchema) {
  const nodes = new SchemaAwareParser({ vendor }).parse(text);
  const document = ConfigDocument.from({ roots: nodes, text, vendor });
  const vendorRules = allRules.filter((rule) => ruleAppliesToVendor(rule, vendor.id));
  return applySuppressions(new RuleEngine().run(nodes, vendorRules), {
    inline: parseInlineDirectives(text, vendor, { document }),
  });
}

const ios = getVendor('cisco-ios');

/** A Cisco IOS text with an inline directive on its first failing line. */
function iosWithDirective(): string {
  const text = 'hostname r3\nenable password cisco\nline vty 0 4\n transport input telnet\n';
  const failed = scan(text, { vendor: ios, rules, suppressions: false }).results.find((r) => !r.passed);
  if (!failed?.loc) throw new Error('expected a failing result');
  const lines = text.split('\n');
  lines.splice(failed.loc.startLine, 0, `! sentriflow-disable-next-line ${failed.ruleId}`);
  return lines.join('\n');
}

describe('scan', () => {
  test('unsupported export reports the format warning without running rules', () => {
    const result = scan('- set:\n    system:\n      hostname: sample-switch\n', {
      vendor: getVendor('cumulus-linux'),
      rules: { forVendor: () => { throw new Error('Unsupported export reached rule evaluation'); } },
    });
    expect(result.document).not.toBeNull();
    expect(result.warnings).toMatchObject([{ code: 'UNSUPPORTED_FORMAT', lines: [0] }]);
    expect(result.results).toEqual([]);
    expect(result.suppressed).toEqual([]);
  });

  test('scan equals the hand-built pipeline', () => {
    const all = fixtures();
    expect(all.length).toBeGreaterThan(50);
    for (const { name, text, vendor } of [...all, { name: 'directive', text: iosWithDirective(), vendor: ios }]) {
      const result = scan(text, { vendor, rules });
      const expected = byHand(text, vendor);
      expect({ name, results: result.results }).toEqual({ name, results: expected.kept });
      expect({ name, suppressed: result.suppressed }).toEqual({ name, suppressed: expected.suppressed });
    }
  });

  test('a directive suppresses through scan', () => {
    const result = scan(iosWithDirective(), { vendor: ios, rules });
    expect(result.suppressed.length).toBe(1);
    expect(result.suppressed[0]?.suppression.source).toBe('inline');
  });

  test('scan detects the vendor when none is given', () => {
    const text = readFileSync(join(fixturesDir, 'juniper-junos', 'bgp-config.txt'), 'utf-8');
    const result = scan(text, { rules });
    expect(result.detection).toEqual(detectVendorWithConfidence(text));
    expect(result.detection.vendor?.id).toBe('juniper-junos');
    expect(result.document?.vendor?.id).toBe('juniper-junos');
    expect(result.results).toEqual(byHand(text, getVendor('juniper-junos')).kept);
    expect(scan(text, { rules, vendor: 'auto' }).detection).toEqual(result.detection);
  });

  test('a vendor given by the caller is reported as such', () => {
    const result = scan('hostname r1\n', { vendor: ios, rules });
    expect(result.detection).toEqual({ vendor: ios, confidence: 'high', reason: 'vendor set by the caller' });
  });

  test('returns a null document when nothing is detected', () => {
    const result = scan('just some words\nmore words\n', { rules });
    expect(result.detection.vendor).toBeNull();
    expect(result.document).toBeNull();
    expect(result.results).toEqual([]);
    expect(result.suppressed).toEqual([]);
    expect(result.warnings).toEqual([]);
    expect(result.directiveWarnings).toEqual([]);
  });

  test('suppressions: false returns every result', () => {
    const text = iosWithDirective();
    const result = scan(text, { vendor: ios, rules, suppressions: false });
    const nodes = new SchemaAwareParser({ vendor: ios }).parse(text);
    expect(result.results).toEqual(new RuleEngine().run(nodes, rules.forVendor(ios.id)));
    expect(result.suppressed).toEqual([]);
    expect(result.directiveWarnings).toEqual([]);
  });

  test('inline: false ignores directives, and directive warnings are returned', () => {
    const text = iosWithDirective();
    expect(scan(text, { vendor: ios, rules, suppressions: { inline: false } }).suppressed).toEqual([]);
    const warned = scan('hostname r1\n! sentriflow-disable-next-line NO-SUCH-1\nenable password cisco\n', {
      vendor: ios,
      rules,
      suppressions: { knownRuleIds: new Set(['NET-IP-001']) },
    });
    expect(warned.directiveWarnings.some((w) => w.includes('NO-SUCH-1'))).toBe(true);
  });

  test('suppression file entries apply only with a file path', () => {
    const text = 'hostname r3\nenable password cisco\nline vty 0 4\n transport input telnet\n';
    const failed = scan(text, { vendor: ios, rules, suppressions: false }).results.filter((r) => !r.passed);
    const ruleId = failed[0]?.ruleId ?? '';
    const file = [{ ruleId, file: 'r3.cfg', reason: 'Lab device kept for tests' }];
    const without = scan(text, { vendor: ios, rules, suppressions: { file } });
    expect(without.suppressed).toEqual([]);
    const withPath = scan(text, { vendor: ios, rules, suppressions: { file, filePath: 'r3.cfg' } });
    expect(withPath.suppressed.length).toBeGreaterThan(0);
    expect(withPath.suppressed.every((s) => s.suppression.source === 'file')).toBe(true);
  });

  test('a snippet keeps its start line', () => {
    const text = 'interface GigabitEthernet0/1\n description uplink\n switchport mode trunk\n';
    const result = scan(text, { vendor: ios, rules, source: 'snippet', startLine: 40, suppressions: false });
    expect(result.results.length).toBeGreaterThan(0);
    for (const r of result.results) expect(r.loc?.startLine ?? 40).toBeGreaterThanOrEqual(40);
    expect(result.document?.roots[0]?.loc.startLine).toBe(40);
  });

  test('empty text, a text with a byte-order mark and CRLF text give what the parser gives', () => {
    const texts = ['', '﻿hostname r1\nenable password cisco\n', 'hostname r1\r\ninterface Gi0/1\r\n shutdown\r\n'];
    for (const text of texts) {
      const parser = new SchemaAwareParser({ vendor: ios });
      const roots = parser.parse(text);
      const result = scan(text, { vendor: ios, rules });
      expect(result.document?.roots).toEqual(roots);
      expect(result.warnings).toEqual(parser.getWarnings());
      expect(result.document?.text).toBe(text);
      expect(result.results).toEqual(byHand(text, ios).kept);
    }
  });

  test("the parse hook's document is the one that is run", () => {
    let prepared: ConfigDocument | undefined;
    const seen: unknown[] = [];
    const hookRules: IRule[] = [
      {
        id: 'TEST-DOC-001',
        selector: 'hostname',
        metadata: { level: 'info', obu: 'test', owner: 'test' },
        check: (node, context) => {
          seen.push(context.doc);
          return { passed: true, message: 'ok', ruleId: 'TEST-DOC-001', nodeId: node.id, level: 'info' };
        },
      },
    ];
    const result = scan('hostname r1\nenable password cisco\n', {
      vendor: ios,
      rules: { forVendor: () => hookRules },
      parse: (text, vendor) => {
        prepared = ConfigDocument.from({ roots: new SchemaAwareParser({ vendor }).parse(text), text, vendor });
        return prepared;
      },
    });
    expect(prepared).toBeDefined();
    expect(result.document).toBe(prepared as ConfigDocument);
    expect(seen).toEqual([prepared]);
  });

  test('scan.ts has no platform imports', () => {
    const source = readFileSync(join(import.meta.dir, '../src/scan.ts'), 'utf-8');
    expect(source).not.toMatch(/from\s+['"]node:/);
    expect(source).not.toMatch(/from\s+['"](fs|path|os|worker_threads)(\/[^'"]*)?['"]/);
  });
});

describe('RuleSet', () => {
  test('forVendor gives the same filtered array for the same vendor', () => {
    const set = new RuleSet(allRules);
    const a = set.forVendor('cisco-ios');
    expect(set.forVendor('cisco-ios')).toBe(a);
    expect(a).toEqual(allRules.filter((r) => ruleAppliesToVendor(r, 'cisco-ios')));
    expect(set.forVendor('juniper-junos')).not.toBe(a);
  });

  test('the rule index is built once per vendor', () => {
    const engine = new RuleEngine();
    const set = new RuleSet(allRules);
    const files = [
      ['cisco-ios', 'basic-interface.txt'],
      ['juniper-junos', 'bgp-config.txt'],
      ['cisco-ios', 'bgp-config.txt'],
      ['juniper-junos', 'basic-interface.txt'],
      ['cisco-ios', 'security-hardening.txt'],
    ] as const;
    for (const [vendor, file] of files) {
      const text = readFileSync(join(fixturesDir, vendor, file), 'utf-8');
      const shared = scan(text, { vendor: getVendor(vendor), rules: set, engine });
      expect(shared.results).toEqual(scan(text, { vendor: getVendor(vendor), rules: set }).results);
    }
    expect(engine.getIndexVersion()).toBe(2);
  });

  test('an engine keeps buildIndex, needsReindex and clearIndex working with kept indexes', () => {
    const engine = new RuleEngine();
    const set = new RuleSet(allRules);
    const ios = set.forVendor('cisco-ios');
    const junos = set.forVendor('juniper-junos');
    engine.buildIndex(ios);
    engine.buildIndex(junos);
    expect(engine.getIndexVersion()).toBe(2);
    // The current index is junos': a run without rules would not use ios
    expect(engine.needsReindex(ios)).toBe(true);
    expect(engine.needsReindex(junos)).toBe(false);
    expect(engine.needsReindex([...ios])).toBe(true);
    engine.run([], ios);
    expect(engine.getIndexStats().totalRules).toBe(ios.length);
    expect(engine.getIndexVersion()).toBe(2);
    expect(engine.needsReindex(ios)).toBe(false);
    engine.buildIndex(ios);
    expect(engine.getIndexVersion()).toBe(3);
    engine.clearIndex();
    expect(engine.getIndexStats().totalRules).toBe(0);
    expect(engine.needsReindex(junos)).toBe(true);
    engine.run([], junos);
    expect(engine.getIndexVersion()).toBe(4);
  });

  test('needsReindex then buildIndex, then a run without rules, runs the rules asked for', () => {
    const one = (id: string): IRule[] => [
      {
        id,
        selector: 'hostname',
        metadata: { level: 'info', obu: 'test', owner: 'test' },
        check: (node) => ({ passed: true, message: 'ok', ruleId: id, nodeId: node.id, level: 'info' }),
      },
    ];
    const a = one('A-1');
    const b = one('B-1');
    const nodes = new SchemaAwareParser({ vendor: ios }).parse('hostname r1\n');
    const engine = new RuleEngine();
    const ruleIds = (rules: IRule[]): string[] => {
      if (engine.needsReindex(rules)) engine.buildIndex(rules);
      return engine.run(nodes).map((r) => r.ruleId);
    };
    expect([ruleIds(a), ruleIds(b), ruleIds(a)]).toEqual([['A-1'], ['B-1'], ['A-1']]);
  });
});

test('a Cisco snippet aligns relative directives and text with absolute finding and file coordinates', () => {
  const vendor = getVendor('cisco-ios');
  const rule: IRule = {
    id: 'TEST-OFFSET', selector: 'hostname', metadata: { level: 'info', obu: 'test', owner: 'test' },
    check: (node) => ({ ruleId: 'TEST-OFFSET', nodeId: node.id, message: 'review', loc: node.loc, level: 'info', passed: false }),
  };
  const text = '! sentriflow-disable-next-line TEST-OFFSET\nhostname first\nhostname second';
  for (const startLine of [0, 40]) {
    const config = { vendor, rules: new RuleSet([rule]), startLine };
    const inline = scan(text, config);
    expect(inline.suppressed).toMatchObject([{ result: { loc: { startLine: startLine + 1 } },
      suppression: { directive: { line: startLine } } }]);
    expect(inline.results.map((r) => r.loc?.startLine)).toEqual([startLine + 2]);
    for (const entry of [{ line: startLine + 3 }, { match: 'hostname second' }, { match: 'hostname', line: startLine + 3 }]) {
      const file = [{ ruleId: rule.id, file: 'edge.cfg', reason: 'test', ...entry }];
      const result = scan(text, { ...config, suppressions: { inline: false, file, filePath: 'edge.cfg' } });
      expect(result.suppressed.map((s) => s.result.loc?.startLine)).toEqual([startLine + 2]);
      expect(result.results.map((r) => r.loc?.startLine)).toEqual([startLine + 1]);
    }
  }
});

test('scan reports malformed inline directives at one-based document lines', () => {
  const vendor = getVendor('cisco-ios');
  const text = 'hostname first\n! sentriflow-disable-line TEST-OFFSET';
  for (const startLine of [0, 41]) {
    const config = { vendor, rules: new RuleSet([]), startLine };
    const out = scan(text, config);
    expect(parseInlineDirectives(text, vendor, { document: out.document! }).warnings[0]).toStartWith('line 2: ');
    for (const result of [out, scanDocument(out.document!, config)]) {
      expect(result.directiveWarnings[0]).toStartWith('line ' + (startLine + 2) + ': ');
    }
  }
});
