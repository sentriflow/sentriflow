// packages/cli/test/sarif-code-scanning.test.ts
// GitHub Code Scanning readiness: schema validity, fingerprints, ruleIndex, CWE taxonomy.

declare global {
  var __VERSION__: string;
}
globalThis.__VERSION__ = '0.0.0-test';

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import Ajv from 'ajv';
import { generateSarif, generateMultiFileSarif } from '../src/sarif';
import {
  RuleEngine,
  SchemaAwareParser,
  applySuppressions,
  getVendor,
  locOf,
  parseInlineDirectives,
} from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';

const schema = JSON.parse(
  readFileSync(join(import.meta.dir, 'fixtures', 'sarif-2.1.0.schema.json'), 'utf-8')
) as object;
const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false });
const validate = ajv.compile(schema);

function expectValidSarif(output: string): void {
  const ok = validate(JSON.parse(output));
  if (!ok) {
    throw new Error(`SARIF schema errors: ${JSON.stringify(validate.errors, null, 2)}`);
  }
}

const ruleA: IRule = {
  id: 'NET-A',
  selector: 'username',
  metadata: {
    level: 'error',
    obu: 'Security',
    owner: 'Test',
    remediation: 'Use a secret',
    security: { cwe: ['CWE-798', 'CWE-259'], cvssScore: 9.8 },
  },
  check: () => ({ passed: true, message: '', ruleId: 'NET-A', nodeId: '', level: 'error' }),
};
const ruleB: IRule = {
  id: 'NET-B',
  selector: 'interface',
  metadata: { level: 'warning', obu: 'Ops', owner: 'Test' },
  check: () => ({ passed: true, message: '', ruleId: 'NET-B', nodeId: '', level: 'warning' }),
};

const failA = (line: number): RuleResult => ({
  passed: false,
  message: 'Hardcoded password',
  ruleId: 'NET-A',
  nodeId: 'username admin',
  level: 'error',
  loc: { startLine: line, endLine: line },
});
const passB: RuleResult = {
  passed: true,
  message: 'OK',
  ruleId: 'NET-B',
  nodeId: 'interface Gi1',
  level: 'info',
  loc: { startLine: 1, endLine: 1 },
};

const source = 'hostname r1\ninterface Gi1\nusername admin password x\n';

describe('SARIF Code Scanning readiness', () => {
  test('single-file output validates against SARIF 2.1.0 schema', () => {
    expectValidSarif(
      generateSarif([failA(2), passB], 'cfg.txt', [ruleA, ruleB], { includePassed: true, sourceText: source })
    );
    expectValidSarif(generateSarif([], 'cfg.txt', []));
  });

  test('multi-file output (incl. skipped files) validates against schema', () => {
    expectValidSarif(
      generateMultiFileSarif(
        [
          { filePath: 'a.cfg', results: [failA(2)], content: source },
          { filePath: 'b.cfg', results: [], skipped: { reason: 'vendor not detected' } },
        ],
        [ruleA, ruleB],
        { relativePaths: true, baseDir: process.cwd() }
      )
    );
  });

  test('omits passed results by default and includes them with includePassed', () => {
    const def = JSON.parse(generateSarif([failA(2), passB], 'c.cfg', [ruleA, ruleB]));
    expect(def.runs[0].results).toHaveLength(1);
    expect(def.runs[0].results[0].ruleId).toBe('NET-A');

    const inc = JSON.parse(
      generateSarif([failA(2), passB], 'c.cfg', [ruleA, ruleB], { includePassed: true })
    );
    expect(inc.runs[0].results).toHaveLength(2);
    expect(inc.runs[0].results[1].kind).toBe('pass');
  });

  test('ruleIndex matches position in driver.rules', () => {
    const run = JSON.parse(
      generateSarif([failA(2), passB], 'c.cfg', [ruleA, ruleB], { includePassed: true })
    ).runs[0];
    for (const r of run.results) {
      expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
    }
    expect(run.results[1].ruleIndex).toBe(1);
  });

  test('partialFingerprints survive line shifts and absolute path changes', () => {
    const shifted = '# banner\n# banner2\n' + source;
    const a = JSON.parse(
      generateSarif([failA(2)], '/work/one/repo/cfg.txt', [ruleA], {
        relativePaths: true,
        baseDir: '/work/one/repo',
        sourceText: source,
      })
    ).runs[0].results[0];
    const b = JSON.parse(
      generateSarif([failA(4)], '/other/place/repo/cfg.txt', [ruleA], {
        relativePaths: true,
        baseDir: '/other/place/repo',
        sourceText: shifted,
      })
    ).runs[0].results[0];
    expect(a.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}:1$/);
    expect(a.partialFingerprints.primaryLocationLineHash).toBe(
      b.partialFingerprints.primaryLocationLineHash
    );
  });

  test('fingerprints differ across rules/files and are unique for duplicate lines', () => {
    const dup = 'username admin password x\nusername admin password x\n';
    const results = JSON.parse(
      generateSarif([failA(0), failA(1)], 'c.cfg', [ruleA], { sourceText: dup })
    ).runs[0].results;
    const [h0, h1] = results.map(
      (r: { partialFingerprints: { primaryLocationLineHash: string } }) =>
        r.partialFingerprints.primaryLocationLineHash
    );
    expect(h0.split(':')[0]).toBe(h1.split(':')[0]);
    expect(h0).not.toBe(h1);
    expect(h1.endsWith(':2')).toBe(true);

    const other = JSON.parse(
      generateSarif([failA(0)], 'other.cfg', [ruleA], { sourceText: dup })
    ).runs[0].results[0].partialFingerprints.primaryLocationLineHash;
    expect(other).not.toBe(h0);
  });

  test('multi-file fingerprints are produced from per-file content', () => {
    const run = JSON.parse(
      generateMultiFileSarif(
        [{ filePath: 'a.cfg', results: [failA(2)], content: source }],
        [ruleA]
      )
    ).runs[0];
    expect(run.results[0].partialFingerprints.primaryLocationLineHash).toMatch(/:1$/);
  });

  test('emits CWE taxonomy and "relevant" relationships', () => {
    const run = JSON.parse(generateSarif([failA(2)], 'c.cfg', [ruleA, ruleB])).runs[0];
    const tax = run.taxonomies[0];
    expect(tax.name).toBe('CWE');
    expect(tax.organization).toBe('MITRE');
    expect(tax.informationUri).toBe('https://cwe.mitre.org/');
    expect(tax.taxa.map((t: { id: string }) => t.id)).toEqual(['259', '798']);

    const rel = run.tool.driver.rules[0].relationships;
    expect(rel).toEqual([
      { target: { id: '798', toolComponent: { name: 'CWE' } }, kinds: ['relevant'] },
      { target: { id: '259', toolComponent: { name: 'CWE' } }, kinds: ['relevant'] },
    ]);
    expect(run.tool.driver.rules[0].properties['security-severity']).toBe('9.8');
    expect(run.tool.driver.rules[1].relationships).toBeUndefined();
  });

  test('suppressed findings carry SARIF suppressions and validate (gecko#41)', () => {
    const suppressed = [
      {
        result: failA(0),
        suppression: { kind: 'inSource' as const, source: 'inline' as const, justification: 'lab' },
      },
    ];
    const single = generateSarif([failA(2)], 'c.cfg', [ruleA], { sourceText: source, suppressed });
    expectValidSarif(single);
    const results = JSON.parse(single).runs[0].results;
    expect(results).toHaveLength(2);
    expect(results[0].suppressions).toBeUndefined();
    expect(results[1].suppressions).toEqual([
      { kind: 'inSource', status: 'accepted', justification: 'lab' },
    ]);
    expect(results[1].ruleIndex).toBe(0);

    // Same fingerprint as when the finding was not suppressed, so Code Scanning
    // dismisses the existing alert instead of opening a new one.
    const unsuppressed = JSON.parse(
      generateSarif([failA(0)], 'c.cfg', [ruleA], { sourceText: source })
    ).runs[0].results[0];
    expect(results[1].partialFingerprints).toEqual(unsuppressed.partialFingerprints);

    const multi = generateMultiFileSarif(
      [
        {
          filePath: 'a.cfg',
          results: [],
          content: source,
          suppressed: [
            {
              result: failA(2),
              suppression: { kind: 'external', source: 'file', justification: 'accepted risk' },
            },
          ],
        },
      ],
      [ruleA]
    );
    expectValidSarif(multi);
    expect(JSON.parse(multi).runs[0].results[0].suppressions[0].kind).toBe('external');
  });

  test('suppressing one of two identical findings keeps occurrence suffixes stable', () => {
    const dup = 'username admin password x\nusername admin password x\n';
    const hashes = (out: string) =>
      new Map<number, string>(
        JSON.parse(out).runs[0].results.map(
          (r: {
            locations: Array<{ physicalLocation: { region: { startLine: number } } }>;
            partialFingerprints: { primaryLocationLineHash: string };
          }) => [
            r.locations[0]?.physicalLocation.region.startLine,
            r.partialFingerprints.primaryLocationLineHash,
          ]
        )
      );
    const before = hashes(generateSarif([failA(0), failA(1)], 'c.cfg', [ruleA], { sourceText: dup }));
    const after = hashes(
      generateSarif([failA(1)], 'c.cfg', [ruleA], {
        sourceText: dup,
        suppressed: [
          {
            result: failA(0),
            suppression: { kind: 'inSource', source: 'inline', justification: 'x' },
          },
        ],
      })
    );
    expect(after).toEqual(before);
  });

  // gecko#62: one check, several findings (one per offending entry).
  test('a rule reporting several findings from one node gets one SARIF result each', () => {
    const perNeighbor: IRule = {
      id: 'NET-B',
      selector: 'router bgp',
      metadata: { level: 'warning', obu: 'Ops', owner: 'Test' },
      check: (node) =>
        node.children.map((c) => ({
          passed: false,
          message: `${c.id} has no password`,
          ruleId: 'NET-B',
          nodeId: c.id,
          level: 'warning' as const,
          loc: locOf(c),
        })),
    };
    const text = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65001',
      ' neighbor 192.0.2.2 remote-as 65002',
      ' neighbor 192.0.2.3 remote-as 65003',
    ].join('\n');
    const results = new RuleEngine().run(new SchemaAwareParser().parse(text), [perNeighbor]);
    type SarifResult = {
      locations: Array<{ physicalLocation: { region: { startLine: number } } }>;
      partialFingerprints: { primaryLocationLineHash: string };
      suppressions?: unknown[];
    };
    const run = (out: string): SarifResult[] => JSON.parse(out).runs[0].results;
    const byLine = (rs: SarifResult[]) =>
      new Map(rs.map((r) => [r.locations[0]?.physicalLocation.region.startLine, r.partialFingerprints.primaryLocationLineHash]));

    const all = generateSarif(results, 'r1.cfg', [perNeighbor], { sourceText: text });
    expectValidSarif(all);
    const before = byLine(run(all));
    expect([...before.keys()]).toEqual([2, 3, 4]);
    expect(new Set(before.values()).size).toBe(3);
    for (const hash of before.values()) expect(hash.endsWith(':1')).toBe(true);

    // Suppressing the middle finding leaves the other fingerprints unchanged.
    const withDirective = [
      'router bgp 65000',
      ' neighbor 192.0.2.1 remote-as 65001',
      ' ! sentriflow-disable-next-line NET-B',
      ' neighbor 192.0.2.2 remote-as 65002',
      ' neighbor 192.0.2.3 remote-as 65003',
    ].join('\n');
    const shifted = new RuleEngine().run(new SchemaAwareParser().parse(withDirective), [perNeighbor]);
    const { kept, suppressed } = applySuppressions(shifted, {
      inline: parseInlineDirectives(withDirective, getVendor('cisco-ios')),
    });
    expect(kept).toHaveLength(2);
    const after = run(generateSarif(kept, 'r1.cfg', [perNeighbor], { sourceText: withDirective, suppressed }));
    expect(after.filter((r) => r.suppressions)).toHaveLength(1);
    expect(new Set(after.map((r) => r.partialFingerprints.primaryLocationLineHash))).toEqual(
      new Set(before.values())
    );
  });

  test('no taxonomies when no rule has a CWE', () => {
    const run = JSON.parse(generateSarif([], 'c.cfg', [ruleB])).runs[0];
    expect(run.taxonomies).toBeUndefined();
  });
});

describe('SARIF security-severity (decision 0003)', () => {
  const cweRule = (id: string, level: 'error' | 'warning' | 'info'): IRule => ({
    id,
    selector: 'line',
    metadata: { level, obu: 'Security', owner: 'Test', security: { cwe: ['CWE-319'] } },
    check: () => ({ passed: true, message: '', ruleId: id, nodeId: '', level }),
  });
  const severities = (output: string): Record<string, string | undefined> =>
    Object.fromEntries(
      (
        JSON.parse(output).runs[0].tool.driver.rules as Array<{
          id: string;
          properties?: Record<string, unknown>;
        }>
      ).map((r) => [r.id, r.properties?.['security-severity'] as string | undefined])
    );

  test('uses the CVSS score when the rule has one', () => {
    expect(severities(generateSarif([], 'c.cfg', [ruleA]))['NET-A']).toBe('9.8');
  });

  test('falls back to a fixed table by level for CWE rules without CVSS', () => {
    const rules = [cweRule('S-ERR', 'error'), cweRule('S-WARN', 'warning'), cweRule('S-INFO', 'info')];
    const expected = { 'S-ERR': '8.0', 'S-WARN': '5.0', 'S-INFO': '2.0' };
    const single = generateSarif([], 'c.cfg', rules);
    expectValidSarif(single);
    expect(severities(single)).toEqual(expected);
    const multi = generateMultiFileSarif([{ filePath: 'a.cfg', results: [] }], rules);
    expect(severities(multi)).toEqual(expected);
  });

  test('rules without security metadata get no security-severity', () => {
    expect(severities(generateSarif([], 'c.cfg', [ruleB]))['NET-B']).toBeUndefined();
  });
});

describe('SARIF without build-time __VERSION__', () => {
  test('generates SARIF with a resolved tool version when the define is absent', async () => {
    const saved = globalThis.__VERSION__;
    // @ts-expect-error simulate running from source
    delete globalThis.__VERSION__;
    try {
      const specifier = '../src/sarif?novers'; // fresh module instance
      const mod = (await import(specifier)) as typeof import('../src/sarif');
      const run = JSON.parse(mod.generateSarif([], 'c.cfg', [])).runs[0];
      expect(typeof run.tool.driver.version).toBe('string');
      expect(run.tool.driver.version.length).toBeGreaterThan(0);
    } finally {
      globalThis.__VERSION__ = saved;
    }
  });
});
