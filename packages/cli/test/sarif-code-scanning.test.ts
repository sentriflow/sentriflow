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
import { generateSarif, generateMultiFileSarif, sarifHashInput } from '../src/sarif';
import {
  ConfigDocument,
  RuleEngine,
  SchemaAwareParser,
  SecretIndex,
  applySuppressions,
  getVendor,
  locOf,
  parseInlineDirectives,
} from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { MikrotikDisableUnusedServices } from '../../rules-default/src/mikrotik/routeros-rules';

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

/** Every line of `text` as a scan masks it, in its section's context: what SARIF fingerprints are built from. */
const maskedOf = (text: string, vendorId = 'cisco-ios'): Record<number, string> => {
  const vendor = getVendor(vendorId);
  const index = SecretIndex.of(ConfigDocument.from({ roots: new SchemaAwareParser({ vendor }).parse(text), text, vendor }));
  return Object.fromEntries(text.split('\n').map((_, i) => [i, index.maskedLine(i)]));
};

describe('SARIF Code Scanning readiness', () => {
  test('single-file output validates against SARIF 2.1.0 schema', () => {
    expectValidSarif(
      generateSarif([failA(2), passB], 'cfg.txt', [ruleA, ruleB], { includePassed: true, maskedLines: maskedOf(source) })
    );
    expectValidSarif(generateSarif([], 'cfg.txt', []));
  });

  test('multi-file output (incl. skipped files) validates against schema', () => {
    expectValidSarif(
      generateMultiFileSarif(
        [
          { filePath: 'a.cfg', results: [failA(2)], maskedLines: maskedOf(source) },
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

  test('fingerprints hash the line with its secret masked', () => {
    // The fingerprint never depends on (or confirms) the secret: rotating it keeps the alert
    const hash = (text: string) =>
      JSON.parse(generateSarif([failA(2)], 'cfg.txt', [ruleA], { maskedLines: maskedOf(text) })).runs[0].results[0]
        .partialFingerprints.primaryLocationLineHash;
    const one = hash('hostname r1\ninterface Gi1\nusername admin password Hunter2x\n');
    expect(one).toBe(hash('hostname r1\ninterface Gi1\nusername admin password Other99zz\n'));
    expect(one).not.toBe(hash('hostname r1\ninterface Gi1\nusername other password Hunter2x\n'));
  });

  test('lines that differ only outside their secret keep apart fingerprints', () => {
    // Only the secret words are masked: "RO" and "RW" still tell the two findings apart
    const finding = (line: number, nodeId: string): RuleResult => ({ ...failA(line), message: 'Weak community', nodeId });
    const run = (text: string, nodeIds: string[]) =>
      JSON.parse(
        generateSarif(nodeIds.map((n, i) => finding(i, n)), 'cfg.txt', [ruleA], { maskedLines: maskedOf(text) })
      ).runs[0].results.map((r: { partialFingerprints: { primaryLocationLineHash: string } }) => r.partialFingerprints.primaryLocationLineHash);
    const ids = ['snmp-server community **** RO', 'snmp-server community **** RW'];
    const [ro, rw] = run('snmp-server community S3cret-Example RO\nsnmp-server community Example-Key-1 RW\n', ids);
    expect(ro).toMatch(/:1$/);
    expect(rw).toMatch(/:1$/);
    expect(ro).not.toBe(rw);
    // Rotating the communities keeps both alerts
    expect(run('snmp-server community Zq9xx RO\nsnmp-server community Yy8ww RW\n', ids)).toEqual([ro, rw]);
    // The default names public and private are shown, not secrets: their lines stay apart, and replacing
    // a default with a real community is a different line
    const shownIds = ['snmp-server community public RO', 'snmp-server community private RW'];
    const [pub, priv] = run('snmp-server community public RO\nsnmp-server community private RW\n', shownIds);
    expect(pub).toMatch(/:1$/);
    expect(priv).toMatch(/:1$/);
    expect(pub).not.toBe(priv);
    expect(pub).not.toBe(ro);
    // A Junos community is a secret only below "snmp": the line is masked in that context
    const junos = (name: string): string =>
      JSON.parse(
        generateSarif([finding(1, 'community ****')], 'cfg.txt', [ruleA], {
          maskedLines: maskedOf(`snmp {\n    community ${name} {\n    }\n}\n`, 'juniper-junos'),
        })
      ).runs[0].results[0].partialFingerprints.primaryLocationLineHash;
    expect(junos('S3cretComm')).toBe(junos('Other99zz'));
  });

  test('on a line with a quote the fingerprinted line is the line the scan masked, in its context', () => {
    /** The fingerprinted line of the line `line` of `text`. */
    const where = (text: string, line: number, vendorId = 'cisco-ios'): string =>
      sarifHashInput(failA(line), maskedOf(text, vendorId), 'cfg.txt').split('\n')[2] ?? '';
    const secrets = ['Kk2Pp3Qx', 'Ab12Cd', 'Aa1Bb2Cc3', 'Gh56Jk'];
    const expectHidden = (input: string): void => {
      for (const secret of secrets) expect([input, input.includes(secret)]).toEqual([input, false]);
    };
    // below an SNMP group a word after `community=` is a community: masked however the quotes after it pair up
    const group = (line: string): string => where(`snmp-server group g v3 priv\n${line}\n`, 1);
    const grouped = [
      ' 5 community=name= Kk2Pp3Qx key ascii " ',
      ' 5 community=name= Kk2Pp3Qx "Sx1 key";<b>Gh56Jk</b>',
      ' 5 community=name= Kk2Pp3Qx " wpa-psk ";, <x>Gh56Jk</x>',
      ' 5 community=name= Kk2Pp3Qx name="a b" key',
      ' 5 community=name= Kk2Pp3Qx "a\\" key "b"',
      ' 5 community=name= Kk2Pp3Qx `a b` key',
    ];
    // a Unicode space separates no words the masking reads: a string next to one is glued to it
    for (const space of ['\u00A0', '\u2003', '\u3000', '\u2028', '\uFEFF']) {
      grouped.push(
        ` 5 community=name= Kk2Pp3Qx "Sx1 key";${space}<b>Gh56Jk</b>`,
        ` 5 community=name= Kk2Pp3Qx "Sx1 key"${space}<b>Gh56Jk</b>`,
        ` 5 community=name= Kk2Pp3Qx${space}"Sx1 key" <b>Gh56Jk</b>`
      );
    }
    for (const line of grouped) expectHidden(group(line));
    expect(group(' 5 community=name= Kk2Pp3Qx `a b` key')).toBe('5 community=****= **** `a b` key');
    for (const line of [
      "crypto isakmp ' pre-shared-key Kk2Pp3Qx RO",
      'x="y"z password=Aa1Bb2Cc3 secret Kk2Pp3Qx RO',
      '"Sx1 key";<![CDATA[Ab12Cd]]> key 5 ',
    ]) {
      expectHidden(where(`${line}\n`, 0));
    }
    expect(where('x="y"z password=Aa1Bb2Cc3 secret Kk2Pp3Qx RO\n', 0)).toBe('x="y"z password=**** secret **** RO');
    // Junos: a quote inside a word below a bare secret keyword, a secret with its trailer, a value below `secret`
    const belowSecret = (value: string): string =>
      where(`system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                ${value}\n            }\n        }\n    }\n}\n`, 4, 'juniper-junos');
    expectHidden(where('system {\n    root-authentication {\n        encrypted-password {\n            "Ab12Cd"Ef34 " wpa-psk " PassWord</entry> authentication-key\n        }\n    }\n}\n', 3, 'juniper-junos'));
    expect(where('system {\n    secret "$9$Kk2Pp3Qx"; ## SECRET-DATA\n}\n', 1, 'juniper-junos')).toBe('secret "****"; ## ****');
    expect(belowSecret('public Kk2Pp3Qx;')).toBe('**** ****;');
    expectHidden(belowSecret('"Kk2Pp3"Qx;'));
    expectHidden(belowSecret('"Kk2Pp3Qx" ## SECRET-DATA'));
    // a default community stays shown, and the words after it are hidden as each statement on the line hides
    // them (as masked text output hides them); without a quote, the words masked and the rest kept
    expect(where('set snmp community public authorization read-only\n', 0, 'juniper-junos')).toBe('set snmp community public **** ****');
    expect(where('snmp-server community Kk2Pp3Qx RO\n', 0)).toBe('snmp-server community **** RO');
    expect(where('snmp {\n    community Kk2Pp3Qx {\n    }\n}\n', 1, 'juniper-junos')).toBe('community **** {');
  });

  test('partialFingerprints survive line shifts and absolute path changes', () => {
    const shifted = '# banner\n# banner2\n' + source;
    const a = JSON.parse(
      generateSarif([failA(2)], '/work/one/repo/cfg.txt', [ruleA], {
        relativePaths: true,
        baseDir: '/work/one/repo',
        maskedLines: maskedOf(source),
      })
    ).runs[0].results[0];
    const b = JSON.parse(
      generateSarif([failA(4)], '/other/place/repo/cfg.txt', [ruleA], {
        relativePaths: true,
        baseDir: '/other/place/repo',
        maskedLines: maskedOf(shifted),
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
      generateSarif([failA(0), failA(1)], 'c.cfg', [ruleA], { maskedLines: maskedOf(dup) })
    ).runs[0].results;
    const [h0, h1] = results.map(
      (r: { partialFingerprints: { primaryLocationLineHash: string } }) =>
        r.partialFingerprints.primaryLocationLineHash
    );
    expect(h0.split(':')[0]).toBe(h1.split(':')[0]);
    expect(h0).not.toBe(h1);
    expect(h1.endsWith(':2')).toBe(true);

    const other = JSON.parse(
      generateSarif([failA(0)], 'other.cfg', [ruleA], { maskedLines: maskedOf(dup) })
    ).runs[0].results[0].partialFingerprints.primaryLocationLineHash;
    expect(other).not.toBe(h0);
  });

  test('multi-file fingerprints are produced from per-file content', () => {
    const run = JSON.parse(
      generateMultiFileSarif(
        [{ filePath: 'a.cfg', results: [failA(2)], maskedLines: maskedOf(source) }],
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

  test('suppressed findings carry SARIF suppressions and validate', () => {
    const suppressed = [
      {
        result: failA(0),
        suppression: { kind: 'inSource' as const, source: 'inline' as const, justification: 'lab' },
      },
    ];
    const single = generateSarif([failA(2)], 'c.cfg', [ruleA], { maskedLines: maskedOf(source), suppressed });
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
      generateSarif([failA(0)], 'c.cfg', [ruleA], { maskedLines: maskedOf(source) })
    ).runs[0].results[0];
    expect(results[1].partialFingerprints).toEqual(unsuppressed.partialFingerprints);

    const multi = generateMultiFileSarif(
      [
        {
          filePath: 'a.cfg',
          results: [],
          maskedLines: maskedOf(source),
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
    const before = hashes(generateSarif([failA(0), failA(1)], 'c.cfg', [ruleA], { maskedLines: maskedOf(dup) }));
    const after = hashes(
      generateSarif([failA(1)], 'c.cfg', [ruleA], {
        maskedLines: maskedOf(dup),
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

  // one check, several findings (one per offending entry).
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

    const all = generateSarif(results, 'r1.cfg', [perNeighbor], { maskedLines: maskedOf(text) });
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
    const after = run(generateSarif(kept, 'r1.cfg', [perNeighbor], { maskedLines: maskedOf(withDirective), suppressed }));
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

// Review of 0.8.0 item 3: several results of one rule on one line.
describe('SARIF fingerprints for several results on one line', () => {
  type SarifResult = {
    message: { text: string };
    partialFingerprints: { primaryLocationLineHash: string };
    suppressions?: unknown[];
  };
  const mikrotik = getVendor('mikrotik-routeros');
  const scan = (text: string) => {
    const ast = new SchemaAwareParser({ vendor: mikrotik }).parse(text);
    const results = new RuleEngine()
      .run(ast, [MikrotikDisableUnusedServices])
      .filter((r) => !r.passed);
    const { kept, suppressed } = applySuppressions(results, {
      inline: parseInlineDirectives(text, mikrotik, { document: ConfigDocument.from({ roots: ast, text, vendor: mikrotik }) }),
    });
    const out = generateSarif(kept, 'r1.rsc', [MikrotikDisableUnusedServices], {
      maskedLines: maskedOf(text, 'mikrotik-routeros'),
      suppressed,
    });
    expectValidSarif(out);
    return JSON.parse(out).runs[0].results as SarifResult[];
  };
  /** Fingerprint by the service the message names. */
  const byService = (rs: SarifResult[]) =>
    new Map(
      rs.map((r) => [
        /Service '([a-z]+)'/.exec(r.message.text)?.[1] ?? r.message.text,
        r.partialFingerprints.primaryLocationLineHash,
      ])
    );

  const twoOnOneLine = ['/ip service', 'set telnet,api address=10.0.0.0/8', 'set ftp,www disabled=yes'].join('\n');

  test('results that differ by message get distinct fingerprints without occurrence numbering', () => {
    const fps = byService(scan(twoOnOneLine));
    expect([...fps.keys()].sort()).toEqual(['api', 'telnet']);
    expect(fps.get('api')).not.toBe(fps.get('telnet'));
    for (const fp of fps.values()) expect(fp.endsWith(':1')).toBe(true);
  });

  test('suppressing one result by selector keeps the other fingerprints unchanged', () => {
    const before = byService(scan(twoOnOneLine));
    const rs = scan(
      ['/ip service', '# sentriflow-disable-next-line MIK-SEC-001:telnet -- lab', 'set telnet,api address=10.0.0.0/8', 'set ftp,www disabled=yes'].join('\n')
    );
    expect(rs.filter((r) => r.suppressions).map((r) => r.message.text)).toEqual([
      "Service 'telnet' is enabled. Consider disabling it.",
    ]);
    expect(byService(rs)).toEqual(before);
  });

  test('a plain rule ID in disable-next-line still suppresses every result of the rule on that line', () => {
    const rs = scan(
      ['/ip service', '# sentriflow-disable-next-line MIK-SEC-001', 'set telnet,api address=10.0.0.0/8', 'set ftp,www disabled=yes'].join('\n')
    );
    expect(rs).toHaveLength(2);
    expect(rs.every((r) => r.suppressions)).toBe(true);
  });

  test('when a sibling result disappears the remaining fingerprint is unchanged', () => {
    // Same line, telnet no longer reported: api keeps its fingerprint because
    // the message, not an occurrence index, tells the two apart.
    const generic = (results: RuleResult[]) =>
      JSON.parse(generateSarif(results, 'c.cfg', [], { maskedLines: maskedOf('set telnet,api x\n', 'mikrotik-routeros') })).runs[0]
        .results as SarifResult[];
    const r = (service: string): RuleResult => ({
      passed: false,
      message: `Service '${service}' is enabled.`,
      ruleId: 'MIK-SEC-001',
      nodeId: 'set telnet,api x',
      level: 'warning',
      loc: { startLine: 0, endLine: 0 },
    });
    const both = generic([r('telnet'), r('api')]);
    const apiOnly = generic([r('api')]);
    expect(apiOnly[0]?.partialFingerprints).toEqual(both[1]?.partialFingerprints);
  });

  test('messages differing only in numbers count as duplicates and get occurrence suffixes', () => {
    const r = (n: number): RuleResult => ({
      passed: false,
      message: `Found ${n} accounts`,
      ruleId: 'NET-A',
      nodeId: 'x',
      level: 'error',
      loc: { startLine: 0, endLine: 0 },
    });
    const one = JSON.parse(generateSarif([r(3)], 'c.cfg', [], { maskedLines: maskedOf('x\n') })).runs[0].results;
    const other = JSON.parse(generateSarif([r(4)], 'c.cfg', [], { maskedLines: maskedOf('x\n') })).runs[0].results;
    expect(one[0].partialFingerprints).toEqual(other[0].partialFingerprints);
    const dup = JSON.parse(generateSarif([r(3), r(4)], 'c.cfg', [], { maskedLines: maskedOf('x\n') })).runs[0].results;
    expect(dup.map((d: SarifResult) => d.partialFingerprints.primaryLocationLineHash.split(':')[1])).toEqual(['1', '2']);
  });

  test('findings about an absent path do not hash the unrelated anchor line', () => {
    const a = byService(scan(['/interface bridge', 'add name=bridge'].join('\n')));
    const b = byService(scan(['/system identity', 'set name=r1', '/interface bridge', 'add name=bridge'].join('\n')));
    expect(a.size).toBe(4);
    expect(new Set(a.values()).size).toBe(4);
    expect(b).toEqual(a);
  });
});

test('partial inheritance and skipped files share a valid unsuccessful SARIF invocation', () => {
  const warnings = [{ code: 'JUNOS_INHERITANCE_UNRESOLVED' as const, lines: [2, 8], message: 'Partial Junos inheritance.' }];
  const single = generateSarif([], 'partial.cfg', [], { warnings });
  const multi = generateMultiFileSarif([
    { filePath: 'partial.cfg', results: [], warnings },
    { filePath: 'skipped.cfg', results: [], skipped: { reason: 'unknown vendor' } },
  ]);
  for (const output of [single, multi]) {
    expectValidSarif(output);
    const { invocations, results } = JSON.parse(output).runs[0];
    expect(results).toEqual([]);
    expect(invocations).toHaveLength(1);
    expect(invocations[0].executionSuccessful).toBe(false);
    expect(invocations[0].toolExecutionNotifications).toHaveLength(output === single ? 1 : 2);
  }
});
