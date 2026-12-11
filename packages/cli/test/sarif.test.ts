// packages/cli/test/sarif.test.ts

// Define __VERSION__ before importing sarif module (injected by build in production)
declare global {
  var __VERSION__: string;
}
globalThis.__VERSION__ = '0.0.0-test';

import { describe, expect, test } from 'bun:test';
import { generateSarif, generateMultiFileSarif } from '../src/sarif';
import type { IRule, RuleResult, Tag } from '@sentriflow/core';
import { PaloAltoPANOSSchema, RuleEngine, SchemaAwareParser, ruleDocsUrl } from '@sentriflow/core';
import { SecurityRuleLogging } from '../../rules-default/src/paloalto/panos-rules';
import { afterAll } from 'bun:test';
import { createHash } from 'crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { SECRET_MASK, getVendor, scan } from '@sentriflow/core';
import { buildMultiFileSarif, fingerprintInput, maskedLinesOf, sarifHashInput } from '../src/sarif';
import { getRulesByVendor } from '../../rules-default/src/index';
import { hasWord, plantedCases, type MaskFamily } from '../../../scripts/corpus/mask-cases';
import { MIN_CASES_FOR_EVERY_SHAPE } from '../../../scripts/corpus/mask-paths';

describe('SARIF Formatter', () => {
  const mockRule: IRule = {
    id: 'TEST-001',
    selector: 'interface',
    vendor: 'common',
    category: 'authentication',
    metadata: {
      level: 'error',
      obu: 'Security',
      owner: 'Test',
      description: 'Test rule description',
      remediation: 'Fix the issue',
      tags: [
        { type: 'security', label: 'credential-exposure' },
        { type: 'compliance', label: 'NIST-PR.AC', text: 'Access Control' },
      ],
    },
    check: () => ({
      passed: false,
      message: 'Test failure',
      ruleId: 'TEST-001',
      nodeId: 'test-node',
      level: 'error',
    }),
  };

  const mockResult: RuleResult = {
    passed: false,
    message: 'Password found in plaintext',
    ruleId: 'TEST-001',
    nodeId: 'interface GigabitEthernet1',
    level: 'error',
    loc: { startLine: 10, endLine: 10 },
  };

  describe('generateSarif', () => {
    test('includes category in rule properties', () => {
      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [mockRule]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.id).toBe('TEST-001');
      expect(sarifRule.properties).toBeDefined();
      expect(sarifRule.properties.category).toBe('authentication');
    });

    test('includes tags in rule properties', () => {
      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [mockRule]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.tags).toBeDefined();
      expect(sarifRule.properties.tags).toContain('credential-exposure');
      expect(sarifRule.properties.tags).toContain('NIST-PR.AC');
    });

    test('handles rules with array category', () => {
      const ruleWithArrayCategory: IRule = {
        ...mockRule,
        category: ['authentication', 'encryption'],
      };

      const sarifOutput = generateSarif(
        [mockResult],
        'test.cfg',
        [ruleWithArrayCategory]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.category).toEqual(['authentication', 'encryption']);
    });

    test('handles rules without category', () => {
      const ruleWithoutCategory: IRule = {
        id: 'TEST-002',
        selector: 'interface',
        metadata: {
          level: 'warning',
          obu: 'Operations',
          owner: 'Test',
        },
        check: () => ({
          passed: true,
          message: 'OK',
          ruleId: 'TEST-002',
          nodeId: 'test',
          level: 'info',
        }),
      };

      const result: RuleResult = {
        passed: true,
        message: 'OK',
        ruleId: 'TEST-002',
        nodeId: 'test',
        level: 'info',
      };

      const sarifOutput = generateSarif(
        [result],
        'test.cfg',
        [ruleWithoutCategory]
      );
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      // Rule without category or tags should not have properties
      expect(sarifRule.properties).toBeUndefined();
    });
  });

  describe('generateMultiFileSarif', () => {
    test('includes category in multi-file SARIF output', () => {
      const fileResults = [
        {
          filePath: 'config1.cfg',
          results: [mockResult],
        },
        {
          filePath: 'config2.cfg',
          results: [{ ...mockResult, nodeId: 'interface GigabitEthernet2' }],
        },
      ];

      const sarifOutput = generateMultiFileSarif(fileResults, [mockRule]);
      const parsed = JSON.parse(sarifOutput);

      const sarifRule = parsed.runs[0].tool.driver.rules[0];
      expect(sarifRule.properties.category).toBe('authentication');
      expect(sarifRule.properties.tags).toContain('credential-exposure');
    });
  });
});

describe('SARIF regions for fixed rules', () => {
  test('PAN-SEC-001 yields a single-line region on the offending rule entry', () => {
    const config = [
      'rulebase {',
      '    security {',
      '        rules {',
      '            ok-rule {',
      '                log-end yes;',
      '            }',
      '            no-log-rule {',
      '                action allow;',
      '                log-end no;',
      '            }',
      '        }',
      '    }',
      '}',
      '',
    ].join('\n');
    const ast = new SchemaAwareParser({ vendor: PaloAltoPANOSSchema }).parse(config);
    const results = new RuleEngine().run(ast, [SecurityRuleLogging]).filter((r) => !r.passed);
    const sarif = JSON.parse(generateSarif(results, 'fw.conf', [SecurityRuleLogging]));
    const region = sarif.runs[0].results[0].locations[0].physicalLocation.region;
    expect(region).toEqual({ startLine: 7, endLine: 7 });
  });
});

describe('SARIF rule documentation links', () => {
  const mk = (id: string): IRule => ({
    id,
    selector: 'interface',
    vendor: 'common',
    metadata: { level: 'error', obu: 'Security', owner: 'Test', description: 'd', remediation: 'Fix it' },
    check: () => ({ passed: true, message: '', ruleId: id, nodeId: '', level: 'error' }),
  });

  type DriverRule = { id: string; helpUri?: string; help?: { text: string; markdown: string } };
  const driverRules = (rules: IRule[]): DriverRule[] =>
    JSON.parse(generateSarif([], 'x.cfg', rules)).runs[0].tool.driver.rules as DriverRule[];

  test('built-in ids get helpUri and help; custom ids do not', () => {
    const rules = driverRules([mk('CISCO-SEC-001'), mk('my-rule')]);
    const url = ruleDocsUrl('CISCO-SEC-001')!;
    expect(rules[0]!.helpUri).toBe(url);
    expect(rules[0]!.help!.text).toBe(`Fix it\n\nSee ${url}`);
    expect(rules[0]!.help!.markdown).toBe(`Fix it\n\n[Rule documentation](${url})`);
    expect(rules[1]!.helpUri).toBeUndefined();
    expect(rules[1]!.help).toBeUndefined();
  });

  test('a custom rule id shaped like a built-in one gets no link', () => {
    const rules = driverRules([mk('ACME-SEC-001')]);
    expect(rules[0]!.id).toBe('ACME-SEC-001');
    expect(rules[0]!.helpUri).toBeUndefined();
    expect(rules[0]!.help).toBeUndefined();
  });

  test('a built-in rule without remediation gets only the link', () => {
    const rule = mk('CISCO-SEC-001');
    const { remediation: _dropped, ...metadata } = rule.metadata;
    const rules = driverRules([{ ...rule, metadata }]);
    const url = ruleDocsUrl('CISCO-SEC-001')!;
    expect(rules[0]!.helpUri).toBe(url);
    expect(rules[0]!.help).toEqual({ text: `See ${url}`, markdown: `[Rule documentation](${url})` });
  });
});

// The fingerprint input is the line the scan masked, in its section's context: SARIF masks no line
// itself, so a secret that only its section shows (a Junos community below `snmp`, a value below a
// bare secret keyword) is masked as everywhere else, and nothing a scan shows is masked again.
describe('SARIF fingerprints from the scan\'s masked lines', () => {
  /** A rule that fails on every statement at its own line, so every line gets a fingerprint. */
  const EVERY: IRule = {
    id: 'T-EVERY-LINE',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (node) => ({ passed: node.type === 'virtual_root', message: 'flagged', ruleId: 'T-EVERY-LINE', nodeId: node.id, level: 'warning', loc: node.loc }),
  };

  /** The failed results of a scan (the vendor's rules and EVERY) and the masked lines SARIF gets. */
  const scanned = (text: string, vendor: string) => {
    const rules = [...getRulesByVendor(vendor), EVERY];
    const out = scan(text, { vendor: getVendor(vendor), rules: { forVendor: () => rules }, suppressions: false });
    const failed = out.results.filter((r) => !r.passed);
    return { failed, maskedLines: maskedLinesOf(out.document, failed) };
  };

  /** The fingerprint input of the line `line` (0-based) of `text`. */
  const inputAt = (text: string, vendor: string, line: number): string | undefined => {
    const { failed, maskedLines } = scanned(text, vendor);
    const result = failed.find((r) => r.ruleId === EVERY.id && r.loc?.startLine === line);
    expect(result).toBeDefined();
    return fingerprintInput(maskedLines[line], result!);
  };

  test('the fingerprint input is the scan\'s masked line', () => {
    // a Junos community is a secret below `snmp` only: the line is masked in that context
    const junos = 'snmp {\n    community Sx4Hq9Lm2Pz {\n        authorization read-only;\n    }\n}\n';
    expect(inputAt(junos, 'juniper-junos', 1)).toBe('community **** {');
    // a default community stays shown
    expect(inputAt('snmp-server community public RO\n', 'cisco-ios', 0)).toStartWith('snmp-server community public ');
    expect(inputAt('snmp {\n    community PRIVATE {\n        authorization read-only;\n    }\n}\n', 'juniper-junos', 1)).toStartWith('community PRIVATE ');
    expect(inputAt('snmp-server community Sx4Hq9Lm2Pz RO\n', 'cisco-ios', 0)).toBe('snmp-server community **** RO');
    // a line whose words show what the node id masks (from a value to its end) is fingerprinted as the node id shows it
    expect(inputAt('ntp server 192.0.2.1 key 1\n', 'cisco-ios', 0)).toBe('ntp server 192.0.2.1 key ****');
    // on a line with a quote, nothing after the node id's first mask: a reading of the quotes may take a later word for a value
    expect(inputAt('"Sx1 key";<![CDATA[Ab12Cd]]> key 5 \n', 'cisco-ios', 0)).toBe('"Sx1 key" ****');
    const quoted = 'system {\n    root-authentication {\n        encrypted-password {\n            "Sx4Hq9Lm2Pz"Ef34 " wpa-psk " PassWord</entry> authentication-key\n        }\n    }\n}\n';
    expect(inputAt(quoted, 'juniper-junos', 3)).toBe('" ****');
    // a value on its own line below a bare secret keyword is a secret whole
    const nested = 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                Sx4Hq9Lm2Pz;\n            }\n        }\n    }\n}\n';
    expect(inputAt(nested, 'juniper-junos', 4)).not.toContain('Sx4Hq9Lm2Pz');
    // a quoted string glued to more text by `;`, and Unicode spaces next to one, below an SNMP group
    const glued = [' 5 community=name= Sx4Hq9Lm2Pz "Sx1 key";<b>Gh56Jk</b>', ' 5 community=name= Sx4Hq9Lm2Pz " wpa-psk ";, <x>Gh56Jk</x>'];
    for (const space of ['\u00A0', '\u2003', '\u3000', '\u2028', '\uFEFF']) {
      glued.push(` 5 community=name= Sx4Hq9Lm2Pz "Sx1 key";${space}<b>Gh56Jk</b>`, ` 5 community=name= Sx4Hq9Lm2Pz${space}"Sx1 key" <b>Gh56Jk</b>`);
    }
    for (const line of glued) {
      const input = inputAt(`snmp-server group g v3 priv\n${line}\n`, 'cisco-ios', 1) ?? '';
      expect([line, input.includes('Sx4Hq9Lm2Pz'), input.includes(SECRET_MASK)]).toEqual([line, false, true]);
    }
  });

  test('a line whose words hold no value is cut after the value, and a line is read alone too', () => {
    // a value whose first word has one or two characters: the words after it read as options, and none is hashed
    expect(inputAt('username admin password 0 my dog barks\n', 'cisco-ios', 0)).toBe('username admin password 0 ****');
    expect(inputAt('key chain K\n key 1\n  key-string 0 xy longerword\n', 'cisco-ios', 2)).toBe('key-string 0 ****');
    expect(inputAt('aaa\n local-user admin password cipher ab secondword\n', 'huawei-vrp', 1)).toBe('local-user admin password cipher ****');
    // where the words hold a value, the words after it stay apart as before
    expect(inputAt('username admin password 0 Sx4Hq9Lm2Pz barks\n', 'cisco-ios', 0)).toBe('username admin password 0 **** barks');
    // an indented line the parser leaves at the top level is read as indented too: a line password, every word
    expect(inputAt('local-engine\n community public\n    password Sx4Hq9Lm2Pz sxk3j8h2g5d\n', 'aruba-aosswitch', 2)).toBe('password **** ****');
    // a community named like its keyword in an SNMP section: the value the line holds read alone is masked too
    const named = 'snmp {\n    community community "Sx4Hq9Lm2Pz" {\n        authorization read-only;\n    }\n}\n';
    expect(inputAt(named, 'juniper-junos', 1)).not.toContain('Sx4Hq9Lm2Pz');
    // a word the node id masks and the line's words do not (after a Unicode line separator): the line is cut
    // where the node id's mask starts
    const nxos = 'line console\npassword sxh8tz6mt7x\nexec-timeout 5\nsnmp-server user ops network-admin auth md5   sx68858442 priv sxj3kn2ca3x localizedkey\n';
    expect(inputAt(nxos, 'cisco-nxos', 3)).toBe('snmp-server user ops network-admin auth md5 ****');
  });

  test('ISAKMP peer suffixes stay out of fingerprints even when a key masks a command word', () => {
    for (const type of ['', '0 ', '6 ']) {
      for (const value of ['key', 'crypto', 'isakmp', 'Secret', 'ExamplePrivate9']) {
        for (const peer of ['address 192.0.2.1', 'hostname example']) {
          const input = inputAt('crypto isakmp key ' + type + value + ' ' + peer + '\n', 'cisco-ios', 0);
          expect(input).toContain(SECRET_MASK);
          expect(input).not.toContain(peer);
          expect(input).not.toContain('192.0.2.1');
          expect(input).not.toContain('address');
          expect(input).not.toContain('hostname');
        }
      }
    }
  });

  test.each(['cryp\x00to isakmp key', 'crypto isa\x1bkmp key', 'crypto isakmp k\x7fey'])(
    'an embedded control in %j cannot restore an ISAKMP peer to the fingerprint', command => {
      const input = inputAt(command + ' ExamplePrivate9 address 192.0.2.1\n', 'cisco-ios', 0);
      expect(input).toContain(SECRET_MASK);
      expect(input).not.toContain('ExamplePrivate9');
      expect(input).not.toContain('192.0.2.1');
    },
  );

  test('a reported line without a masked line fails closed', () => {
    const result: RuleResult = { passed: false, message: 'm', ruleId: 'R', nodeId: 'username admin password ****', level: 'error', loc: { startLine: 3, endLine: 3 } };
    expect(fingerprintInput(undefined, result)).toBe(SECRET_MASK);
    expect(sarifHashInput(result, undefined, 'c.cfg')).toBe(`R\nm\n${SECRET_MASK}\nc.cfg`);
    expect(sarifHashInput(result, { 2: 'other line' }, 'c.cfg')).toBe(`R\nm\n${SECRET_MASK}\nc.cfg`);
    // an absent finding's line is only an anchor; a result with no line is fingerprinted by its (masked) node id
    expect(fingerprintInput('anchor line', { ...result, absent: true })).toBeUndefined();
    const { loc: _loc, ...noLine } = result;
    expect(fingerprintInput(undefined, noLine)).toBe('username admin password ****');
    // the masked line, unless it masks nothing and the node id does
    expect(fingerprintInput('  username admin password **** ', result)).toBe('username admin password ****');
    expect(fingerprintInput('username admin password x', result)).toBe('username admin password ****');
    expect(fingerprintInput('username other password x', result)).toBe('username other password x');
    expect(fingerprintInput('username admin password "****" x', result)).toBe('username admin password ****');
    expect(fingerprintInput('username admin password **** x', result)).toBe('username admin password **** x');
  });

  test('no SARIF document holds a planted secret', () => {
    const families: ReadonlySet<MaskFamily> = new Set<MaskFamily>(['in-word-quote', 'storage-marker', 'surrogate', 'nested-password', 'snmp-default']);
    const cases = [...plantedCases(29, MIN_CASES_FOR_EVERY_SHAPE)].filter((c) => families.has(c.family));
    for (const family of families) expect(cases.some((c) => c.family === family)).toBe(true);
    for (const c of cases) {
      const { failed, maskedLines } = scanned(c.text, c.parseAs);
      expect(failed.length).toBeGreaterThan(0);
      const document = JSON.stringify(buildMultiFileSarif([{ filePath: 'case.cfg', results: failed, maskedLines }]));
      const inputs = failed.map((r) => sarifHashInput(r, maskedLines, '<case>')).join('\n');
      // a secret, or any nine-character run of it
      const runs = c.secrets.flatMap((s) => Array.from({ length: s.length - 8 }, (_, i) => s.slice(i, i + 9)));
      const shown = runs.filter((run) => document.includes(run) || inputs.includes(run));
      expect([c.family, c.shape, shown.length]).toEqual([c.family, c.shape, 0]);
      for (const word of c.shown) expect([c.family, c.shape, word, hasWord(inputs, word)]).toEqual([c.family, c.shape, word, true]);
    }
  });

  describe('stdin, one file and --jobs agree', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sarif-lines-'));
    afterAll(() => rmSync(dir, { recursive: true, force: true }));
    const entry = resolve(import.meta.dir, '../index.ts');
    const text = 'snmp {\n    community Sx4Hq9Lm2Pz {\n        authorization read-only;\n    }\n}\n';
    mkdirSync(join(dir, 'cfg'));
    writeFileSync(join(dir, 'cfg', 'a.cfg'), text);
    writeFileSync(join(dir, 'cfg', 'b.cfg'), text.replace('Sx4Hq9Lm2Pz', 'Sx7Rt5Wn3Kd'));

    type SarifResult = {
      ruleId: string;
      locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
      partialFingerprints: { primaryLocationLineHash: string };
    };
    const run = (args: string[], stdin?: string): { out: string; results: SarifResult[] } => {
      const p = Bun.spawnSync(['bun', entry, ...args, '-v', 'juniper-junos', '-f', 'sarif', '--no-config', '--no-suppressions'], {
        cwd: dir,
        stdin: stdin === undefined ? 'ignore' : Buffer.from(stdin),
        stdout: 'pipe',
        stderr: 'pipe',
        env: { ...process.env, SENTRIFLOW_PLUGINS: '', NO_COLOR: '1' },
      });
      const out = p.stdout.toString();
      return { out, results: (JSON.parse(out) as { runs: Array<{ results: SarifResult[] }> }).runs[0]?.results ?? [] };
    };
    /** The fingerprint of each result on the community line (SARIF line 2), by rule id. */
    const onCommunityLine = (results: SarifResult[], file?: string): Map<string, string> =>
      new Map(
        results
          .filter((r) => r.locations[0]?.physicalLocation.region.startLine === 2)
          .filter((r) => file === undefined || r.locations[0]?.physicalLocation.artifactLocation.uri.endsWith(file))
          .map((r) => [r.ruleId, r.partialFingerprints.primaryLocationLineHash])
      );
    /** The fingerprints a scan in this process gives the same line, fingerprinted under `path`. */
    const expected = (path: string): Map<string, string> => {
      const rules = getRulesByVendor('juniper-junos');
      const out = scan(text, { vendor: getVendor('juniper-junos'), rules: { forVendor: () => rules }, suppressions: false });
      const failed = out.results.filter((r) => !r.passed && r.loc?.startLine === 1);
      const maskedLines = maskedLinesOf(out.document, failed);
      expect(maskedLines[1]).toBe('    community **** {');
      return new Map(
        failed.map((r) => {
          const input = sarifHashInput(r, maskedLines, path);
          expect(input).not.toContain('Sx4Hq9Lm2Pz');
          return [r.ruleId, `${createHash('sha256').update(input).digest('hex').slice(0, 32)}:1`];
        })
      );
    };

    test('on a community line below `snmp`', () => {
      const one = run(['cfg/a.cfg']);
      const jobs = run(['-D', 'cfg', '-R', '--jobs', '4']);
      const stdin = run(['-'], text);
      for (const out of [one.out, jobs.out, stdin.out]) {
        expect(out).not.toContain('Sx4Hq9Lm2Pz');
        expect(out).not.toContain('Sx7Rt5Wn3Kd');
      }
      const file = onCommunityLine(one.results);
      expect(file.size).toBeGreaterThan(0);
      expect(file).toEqual(expected('cfg/a.cfg'));
      expect(onCommunityLine(jobs.results, 'a.cfg')).toEqual(file);
      // the other file differs only in its secret: the same fingerprints under its own path
      expect(onCommunityLine(jobs.results, 'b.cfg')).toEqual(expected('cfg/b.cfg'));
      expect(onCommunityLine(stdin.results)).toEqual(expected('<stdin>'));
    }, 60_000);
  });
});

// A line can hold several statements; one may hold a value that is a secret only in its own context
// (below a bare `secret {`). The line is hashed only after every statement on it is masked.
describe('SARIF fingerprints of a line holding several statements', () => {
  const hashedLines = (text: string): string[] => {
    const rules = getRulesByVendor('juniper-junos');
    const out = scan(text, { vendor: getVendor('juniper-junos'), rules: { forVendor: () => rules }, suppressions: false });
    const failed = out.results.filter((r) => !r.passed);
    const maskedLines = maskedLinesOf(out.document, failed);
    expect(failed.length).toBeGreaterThan(0);
    return [...Object.values(maskedLines), ...failed.map((r) => sarifHashInput(r, maskedLines, 'c.cfg'))];
  };
  const below = (line: string): string =>
    `system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                ${line}\n        }\n    }\n}\n`;

  test.each([
    ['inline braces', below('Sx4Hq9Lm2Pz { password Sx7Rt5Wn3Kd; }\n            }')],
    ['the section closed on the same line', below('Sx4Hq9Lm2Pz; } port 1812;')],
    ['a default name before it', below('public Sx4Hq9Lm2Pz; } port 1812;')],
    ['lines joined by lone carriage returns', below('Sx4Hq9Lm2Pz;\r            }\r            port 1812;')],
  ])('%s: the value is never hashed', (_name, text) => {
    for (const hashed of hashedLines(text)) {
      expect([hashed, hashed.includes('Sx4Hq9Lm2Pz') || hashed.includes('Sx7Rt5Wn3Kd')]).toEqual([hashed, false]);
    }
  });

  test('after a lone carriage return, the reported line is the one the parser numbers', () => {
    const text = 'system {\r    host-name r1;\n}\nsnmp {\n    community Sx4Hq9Lm2Pz {\n        authorization read-only;\n    }\n}\n';
    for (const hashed of hashedLines(text)) expect([hashed, hashed.includes('Sx4Hq9Lm2Pz')]).toEqual([hashed, false]);
  });
});
