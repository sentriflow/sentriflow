// packages/core/test/suppressions.test.ts
//
// Inline (config comment) and file-based (.sentriflow-suppressions.json)
// suppressions shared by the CLI and the VS Code extension.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import Ajv from 'ajv';
import {
  vendorSchemas,
  getVendor,
  SchemaAwareParser,
  getCommentLeaders,
  parseInlineDirectives,
  loadSuppressionFile,
  applySuppressions,
  matchSuppressionGlob,
  escapeSuppressionPath,
  SuppressionFileError,
  updateSuppressionFileText,
  isUsableReason,
  RuleEngine,
  locOf,
} from '../src';
import type { RuleResult, ConfigNode, IRule } from '../src';

function fail(ruleId: string, line: number): RuleResult {
  return {
    passed: false,
    message: `${ruleId} failed`,
    ruleId,
    nodeId: `node-${line}`,
    level: 'warning',
    loc: { startLine: line, endLine: line },
  };
}

function collectLines(nodes: ConfigNode[], out: Set<number> = new Set()): Set<number> {
  for (const n of nodes) {
    out.add(n.loc.startLine);
    collectLines(n.children, out);
  }
  return out;
}

/**
 * Every registered vendor and the comment syntaxes its parser treats as a
 * comment line. A new vendor must be added here (see the guard test below).
 */
const VENDOR_LEADERS: Record<string, string[]> = {
  'cisco-ios': ['!'],
  'cisco-nxos': ['!'],
  'juniper-junos': ['#', '/*'],
  'aruba-aoscx': ['!'],
  'aruba-aosswitch': ['!', ';'],
  'aruba-wlc': ['!'],
  'paloalto-panos': ['!', '#', '//', '/*'],
  'arista-eos': ['!'],
  vyos: ['#', '/*'],
  'fortinet-fortigate': ['#', '//'],
  'extreme-exos': ['#'],
  'extreme-voss': ['!', '#'],
  'huawei-vrp': ['!'],
  'mikrotik-routeros': ['#'],
  'nokia-sros': ['#'],
  'cumulus-linux': ['!', '#'],
};

function comment(leader: string, body: string): string {
  return leader === '/*' ? `/* ${body} */` : `${leader} ${body}`;
}

describe('getCommentLeaders', () => {
  test('table covers every registered vendor schema', () => {
    expect(Object.keys(VENDOR_LEADERS).sort()).toEqual(
      vendorSchemas.map((v) => v.id).sort()
    );
  });

  for (const vendor of vendorSchemas) {
    test(`${vendor.id}: derives leaders from commentPatterns`, () => {
      const leaders = getCommentLeaders(vendor).map((l) => l.open).sort();
      expect(leaders).toEqual([...(VENDOR_LEADERS[vendor.id] ?? [])].sort());
    });
  }
});

describe('inline directives for every vendor comment syntax', () => {
  for (const [vendorId, leaders] of Object.entries(VENDOR_LEADERS)) {
    const vendor = getVendor(vendorId);
    for (const leader of leaders) {
      describe(`${vendorId} with "${leader}"`, () => {
        test('disable-next-line suppresses only the following line', () => {
          const text = [
            comment(leader, 'sentriflow-disable-next-line TEST-001 -- accepted risk'),
            'hostname r1',
            'hostname r2',
          ].join('\n');
          const inline = parseInlineDirectives(text, vendor);
          expect(inline.warnings).toEqual([]);
          const out = applySuppressions([fail('TEST-001', 1), fail('TEST-001', 2)], {
            inline,
          });
          expect(out.kept.map((r) => r.loc?.startLine)).toEqual([2]);
          expect(out.suppressed).toHaveLength(1);
          expect(out.suppressed[0]?.suppression.kind).toBe('inSource');
          expect(out.suppressed[0]?.suppression.justification).toBe('accepted risk');
        });

        test('directive line is a comment for the parser (does not alter the AST)', () => {
          const text = [
            comment(leader, 'sentriflow-disable-next-line TEST-001'),
            'hostname r1',
          ].join('\n');
          const nodes = new SchemaAwareParser({ vendor }).parse(text);
          expect(collectLines(nodes).has(0)).toBe(false);
        });

        test('trailing disable-line works only where the parser drops the comment', () => {
          const first = `hostname r1 ${comment(leader, 'sentriflow-disable-line TEST-001')}`;
          const text = [first, 'hostname r2'].join('\n');
          const inline = parseInlineDirectives(text, vendor);
          if (vendor.commentPatterns.some((p) => p.test(first))) {
            // e.g. VyOS treats any line ending in "*/" as a comment: the parser
            // drops the whole line, so there is nothing to suppress on it.
            expect(inline.directives).toEqual([]);
            return;
          }
          const ids = (nodes: ConfigNode[]): string[] =>
            nodes.flatMap((n) => [n.id, ...ids(n.children)]);
          const kept = ids(new SchemaAwareParser({ vendor }).parse(text)).some((id) =>
            id.toLowerCase().includes('sentriflow-')
          );
          if (kept) {
            // No trailing comments on this platform: the text is part of the
            // command, so it is not a directive and the user is told.
            expect(inline.directives).toEqual([]);
            expect(inline.warnings[0]).toContain('line 1: trailing sentriflow-disable-line');
            return;
          }
          const out = applySuppressions([fail('TEST-001', 0), fail('TEST-001', 1)], {
            inline,
          });
          expect(out.kept.map((r) => r.loc?.startLine)).toEqual([1]);
        });

        test('disable/enable range and disable-file', () => {
          const text = [
            comment(leader, 'sentriflow-disable-file TEST-003'),
            'hostname r1',
            comment(leader, 'sentriflow-disable TEST-001, TEST-002'),
            'hostname r3',
            comment(leader, 'sentriflow-enable TEST-001'),
            'hostname r5',
            comment(leader, 'sentriflow-enable TEST-002'),
          ].join('\n');
          const inline = parseInlineDirectives(text, vendor);
          expect(inline.warnings).toEqual([]);
          const out = applySuppressions(
            [
              fail('TEST-001', 1),
              fail('TEST-001', 3),
              fail('TEST-001', 5),
              fail('TEST-002', 5),
              fail('TEST-003', 1),
            ],
            { inline }
          );
          expect(out.kept.map((r) => `${r.ruleId}@${r.loc?.startLine}`)).toEqual([
            'TEST-001@1',
            'TEST-001@5',
          ]);
        });
      });
    }
  }
});

describe('parseInlineDirectives details', () => {
  const cisco = getVendor('cisco-ios');

  test('next-line skips blank lines and other comments', () => {
    const text = [
      '! sentriflow-disable-next-line NET-DOC-001',
      '! sentriflow-disable-next-line NET-IP-001',
      '',
      '! an ordinary comment',
      'interface Gi0/1',
    ].join('\n');
    const out = applySuppressions([fail('NET-DOC-001', 4), fail('NET-IP-001', 4)], {
      inline: parseInlineDirectives(text, cisco),
    });
    expect(out.kept).toEqual([]);
  });

  test('works on indented lines and is case-insensitive on rule ids', () => {
    const text = [
      'interface Gi0/1',
      ' ! sentriflow-disable-next-line net-doc-001',
      ' shutdown',
    ].join('\n');
    const out = applySuppressions([fail('NET-DOC-001', 2)], {
      inline: parseInlineDirectives(text, cisco),
    });
    expect(out.kept).toEqual([]);
  });

  test('next-line targets an over-long line (the parser keeps it)', () => {
    const text = [
      '! sentriflow-disable-next-line NET-1',
      'description ' + 'x'.repeat(3000),
      'hostname r1',
    ].join('\n');
    const out = applySuppressions([fail('NET-1', 1), fail('NET-1', 2)], {
      inline: parseInlineDirectives(text, cisco),
    });
    expect(out.kept.map((r) => r.loc?.startLine)).toEqual([2]);
  });

    test('handles CRLF line endings', () => {
    const text = '! sentriflow-disable-next-line NET-1\r\nhostname r1\r\n';
    const out = applySuppressions([fail('NET-1', 1)], {
      inline: parseInlineDirectives(text, cisco),
    });
    expect(out.kept).toEqual([]);
  });

  test('a directive without rule ids is ignored with a warning', () => {
    const inline = parseInlineDirectives('! sentriflow-disable-next-line\nhostname r1', cisco);
    expect(inline.directives).toEqual([]);
    expect(inline.warnings[0]).toContain('line 1');
  });

  test('unknown directive keyword warns', () => {
    const inline = parseInlineDirectives('! sentriflow-disable-nextline NET-1', cisco);
    expect(inline.directives).toEqual([]);
    expect(inline.warnings).toHaveLength(1);
  });

  test('directive text that is not a vendor comment is ignored', () => {
    // Huawei only treats a bare "#" as a comment, so this is config text.
    const inline = parseInlineDirectives(
      '# sentriflow-disable-next-line NET-1\nsysname r1',
      getVendor('huawei-vrp')
    );
    expect(inline.directives).toEqual([]);
  });

  test('default justification names the directive and line', () => {
    const out = applySuppressions([fail('NET-1', 1)], {
      inline: parseInlineDirectives('! sentriflow-disable-next-line NET-1\nhostname r1', cisco),
    });
    expect(out.suppressed[0]?.suppression.justification).toContain(
      'sentriflow-disable-next-line'
    );
  });

  test('passed results are never suppressed', () => {
    const passed: RuleResult = { ...fail('NET-1', 1), passed: true };
    const out = applySuppressions([passed], {
      inline: parseInlineDirectives('! sentriflow-disable-file NET-1', cisco),
    });
    expect(out.kept).toEqual([passed]);
  });
});

describe('loadSuppressionFile', () => {
  const now = new Date('2026-06-01T00:00:00Z');

  test('accepts a valid file', () => {
    const loaded = loadSuppressionFile(
      JSON.stringify({
        version: 1,
        suppressions: [
          { ruleId: 'NET-1', file: 'configs/*.cfg', reason: 'lab only', match: 'shutdown' },
        ],
      }),
      { now }
    );
    expect(loaded.entries).toHaveLength(1);
    expect(loaded.warnings).toEqual([]);
  });

  test('rejects invalid JSON', () => {
    expect(() => loadSuppressionFile('{', { now })).toThrow(SuppressionFileError);
  });

  test('rejects wrong version', () => {
    expect(() =>
      loadSuppressionFile(JSON.stringify({ version: 2, suppressions: [] }), { now })
    ).toThrow(/version/);
  });

  test('reason is required and must be non-empty', () => {
    expect(() =>
      loadSuppressionFile(
        JSON.stringify({ version: 1, suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: '  ' }] }),
        { now }
      )
    ).toThrow(/reason/);
    expect(() =>
      loadSuppressionFile(
        JSON.stringify({ version: 1, suppressions: [{ ruleId: 'NET-1', file: 'a.cfg' }] }),
        { now }
      )
    ).toThrow(/suppressions\[0\]\.reason/);
  });

  test('a reason of invisible characters is rejected', () => {
    const file = (reason: string) =>
      JSON.stringify({ version: 1, suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason }] });
    // zero-width space, word joiner, soft hyphen, punctuation only
    for (const reason of ['​', '⁠', '­', '--']) {
      expect(() => loadSuppressionFile(file(reason), { now })).toThrow(SuppressionFileError);
      expect(() => loadSuppressionFile(file(reason), { now })).toThrow(
        'suppressions[0].reason must contain a letter or digit'
      );
    }
    for (const reason of ['ok', '1', 'Lab: ок']) {
      expect(loadSuppressionFile(file(reason), { now }).entries.map((e) => e.reason)).toEqual([reason]);
    }
    // letters and digits of any script count: Cyrillic, CJK, Arabic-Indic digits
    for (const reason of ['\u043e\u043a', '\u5b9e\u9a8c', '\u0663', '-- \u0663 --']) {
      expect(loadSuppressionFile(file(reason), { now }).entries.map((e) => e.reason)).toEqual([reason]);
    }
    // punctuation only is refused; whitespace only is a missing reason
    for (const reason of ['...', '!?', '\u3002']) {
      expect(() => loadSuppressionFile(file(reason), { now })).toThrow('reason must contain a letter or digit');
    }
    for (const reason of ['  ', '\t', '\u3000']) {
      expect(() => loadSuppressionFile(file(reason), { now })).toThrow('reason is required and must be a non-empty string');
    }
    // writing an entry checks the same
    expect(() =>
      updateSuppressionFileText(undefined, () => [{ ruleId: 'NET-1', file: 'a.cfg', reason: '​' }])
    ).toThrow('reason must contain a letter or digit');
    expect(isUsableReason('​⁠')).toBe(false);
    expect(isUsableReason(' x ')).toBe(true);
  });

  test('rejects unknown properties and bad types', () => {
    expect(() =>
      loadSuppressionFile(
        JSON.stringify({
          version: 1,
          suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: 'x', line: 0 }],
        }),
        { now }
      )
    ).toThrow(/line/);
    expect(() =>
      loadSuppressionFile(
        JSON.stringify({
          version: 1,
          suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: 'x', bogus: true }],
        }),
        { now }
      )
    ).toThrow(/bogus/);
    expect(() =>
      loadSuppressionFile(
        JSON.stringify({
          version: 1,
          suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: 'x', expires: 'soon' }],
        }),
        { now }
      )
    ).toThrow(/expires/);
  });

  test('expired entries are dropped with a warning', () => {
    const loaded = loadSuppressionFile(
      JSON.stringify({
        version: 1,
        suppressions: [
          { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', expires: '2026-01-01' },
          { ruleId: 'NET-2', file: 'a.cfg', reason: 'x', expires: '2027-01-01' },
        ],
      }),
      { now }
    );
    expect(loaded.entries.map((e) => e.ruleId)).toEqual(['NET-2']);
    expect(loaded.expired.map((e) => e.ruleId)).toEqual(['NET-1']);
    expect(loaded.warnings[0]).toContain('expired');
  });

  test('an entry expiring today is still active', () => {
    const loaded = loadSuppressionFile(
      JSON.stringify({
        version: 1,
        suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: 'x', expires: '2026-06-01' }],
      }),
      { now: new Date('2026-06-01T18:00:00Z') }
    );
    expect(loaded.entries).toHaveLength(1);
  });
});

describe('applySuppressions with file entries', () => {
  const text = ['hostname r1', 'interface Gi0/1', ' shutdown', 'interface Gi0/2', ' shutdown'].join('\n');
  const results = [fail('NET-1', 0), fail('NET-2', 2), fail('NET-2', 4), fail('NET-3', 1)];

  test('whole-file entry (no line/match) and glob paths', () => {
    const out = applySuppressions(results, {
      file: [{ ruleId: 'NET-2', file: 'configs/**/*.cfg', reason: 'decommissioned ports' }],
      filePath: 'configs/site-a/r1.cfg',
      sourceText: text,
    });
    expect(out.kept.map((r) => r.ruleId)).toEqual(['NET-1', 'NET-3']);
    expect(out.suppressed[0]?.suppression).toMatchObject({
      kind: 'external',
      justification: 'decommissioned ports',
      source: 'file',
    });
  });

  test('match survives line shifts and line pins a single line', () => {
    const out = applySuppressions(results, {
      file: [
        { ruleId: 'NET-3', file: 'r1.cfg', match: 'Gi0/1', reason: 'x' },
        { ruleId: 'NET-2', file: 'r1.cfg', line: 5, reason: 'x' },
      ],
      filePath: 'r1.cfg',
      sourceText: text,
    });
    expect(out.kept.map((r) => `${r.ruleId}@${r.loc?.startLine}`)).toEqual([
      'NET-1@0',
      'NET-2@2',
    ]);
  });

  test('match is a substring aligned to word boundaries', () => {
    const src = ['interface Gi0/1', 'interface Gi0/10', ' description "uplink"', 'snmp-server community public RO'].join('\n');
    const rs = [fail('NET-3', 0), fail('NET-3', 1), fail('NET-4', 2), fail('NET-5', 3)];
    const out = applySuppressions(rs, {
      file: [
        { ruleId: 'NET-3', file: 'r1.cfg', match: 'interface Gi0/1', reason: 'x' },
        { ruleId: 'NET-4', file: 'r1.cfg', match: 'uplink', reason: 'x' },
        { ruleId: 'NET-5', file: 'r1.cfg', match: 'community publ', reason: 'x' },
      ],
      filePath: 'r1.cfg',
      sourceText: src,
    });
    // Gi0/1 must not suppress Gi0/10; "publ" is not a whole word of "public".
    expect(out.suppressed.map((s) => `${s.result.ruleId}@${s.result.loc?.startLine}`)).toEqual([
      'NET-3@0',
      'NET-4@2',
    ]);
  });

  test('match + line: only the matching line nearest to line, within a window', () => {
    const vty = [
      'line vty 0 4',
      ' transport input telnet',
      'line vty 5 15',
      ' transport input telnet',
    ];
    const entry = { ruleId: 'R-1', file: 'a.cfg', match: 'transport input telnet', line: 2, reason: 'x' };
    const run = (src: string[], lines: number[]) =>
      applySuppressions(lines.map((l) => fail('R-1', l)), {
        file: [entry],
        filePath: 'a.cfg',
        sourceText: src.join('\n'),
      }).suppressed.map((s) => s.result.loc?.startLine);

    // Duplicate lines: only the one recorded is suppressed.
    expect(run(vty, [1, 3])).toEqual([1]);
    // Lines shifted by 3: the nearest matching line is still the recorded one.
    const shifted = ['!', '!', '!', ...vty];
    expect(run(shifted, [4, 6])).toEqual([4]);
    // Recorded line removed: the other copy is nearest and takes over.
    expect(run(['line vty 5 15', ' transport input telnet'], [1])).toEqual([1]);
    // Too far away (beyond the window): nothing is suppressed.
    const far = [...Array<string>(30).fill('!'), ...vty];
    expect(run(far, [31, 33])).toEqual([]);
    // match alone still covers every matching line.
    expect(
      applySuppressions([fail('R-1', 1), fail('R-1', 3)], {
        file: [{ ruleId: 'R-1', file: 'a.cfg', match: 'transport input telnet', reason: 'x' }],
        filePath: 'a.cfg',
        sourceText: vty.join('\n'),
      }).suppressed
    ).toHaveLength(2);
  });

  test('match + line follows the recorded line when the text moved', () => {
    const shifted = '! new header\n' + text; // everything moves down one line
    const shiftedResults = [fail('NET-3', 2)];
    const out = applySuppressions(shiftedResults, {
      file: [{ ruleId: 'NET-3', file: 'r1.cfg', line: 2, match: 'interface Gi0/1', reason: 'x' }],
      filePath: 'r1.cfg',
      sourceText: shifted,
    });
    expect(out.kept).toEqual([]);
  });

  test('entries for other files or rules do not apply', () => {
    const out = applySuppressions(results, {
      file: [
        { ruleId: 'NET-1', file: 'other.cfg', reason: 'x' },
        { ruleId: 'NET-9', file: 'r1.cfg', reason: 'x' },
      ],
      filePath: 'r1.cfg',
      sourceText: text,
    });
    expect(out.kept).toHaveLength(4);
  });

  test('without a filePath, file entries are not applied', () => {
    const out = applySuppressions(results, {
      file: [{ ruleId: 'NET-1', file: '**', reason: 'x' }],
    });
    expect(out.kept).toHaveLength(4);
  });

  test('inline takes precedence over file entries', () => {
    const cisco = getVendor('cisco-ios');
    const src = '! sentriflow-disable-next-line NET-1 -- inline reason\nhostname r1';
    const out = applySuppressions([fail('NET-1', 1)], {
      inline: parseInlineDirectives(src, cisco),
      file: [{ ruleId: 'NET-1', file: 'r1.cfg', reason: 'file reason' }],
      filePath: 'r1.cfg',
      sourceText: src,
    });
    expect(out.suppressed[0]?.suppression.kind).toBe('inSource');
  });
});

describe('matchSuppressionGlob', () => {
  test.each([
    ['r1.cfg', 'r1.cfg', true],
    ['./r1.cfg', 'r1.cfg', true],
    ['configs/*.cfg', 'configs/r1.cfg', true],
    ['configs/*.cfg', 'configs/a/r1.cfg', false],
    ['configs/**/*.cfg', 'configs/r1.cfg', true],
    ['configs/**/*.cfg', 'configs/a/b/r1.cfg', true],
    ['**/r?.cfg', 'x/r1.cfg', true],
    ['configs\\r1.cfg', 'configs/r1.cfg', true],
    ['r1.cfg', 'configs/r1.cfg', false],
    ['configs/r[1].cfg', 'configs/r[1].cfg', true],
  ])('%s vs %s -> %p', (pattern, path, expected) => {
    expect(matchSuppressionGlob(pattern, path)).toBe(expected);
  });
});

describe('JSON schema agrees with loadSuppressionFile', () => {
  const schema = JSON.parse(
    readFileSync(join(import.meta.dir, '../src/suppressions/schema.json'), 'utf-8')
  ) as object;
  const validate = new Ajv({ strict: false, allErrors: true }).compile(schema);
  const now = new Date('2026-06-01T00:00:00Z');
  const wrap = (entry: Record<string, unknown>) =>
    JSON.stringify({ $schema: './schema.json', version: 1, suppressions: [entry] });

  const valid: Array<Record<string, unknown>> = [
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x' },
    {
      ruleId: 'NET-1',
      file: 'configs/**/*.cfg',
      line: 3,
      match: 'shutdown',
      reason: 'lab',
      author: 'ops',
      created: '2026-01-02',
      expires: '2027-01-02T00:00:00Z',
    },
    { ruleId: 'NET-1', file: 'a.cfg', message: 'telnet', reason: 'x' },
  ];
  const invalid: Array<Record<string, unknown>> = [
    { ruleId: 'NET-1', file: 'a.cfg' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: '   ' },
    { ruleId: '', file: 'a.cfg', reason: 'x' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', line: 0 },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', line: 1.5 },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', match: '' },
    { ruleId: '  ', file: 'a.cfg', reason: 'x' },
    { ruleId: 'NET-1', file: ' ', reason: 'x' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', match: '   ' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', expires: 'soon' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', bogus: true },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', message: ' ' },
    { ruleId: 'NET-1', file: 'a.cfg', reason: 'x', message: 3 },
  ];

  for (const entry of valid) {
    test(`valid: ${JSON.stringify(entry)}`, () => {
      expect(validate(JSON.parse(wrap(entry)))).toBe(true);
      expect(() => loadSuppressionFile(wrap(entry), { now })).not.toThrow();
    });
  }
  for (const entry of invalid) {
    test(`invalid: ${JSON.stringify(entry)}`, () => {
      expect(validate(JSON.parse(wrap(entry)))).toBe(false);
      expect(() => loadSuppressionFile(wrap(entry), { now })).toThrow(SuppressionFileError);
    });
  }

  test('top level: version and suppressions are required', () => {
    for (const text of ['{"version":1}', '{"suppressions":[]}', '{"version":2,"suppressions":[]}']) {
      expect(validate(JSON.parse(text))).toBe(false);
      expect(() => loadSuppressionFile(text, { now })).toThrow(SuppressionFileError);
    }
  });
});

describe('directives inside banners and other free-text blocks', () => {
  const cisco = getVendor('cisco-ios');

  test('a directive line inside a delimited banner is banner text, not a directive', () => {
    const text = [
      'hostname r1',
      'banner motd ^C',
      'Authorized access only',
      '! sentriflow-disable-file JSON-CISCO-005',
      '^C',
      'line vty 0 4',
      ' transport input telnet',
    ].join('\n');
    const inline = parseInlineDirectives(text, cisco);
    expect(inline.directives).toEqual([]);
    expect(inline.warnings).toEqual([
      'line 4: directive inside a banner or other free-text block is ignored',
    ]);
    const out = applySuppressions([fail('JSON-CISCO-005', 6)], { inline });
    expect(out.suppressed).toEqual([]);
  });

  test('banners with other delimiters and Arista EOF blocks are covered too', () => {
    const hash = ['banner login #', '! sentriflow-disable-file NET-1', '#', 'hostname r1'].join('\n');
    expect(parseInlineDirectives(hash, cisco).directives).toEqual([]);
    const eos = [
      'banner login',
      '! sentriflow-disable-file NET-1',
      'EOF',
      'hostname r1',
    ].join('\n');
    expect(parseInlineDirectives(eos, getVendor('arista-eos')).directives).toEqual([]);
  });

  test('disable-next-line above a banner targets the banner line, not its text', () => {
    const text = [
      '! sentriflow-disable-next-line NET-1 -- legal text approved',
      'banner motd ^C',
      '! not a directive target',
      '^C',
    ].join('\n');
    const inline = parseInlineDirectives(text, cisco);
    expect(inline.nextLineTargets.get(0)).toBe(1);
  });

  test('a directive after the banner still works', () => {
    const text = [
      'banner motd ^C',
      'text',
      '^C',
      '! sentriflow-disable-next-line NET-1',
      'hostname r1',
    ].join('\n');
    const out = applySuppressions([fail('NET-1', 4)], {
      inline: parseInlineDirectives(text, cisco),
    });
    expect(out.kept).toEqual([]);
  });
});

describe('trailing directives (review)', () => {
  test('Cisco IOS, Arista and FortiGate have no trailing comments: warned, not honoured', () => {
    const cases: Array<[string, string]> = [
      ['cisco-ios', 'line vty 0 4\n transport input ssh ! sentriflow-disable-line NET-X\n'],
      ['arista-eos', 'line vty 0 4\n transport input ssh ! sentriflow-disable-line NET-X\n'],
      ['fortinet-fortigate', 'config system global\n    set hostname r1 # sentriflow-disable-line FG-X\nend\n'],
    ];
    for (const [vendorId, text] of cases) {
      const inline = parseInlineDirectives(text, getVendor(vendorId));
      expect(inline.directives).toEqual([]);
      expect(inline.warnings).toEqual([
        'line 2: trailing sentriflow-disable-line is not a comment for this vendor (it is part of the command); put sentriflow-disable-next-line on the line above',
      ]);
    }
  });

  test('JunOS brace format drops the trailing # comment, so the directive applies', () => {
    const text = 'system {\n host-name r1; # sentriflow-disable-line JUN-X\n}\n';
    const inline = parseInlineDirectives(text, getVendor('juniper-junos'));
    expect(inline.warnings).toEqual([]);
    expect(inline.directives.map((d) => [d.kind, d.line])).toEqual([['disable-line', 1]]);
  });
});

describe('directive scope is explicit (review)', () => {
  const cisco = getVendor('cisco-ios');

  test('disable-file after the first configuration line is ignored with a warning', () => {
    const text = ['hostname r1', 'end', '! sentriflow-disable-file NET-1'].join('\n');
    const inline = parseInlineDirectives(text, cisco);
    expect(inline.directives).toEqual([]);
    expect(inline.warnings).toEqual([
      'line 3: sentriflow-disable-file must come before the first configuration line; ignored',
    ]);
    expect(applySuppressions([fail('NET-1', 0)], { inline }).kept).toHaveLength(1);
  });

  test('disable-file in a header after other comments and blank lines is fine', () => {
    const text = ['! router r1', '', '! sentriflow-disable-file NET-1 -- lab', 'hostname r1'].join('\n');
    const inline = parseInlineDirectives(text, cisco);
    expect(inline.warnings).toEqual([]);
    expect(applySuppressions([fail('NET-1', 3)], { inline }).kept).toEqual([]);
  });

  test('an unclosed disable still applies to the end of the file but is warned', () => {
    const text = ['hostname r1', '! sentriflow-disable NET-1, NET-2', 'interface Gi0/1', '! sentriflow-enable NET-2'].join('\n');
    const inline = parseInlineDirectives(text, cisco);
    expect(inline.warnings).toEqual([
      'line 2: sentriflow-disable NET-1 has no matching sentriflow-enable; it applies to the end of the file',
    ]);
    expect(applySuppressions([fail('NET-1', 2)], { inline }).kept).toEqual([]);
  });

  test('enable without a matching disable is warned', () => {
    const inline = parseInlineDirectives('hostname r1\n! sentriflow-enable NET-1', cisco);
    expect(inline.warnings).toEqual([
      'line 2: sentriflow-enable NET-1 has no matching sentriflow-disable',
    ]);
  });
});

describe('suppression file dates (review)', () => {
  const entry = (extra: Record<string, unknown>) =>
    JSON.stringify({
      version: 1,
      suppressions: [{ ruleId: 'NET-1', file: 'a.cfg', reason: 'x', ...extra }],
    });

  test.each(['2026-02-30', '2026-02-29', '2026-13-01', '2026-11-31', '2026-12-01T25:00', '2026-12-01T10:60', '2026-12-01T10'])(
    'rejects invalid date %s',
    (value) => {
      expect(() => loadSuppressionFile(entry({ expires: value }))).toThrow(/expires/);
      expect(() => loadSuppressionFile(entry({ created: value }))).toThrow(/created/);
    }
  );

  test.each(['2028-02-29', '2026-12-01T10:00', '2026-12-01T10:00:00', '2026-12-01T10:00:00.5Z', '2026-12-01T10:00:00+05:30'])(
    'accepts valid date %s',
    (value) => {
      expect(() => loadSuppressionFile(entry({ expires: value }), { now: new Date('2020-01-01T00:00:00Z') })).not.toThrow();
    }
  );

  test('a timestamp without an offset is UTC, whatever the local time zone', () => {
    const tz = process.env.TZ;
    process.env.TZ = 'America/New_York';
    try {
      const loaded = loadSuppressionFile(entry({ expires: '2026-12-01T10:00:00' }), {
        now: new Date('2026-12-01T10:30:00Z'),
      });
      expect(loaded.expired).toHaveLength(1);
    } finally {
      if (tz === undefined) delete process.env.TZ;
      else process.env.TZ = tz;
    }
  });
});

// a rule can report several findings from one node; each one is
// suppressed (or kept) on its own line.
describe('suppressions with several results from one rule check', () => {
  const cisco = getVendor('cisco-ios');
  const perNeighbor: IRule = {
    id: 'TEST-BGP-AUTH',
    selector: 'router bgp',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (node) =>
      node.children
        .filter((c) => /^neighbor \S+ remote-as/i.test(c.id))
        .map((c) => ({
          passed: false,
          message: `${c.id} has no password`,
          ruleId: 'TEST-BGP-AUTH',
          nodeId: c.id,
          level: 'warning' as const,
          loc: locOf(c),
        })),
  };
  const text = [
    'router bgp 65000',
    ' neighbor 192.0.2.1 remote-as 65001',
    ' ! sentriflow-disable-next-line TEST-BGP-AUTH -- lab peer',
    ' neighbor 192.0.2.2 remote-as 65002',
    ' neighbor 192.0.2.3 remote-as 65003',
  ].join('\n');
  const results = new RuleEngine().run(new SchemaAwareParser().parse(text), [perNeighbor]);

  test('the rule reports one result per neighbor from a single node', () => {
    expect(results.map((r) => r.loc?.startLine)).toEqual([1, 3, 4]);
  });

  test('an inline directive suppresses only the result on its target line', () => {
    const out = applySuppressions(results, { inline: parseInlineDirectives(text, cisco) });
    expect(out.kept.map((r) => r.loc?.startLine)).toEqual([1, 4]);
    expect(out.suppressed.map((s) => s.result.loc?.startLine)).toEqual([3]);
  });

  test('a suppression-file entry with match suppresses only the matching result', () => {
    const out = applySuppressions(results, {
      file: [{ ruleId: 'TEST-BGP-AUTH', file: 'r1.cfg', match: '192.0.2.3', reason: 'IXP' }],
      filePath: 'r1.cfg',
      sourceText: text,
    });
    expect(out.kept.map((r) => r.loc?.startLine)).toEqual([1, 3]);
    expect(out.suppressed.map((s) => s.result.nodeId)).toEqual(['neighbor 192.0.2.3 remote-as 65003']);
  });
});

// Review of 0.8.0 item 3: one rule, several results on one line (MikroTik
// MIK-SEC-001 reports each enabled service of `set telnet,api ...`).
describe('targeting one of several results on a line', () => {
  const mikrotik = getVendor('mikrotik-routeros');
  const service = (name: string, line = 2): RuleResult => ({
    passed: false,
    message: `Service '${name}' is enabled. Consider disabling it.`,
    ruleId: 'MIK-SEC-001',
    nodeId: 'set telnet,api,www-ssl address=10.0.0.0/8',
    level: 'warning',
    loc: { startLine: line, endLine: line },
  });
  const onLine = [service('telnet'), service('api'), service('www-ssl')];
  const withDirective = (directive: string) =>
    ['/ip service', `# ${directive}`, 'set telnet,api,www-ssl address=10.0.0.0/8'].join('\n');
  const run = (directive: string) =>
    applySuppressions(onLine, { inline: parseInlineDirectives(withDirective(directive), mikrotik) });
  const names = (rs: RuleResult[]) => rs.map((r) => /'([^']+)'/.exec(r.message)?.[1]);

  test('a bare rule ID suppresses every result of the rule on the line', () => {
    expect(run('sentriflow-disable-next-line MIK-SEC-001').kept).toEqual([]);
  });

  test('RULE:selector suppresses only results whose message names the selector', () => {
    const out = run('sentriflow-disable-next-line MIK-SEC-001:telnet -- lab');
    expect(names(out.kept)).toEqual(['api', 'www-ssl']);
    expect(names(out.suppressed.map((s) => s.result))).toEqual(['telnet']);
    expect(out.suppressed[0]?.suppression.justification).toBe('lab');
  });

  test('selectors are case-insensitive, whole words, and can be listed', () => {
    expect(names(run('sentriflow-disable-next-line mik-sec-001:API').kept)).toEqual(['telnet', 'www-ssl']);
    expect(names(run('sentriflow-disable-next-line MIK-SEC-001:ap').kept)).toEqual(['telnet', 'api', 'www-ssl']);
    expect(names(run('sentriflow-disable-next-line MIK-SEC-001:www-ssl').kept)).toEqual(['telnet', 'api']);
    // `www` is another service than `www-ssl`.
    expect(names(run('sentriflow-disable-next-line MIK-SEC-001:www').kept)).toEqual(['telnet', 'api', 'www-ssl']);
    expect(names(run('sentriflow-disable-next-line MIK-SEC-001:telnet,MIK-SEC-001:api').kept)).toEqual(['www-ssl']);
  });

  test('selectors work with disable/enable ranges and disable-file', () => {
    const text = ['# sentriflow-disable-file MIK-SEC-001:api', '/ip service', 'set telnet,api,www-ssl address=10.0.0.0/8'].join('\n');
    const out = applySuppressions(onLine, { inline: parseInlineDirectives(text, mikrotik) });
    expect(names(out.kept)).toEqual(['telnet', 'www-ssl']);
    const ranged = ['/ip service', '# sentriflow-disable MIK-SEC-001:telnet', 'set telnet,api,www-ssl address=10.0.0.0/8', '# sentriflow-enable MIK-SEC-001:telnet'].join('\n');
    const out2 = applySuppressions(onLine, { inline: parseInlineDirectives(ranged, mikrotik) });
    expect(names(out2.kept)).toEqual(['api', 'www-ssl']);
    expect(parseInlineDirectives(ranged, mikrotik).warnings).toEqual([]);
  });

  test('an enable with a bare rule ID closes that rule\'s RULE:word ranges', () => {
    // Lines (0-based): 2 is inside the range, 4 is after the enable.
    const text = [
      '/ip service',
      '# sentriflow-disable MIK-SEC-001:telnet',
      'set telnet,api,www-ssl address=10.0.0.0/8',
      '# sentriflow-enable MIK-SEC-001',
      'set telnet address=10.0.0.0/8',
    ].join('\n');
    const inline = parseInlineDirectives(text, mikrotik);
    expect(inline.warnings).toEqual([]);
    const out = applySuppressions([...onLine, service('telnet', 4)], { inline });
    expect(out.suppressed.map((s) => s.result.loc?.startLine)).toEqual([2]);
    expect(out.kept.map((r) => [names([r])[0], r.loc?.startLine])).toEqual([
      ['api', 2],
      ['www-ssl', 2],
      ['telnet', 4],
    ]);
  });

  test('an enable RULE:word closes only that word\'s range', () => {
    const text = [
      '/ip service',
      '# sentriflow-disable MIK-SEC-001:telnet, MIK-SEC-001:api',
      '# sentriflow-enable MIK-SEC-001:api',
      'set telnet,api,www-ssl address=10.0.0.0/8',
      '# sentriflow-enable MIK-SEC-001:telnet',
    ].join('\n');
    const inline = parseInlineDirectives(text, mikrotik);
    expect(inline.warnings).toEqual([]);
    const out = applySuppressions(
      onLine.map((r) => ({ ...r, loc: { startLine: 3, endLine: 3 } })),
      { inline }
    );
    expect(names(out.kept)).toEqual(['api', 'www-ssl']);
    // A bare-rule range is not closed by an enable RULE:word.
    const bare = parseInlineDirectives(
      ['# sentriflow-disable MIK-SEC-001', '# sentriflow-enable MIK-SEC-001:telnet'].join('\n'),
      mikrotik
    );
    expect(bare.warnings).toEqual([
      'line 2: sentriflow-enable MIK-SEC-001:TELNET has no matching sentriflow-disable',
      'line 1: sentriflow-disable MIK-SEC-001 has no matching sentriflow-enable; it applies to the end of the file',
    ]);
  });

  test('an empty selector is a malformed directive', () => {
    const parsed = parseInlineDirectives(withDirective('sentriflow-disable-next-line MIK-SEC-001:'), mikrotik);
    expect(parsed.directives).toEqual([]);
    expect(parsed.warnings[0]).toContain('MIK-SEC-001:');
  });

  test('a suppression-file entry with message suppresses only that result', () => {
    const text = withDirective('comment');
    const out = applySuppressions(onLine, {
      file: [{ ruleId: 'MIK-SEC-001', file: 'r1.rsc', match: 'address=10.0.0.0/8', message: 'TELNET', reason: 'lab' }],
      filePath: 'r1.rsc',
      sourceText: text,
    });
    expect(names(out.kept)).toEqual(['api', 'www-ssl']);
    const anywhere = applySuppressions(onLine, {
      file: [{ ruleId: 'MIK-SEC-001', file: 'r1.rsc', message: 'www-ssl', reason: 'lab' }],
      filePath: 'r1.rsc',
      sourceText: text,
    });
    expect(names(anywhere.kept)).toEqual(['telnet', 'api']);
  });
});

describe('ruleId "*" in the suppression file', () => {
  const text = ['hostname r1', 'interface Gi0/1', ' shutdown', 'interface Gi0/2'].join('\n');

  test('ruleId * suppresses every rule for the matched file', () => {
    const results = [fail('NET-1', 0), fail('NET-2', 2)];
    const file = [{ ruleId: '*', file: 'configs/**', reason: 'x' }];
    const inside = applySuppressions(results, { file, filePath: 'configs/a.cfg', sourceText: text });
    expect(inside.kept).toEqual([]);
    expect(inside.suppressed.map((s) => s.result.ruleId)).toEqual(['NET-1', 'NET-2']);
    expect(inside.suppressed[0]?.suppression).toMatchObject({ kind: 'external', justification: 'x', source: 'file' });
    const outside = applySuppressions(results, { file, filePath: 'other/a.cfg', sourceText: text });
    expect(outside.kept.map((r) => r.ruleId)).toEqual(['NET-1', 'NET-2']);
    expect(outside.suppressed).toEqual([]);
  });

  test('* with line or match narrows like any entry', () => {
    const results = [fail('NET-1', 0), fail('NET-2', 2), fail('NET-3', 2), fail('NET-4', 3)];
    const byLine = applySuppressions(results, {
      file: [{ ruleId: '*', file: 'a.cfg', line: 3, reason: 'x' }],
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(byLine.suppressed.map((s) => `${s.result.ruleId}@${s.result.loc?.startLine}`)).toEqual(['NET-2@2', 'NET-3@2']);
    expect(byLine.kept.map((r) => r.ruleId)).toEqual(['NET-1', 'NET-4']);
    const byMatch = applySuppressions(results, {
      file: [{ ruleId: '*', file: 'a.cfg', match: 'Gi0/2', reason: 'x' }],
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(byMatch.suppressed.map((s) => s.result.ruleId)).toEqual(['NET-4']);
  });

  test('folder and root globs', () => {
    expect(matchSuppressionGlob('dir/**', 'dir/sub/x.cfg')).toBe(true);
    expect(matchSuppressionGlob('dir/**', 'dir/x.cfg')).toBe(true);
    expect(matchSuppressionGlob('dir/**', 'dirx/x.cfg')).toBe(false);
    expect(matchSuppressionGlob('**', 'x.cfg')).toBe(true);
    expect(matchSuppressionGlob('**', 'a/b/c.cfg')).toBe(true);
  });

  test('precedence is unchanged', () => {
    const vendor = getVendor('cisco-ios');
    const src = ['! sentriflow-disable-next-line NET-1 -- inline reason', 'hostname r1'].join('\n');
    const inline = parseInlineDirectives(src, vendor);
    const both = applySuppressions([fail('NET-1', 1)], {
      inline,
      file: [{ ruleId: '*', file: '**', reason: 'file reason' }],
      filePath: 'a.cfg',
      sourceText: src,
    });
    expect(both.suppressed[0]?.suppression.source).toBe('inline');
    expect(both.suppressed[0]?.suppression.justification).toBe('inline reason');

    const ordered = applySuppressions([fail('NET-1', 0)], {
      file: [
        { ruleId: 'NET-1', file: 'a.cfg', reason: 'specific' },
        { ruleId: '*', file: '**', reason: 'everything' },
      ],
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(ordered.suppressed[0]?.suppression.justification).toBe('specific');
    const reversed = applySuppressions([fail('NET-1', 0)], {
      file: [
        { ruleId: '*', file: '**', reason: 'everything' },
        { ruleId: 'NET-1', file: 'a.cfg', reason: 'specific' },
      ],
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(reversed.suppressed[0]?.suppression.justification).toBe('everything');
  });

  test('only a lone * is a wildcard', () => {
    const results = [fail('NET-1', 0)];
    for (const ruleId of ['NET-*', '**', '*-1']) {
      const out = applySuppressions(results, { file: [{ ruleId, file: 'a.cfg', reason: 'x' }], filePath: 'a.cfg', sourceText: text });
      expect({ ruleId, kept: out.kept.length }).toEqual({ ruleId, kept: 1 });
    }
  });

  test('a * entry still needs a reason', () => {
    expect(() =>
      loadSuppressionFile(JSON.stringify({ version: 1, suppressions: [{ ruleId: '*', file: '**', reason: '' }] }))
    ).toThrow(SuppressionFileError);
    const loaded = loadSuppressionFile(
      JSON.stringify({ version: 1, suppressions: [{ ruleId: '*', file: '**', reason: 'lab' }] })
    );
    expect(loaded.entries).toHaveLength(1);
  });

  test('the schema accepts * and says so', () => {
    const schema = JSON.parse(readFileSync(join(import.meta.dir, '..', 'src', 'suppressions', 'schema.json'), 'utf-8'));
    expect(schema.definitions.suppression.properties.ruleId.description).toBe(
      'Rule ID to suppress (case-insensitive), e.g. NET-DOC-001, or * for every rule'
    );
    const validate = new Ajv({ allErrors: true }).compile(schema);
    expect(validate({ version: 1, suppressions: [{ ruleId: '*', file: '**', reason: 'lab' }] })).toBe(true);
    expect(validate({ version: 1, suppressions: [{ ruleId: '*', file: '**' }] })).toBe(false);
  });
});

describe('ruleId "*": expiry and message narrowing', () => {
  const text = ['hostname r1', 'snmp-server community public RO'].join('\n');
  test('an expired * entry is ignored', () => {
    const loaded = loadSuppressionFile(
      JSON.stringify({ version: 1, suppressions: [{ ruleId: '*', file: '**', reason: 'x', expires: '2020-01-01' }] }),
      { now: new Date('2026-12-05T00:00:00Z') }
    );
    expect(loaded.entries).toEqual([]);
    expect(loaded.expired.map((e) => e.ruleId)).toEqual(['*']);
    expect(loaded.warnings[0]).toContain('expired');
    const out = applySuppressions([fail('NET-1', 0), fail('NET-2', 1)], {
      file: loaded.entries,
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(out.kept.map((r) => r.ruleId)).toEqual(['NET-1', 'NET-2']);
  });

  test('* with message narrows', () => {
    const results: RuleResult[] = [
      { ...fail('NET-1', 1), message: 'SNMP community is a default' },
      { ...fail('NET-2', 1), message: 'Telnet is enabled' },
    ];
    const out = applySuppressions(results, {
      file: [{ ruleId: '*', file: 'a.cfg', message: 'snmp', reason: 'x' }],
      filePath: 'a.cfg',
      sourceText: text,
    });
    expect(out.suppressed.map((s) => s.result.ruleId)).toEqual(['NET-1']);
    expect(out.kept.map((r) => r.ruleId)).toEqual(['NET-2']);
  });
});

describe('escaped glob characters in file names', () => {
  test.each([
    // [pattern, path, matches]
    ['a\\?/**', 'a?/x.cfg', true],
    ['a\\?/**', 'ab/x.cfg', false],
    ['\\*/**', '*/x.cfg', true],
    ['\\*/**', 'prod/x.cfg', false],
    ['\\[x\\]/**', '[x]/y.cfg', true],
    ['\\[x\\]/**', 'x/y.cfg', false],
    ['\\{a,b\\}/**', '{a,b}/y.cfg', true],
    ['r\\*.cfg', 'r*.cfg', true],
    ['r\\*.cfg', 'r1.cfg', false],
    ['a\\\\b.cfg', 'a\\b.cfg', true],
    ['a\\\\b.cfg', 'a/b.cfg', false],
    ['lab\\*/*.cfg', 'lab*/r1.cfg', true],
    ['lab\\*/*.cfg', 'labx/r1.cfg', false],
  ])('%s vs %s -> %p', (pattern, path, expected) => {
    expect(matchSuppressionGlob(pattern, path)).toBe(expected);
  });

  test('hand-written entries without escapes behave as before', () => {
    // a backslash before any other character is a separator (Windows-style paths)
    expect(matchSuppressionGlob('configs\\r1.cfg', 'configs/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('configs\\lab\\r1.cfg', 'configs/lab/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('configs/*.cfg', 'configs/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('configs/**/*.cfg', 'configs/a/b/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('**/r?.cfg', 'x/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('lab/**', 'lab/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('[lab]/**', '[lab]/r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('./r1.cfg', 'r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('r1.cfg', 'r1.cfg')).toBe(true);
    expect(matchSuppressionGlob('r1.cfg', 'r2.cfg')).toBe(false);
  });

  test('escapeSuppressionPath gives a pattern that matches the path and nothing beside it', () => {
    const siblings = ['ab/x.cfg', 'prod/x.cfg', 'r1.cfg', 'x/y.cfg', 'a/b.cfg', 'lab/r1.cfg'];
    for (const path of ['a?/x.cfg', '*/x.cfg', '[x]/y.cfg', 'r*.cfg', 'a\\b.cfg', '{a,b}/c.cfg', 'plain/r1.cfg']) {
      const pattern = escapeSuppressionPath(path);
      expect({ path, pattern, matches: matchSuppressionGlob(pattern, path) }).toEqual({ path, pattern, matches: true });
      for (const other of siblings) {
        if (other === path) continue;
        expect({ pattern, other, matches: matchSuppressionGlob(pattern, other) }).toEqual({ pattern, other, matches: false });
      }
    }
    expect(escapeSuppressionPath('a?/*/[x]{y}\\z')).toBe('a\\?/\\*/\\[x\\]\\{y\\}\\\\z');
    // a folder pattern keeps its /** unescaped
    expect(matchSuppressionGlob(`${escapeSuppressionPath('a?')}/**`, 'a?/deep/x.cfg')).toBe(true);
    expect(matchSuppressionGlob(`${escapeSuppressionPath('a?')}/**`, 'ab/deep/x.cfg')).toBe(false);
  });

  test('a * entry for an escaped folder hides findings there only', () => {
    const results = [fail('NET-1', 0), fail('NET-2', 0)];
    const file = [{ ruleId: '*', file: 'a\\?/**', reason: 'x' }];
    expect(applySuppressions(results, { file, filePath: 'a?/y.cfg', sourceText: 'hostname r1' }).kept).toEqual([]);
    expect(applySuppressions(results, { file, filePath: 'ab/y.cfg', sourceText: 'hostname r1' }).kept).toHaveLength(2);
  });
});
