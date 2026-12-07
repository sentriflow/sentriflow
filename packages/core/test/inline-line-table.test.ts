// packages/core/test/inline-line-table.test.ts
//
// The inline suppression reader takes what each line is from the document's
// line table: comment lines, free-text lines (a banner, a certificate) and the
// lines of a value quoted over several lines.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ConfigDocument } from '../src/engine/document';
import { SentriflowError } from '../src/errors';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { VendorSchema } from '../src/parser/VendorSchema';
import { getVendor } from '../src/parser/vendors';
import { parseInlineDirectives } from '../src/suppressions/inline';

const ios = getVendor('cisco-ios');

const documentOf = (text: string, vendor: VendorSchema = ios): ConfigDocument => {
  const parser = new SchemaAwareParser({ vendor });
  return ConfigDocument.from({ roots: parser.parse(text), text, vendor, inputFormat: parser.getInputFormat() });
};

/** The directives of `text`, read with and without a document: both readings must agree. */
const read = (text: string, vendor: VendorSchema = ios) => {
  const alone = parseInlineDirectives(text, vendor);
  const withDocument = parseInlineDirectives(text, vendor, { document: documentOf(text, vendor) });
  expect(withDocument).toEqual(alone);
  return alone;
};

describe('the reader asks the line table', () => {
  test('a directive inside a banner is banner text', () => {
    const text = ['hostname r1', 'banner motd ^C', 'Welcome', '! sentriflow-disable NET-X', '^C', 'ip domain-name example.com'].join('\n');
    const out = read(text);
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual(['line 4: directive inside a banner or other free-text block is ignored']);
  });

  test('a directive after an unterminated banner still applies', () => {
    // the banner never finds its end, so it ends on its first line and the lines after it are statements
    const text = ['banner motd ^C Welcome', '! sentriflow-disable-next-line NET-X', 'hostname r1'].join('\n');
    const doc = documentOf(text);
    expect(doc.lineTable()?.blockAt(1)).toBeUndefined();
    const out = read(text);
    expect(out.directives).toEqual([{ kind: 'disable-next-line', ruleIds: ['NET-X'], reason: undefined, line: 1 }]);
    expect(out.nextLineTargets.get(1)).toBe(2);
    expect(out.warnings).toEqual([]);
  });

  test("a directive on a guessed banner's lines is banner text, as in 0.18.0", () => {
    // no end delimiter: the text is guessed to run to the line before `hostname`, and its lines are
    // statements too; a directive in text that may be a banner suppresses nothing
    const text = ['banner login ^C', 'Authorized access only ! sentriflow-disable-line NET-X', 'hostname r1'].join('\n');
    const table = documentOf(text).lineTable();
    expect(table?.blockAt(1)?.block).toMatchObject({ guessed: true });
    expect(table?.kind(1)).toBe('statement');
    const out = read(text);
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual(['line 2: directive inside a banner or other free-text block is ignored']);
  });

  test('a document without text is refused', () => {
    const roots = new SchemaAwareParser({ vendor: ios }).parse('! sentriflow-disable NET-X\nhostname r1\n');
    const bare = ConfigDocument.of(roots);
    let thrown: unknown;
    try {
      parseInlineDirectives('! sentriflow-disable NET-X\nhostname r1\n', ios, { document: bare });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(SentriflowError);
    expect((thrown as SentriflowError).code).toBe('SCAN_NO_TEXT');
  });

  test('the reader asks the table', () => {
    const source = readFileSync(join(import.meta.dir, '../src/suppressions/inline.ts'), 'utf-8');
    // no shape test of a node and no tree walk of its own: what a line is comes from the table
    expect(source.includes('children.length === 0')).toBe(false);
    expect(source.includes('astFacts')).toBe(false);
    expect(source.includes('lineTable()')).toBe(true);
  });
});

describe('a value quoted over several lines holds no directive', () => {
  // A line of the value that starts with the comment leader is part of the value, not a comment.
  const cases: Array<[string, string, number]> = [
    [
      'paloalto-panos',
      'set deviceconfig system hostname fw1\nset deviceconfig system login-banner "Line one\n# sentriflow-disable PAN-X\nLine three"\nset deviceconfig system timezone UTC\n',
      2,
    ],
    [
      'juniper-junos',
      'set system host-name r1\nset system login message "Line one\n# sentriflow-disable JUN-X\nLine three"\nset system time-zone UTC\n',
      2,
    ],
    [
      'paloalto-panos',
      '<config>\n  <devices><entry name="d"><deviceconfig><system>\n<hostname>fw1</hostname>\n<login-banner>Line one\n# sentriflow-disable PAN-X\nLine three</login-banner>\n<timezone>UTC</timezone>\n</system></deviceconfig></entry></devices>\n</config>\n',
      4,
    ],
  ];
  for (const [vendorId, text, line] of cases) {
    test(`${vendorId} ${text.startsWith('<') ? 'XML' : 'set commands'}`, () => {
      const vendor = getVendor(vendorId);
      expect(documentOf(text, vendor).lineTable()?.kind(line)).toBe('statement');
      const out = read(text, vendor);
      expect(out.directives).toEqual([]);
      expect(out.warnings).toEqual([`line ${line + 1}: directive inside a value quoted over several lines is ignored`]);
    });
  }

  test('a comment line between statements is still a directive', () => {
    const cases: Array<[string, string, string]> = [
      ['paloalto-panos', 'set deviceconfig system hostname fw1\n# sentriflow-disable PAN-X\nset deviceconfig system login-banner "Line one"\n', 'PAN-X'],
      ['juniper-junos', 'set system host-name r1\n# sentriflow-disable JUN-X\nset system login message "Line one"\n', 'JUN-X'],
      [
        'paloalto-panos',
        '<config><devices><entry name="d"><deviceconfig><system>\n# sentriflow-disable PAN-X\n<login-banner>Line one\nLine two</login-banner>\n</system></deviceconfig></entry></devices></config>\n',
        'PAN-X',
      ],
    ];
    for (const [vendorId, text, id] of cases) {
      const vendor = getVendor(vendorId);
      expect(documentOf(text, vendor).lineTable()?.kind(1)).toBe('comment');
      const out = read(text, vendor);
      expect(out.directives).toEqual([{ kind: 'disable', ruleIds: [id], reason: undefined, line: 1 }]);
    }
  });
});

describe('values read into a statement from several lines', () => {
  const pan = getVendor('paloalto-panos');

  test('a list gathered from several set commands ends nowhere near the line it stands on', () => {
    // the list statement stands on the line of its last value; the quoted value of an earlier
    // command does not make the lines after the list part of it
    const text = [
      'set system host-name r1',
      'set policy-options community C members "a',
      '# sentriflow-disable NET-X-009',
      'b"',
      'set policy-options community C members 65000:1',
      '# sentriflow-disable NET-X-001',
      'set system time-zone UTC',
      'set system ntp server 192.0.2.1',
    ].join('\n');
    const junos = getVendor('juniper-junos');
    const doc = documentOf(text, junos);
    const table = doc.lineTable();
    const members = table?.statementAt(4);
    expect(members?.id).toStartWith('members [');
    expect(members?.lastLine).toBeUndefined();
    expect([5, 6].map((line) => table?.kind(line))).toEqual(['comment', 'statement']);
    const out = read(text, junos);
    expect(out.directives.map((d) => `${d.ruleIds.join(',')}@${d.line}`)).toContain('NET-X-001@5');
    expect(out.warnings.filter((w) => w.includes('quoted over several lines'))).toEqual([]);
  });

  test('an XML member written over several lines', () => {
    const text = [
      '<config><devices><entry name="d"><vsys><entry name="vsys1"><address-group><entry name="g">',
      '<static>',
      '<member>a1</member>',
      '<member>a2',
      '# sentriflow-disable PAN-X',
      'a3</member>',
      '</static>',
      '</entry></address-group></entry></vsys></entry></devices></config>',
    ].join('\n');
    const table = documentOf(text, pan).lineTable();
    const list = table?.statementAt(1);
    expect(list?.lastLine).toBe(5);
    expect([2, 3, 4, 5].map((line) => table?.statementAt(line))).toEqual([list, list, list, list]);
    const out = read(text, pan);
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual(['line 5: directive inside a value quoted over several lines is ignored']);
    // members one to a line leave the list on its own line, as before
    const single = text.replace('<member>a2\n# sentriflow-disable PAN-X\na3</member>', '<member>a2</member>');
    expect(documentOf(single, pan).lineTable()?.statementAt(1)?.lastLine).toBeUndefined();
  });

  test('an XML attribute written over several lines', () => {
    const text = [
      '<config><devices><entry name="d"><vsys><entry name="vsys1"><address><entry name="web',
      '# sentriflow-disable PAN-X',
      'server"><ip-netmask>192.0.2.1</ip-netmask></entry></address></entry></vsys></entry></devices></config>',
    ].join('\n');
    const table = documentOf(text, pan).lineTable();
    expect(table?.kind(1)).toBe('statement');
    expect(table?.statementAt(1)?.lastLine).toBe(2);
    const out = read(text, pan);
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual(['line 2: directive inside a value quoted over several lines is ignored']);
  });
});

describe('a directive on the line of a one-line banner', () => {
  test('after the closing delimiter it is part of the command, as in 0.18.0', () => {
    const out = read('banner motd ^C^C ! sentriflow-disable-line NET-X\nhostname r1\n');
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual([
      'line 1: trailing sentriflow-disable-line is not a comment for this vendor (it is part of the command); put sentriflow-disable-next-line on the line above',
    ]);
  });

  test('inside the banner text it is banner text', () => {
    const out = read('banner motd ^C Welcome ! sentriflow-disable-line NET-X ^C\nhostname r1\n');
    expect(out.directives).toEqual([]);
    expect(out.warnings).toEqual(['line 1: directive inside a banner or other free-text block is ignored']);
  });
});
