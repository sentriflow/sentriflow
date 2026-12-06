// packages/core/test/incremental-shared-decisions.test.ts
//
// The incremental parser decides the layout of an edited document and classifies its lines with the
// full parser's own functions (detectInputFormat, parser/lineClass.ts), not with looser copies.

import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, test } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser, detectInputFormat } from '../src/parser/SchemaAwareParser';
import { MAX_LINE_LENGTH } from '../src/constants';
import { CiscoIOSSchema, JuniperJunOSSchema, NokiaSROSSchema, getVendor, isValidVendor } from '../src/parser/vendors';
import { blockKindOf, indentedKindCounts } from '../src/parser/lineClass';
import { expectEditMatchesFullParse } from './helpers/edit-equals-full-parse';

const VyOS = getVendor('vyos');

/** `count` copies of `block(i)`, joined. */
const repeat = (count: number, block: (i: number) => string): string =>
  Array.from({ length: count }, (_, i) => block(i)).join('');

describe('the incremental parser uses the parser layout decision', () => {
  const interfaces = repeat(
    30,
    (i) => `interfaces {\n    ethernet eth${i} {\n        description d${i}\n    }\n}\n`
  );
  const policy =
    'policy {\n    route-map RM {\n        rule 10 {\n            action permit\n' +
    '            set {\n                local-preference 200\n            }\n        }\n    }\n}\n';

  test('a VyOS brace document with a set { block parses incrementally', () => {
    const before = `${policy}${interfaces}`;
    const after = before.replace('description d17\n', 'description uplink\n');
    expect(after).not.toBe(before);
    const parser = expectEditMatchesFullParse(VyOS, before, after);
    expect(parser.getLastStats()?.fullParse).toBe(false);
  });

  test('an edit that turns a brace document into a set document is parsed in full', () => {
    // Blank lines are not configuration: they keep the eight new lines under the share of changed
    // lines that is re-parsed in full anyway, and do not count towards the set-command majority.
    const blank = '\n'.repeat(30);
    const before = `system {\n    host-name r1\n}\nservice {\n    ssh\n}\n${blank}`;
    const sets = repeat(8, (i) => `set interfaces ethernet eth${i} description d${i}\n`);
    const after = `${before}${sets}`;
    expect(detectInputFormat(VyOS, before, before.split('\n'))).toBe('brace');
    expect(detectInputFormat(VyOS, after, after.split('\n'))).toBe('set');
    const parser = expectEditMatchesFullParse(VyOS, before, after);
    expect(parser.getLastStats()?.fullParse).toBe(true);
    expect(parser.getLastStats()?.fullParseReason).toBe('set_format');
  });

  test('an edit that gives a block kind its first indented body equals a full parse', () => {
    // Flattened IOS text: no block has an indented body until the edit indents one line
    const flat =
      repeat(20, (i) => `interface GigabitEthernet0/${i}\ndescription d${i}\nno shutdown\n`) +
      'router ospf 1\nnetwork 192.0.2.0 0.0.0.255 area 0\nntp server 192.0.2.10\nline vty 0 4\ntransport input ssh\n';
    const after = flat.replace('description d9\n', ' description d9\n');
    expect(after).not.toBe(flat);
    expectEditMatchesFullParse(CiscoIOSSchema, flat, after);
  });

  test('the text of a banner is not a statement when the kinds of indented block are counted', () => {
    // The parser reads the line after a banner as the next statement, so `banner` is a kind of block
    // with an indented body here and `line vty 0 4`, which has none, ends at the unindented line after
    // it. The incremental parser counts the kinds over the same statement lines, so it knows that too.
    const before = [
      'hostname r1',
      '!',
      'banner login ^C',
      '********',
      'Authorised use only.',
      '********',
      '',
      '^C',
      ' transport ssh',
      'line vty 0 4',
      'Authorised use only.',
      ' transport ssh',
      ' transport ssh',
      '!',
    ].join('\n');
    const after = before.replace('vty 0 4\nAuthorised use only.', 'vty 0 4\nAuthorised use only. x');
    expect(after).not.toBe(before);
    expectEditMatchesFullParse(CiscoIOSSchema, before, after);
  });

  test('a set document is parsed in full', () => {
    const sets = repeat(20, (i) => `set interfaces ge-0/0/${i} description d${i}\n`);
    const parser = expectEditMatchesFullParse(
      JuniperJunOSSchema,
      sets,
      sets.replace('description d4\n', 'description uplink\n')
    );
    expect(parser.getLastStats()?.fullParse).toBe(true);
    expect(parser.getLastStats()?.fullParseReason).toBe('set_format');
  });

  test('a full-path document is parsed in full', () => {
    const paths = repeat(20, (i) => `/configure port 1/1/c${i + 1} admin-state enable\n`);
    const parser = expectEditMatchesFullParse(
      NokiaSROSSchema,
      paths,
      paths.replace('c5 admin-state enable', 'c5 admin-state disable')
    );
    expect(parser.getLastStats()?.fullParse).toBe(true);
    expect(parser.getLastStats()?.fullParseReason).toBe('flat_format');
  });

  test('SR OS classic stays a full parse', () => {
    // Known and accepted: a classic SR OS configuration is one `configure` block, so any edit touches
    // the only top-level section, more than half of them, and the incremental parser re-parses the
    // whole document. It works a top-level section at a time and cannot do better here.
    const body = repeat(20, (i) => `    port 1/1/${i + 1}\n        shutdown\n    exit\n`);
    const before = `configure\n${body}exit all\n`;
    const after = before.replace('port 1/1/7\n        shutdown', 'port 1/1/7\n        no shutdown');
    expect(after).not.toBe(before);
    const parser = expectEditMatchesFullParse(NokiaSROSSchema, before, after);
    expect(parser.getLastStats()?.fullParse).toBe(true);
    expect(parser.getLastStats()?.fullParseReason).toBe('structural_changes');
  });
});

describe('the two parsers share one classification', () => {
  const source = (file: string): string => readFileSync(join(import.meta.dir, '..', 'src', 'parser', file), 'utf8');

  test('neither parser keeps its own copy of the line decisions', () => {
    for (const file of ['IncrementalParser.ts', 'SchemaAwareParser.ts']) {
      const text = source(file);
      expect({ file, comments: text.includes('commentPatterns.some(') }).toEqual({ file, comments: false });
      expect({ file, kinds: text.includes('blockStarters.findIndex(') }).toEqual({ file, kinds: false });
    }
    expect(source('lineClass.ts').split('commentPatterns.some(').length).toBe(2);
  });

  test('indentedKindCounts counts the block starters followed by a deeper configuration line', () => {
    const lines = ['interface Vlan10', '!', ' description users', 'hostname r1', '   stray', 'interface Vlan20', 'end'];
    const kind = blockKindOf(CiscoIOSSchema, 'interface Vlan10');
    expect(kind).toBeGreaterThanOrEqual(0);
    // `hostname` opens no block; the comment line between a header and its body is skipped
    expect([...indentedKindCounts(CiscoIOSSchema, lines, 0, lines.length - 1)]).toEqual([[kind, 1]]);
    expect([...indentedKindCounts(CiscoIOSSchema, lines, 1, lines.length - 1)]).toEqual([]);
    // A caller whose lines are all configuration skips the test: then `!` is the line after the header
    expect([...indentedKindCounts(CiscoIOSSchema, lines, 0, lines.length - 1, () => true)]).toEqual([]);
    // A definition of negative depth opens no block in the parser, so it has no indented kind either
    const negative = {
      ...CiscoIOSSchema,
      blockStarters: CiscoIOSSchema.blockStarters.map((def, i) => (i === kind ? { ...def, depth: -1 } : def)),
    };
    expect([...indentedKindCounts(negative, lines, 0, lines.length - 1)]).toEqual([]);
  });

  test('detectInputFormat is the format every fixture is parsed in', () => {
    const dir = join(import.meta.dir, 'fixtures');
    let checked = 0;
    for (const vendorId of readdirSync(dir)) {
      if (!isValidVendor(vendorId)) continue;
      const vendor = getVendor(vendorId);
      for (const file of readdirSync(join(dir, vendorId))) {
        const text = readFileSync(join(dir, vendorId, file), 'utf8');
        const parser = new SchemaAwareParser({ vendor });
        parser.parse(text);
        expect({ file, format: parser.getInputFormat() }).toEqual({
          file,
          format: detectInputFormat(vendor, text, text.split('\n')),
        });
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(50);
  });

  test('detectInputFormat reads an over-long line as the parser shortens it', () => {
    // A Nokia classic line that ends in `{` only past MAX_LINE_LENGTH: shortened, it no longer opens a
    // block, so the closing brace after it does not switch the text to the brace display
    const long = `    description ${'x'.repeat(MAX_LINE_LENGTH)} {`;
    const text = `port 1/1/1\n${long}\n    shutdown\n}\nexit\n`;
    const parser = new SchemaAwareParser({ vendor: NokiaSROSSchema });
    parser.parse(text);
    expect(parser.getInputFormat()).toBe('indent');
    expect(detectInputFormat(NokiaSROSSchema, text, text.split('\n'))).toBe('indent');
  });

  test('an edit that turns the brace display on is re-parsed in full', () => {
    const body = repeat(12, (i) => `port 1/1/${i + 1}\n    shutdown\nexit\n`);
    const before = `${body}port 1/1/20 {\n    shutdown\n`;
    const parser = new IncrementalParser({ vendor: NokiaSROSSchema });
    parser.parse('doc', before, 1);
    const after = `${before}}\n`;
    expect(parser.parse('doc', after, 2)).toEqual(new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(after));
    expect(parser.getLastStats()?.fullParseReason).toBe('layout_changed');
  });
});
