// packages/core/test/incremental-shared-decisions.test.ts
//
// The incremental parser decides the layout of an edited document and classifies its lines with the
// full parser's own functions (detectInputFormat, parser/lineClass.ts), not with looser copies.

import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, test } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser, detectInputFormat, layoutMayChange } from '../src/parser/SchemaAwareParser';
import * as packageRoot from '../src/index';
import { MAX_LINE_LENGTH } from '../src/constants';
import {
  CiscoIOSSchema,
  JuniperJunOSSchema,
  NokiaSROSSchema,
  getVendor,
  isValidVendor,
} from '../src/parser/vendors';
import type { VendorSchema } from '../src/parser/VendorSchema';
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
    expect(detectInputFormat(VyOS, before)).toBe('brace');
    expect(detectInputFormat(VyOS, after)).toBe('set');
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

  test('an edit that adds a line holding ^C below a banner closed by ^ equals a full parse', () => {
    // A banner opened by `^C` ends at the next line that holds `^C`, however far below, and only when
    // there is none at a `^`: the description added below moves the end of the banner above it.
    const interfaces = repeat(8, (i) => `interface GigabitEthernet0/${i}\n description p${i}\n no shutdown\n!\n`);
    const before = `hostname r1\n!\nbanner motd ^CAUTION: authorised use only^\n!\n${interfaces}line vty 0 4\n login local\n!\nend\n`;
    const after = before.replace(' description p5\n', ' description press ^C to stop\n');
    expect(after).not.toBe(before);
    for (const vendor of ['cisco-ios', 'cisco-nxos', 'aruba-wlc', 'aruba-aosswitch'].map(getVendor)) {
      expectEditMatchesFullParse(vendor, before, after);
      expectEditMatchesFullParse(vendor, after, before);
    }
  });

  test('so does an edit that adds a line holding a raw Ctrl-C, the character `^C` stands for', () => {
    const interfaces = repeat(8, (i) => `interface GigabitEthernet0/${i}\n description p${i}\n no shutdown\n!\n`);
    const before = `hostname r1\n!\nbanner motd ^CAUTION: authorised use only^\n!\n${interfaces}line vty 0 4\n login local\n!\nend\n`;
    const after = before.replace(' description p5\n', ' description press \x03 to stop\n');
    expect(after).not.toBe(before);
    expectEditMatchesFullParse(CiscoIOSSchema, before, after);
    expectEditMatchesFullParse(CiscoIOSSchema, after, before);
  });

  test('a closing brace far below an opening line switches the whole SR OS text to the brace display', () => {
    // Only the whole-text layout test sees this: the re-parsed sections hold the `}` line but not the
    // line ending in `{` above it, so on their own they read as indentation.
    const ports = repeat(12, (i) => `port 1/1/${i + 1}\n    shutdown\nexit\n`);
    const before = `system\n    name "r1"\nexit\ncard 1 {\n    card-type iom\nexit\n${ports}`;
    const after = `${before}}\n`;
    expect(detectInputFormat(NokiaSROSSchema, before)).toBe('indent');
    expect(detectInputFormat(NokiaSROSSchema, after)).toBe('brace');
    const parser = expectEditMatchesFullParse(NokiaSROSSchema, before, after);
    expect(parser.getLastStats()?.fullParseReason).toBe('layout_changed');
  });

  test('a comment line indented by an edit is not an indented configuration line', () => {
    // SR OS nests by indentation once any configuration line is indented; a comment does not count
    const before = '   address 192.0.2.1/30\ntime\n# Configuration format version 25.10 revision 0\nfilter\n';
    expectEditMatchesFullParse(NokiaSROSSchema, before, before.replace('\n# Conf', '\n # Conf'));
  });

  test('re-parsed sections that read in another layout than the document are parsed in full', () => {
    // The text is in the brace display because its first line opens a block; the re-parsed sections
    // alone would read as indentation
    const before = ['inactive: x {', '}', '    port 1/1/4', '        description "p4"', '    exit', '    router Base'].join('\n');
    const parser = expectEditMatchesFullParse(NokiaSROSSchema, before, before.replace('        description "p4"\n', ''));
    expect(parser.getLastStats()?.fullParseReason).toBe('layout_changed');
  });

  test('a brace block that holds no node is never re-parsed on its own', () => {
    // A `{` alone, or after `;` or `}`, opens a block with no node: the blocks after it stay at the top
    // level while it is open, so their braces can pair with it from anywhere in the document
    const sections = repeat(8, (i) => `sec${i} {\n    a b;\n}\n`).split('\n').slice(0, -1);
    for (const vendor of ['vyos', 'juniper-junos', 'paloalto-panos'].map(getVendor)) {
      const nested = ['sec1 {', '}', 'sec2 {', '}', ' {', ' x', '    }'];
      expectEditMatchesFullParse(vendor, nested.join('\n'), nested.slice(0, -1).join('\n'));
      for (const first of ['{', 'x; {', '    delete z; {', 'top {']) {
        const before = [first, ...sections, '', '}'];
        const after = [...before];
        after[after.length - 2] = ' {';
        expectEditMatchesFullParse(vendor, before.join('\n'), after.join('\n'));
      }
    }
  });

  test('removing the closing brace of a document-wide anonymous block is parsed in full', () => {
    // Only the cached document knows of the `{` on the first line: the re-parsed sections at the end
    // are balanced on their own
    const sections = repeat(8, (i) => `sec${i} {\n    a b;\n}\n`).split('\n').slice(0, -1);
    const before = ['{', ...sections, '}'].join('\n');
    const parser = expectEditMatchesFullParse(getVendor('juniper-junos'), before, before.slice(0, -2));
    expect(parser.getLastStats()?.fullParseReason).toBe('not_self_contained');
  });

  test('an edit that adds an anonymous block is parsed in full, so the cache knows of it', () => {
    // The first edit opens an anonymous block after sec2 and closes it after sec6; the second deletes
    // that closing brace, which only the knowledge of the first can tell
    const vendor = getVendor('vyos');
    const lines = repeat(20, (i) => `sec${i} {\n    a b\n}\n`).split('\n').slice(0, -1);
    const opened = [...lines.slice(0, 9), ' {', ...lines.slice(9, 21), ' }', ...lines.slice(21)];
    const reopened = opened.filter((line) => line !== ' }');
    const parser = new IncrementalParser({ vendor });
    [lines, opened, reopened].forEach((version, i) => {
      const text = version.join('\n');
      const full = new SchemaAwareParser({ vendor });
      expect(parser.parse('doc', text, i + 1)).toEqual(full.parse(text));
      expect(parser.getWarnings('doc')).toEqual(full.getWarnings());
    });
  });

  test('a `set` command added to a brace document counts towards set format', () => {
    // Six edits each add four nested `set` commands; the seventh removes three statements, and the text
    // is then in set format. Each version equals a full parse only if every added `set` line was counted.
    for (const [id, end] of [['juniper-junos', ';'], ['vyos', '']] as const) {
      const vendor = getVendor(id);
      const build = (withSets: number, fillers: number): string =>
        [
          ...Array.from({ length: 6 }, (_, i) => [
            `sec${i} {`,
            ...(i < withSets ? Array.from({ length: 4 }, (_, k) => `    set a${k} b${end}`) : []),
            '}',
          ]).flat(),
          ...Array<string>(80).fill(''),
          ...Array.from({ length: fillers }, (_, i) => `fill${i} x${end}`),
        ].join('\n');
      const versions = [build(0, 14), ...Array.from({ length: 6 }, (_, i) => build(i + 1, 14)), build(6, 11)];
      expect(detectInputFormat(vendor, versions[0] ?? '')).toBe('brace');
      expect(detectInputFormat(vendor, versions.at(-1) ?? '')).toBe('set');
      const parser = new IncrementalParser({ vendor });
      versions.forEach((text, i) => {
        expect(parser.parse('doc', text, i + 1)).toEqual(new SchemaAwareParser({ vendor }).parse(text));
      });
      expect(parser.getLastStats()?.fullParseReason).toBe('set_format');
    }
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

describe('the kinds of block with an indented body after an edit', () => {
  // Each case is the smallest form of an edit, found by fuzzing, on which a weaker check gives a tree
  // other than a full parse's.
  test('the kind of a section is the first block starter its text matches', () => {
    const before = [
      'vrf context TENANT-A',
      ' ip access-list ACL-DENY-ALL',
      'vrf context management',
      ' !',
      'vrf member TENANT-B',
      ' vrf context TENANT-B',
      'priority 110',
    ].join('\n');
    expectEditMatchesFullParse(getVendor('cisco-nxos'), before, before.replace(' !', ' ! x'));
  });

  test('kinds that change but stay as many are a change', () => {
    // `policy-map` loses its indented body and `key` gains one
    const before = [
      'policy-map type inspect ftp PM-FTP-INSPECT',
      'neighbor 192.0.2.3 peer-group IBGP',
      'policy-map PM-COPP',
      ' no ip http secure-server',
    ].join('\n');
    const after = before.replace('policy-map PM-COPP\n', 'policy-map PM-COPP\nkey 7 Example-Key-1\n');
    expectEditMatchesFullParse(CiscoIOSSchema, before, after);
  });

  test('the counts kept after an edit are those of the edited text', () => {
    // The second edit removes the last indented body of a kind: only counts kept from the first edit
    // tell that the kind is gone
    const vendor = getVendor('extreme-exos');
    const versions = [
      ['create eaps ring1', 'enable ssh2', 'create eaps ring1', ' create eaps ring1', 'configure stacking alternate-ip-address automatic x', ' create eaps ring1', 'create eaps ring1', ' enable ssh2', 'enable ssh2', 'enable ssh2'],
      ['create eaps ring1', 'enable ssh2', 'create eaps ring1', 'configure stacking alternate-ip-address automatic x', ' create eaps ring1', 'create eaps ring1', ' enable ssh2', 'enable ssh2', 'enable ssh2'],
      ['create eaps ring1', 'enable ssh2', 'create eaps ring1', 'configure stacking alternate-ip-address automatic x', ' create eaps ring1', ' enable ssh2', 'enable ssh2', 'enable ssh2'],
    ].map((lines) => lines.join('\n'));
    const parser = new IncrementalParser({ vendor });
    versions.forEach((text, i) => {
      expect(parser.parse('doc', text, i + 1)).toEqual(new SchemaAwareParser({ vendor }).parse(text));
    });
  });
});

describe('a closing brace is only a line that starts with one', () => {
  test('classic Nokia SR OS text with a "}" inside a line stays an indented document', () => {
    const text = 'configure\n    system\n        description core {\n        location a}b\n    exit\nexit\n';
    const parser = new SchemaAwareParser({ vendor: NokiaSROSSchema });
    const nodes = parser.parse(text);
    expect(parser.getInputFormat()).toBe('indent');
    expect(detectInputFormat(NokiaSROSSchema, text)).toBe('indent');
    expect(nodes.map((node) => node.id)).toEqual(['configure']);
  });
});

describe('the two parsers share one classification', () => {
  const source = (file: string): string => readFileSync(join(import.meta.dir, '..', 'src', 'parser', file), 'utf8');

  test('neither parser keeps its own copy of the line decisions', () => {
    for (const file of ['IncrementalParser.ts', 'SchemaAwareParser.ts']) {
      const text = source(file);
      // No comment or block-ender test of its own, however it is written
      expect({ file, own: /commentPatterns|blockEnders/.test(text) }).toEqual({ file, own: false });
    }
    const incremental = source('IncrementalParser.ts');
    // The incremental parser reads no line through the schema's own patterns and does not sanitise a
    // line itself, so a configuration-line, comment, block-kind or block-ender test can only come from
    // lineClass.ts; nor does it test for set commands, XML or full paths: the layout is the parser's.
    expect(incremental).not.toMatch(
      /\bsanitizeText\b|blockStarters|\.pattern\b|\bdefs?\[|looksLikeXml|classifySetLine|isSetFormat|\/\^\\s\*set/
    );
    expect(incremental).toMatch(
      /import \{[^}]*\bblockKindOf\b[^}]*\bconfigText\b[^}]*\bindentedKindCounts\b[^}]*\bisBlockEnderLine\b[^}]*\bisConfigLine\b[^}]*\} from '\.\/lineClass'/
    );
    expect(incremental).toMatch(/import \{[^}]*\bdetectInputFormat\b[^}]*\} from '\.\/SchemaAwareParser'/);
    for (const name of ['blockKindOf', 'configText', 'indentedKindCounts', 'isBlockEnderLine', 'isConfigLine', 'detectInputFormat']) {
      expect({ name, called: new RegExp(`\\b${name}\\(`).test(incremental) }).toEqual({ name, called: true });
    }
    // Nor does it read the layout tests of the schema: whether an edit can change the layout is
    // layoutMayChange's answer, beside the parser's own decision
    expect(incremental).not.toMatch(/braceFormatLine|flatFormatLine|isSetCommandLine|startsWith\('\}'\)/);
    expect(incremental).toMatch(/\blayoutMayChange\(/);
    expect(source('lineClass.ts').split('commentPatterns.some(').length).toBe(2);
    expect(source('lineClass.ts').split('blockEnders.some(').length).toBe(2);
    // The parser reads its layout lines through the same tests
    for (const name of ['opensBraceDisplayBlock', 'closesBraceDisplayBlock', 'isFullPathLine']) {
      expect({ name, used: new RegExp(`\\b${name}\\(`).test(source('SchemaAwareParser.ts')) }).toEqual({ name, used: true });
    }
    expect(source('SchemaAwareParser.ts')).not.toMatch(/braceFormatLine\.test|flatFormatLine\.test|pattern\.test\(sanitizedLine\)\) \{\s*if \(!seenConfigLine/);
  });

  test('layoutMayChange: an edit that reaches the first configuration line of an SR OS text', () => {
    const before = ['# TiMOS', '', 'port 1/1/1', '    shutdown', 'exit', 'port 1/1/2', '    shutdown', 'exit'];
    const may = (after: string[], start: number, oldEnd: number, newEnd: number): boolean =>
      layoutMayChange(NokiaSROSSchema, { format: 'indent', text: after.join('\n'), before, after, start, oldEnd, newEnd, setCommands: 0 });
    // Changing the comment above the first configuration line, or the line itself
    expect(may(['# TiMOS x', ...before.slice(1)], 0, 1, 1)).toBe(true);
    expect(may([...before.slice(0, 2), 'port 1/1/9', ...before.slice(3)], 2, 3, 3)).toBe(true);
    // Changing a later line that neither opens nor closes a brace-display block
    expect(may([...before.slice(0, 6), '    no shutdown', ...before.slice(7)], 6, 7, 7)).toBe(false);
    // A later line that opens a block, or starts with `}`
    expect(may([...before.slice(0, 6), '    card 1 {', ...before.slice(7)], 6, 7, 7)).toBe(true);
    expect(may([...before.slice(0, 6), '}', ...before.slice(7)], 6, 7, 7)).toBe(true);
  });

  test('layoutMayChange: full-path lines can only take over when every unchanged line is one', () => {
    const paths = ['/configure port 1/1/c1 admin-state enable', '/configure port 1/1/c2 admin-state enable'];
    const before = [paths[0] ?? '', paths[1] ?? '', 'port 1/1/1', '# end'];
    const may = (after: string[], start: number, oldEnd: number, newEnd: number): boolean =>
      layoutMayChange(NokiaSROSSchema, { format: 'indent', text: after.join('\n'), before, after, start, oldEnd, newEnd, setCommands: 0 });
    // The one line that is not a full path is the changed one
    const fixed = [paths[0] ?? '', paths[1] ?? '', '/configure system name "r1"', '# end'];
    expect(may(fixed, 2, 3, 3)).toBe(true);
    expect(detectInputFormat(NokiaSROSSchema, fixed.join('\n'))).toBe('flat');
    // An unchanged line is not a full path
    const other = [...before];
    other[3] = '# end x';
    expect(may(other, 3, 4, 4)).toBe(false);
  });

  test('layoutMayChange: a brace text stays brace while it has no set command and does not look like XML', () => {
    const vyos = getVendor('vyos');
    const panos = getVendor('paloalto-panos');
    const before = ['system {', '    host-name r1', '}', 'service {', '}'];
    const after = [...before.slice(0, 1), '    host-name r2', ...before.slice(2)];
    const may = (vendor: VendorSchema, text: string, setCommands: number): boolean =>
      layoutMayChange(vendor, { format: 'brace', text, before, after, start: 1, oldEnd: 2, newEnd: 2, setCommands });
    expect(may(vyos, after.join('\n'), 0)).toBe(false);
    expect(may(vyos, after.join('\n'), 1)).toBe(true);
    expect(may(panos, after.join('\n'), 0)).toBe(false);
    expect(may(panos, `<config version="10.1.0">\n<devices/>\n</config>`, 0)).toBe(true);
  });

  test('the package root exports neither layoutMayChange nor opensAnonymousBlocks', () => {
    // Both serve the incremental parser only; the parser and detectInputFormat stay public
    expect(Object.hasOwn(packageRoot, 'layoutMayChange')).toBe(false);
    expect(Object.hasOwn(packageRoot, 'opensAnonymousBlocks')).toBe(false);
    expect('opensAnonymousBlocks' in SchemaAwareParser.prototype).toBe(false);
    expect(Object.hasOwn(SchemaAwareParser, 'opensAnonymousBlocks')).toBe(false);
    expect(packageRoot.SchemaAwareParser).toBe(SchemaAwareParser);
    expect(packageRoot.detectInputFormat).toBe(detectInputFormat);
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
          format: detectInputFormat(vendor, text),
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
    expect(detectInputFormat(NokiaSROSSchema, text)).toBe('indent');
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
