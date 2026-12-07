// packages/core/test/opaque-blocks.test.ts
//
// Free-text blocks (IOS/NX-OS delimited banners, Arista EOF banners, PKI
// certificate hex dumps) are kept as one node and never parsed as
// configuration.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { CiscoIOSSchema } from '../src/parser/vendors/cisco-ios';
import { CiscoNXOSSchema } from '../src/parser/vendors/cisco-nxos';
import { AristaEOSSchema } from '../src/parser/vendors/arista-eos';
import { ArubaAOSCXSchema } from '../src/parser/vendors/aruba-aoscx';
import { ArubaAOSSwitchSchema } from '../src/parser/vendors/aruba-aosswitch';
import { ArubaWLCSchema } from '../src/parser/vendors/aruba-wlc';
import type { ConfigNode } from '../src/types/ConfigNode';
import type { VendorSchema } from '../src/parser/VendorSchema';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';

const parse = (config: string, vendor: VendorSchema = CiscoIOSSchema): ConfigNode[] =>
  new SchemaAwareParser({ vendor }).parse(config);

/**
 * Renders a tree as `id` lines indented by depth, for readable assertions.
 * virtual_root wrappers of top-level commands are left out.
 */
const outline = (nodes: ConfigNode[], depth = 0): string[] =>
  nodes.flatMap((node) =>
    node.type === 'virtual_root'
      ? outline(node.children, depth)
      : [`${'  '.repeat(depth)}${node.id}`, ...outline(node.children, depth + 1)]
  );

const all = (nodes: ConfigNode[]): ConfigNode[] =>
  nodes.flatMap((node) => [node, ...all(node.children)]);

const find = (nodes: ConfigNode[], prefix: string): ConfigNode | undefined =>
  all(nodes).find((node) => node.id.startsWith(prefix));

// The search for a banner's end, by vendor (see bannerEndTests)

// Each line opens a banner with a delimiter no other line holds, so a
// search for its end delimiter reads every line after it
const nested: Array<[string, VendorSchema, string]> = [
  ['IOS, indented', CiscoIOSSchema, ' BANNER MOTD'],
  ['IOS', CiscoIOSSchema, 'BANNER LOGIN'],
  ['NX-OS', CiscoNXOSSchema, ' BANNER MOTD'],
  ['WLC', ArubaWLCSchema, ' BANNER MOTD'],
  ['AOS-Switch', ArubaAOSSwitchSchema, ' BANNER MOTD'],
  // a line holding only the delimiter ends the banner
  ['AOS-CX', ArubaAOSCXSchema, 'banner motd'],
];

// Banners that never end, each with its own delimiter: their searches read
// the rest of the text more than four times over, so the searches after
// them read only the lines their index lists for their delimiter
const unending = (text: string): string[] =>
  ['%', '&', '*', '@', '$', '~', '=', '+'].map((d, i) => `banner ${i % 2 ? 'exec' : 'motd'} ${d}${text}`);
const afterLongSearches: Array<[string, VendorSchema, string[][]]> = [
  [
    'IOS',
    CiscoIOSSchema,
    [
      ['banner motd #', 'Welcome', '#'],
      unending(' text'),
      // the index lists UTF-16 code units: an astral delimiter is its high half, and a line holding
      // another astral character with the same high half is a candidate its test then reads whole
      ['banner motd \u{1F600}', 'Welcome', 'bye \u{1F601}'],
      // a lone low half as the delimiter is found in the low half of a pair
      ['banner motd \ude00', 'Welcome', 'smile \u{1F600}'],
      // the same delimiter as before the index
      ['banner exec #', 'Second', '#'],
      // a raw Ctrl-C is the delimiter ^C, which a lone caret does not close
      ['banner login ^C', 'Authorized ^ only', '\x03'],
      ['banner incoming C', 'ring \x03 now'],
      ['banner slip-ppp ^', 'up ^ down'],
      ['hostname r1'],
    ],
  ],
  [
    'AOS-Switch',
    ArubaAOSSwitchSchema,
    [
      ['banner motd "', 'Welcome', '"'],
      unending(' text'),
      // an escaped quote does not end the banner
      ['banner exec "', 'Say \\"hi\\"', 'done"'],
      ['hostname r1'],
    ],
  ],
  [
    'AOS-CX',
    ArubaAOSCXSchema,
    [
      ['banner motd ^', 'Welcome', '^'],
      unending(''),
      ['banner exec ^', 'up ^ down', ' ^ '],
      // a delimiter line is read sanitised: a control character in it is dropped
      ['banner motd #', 'Welcome', '\x01#'],
      ['banner motd C', 'ring \x03 now', 'C'],
      ['hostname r1'],
    ],
  ],
];

// Shapes that cost more than linear work if a search reads a line more than a
// bounded number of times; the first three start with banners that never end,
// so the searches after them read an index
const cjk = (i: number): string => String.fromCodePoint(0x4e00 + i);
const costly: Array<[string, VendorSchema, (n: number) => string[]]> = [
  // a line holding the delimiter's character many times is read once
  ['IOS: a line of lone carets after a ^C banner', CiscoIOSSchema, (n) => [...unending(' x'), 'banner login ^C', '^'.repeat(n)]],
  ['AOS-CX: a line of delimiter characters', ArubaAOSCXSchema, (n) => [...unending(''), 'banner motd #', '#'.repeat(n), '#']],
  ['AOS-Switch: a line of escaped quotes', ArubaAOSSwitchSchema, (n) => [...unending(' x'), 'banner motd "', '\\"'.repeat(n / 2), '"']],
  // lines that hold every delimiter without ending any banner are not read by each search
  [
    'AOS-CX: lines holding every delimiter',
    ArubaAOSCXSchema,
    (n) => [...Array.from({ length: n }, (_, i) => `banner motd ${cjk(i)}`), ...Array.from({ length: 8 }, () => Array.from({ length: n }, (_, i) => cjk(i)).join(''))],
  ],
  [
    'AOS-Switch: a line holding every delimiter, escaped',
    ArubaAOSSwitchSchema,
    (n) => [...Array.from({ length: n }, (_, i) => ` BANNER MOTD ${cjk(i)}`), Array.from({ length: n }, (_, i) => `\\${cjk(i)}`).join('')],
  ],
  // Arista banners without EOF: every search has the same key, so each one
  // after the first reuses the first one's scan
  ['Arista: banners without EOF', AristaEOSSchema, (n) => Array.from({ length: n }, (_, i) => `banner login\ntext ${i}`)],
  // a long line after banners that never end is read a bounded number of times
  [
    'IOS: a long line after unterminated banners',
    CiscoIOSSchema,
    (n) => [
      ...Array.from({ length: n }, (_, i) => `hostname h${i}`),
      ...Array.from({ length: Math.round(Math.sqrt(n)) }, (_, i) => `banner motd ${cjk(i)} x`),
      'z'.repeat(20 * n),
    ],
  ],
];

/**
 * Defines the tests of the search for a banner's end (linear work, and the
 * same ends from an index as from a scan) for the cases whose name starts
 * with one of `vendors`, so that each vendor's group holds its own.
 */
function bannerEndTests(vendors: readonly string[]): void {
  const mine = (name: string): boolean => vendors.some((vendor) => name.startsWith(vendor));
  for (const [name, vendor, opener] of nested.filter(([name]) => mine(name))) {
    test(`${name}: nested unterminated banners are parsed in linear work`, () => {
      const text = (n: number): string =>
        Array.from({ length: n }, (_, i) => `${opener} ${String.fromCodePoint(0x4e00 + i)}`).join('\n');
      expectLinearWork((n) => countBuiltinWork(() => parse(text(n), vendor)).work, 300);
    });
  }

  for (const [name, vendor, groups] of afterLongSearches.filter(([name]) => mine(name))) {
    test(`${name}: a banner found after long searches ends where it ends alone`, () => {
      // The nodes that start on lines `from` to `to`, numbered from `from`
      const nodes = (ast: ConfigNode[], from: number, to: number): unknown[] =>
        all(ast)
          .filter((n) => n.type !== 'virtual_root' && n.loc.startLine >= from && n.loc.startLine <= to)
          .map((n) => [n.rawText, n.loc.startLine - from, n.loc.endLine - from]);
      const ast = parse(groups.flat().join('\n'), vendor);
      let start = 0;
      for (const group of groups) {
        const alone = nodes(parse(group.join('\n'), vendor), 0, group.length);
        expect(alone.length).toBeGreaterThan(0);
        expect(nodes(ast, start, start + group.length - 1)).toEqual(alone);
        start += group.length;
      }
    });
  }

  for (const [name, vendor, lines] of costly.filter(([name]) => mine(name))) {
    test(`${name}: parsed in linear work`, () => {
      expectLinearWork((n) => countBuiltinWork(() => parse(lines(n).join('\n'), vendor)).work, 400);
    });
  }
}

describe('IOS banners', () => {
  test('banner text is not parsed as configuration (audit repro)', () => {
    const ast = parse(`hostname R1
banner motd ^C
interface is evil
 router bgp 1
^C
line vty 0 4
 transport input ssh
`);
    expect(outline(ast)).toEqual([
      'hostname R1',
      'banner motd ^C',
      'line vty 0 4',
      '  transport input ssh',
    ]);
    const banner = find(ast, 'banner motd');
    expect(banner?.children).toEqual([]);
    expect(banner?.loc).toEqual({ startLine: 1, endLine: 4 });
    expect(banner?.rawText).toBe('banner motd ^C\ninterface is evil\n router bgp 1\n^C');
  });

  const delimiters: Array<[string, string, string]> = [
    ['^C literal', '^C', '^C'],
    ['Ctrl-C character', '\x03', '\x03'],
    ['single caret', '^', '^'],
    ['hash', '#', '#'],
    ['percent', '%', '%'],
    ['letter c', 'c', 'c'],
  ];
  for (const [name, open, close] of delimiters) {
    test(`multi-line banner delimited by ${name}`, () => {
      const ast = parse(
        `banner login ${open}\nAUTHORIZED ACCESS ONLY\nINTERFACE GI0/0\n${close}\nline con 0\n login\n`
      );
      expect(outline(ast).filter((l) => !l.startsWith('banner'))).toEqual([
        'line con 0',
        '  login',
      ]);
      const banner = find(ast, 'banner login');
      expect(banner?.children).toEqual([]);
      expect(banner?.loc).toEqual({ startLine: 0, endLine: 3 });
    });
  }

  test('single-line banner', () => {
    const ast = parse('banner motd ^C Authorized access only ^C\ninterface Gi0/1\n shutdown\n');
    expect(outline(ast)).toEqual([
      'banner motd ^C Authorized access only ^C',
      'interface Gi0/1',
      '  shutdown',
    ]);
    expect(find(ast, 'banner')?.loc).toEqual({ startLine: 0, endLine: 0 });
  });

  test('text on the delimiter lines belongs to the banner', () => {
    const ast = parse('banner exec #Welcome\ninterface x\nbye# trailing\nip ssh version 2\n');
    expect(outline(ast)).toEqual(['banner exec #Welcome', 'ip ssh version 2']);
    expect(find(ast, 'banner')?.loc).toEqual({ startLine: 0, endLine: 2 });
  });

  test('a ^C delimiter is not closed by a lone caret', () => {
    const ast = parse('banner motd ^C\nuse ^ and ^^ freely\n^C\nhostname R1\n');
    expect(outline(ast)).toEqual(['banner motd ^C', 'hostname R1']);
  });

  test('a caret delimiter opened as ^Text is closed by the next caret', () => {
    const ast = parse('banner motd ^Company policy\ninterface evil\n^\nhostname R1\n');
    expect(outline(ast)).toEqual(['banner motd ^Company policy', 'hostname R1']);
  });

  for (const type of ['motd', 'login', 'exec', 'incoming', 'slip-ppp', 'prompt-timeout']) {
    test(`banner ${type} is opaque and top-level`, () => {
      const ast = parse(`control-plane\n!\nbanner ${type} %\ninterface evil\n%\nhostname R1\n`);
      expect(outline(ast)).toEqual(['control-plane', `banner ${type} %`, 'hostname R1']);
    });
  }

  test('commands after a banner are not its children', () => {
    const ast = parse('banner motd ^C\nhi\n^C\nalias exec s show run\nline vty 0 4\n');
    expect(find(ast, 'banner')?.children).toEqual([]);
    expect(outline(ast)).toEqual(['banner motd ^C', 'alias exec s show run', 'line vty 0 4']);
  });

  test('one-line ASA banners without a delimiter stay single lines', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner motd Authorized access only\nbanner motd Violators will be prosecuted\nhostname fw\n'
    );
    expect(outline(ast)).toEqual([
      'banner motd Authorized access only',
      'banner motd Violators will be prosecuted',
      'hostname fw',
    ]);
    expect(parser.getWarnings()).toEqual([]);
  });

  test('an unterminated banner is reported and the rest is still parsed', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('banner motd #\nWelcome\nline vty 0 4\n login\n');
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [0]],
    ]);
    expect(find(ast, 'line vty 0 4')?.children.map((n) => n.id)).toEqual(['login']);
  });

  const guessedMessage = (banners: string): string =>
    '1 banner(s) whose first line holds only the delimiter have no end delimiter; ' +
    'their text was guessed to run up to the next blank line, comment line, block or line that ' +
    'starts with a lowercase letter, and those lines were also parsed as configuration ' +
    `(${banners})`;

  test('an unterminated banner whose first line is only its delimiter takes the text lines after it', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner login ^C\nIOS-XE router\nAuthorized access only\n!\nline vty 0 4\n login\n'
    );
    const banner = find(ast, 'banner login');
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 2 });
    expect(banner?.rawText).toBe('banner login ^C\nIOS-XE router\nAuthorized access only');
    expect(banner?.children).toEqual([]);
    expect(find(ast, 'line vty 0 4')?.children.map((n) => n.id)).toEqual(['login']);
    expect(parser.getWarnings().map((w) => [w.code, w.lines, w.message])).toEqual([
      ['UNTERMINATED_BLOCK', [0], guessedMessage('line 1, text lines 2-3')],
    ]);
  });

  test('the guessed text lines are still parsed as configuration', () => {
    const ast = parse('banner login ^C\nIOS-XE router\nAuthorized access only\n!\nline vty 0 4\n login\n');
    expect(outline(ast)).toEqual([
      'banner login ^C',
      'IOS-XE router',
      'Authorized access only',
      'line vty 0 4',
      '  login',
    ]);
  });

  test('a statement after the banner text ends the text and stays configuration', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner login ^C\nAuthorized only\nip http server\nenable password S3cret-Example\nline vty 0 4\n transport input telnet\n'
    );
    expect(find(ast, 'banner login')?.loc).toEqual({ startLine: 0, endLine: 1 });
    expect(find(ast, 'banner login')?.rawText).toBe('banner login ^C\nAuthorized only');
    expect(outline(ast)).toEqual([
      'banner login ^C',
      'Authorized only',
      'ip http server',
      'enable password S3cret-Example',
      'line vty 0 4',
      '  transport input telnet',
    ]);
    expect(parser.getWarnings().map((w) => w.message)).toEqual([
      guessedMessage('line 1, text line 2'),
    ]);
  });

  test('the text stops at a block opener when no comment line follows', () => {
    const ast = parse('banner login ^C\nIOS-XE router\nline vty 0 4\n transport input telnet\n');
    expect(outline(ast)).toEqual([
      'banner login ^C',
      'IOS-XE router',
      'line vty 0 4',
      '  transport input telnet',
    ]);
    expect(find(ast, 'banner login')?.loc).toEqual({ startLine: 0, endLine: 1 });
  });

  test('the text stops at a blank line', () => {
    const ast = parse('banner motd #\nWelcome\n\nAuthorized only\nhostname R1\n');
    expect(outline(ast)).toEqual(['banner motd #', 'Welcome', 'Authorized only', 'hostname R1']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 1 });
  });

  test('a banner whose next line is a statement has no guessed text', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('banner motd ^C\nhello\nip http server\n!\n');
    expect(outline(ast)).toEqual(['banner motd ^C', 'hello', 'ip http server']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 0 });
    expect(parser.getWarnings().map((w) => [w.lines, w.message])).toEqual([
      [[0], guessedMessage('line 1, no text')],
    ]);
  });

  test('an indented banner does not hide the lines of its block', () => {
    const ast = parse('line vty 0 4\n banner login ^C\n transport input telnet\n login\nip http server\n!\n');
    expect(outline(ast)).toEqual([
      'line vty 0 4',
      '  banner login ^C',
      '  transport input telnet',
      '  login',
      'ip http server',
    ]);
    expect(find(ast, 'banner login')?.loc).toEqual({ startLine: 1, endLine: 1 });
  });

  test('an unterminated banner at the end of the text runs to the last line', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('hostname R1\nbanner motd ^C\nAuthorized access only\nViolators will be prosecuted');
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 1, endLine: 3 });
    expect(outline(ast)).toEqual([
      'hostname R1',
      'banner motd ^C',
      'Authorized access only',
      'Violators will be prosecuted',
    ]);
    expect(parser.getWarnings().map((w) => [w.code, w.lines, w.message])).toEqual([
      ['UNTERMINATED_BLOCK', [1], guessedMessage('line 2, text lines 3-4')],
    ]);
  });

  test('statements near the end of the text are not taken into the banner', () => {
    const ast = parse('hostname R1\nbanner motd ^C\nAuthorized only\nip http server\nhostname evil');
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 1, endLine: 2 });
    expect(outline(ast)).toEqual([
      'hostname R1',
      'banner motd ^C',
      'Authorized only',
      'ip http server',
      'hostname evil',
    ]);
  });

  test('two guessed banners are both listed', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    parser.parse('banner motd #\nWelcome\n!\nbanner exec %\nip http server\n');
    expect(parser.getWarnings().map((w) => [w.lines, w.message])).toEqual([
      [
        [0, 3],
        '2 banner(s) whose first line holds only the delimiter have no end delimiter; ' +
          'their text was guessed to run up to the next blank line, comment line, block or line that ' +
          'starts with a lowercase letter, and those lines were also parsed as configuration ' +
          '(line 1, text line 2; line 4, no text)',
      ],
    ]);
  });

  test('the warning counts lines from the startLine option', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema, startLine: 10 });
    const ast = parser.parse('banner login ^C\nIOS-XE router\nAuthorized only\n!\n');
    expect(find(ast, 'banner login')?.loc).toEqual({ startLine: 10, endLine: 12 });
    expect(parser.getWarnings().map((w) => [w.lines, w.message])).toEqual([
      [[10], guessedMessage('line 11, text lines 12-13')],
    ]);
  });

  test('the warning lists five guessed banners and counts the rest', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const text = ['#', '%', '@', '&', '$', '~'].map((d) => `banner motd ${d}\nWelcome\n!\n`).join('');
    parser.parse(text);
    const [warning] = parser.getWarnings();
    expect(warning?.lines).toEqual([0, 3, 6, 9, 12, 15]);
    expect(warning?.message.endsWith(
      '(line 1, text line 2; line 4, text line 5; line 7, text line 8; line 10, text line 11; ' +
        'line 13, text line 14; +1 more)'
    )).toBe(true);
    expect(warning?.message.startsWith('6 banner(s)')).toBe(true);
  });

  test('a line that starts with a lowercase letter ends the guessed text of a real banner', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner login ^C\nThis system is the property of Example Corp. Access to this\n' +
        'system running IOS Version 15.2 is restricted.\n!\n'
    );
    const banner = find(ast, 'banner login');
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 1 });
    expect(banner?.rawText).not.toContain('Version');
    expect(find(ast, 'system running')?.loc).toEqual({ startLine: 2, endLine: 2 });
  });

  test('a capitalised statement after the banner text is banner text and still a statement', () => {
    const ast = parse('banner login ^C\nAuthorized only\nUsername admin password 0 S3cret-Example\n!\n');
    expect(find(ast, 'banner login')?.rawText).toBe(
      'banner login ^C\nAuthorized only\nUsername admin password 0 S3cret-Example'
    );
    expect(find(ast, 'Username admin')?.loc).toEqual({ startLine: 2, endLine: 2 });
  });

  test('a banner opened inside guessed text is not guessed again', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('banner motd #\nWelcome\n BANNER LOGIN %\nAuthorized only\n!\n');
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 3 });
    expect(find(ast, 'BANNER LOGIN')?.loc).toEqual({ startLine: 2, endLine: 2 });
    expect(parser.getWarnings().map((w) => [w.lines, w.message.startsWith('1 banner or other')])).toEqual([
      [[2], true],
      [[0], false],
    ]);
  });

  test('nested unterminated banners keep memory linear', () => {
    // Each line opens a banner with a delimiter no other line holds; every
    // one of them would run to the end of the text if guessed
    const n = 8000;
    const text = Array.from({ length: n }, (_, i) => ` BANNER MOTD ${String.fromCodePoint(0x4e00 + i)}`).join('\n');
    const ast = parse(text);
    const rawChars = all(ast).reduce((sum, node) => sum + node.rawText.length, 0);
    expect(all(ast).filter((node) => node.id.startsWith('BANNER'))).toHaveLength(n);
    // Linear: the one guessed text plus each line once (quadratic is about n / 2 times the text)
    expect(rawChars).toBeLessThan(3 * text.length);
    // The time check is in opaque-blocks.timing.test.ts.
  }, 120_000);

  bannerEndTests(['IOS']);

  // A parser builds its index anew for each text
  const first = [...unending(' x'), 'banner motd #', 'one', 'two', 'three', 'four', 'five', 'six', '#', 'hostname a'];
  const second = [...unending(' x'), 'hostname b', 'banner motd #', 'one', '#', 'banner exec #', 'two', 'three', '#', 'hostname c'];
  const hashBanners = (ast: ConfigNode[]): unknown[] =>
    ast.filter((n) => n.id.endsWith('#')).map((n) => [n.id, n.loc.startLine, n.loc.endLine]);
  test('one parser parsing two texts finds the second text\'s banner ends', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    parser.parse(first.join('\n'));
    expect(hashBanners(parser.parse(second.join('\n')))).toEqual([
      ['banner motd #', 9, 11],
      ['banner exec #', 12, 15],
    ]);
  });
  test('two parsers, one after the other, find the second text\'s banner ends', () => {
    parse(first.join('\n'));
    expect(hashBanners(parse(second.join('\n')))).toEqual([
      ['banner motd #', 9, 11],
      ['banner exec #', 12, 15],
    ]);
  });

  test('CRLF text gives the same nodes', () => {
    const lf = 'banner login ^C\nIOS-XE router\nAuthorized access only\nip http server\n!\nline vty 0 4\n login\n';
    const shape = (nodes: ConfigNode[]): unknown[] =>
      all(nodes).map((n) => [n.id, n.type, n.loc, n.children.length]);
    const lfParser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const crlfParser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    expect(shape(crlfParser.parse(lf.replace(/\n/g, '\r\n')))).toEqual(
      shape(lfParser.parse(lf))
    );
    expect(crlfParser.getWarnings()).toEqual(lfParser.getWarnings());
  });

  test('a banner with text after its delimiter keeps the old report', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('banner motd ^C Welcome\nAuthorized access only\nline vty 0 4\n login\n');
    expect(outline(ast)).toEqual([
      'banner motd ^C Welcome',
      'Authorized access only',
      'line vty 0 4',
      '  login',
    ]);
    expect(parser.getWarnings().map((w) => [w.code, w.lines, w.message])).toEqual([
      [
        'UNTERMINATED_BLOCK',
        [0],
        '1 banner or other free-text block(s) have no end delimiter; ' +
          'the lines after them were parsed as configuration (line 1)',
      ],
    ]);
  });

  test('banners in the edge-cases fixture', () => {
    const config = readFileSync(
      join(__dirname, 'fixtures/cisco-ios/edge-cases.txt'),
      'utf-8'
    );
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(config);
    const banners = ast.filter((n) => n.id.startsWith('banner'));
    expect(banners.map((n) => n.id)).toEqual(['banner motd ^', 'banner login ^', 'banner exec ^']);
    for (const banner of banners) expect(banner.children).toEqual([]);
    expect(banners[0]?.rawText).toContain('AUTHORIZED ACCESS ONLY');
    expect(parser.getWarnings()).toEqual([]);
  });
});

describe('PKI certificate chains', () => {
  const chain = `crypto pki certificate chain TP-self-signed-1
 certificate self-signed 01
  3082022B 30820194 A0030201 02020101
  interface 0A0B
  \tquit
 certificate ca 02
  AABBCCDD
  \tquit
!
line vty 0 4
 login
`;

  test('certificate hex dumps are opaque children of the chain', () => {
    const ast = parse(chain);
    expect(outline(ast)).toEqual([
      'crypto pki certificate chain TP-self-signed-1',
      '  certificate self-signed 01',
      '  certificate ca 02',
      'line vty 0 4',
      '  login',
    ]);
    const cert = find(ast, 'certificate self-signed');
    expect(cert?.type).toBe('command');
    expect(cert?.children).toEqual([]);
    expect(cert?.loc).toEqual({ startLine: 1, endLine: 4 });
    expect(cert?.rawText).toContain('3082022B');
    expect(find(ast, 'certificate ca')?.loc).toEqual({ startLine: 5, endLine: 7 });
  });

  test('a certificate without quit ends where its indented body ends', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'crypto pki certificate chain X\n certificate 01\n  ABCD\n certificate 02\n  EF01\n'
    );
    expect(outline(ast)).toEqual([
      'crypto pki certificate chain X',
      '  certificate 01',
      '  certificate 02',
    ]);
    expect(parser.getWarnings()).toEqual([]);
  });
});

describe('Other vendors', () => {
  bannerEndTests(['NX-OS', 'Arista']);

  test('NX-OS delimited banner', () => {
    const ast = parse(
      'feature ssh\nbanner motd #\ninterface is evil\n#\ninterface mgmt0\n  vrf member management\n',
      CiscoNXOSSchema
    );
    expect(outline(ast)).toEqual([
      'feature ssh',
      'banner motd #',
      'interface mgmt0',
      '  vrf member management',
    ]);
    expect(find(ast, 'banner')?.children).toEqual([]);
  });

  test('NX-OS: an unterminated banner opened by a lone delimiter takes the text lines after it', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoNXOSSchema });
    const ast = parser.parse('banner motd #\nNX-OS switch\n!\nfeature ssh\n');
    expect(outline(ast)).toEqual(['banner motd #', 'NX-OS switch', 'feature ssh']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 1 });
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [0]],
    ]);
  });

  test('Arista banner ended by EOF', () => {
    const ast = parse(
      'banner login\nAuthorized access only\ninterface is evil\nEOF\n!\nmanagement ssh\n   idle-timeout 10\n',
      AristaEOSSchema
    );
    expect(outline(ast)).toEqual(['banner login', 'management ssh', '  idle-timeout 10']);
    const banner = find(ast, 'banner login');
    expect(banner?.children).toEqual([]);
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 3 });
    expect(banner?.rawText).toContain('Authorized access only');
  });
});

describe('Aruba banners', () => {
  bannerEndTests(['WLC', 'AOS-Switch', 'AOS-CX']);

  test('AOS-CX banner ends at a line holding only its delimiter', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaAOSCXSchema });
    const ast = parser.parse(
      [
        '!Version ArubaOS-CX GL.10.09.0010',
        'hostname spine-01',
        'banner motd !',
        '#####',
        'interface 1/1/1 is evil!',
        '#####',
        '!',
        'banner exec $',
        'Welcome',
        '$',
        'vlan 10',
        '    name users',
      ].join('\n')
    );
    expect(outline(ast)).toEqual([
      'hostname spine-01',
      'banner motd !',
      'banner exec $',
      'vlan 10',
      '  name users',
    ]);
    const motd = find(ast, 'banner motd');
    expect(motd?.children).toEqual([]);
    expect(motd?.loc).toEqual({ startLine: 2, endLine: 6 });
    expect(motd?.rawText).toContain('interface 1/1/1 is evil!');
    expect(find(ast, 'banner exec')?.loc).toEqual({ startLine: 7, endLine: 9 });
    expect(parser.getWarnings()).toEqual([]);
  });

  test('AOS-CX: incremental result equals a full parse', () => {
    const v1 = 'hostname sw1\nbanner motd !\nWelcome\n!\nvlan 10\n    name users\n';
    const v2 = v1.replace('Welcome', 'vlan 20 is evil');
    const incremental = new IncrementalParser({ vendor: ArubaAOSCXSchema });
    incremental.parse('doc', v1, 1);
    expect(incremental.parse('doc', v2, 2)).toEqual(parse(v2, ArubaAOSCXSchema));
  });

  test('an unterminated AOS-CX banner is reported', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaAOSCXSchema });
    const ast = parser.parse('banner motd %\nWelcome %\nvlan 10\n    name users\n');
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [0]],
    ]);
    expect(find(ast, 'vlan 10')?.children.map((n) => n.id)).toEqual(['name users']);
  });

  test('an unterminated AOS-Switch banner opened by a lone quote takes the text lines after it', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaAOSSwitchSchema });
    const ast = parser.parse('banner motd "\nPrivate system\nvlan 10\n   name users\n   exit\n');
    expect(outline(ast)).toEqual(['banner motd "', 'Private system', 'vlan 10', '  name users', 'exit']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 1 });
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [0]],
    ]);
  });

  test('AOS-Switch quoted banner may span lines', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaAOSSwitchSchema });
    const ast = parser.parse(
      'hostname "sw1"\nbanner motd "This is a private system\nvlan 1 is evil\ncivil and criminal penalties!"\nbanner exec "Welcome"\nvlan 10\n   name "users"\n   exit\n'
    );
    expect(outline(ast)).toEqual([
      'hostname "sw1"',
      'banner motd "This is a private system',
      'banner exec "Welcome"',
      'vlan 10',
      '  name "users"',
      'exit',
    ]);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 1, endLine: 3 });
    expect(find(ast, 'banner exec')?.loc).toEqual({ startLine: 4, endLine: 4 });
    expect(parser.getWarnings()).toEqual([]);
  });

  test('ArubaOS (WLC) banner motd text up to its delimiter is not configuration', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaWLCSchema });
    const ast = parser.parse(
      [
        'version 8.10.0.0',
        'banner motd #',
        'Authorized use only.',
        'wlan ssid-profile "evil"',
        '    opmode opensystem',
        'See User Agreement for details.#',
        'banner enforce-accept',
        'banner motd "Welcome"',
        'wlan ssid-profile "corp"',
        '    opmode wpa3-aes-ccm-128',
        '!',
      ].join('\n')
    );
    expect(outline(ast)).toEqual([
      'version 8.10.0.0',
      'banner motd #',
      'banner enforce-accept',
      'banner motd "Welcome"',
      'wlan ssid-profile "corp"',
      '  opmode wpa3-aes-ccm-128',
    ]);
    expect(find(ast, 'banner motd #')?.loc).toEqual({ startLine: 1, endLine: 5 });
    expect(find(ast, 'banner motd "Welcome"')?.loc).toEqual({ startLine: 7, endLine: 7 });
    expect(parser.getWarnings()).toEqual([]);
  });

  test('AOS-Switch: an escaped quote does not end the banner', () => {
    const parser = new SchemaAwareParser({ vendor: ArubaAOSSwitchSchema });
    const ast = parser.parse(
      'banner motd "say \\"hi\\"\nvlan 1 is \\"evil\\"\nmore"\nbanner exec "a \\\\"\nvlan 10\n   name "users"\n   exit\n'
    );
    expect(outline(ast)).toEqual([
      'banner motd "say \\"hi\\"',
      'banner exec "a \\\\"',
      'vlan 10',
      '  name "users"',
      'exit',
    ]);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 2 });
    // `\\` is an escaped backslash: the quote after it ends the banner
    expect(find(ast, 'banner exec')?.loc).toEqual({ startLine: 3, endLine: 3 });
    expect(parser.getWarnings()).toEqual([]);
  });
});

describe('Opaque blocks: incremental parsing', () => {
  const v1 = `hostname R1
!
banner motd ^C
Authorized access only
^C
!
interface Gi0/0
 description uplink
!
line vty 0 4
 login
`;

  const editCases: Array<[string, string]> = [
    ['banner body edited to look like config', v1.replace('Authorized access only', 'interface evil')],
    ['banner header edited', v1.replace('banner motd ^C', 'banner motd ^C Hello')],
    ['closing delimiter removed', v1.replace('^C\n!\ninterface', 'x\n!\ninterface')],
    ['banner closed on its first line', v1.replace('banner motd ^C', 'banner motd ^C hi ^C')],
  ];

  for (const [name, v2] of editCases) {
    test(`${name}: incremental result equals a full parse`, () => {
      expect(v2).not.toBe(v1);
      const incremental = new IncrementalParser({ vendor: CiscoIOSSchema });
      incremental.parse('doc', v1, 1);
      const updated = incremental.parse('doc', v2, 2);
      expect(updated).toEqual(parse(v2));
    });
  }
});
