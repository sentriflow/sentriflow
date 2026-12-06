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

  const GUESSED =
    'banner(s) whose first line holds only the delimiter have no end delimiter; ' +
    'their text was read up to the next blank line, comment line or block';

  test('an unterminated banner whose first line is only its delimiter takes the text lines after it', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner login ^C\nIOS-XE router\nAuthorized access only\n!\nline vty 0 4\n login\n'
    );
    expect(outline(ast)).toEqual(['banner login ^C', 'line vty 0 4', '  login']);
    const banner = find(ast, 'banner login');
    expect(banner?.loc).toEqual({ startLine: 0, endLine: 2 });
    expect(banner?.rawText).toContain('IOS-XE router');
    expect(banner?.children).toEqual([]);
    expect(find(ast, 'line vty 0 4')?.children.map((n) => n.id)).toEqual(['login']);
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [0]],
    ]);
    expect(parser.getWarnings()[0]?.message).toBe(`1 ${GUESSED} (line 1)`);
  });

  test('the text stops at a block opener when no comment line follows', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse(
      'banner login ^C\nIOS-XE router\nline vty 0 4\n transport input telnet\n'
    );
    expect(outline(ast)).toEqual(['banner login ^C', 'line vty 0 4', '  transport input telnet']);
    expect(find(ast, 'banner login')?.loc).toEqual({ startLine: 0, endLine: 1 });
    expect(find(ast, 'line vty 0 4')?.children.map((n) => n.id)).toEqual([
      'transport input telnet',
    ]);
  });

  test('the text stops at a blank line', () => {
    const ast = parse('banner motd #\nWelcome\n\nhostname R1\n');
    expect(outline(ast)).toEqual(['banner motd #', 'hostname R1']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 1 });
  });

  test('an indented block opener is banner text', () => {
    const ast = parse('banner motd ^C\nWelcome\n interface is evil\n!\nhostname R1\n');
    expect(outline(ast)).toEqual(['banner motd ^C', 'hostname R1']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 0, endLine: 2 });
  });

  test('an unterminated banner at the end of the text runs to the last line', () => {
    const parser = new SchemaAwareParser({ vendor: CiscoIOSSchema });
    const ast = parser.parse('hostname R1\nbanner motd ^C\nAuthorized access only\nhostname evil');
    expect(outline(ast)).toEqual(['hostname R1', 'banner motd ^C']);
    expect(find(ast, 'banner motd')?.loc).toEqual({ startLine: 1, endLine: 3 });
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['UNTERMINATED_BLOCK', [1]],
    ]);
  });

  test('CRLF text gives the same nodes', () => {
    const lf = 'banner login ^C\nIOS-XE router\nAuthorized access only\n!\nline vty 0 4\n login\n';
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
    expect(outline(ast)).toEqual(['banner motd #', 'feature ssh']);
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
    expect(outline(ast)).toEqual(['banner motd "', 'vlan 10', '  name users', 'exit']);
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
