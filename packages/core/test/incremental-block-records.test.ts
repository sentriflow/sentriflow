// packages/core/test/incremental-block-records.test.ts
//
// The incremental parser tells free text from statements by the records the parser leaves on a node
// (ConfigNode.block for a banner or a certificate, ConfigNode.lastLine for a statement joined from
// several lines), never by a node's shape. An edit next to free text, then an incremental parse,
// gives the tree a full parse of the edited text gives.

import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, test } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { AristaEOSSchema, CiscoIOSSchema, getVendor } from '../src/parser/vendors';
import type { VendorSchema } from '../src/parser/VendorSchema';
import type { ConfigNode } from '../src/types/ConfigNode';
import { expectEditMatchesFullParse } from './helpers/edit-equals-full-parse';

const SOURCE = readFileSync(join(import.meta.dir, '../src/parser/IncrementalParser.ts'), 'utf8');

/** The text of the private method `name` of IncrementalParser, up to the next method. */
const methodText = (name: string): string => {
  const start = SOURCE.indexOf(`  private ${name}(`);
  expect(start).toBeGreaterThan(0);
  const next = SOURCE.indexOf('\n  private ', start + 1);
  return SOURCE.slice(start, next < 0 ? undefined : next);
};

/** `count` interface sections, so that an edit re-parses only a few top-level sections. */
const interfaces = (count: number, from = 0): string =>
  Array.from({ length: count }, (_, i) => `interface Gi0/${from + i}\n description port ${from + i}\n!\n`).join('');

/** `text` with line `index` replaced by `line`. */
const replaceLine = (text: string, index: number, line: string): string => {
  const lines = text.split('\n');
  lines[index] = line;
  return lines.join('\n');
};

/** The index of the first line of `text` that is `line` exactly. */
const lineIndex = (text: string, line: string): number => {
  const index = text.split('\n').indexOf(line);
  expect(index).toBeGreaterThanOrEqual(0);
  return index;
};

/** Parses `before`, then `after`, and checks the tree, then returns whether the second parse was a full one. */
const editParsedInFull = (vendor: VendorSchema, before: string, after: string): boolean | undefined => {
  expect(after).not.toBe(before);
  return expectEditMatchesFullParse(vendor, before, after).getLastStats()?.fullParse;
};

describe('the incremental parser reads free text from block records', () => {
  test('IncrementalParser.ts compares no loc.endLine with loc.startLine', () => {
    const comparison = /loc\.endLine\s*(?:[!=]==?|[<>]=?)\s*[\w.]*loc\.startLine|loc\.startLine\s*(?:[!=]==?|[<>]=?)\s*[\w.]*loc\.endLine/;
    expect(SOURCE).not.toMatch(comparison);
  });

  test('sectionsEndAlike asks for the block record', () => {
    expect(methodText('sectionsEndAlike')).toContain('section.block !== undefined');
  });

  test('statementLines blanks only the lines a block or a joined statement records', () => {
    const text = methodText('statementLines');
    expect(text).toContain('.block');
    expect(text).toContain('.lastLine');
  });

  test('statementLines keeps the lines of a node over several lines that records neither', () => {
    const lines = ['a', 'b', 'c', 'd'];
    const node = (id: string, startLine: number, endLine: number, extra: Pick<ConfigNode, 'block' | 'lastLine'> = {}): ConfigNode => ({
      id,
      type: 'command',
      rawText: id,
      params: id.split(' '),
      words: [],
      children: [],
      source: 'base',
      indent: 0,
      loc: { startLine, endLine },
      ...extra,
    });
    const parser = new IncrementalParser({ vendor: CiscoIOSSchema }) as unknown as {
      statementLines(lines: readonly string[], nodes: readonly ConfigNode[], offset: number): string[];
    };
    // no record: nothing is free text, whatever the node spans
    expect(parser.statementLines(lines, [node('a', 0, 2)], 0)).toEqual(['a', 'b', 'c', 'd']);
    // a joined statement: the lines after its first up to lastLine
    expect(parser.statementLines(lines, [node('a', 0, 0, { lastLine: 2 })], 0)).toEqual(['a', '', '', 'd']);
    // a terminated block: the lines after its first up to loc.endLine, numbered from `offset`
    const block = {
      end: 'delimiter' as const,
      content: 'text' as const,
      delimiter: '^C',
      terminated: true,
      guessed: false,
      head: { start: 0, end: 0 },
    };
    expect(parser.statementLines(lines, [node('a', 10, 12, { block })], 10)).toEqual(['a', '', '', 'd']);
    // a guessed block: only its lines that no statement starts on
    const guessed = { ...block, terminated: false, guessed: true };
    expect(
      parser.statementLines(lines, [node('a', 0, 3, { block: guessed }), node('c', 2, 2)], 0)
    ).toEqual(['a', '', 'c', '']);
  });
});

describe('edits next to free text parse as a full parse does', () => {
  test('an edit on the line after a terminated ^C banner', () => {
    const before = `hostname R1\n!\nbanner motd ^C\nAuthorized access only\n^C\n!\n${interfaces(12)}line vty 0 4\n login\n`;
    const after = replaceLine(before, lineIndex(before, '^C') + 1, 'ip domain-name example.net');
    expect(editParsedInFull(CiscoIOSSchema, before, after)).toBe(false);
  });

  test('an edit on the line after a guessed banner login ^C with statements below', () => {
    const before = `hostname R1\nbanner login ^C\nIOS-XE router\nAuthorized access only\n!\n${interfaces(12)}line vty 0 4\n login\n`;
    for (const at of [lineIndex(before, 'banner login ^C') + 1, lineIndex(before, 'Authorized access only') + 1]) {
      for (const line of ['ip domain-name example.net', 'Edited banner text', ' description edited']) {
        // a guessed banner leaves a parser warning: the document is parsed in full
        expect(editParsedInFull(CiscoIOSSchema, before, replaceLine(before, at, line))).toBe(true);
      }
    }
  });

  test('an edit on the line after an unterminated banner', () => {
    const before = `hostname R1\nbanner motd ^C Authorized access only\n!\n${interfaces(12)}line vty 0 4\n login\n`;
    const at = lineIndex(before, 'banner motd ^C Authorized access only') + 1;
    // an unterminated banner leaves a parser warning: the document is parsed in full
    expect(editParsedInFull(CiscoIOSSchema, before, replaceLine(before, at, 'ip domain-name example.net'))).toBe(true);
    expect(editParsedInFull(CiscoIOSSchema, before, replaceLine(before, at, ' description edited'))).toBe(true);
  });

  test('an edit on the line after a crypto pki certificate chain body ending in quit', () => {
    const before =
      `hostname R1\n!\ncrypto pki certificate chain TP-self-signed-1\n certificate self-signed 01\n` +
      `  3082022B 30820194 A0030201 02020101\n  \tquit\n!\n${interfaces(12)}line vty 0 4\n login\n`;
    const at = lineIndex(before, '  \tquit') + 1;
    expect(editParsedInFull(CiscoIOSSchema, before, replaceLine(before, at, 'ip domain-name example.net'))).toBe(false);
    expect(editParsedInFull(CiscoIOSSchema, before, replaceLine(before, at, ' certificate ca 02'))).toBe(false);
  });

  test('an edit on the line after a PAN-OS set value quoted over two lines', () => {
    const before = [
      'set deviceconfig system hostname fw1',
      'set deviceconfig system login-banner "Authorized access only',
      'Exit now if you are not authorized"',
      'set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.10',
      ...Array.from({ length: 12 }, (_, i) => `set network interface ethernet ethernet1/${i} comment port-${i}`),
    ].join('\n');
    const at = lineIndex(before, 'Exit now if you are not authorized"') + 1;
    // the set layout is parsed in full
    expect(editParsedInFull(getVendor('paloalto-panos'), before, replaceLine(before, at, 'set deviceconfig system timezone UTC'))).toBe(true);
  });
});

describe('every edit inside, before and after free text parses as a full parse does', () => {
  const edits = (text: string): string[] => {
    const lines = text.split('\n');
    const out: string[] = [];
    for (let i = 0; i < lines.length; i++) {
      const with_ = (replacement: string[]): string => [...lines.slice(0, i), ...replacement, ...lines.slice(i + 1)].join('\n');
      const line = lines[i] ?? '';
      out.push(with_(['ip domain-name example.net']), with_([' description edited']), with_([]));
      out.push(with_([line, ' shutdown']), with_([line, 'ntp server 192.0.2.1']), with_([line, '! a comment']));
    }
    return out.filter((edited) => edited !== text);
  };

  const fixtures: Array<[string, VendorSchema, string]> = [
    [
      'IOS banners, a certificate chain and comments',
      CiscoIOSSchema,
      `hostname R1\n!\nbanner motd ^C\nAuthorized access only\nline vty 0 4\n^C\nbanner exec ^C Welcome ^C\n` +
        `! a comment line\n${interfaces(6)}crypto pki certificate chain TP-self-signed-1\n certificate self-signed 01\n` +
        `  3082022B 30820194 A0030201 02020101\n  \tquit\n certificate ca 02\n  AABBCCDD\n!\n${interfaces(6, 6)}` +
        `line vty 0 4\n login\n`,
    ],
    [
      'an Arista banner ended by EOF',
      AristaEOSSchema,
      `hostname R1\n!\nbanner login\nAuthorized access only\ninterface is text\nEOF\n!\n` +
        Array.from({ length: 12 }, (_, i) => `interface Ethernet${i}\n   description port ${i}\n!\n`).join('') +
        `management ssh\n   idle-timeout 10\n`,
    ],
  ];

  for (const [name, vendor, text] of fixtures) {
    test(name, () => {
      expect(new SchemaAwareParser({ vendor }).parse(text).length).toBeGreaterThan(0);
      let incremental = 0;
      for (const after of edits(text)) {
        if (editParsedInFull(vendor, text, after) === false) incremental++;
      }
      // most of these edits are applied by re-parsing a few sections
      expect(incremental).toBeGreaterThan(edits(text).length / 2);
    });
  }
});
