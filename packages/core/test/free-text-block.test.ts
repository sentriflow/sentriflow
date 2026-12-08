// packages/core/test/free-text-block.test.ts
//
// One reader of free-text syntax: the parser finds banners and certificates in
// parser/freeText.ts and records each on the statement that opens it, and the
// sanitiser reads a banner's own line with the same delimiter rule.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument } from '../src/engine/document';
import { bannerText, freeTextOf, readFreeTextBlock, type FreeTextBlock } from '../src/parser/freeText';
import { LineSearch } from '../src/parser/lineSearch';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { VendorSchema } from '../src/parser/VendorSchema';
import { AristaEOSSchema } from '../src/parser/vendors/arista-eos';
import { ArubaAOSCXSchema } from '../src/parser/vendors/aruba-aoscx';
import { ArubaAOSSwitchSchema } from '../src/parser/vendors/aruba-aosswitch';
import { CiscoIOSSchema } from '../src/parser/vendors/cisco-ios';
import { JuniperJunOSSchema } from '../src/parser/vendors/juniper-junos';
import type { ConfigNode } from '../src/types/ConfigNode';

const parse = (text: string, vendor: VendorSchema = CiscoIOSSchema): ConfigNode[] => new SchemaAwareParser({ vendor }).parse(text);
const nodes = (roots: readonly ConfigNode[]): ConfigNode[] =>
  roots.flatMap((n) => (n.type === 'virtual_root' ? nodes(n.children) : [n, ...nodes(n.children)]));
const opener = (text: string, vendor: VendorSchema = CiscoIOSSchema): ConfigNode | undefined => nodes(parse(text, vendor)).find((n) => n.block);

/** The reader at line `at` of `text`, as the parser calls it. */
const read = (vendor: VendorSchema, text: string, at = 0) => {
  const lines = text.split('\n');
  return readFreeTextBlock(vendor, lines, at, (lines[at] ?? '').search(/\S|$/), new LineSearch(lines));
};

describe('one free-text reader', () => {
  test('the parser and the sanitiser read a delimiter alike', () => {
    const delimited: Array<[VendorSchema, string, string]> = [
      [CiscoIOSSchema, 'banner motd ^C\nAuthorized access only\n^C', '^C'],
      [CiscoIOSSchema, 'banner motd \u0003\nAuthorized access only\n\u0003', '^C'],
      [CiscoIOSSchema, 'banner login #\nAuthorized access only\n#', '#'],
      [CiscoIOSSchema, 'banner exec %text%', '%'],
      [CiscoIOSSchema, 'banner motd Authorized access only', ''],
      [ArubaAOSCXSchema, 'banner motd !\nAuthorized access only\n!', '!'],
      [ArubaAOSSwitchSchema, 'banner motd "say \\"hi\\""', '"'],
    ];
    for (const [vendor, text, delimiter] of delimited) {
      const line = text.split('\n')[0] ?? '';
      expect(read(vendor, text)?.block.delimiter).toBe(delimiter);
      // the sanitiser reads the line as written: a raw Ctrl-C is the delimiter the parser names `^C`
      expect(bannerText(line)?.delimiter.replace('\u0003', '^C')).toBe(delimiter);
    }
    // a terminator line ends the block, not a delimiter on the statement's line: the sanitiser reads none there
    const eof = read(AristaEOSSchema, 'banner login\nAuthorized access only\nEOF');
    expect(eof?.block).toMatchObject({ end: 'terminator', content: 'text', delimiter: 'EOF', terminated: true });
    expect(bannerText('banner login')?.delimiter).toBe('');
    const chain = 'crypto pki certificate chain TP\n certificate ca 01\n  30820122 30820122 30820122 30820122\n  quit';
    const cert = read(CiscoIOSSchema, chain, 1);
    expect(cert?.block).toMatchObject({ end: 'terminator', content: 'hex', delimiter: 'quit', terminated: true, tailEnd: 0 });
    expect(cert?.endIndex).toBe(3);
    expect(bannerText(' certificate ca 01')).toBeUndefined();
    // the set form has no block in the parser (a statement of its own); the sanitiser reads its quote
    expect(read(JuniperJunOSSchema, 'set system login banner pre-login "x"')).toBeUndefined();
    expect(bannerText('set system login banner pre-login "x"')?.delimiter).toBe('"');
  });

  test('freeTextOf gives the text between the delimiters', () => {
    const empty = opener('banner motd ^C^C\n');
    expect(empty?.block).toMatchObject({ delimiter: '^C', terminated: true, head: { start: 14, end: 14 } });
    expect(empty && freeTextOf(empty)).toBe('');
    const two = opener('banner motd ^CLine one\nLine two^C\nhostname r1\n');
    expect(two?.block).toMatchObject({ head: { start: 14, end: 22 }, tailEnd: 8 });
    expect(two && freeTextOf(two)).toBe('Line one\nLine two');
    const asa = opener('banner motd Authorized access only\n');
    expect(asa?.block).toMatchObject({ delimiter: '', terminated: true });
    expect(asa && freeTextOf(asa)).toBe('Authorized access only');
    const command = nodes(parse('hostname r1\n'))[0];
    expect(command && freeTextOf(command)).toBeUndefined();
    // whole lines between delimiters alone on their lines; a terminator line is not text
    const lines = opener('banner motd ^C\n  Line one\n\n  Line two\n^C\n');
    expect(lines && freeTextOf(lines)).toBe('  Line one\n\n  Line two');
    const eof = opener('banner login\nLine one\nEOF\n', AristaEOSSchema);
    expect(eof && freeTextOf(eof)).toBe('Line one');
    expect(eof?.block?.head).toEqual({ start: 12, end: 12 });
    // a certificate's serial is part of its statement, not of the hex text
    const chain = 'crypto pki certificate chain TP\n certificate ca 01\n  30820122 30820122 30820122 30820122\n  quit\n';
    for (const opening of [' certificate ca 01', ' certificate self-signed 01', ' certificate 02']) {
      const cert = opener(chain.replace(' certificate ca 01', opening));
      expect(cert?.id).toBe(opening.trim());
      expect(cert?.block).toMatchObject({ end: 'terminator', content: 'hex', delimiter: 'quit', head: { start: opening.length, end: opening.length } });
      expect(cert && freeTextOf(cert)).toBe('  30820122 30820122 30820122 30820122');
    }
    // the escape rule of the vendor holds: an escaped delimiter is text
    const escaped = opener('banner motd "say \\"hi\\""\n', ArubaAOSSwitchSchema);
    expect(escaped && freeTextOf(escaped)).toBe('say \\"hi\\"');
  });

  const CASES: Record<string, { lf: string; rawText: Record<'lf' | 'crlf' | 'ctrlc' | 'cr', string[]> }> = {
    // the delimiter again on the first line closes the banner there: what follows it is not text
    again: {
      lf: 'banner motd ^C text ^C more\nhostname r1\n',
      rawText: {
        lf: ['banner motd ^C text ^C more', 'hostname r1'],
        crlf: ['banner motd ^C text ^C more\r', 'hostname r1\r'],
        ctrlc: ['banner motd \u0003 text \u0003 more', 'hostname r1'],
        cr: ['banner motd ^C text ^C more\rhostname r1\r'],
      },
    },
    backToBack: {
      lf: 'banner motd ^C\nLine one\n^C\nbanner login ^C\nLine two\n^C\nhostname r1\n',
      rawText: {
        lf: ['banner motd ^C\nLine one\n^C', 'banner login ^C\nLine two\n^C', 'hostname r1'],
        crlf: ['banner motd ^C\r\nLine one\r\n^C\r', 'banner login ^C\r\nLine two\r\n^C\r', 'hostname r1\r'],
        ctrlc: ['banner motd \u0003\nLine one\n\u0003', 'banner login \u0003\nLine two\n\u0003', 'hostname r1'],
        cr: ['banner motd ^C\rLine one\r^C\rbanner login ^C\rLine two\r^C\rhostname r1\r'],
      },
    },
    lastLine: {
      lf: 'hostname r1\nbanner motd ^CBye^C',
      rawText: {
        lf: ['hostname r1', 'banner motd ^CBye^C'],
        crlf: ['hostname r1\r', 'banner motd ^CBye^C'],
        ctrlc: ['hostname r1', 'banner motd \u0003Bye\u0003'],
        cr: ['hostname r1\rbanner motd ^CBye^C'],
      },
    },
    lastMulti: {
      lf: 'hostname r1\nbanner motd ^C\nText\n^C',
      rawText: {
        lf: ['hostname r1', 'banner motd ^C\nText\n^C'],
        crlf: ['hostname r1\r', 'banner motd ^C\r\nText\r\n^C'],
        ctrlc: ['hostname r1', 'banner motd \u0003\nText\n\u0003'],
        cr: ['hostname r1\rbanner motd ^C\rText\r^C'],
      },
    },
  };

  /** What a parse says of its blocks and lines, without offsets (a raw Ctrl-C is one character, `^C` two). */
  const reading = (text: string) => {
    const roots = parse(text);
    const doc = ConfigDocument.from({ roots, text, vendor: CiscoIOSSchema });
    const table = doc.lineTable();
    if (!table) throw new Error('no line table');
    return {
      blocks: nodes(roots)
        .filter((n) => n.block)
        .map((n) => {
          const { head: _head, tailEnd: _tail, ...rest } = n.block as FreeTextBlock;
          return { loc: n.loc, ...rest, text: freeTextOf(n) };
        }),
      kinds: Array.from({ length: table.count }, (_, i) => table.kind(i)),
    };
  };

  test('block ends are the same on LF, CRLF, bare CR and raw Ctrl-C text', () => {
    for (const [name, c] of Object.entries(CASES)) {
      const variants = {
        lf: c.lf,
        crlf: c.lf.replace(/\n/g, '\r\n'),
        ctrlc: c.lf.replace(/\^C/g, '\u0003'),
        cr: c.lf.replace(/\n/g, '\r'),
      };
      const lf = reading(variants.lf);
      expect(lf.blocks.length).toBeGreaterThan(0);
      expect(reading(variants.crlf)).toEqual(lf);
      expect(reading(variants.ctrlc)).toEqual(lf);
      // a bare CR ends a line where the sanitiser reads the text: it hands the parser the lines joined by `\n`
      expect(reading(variants.cr.split(/\r\n|\r|\n/).join('\n'))).toEqual(lf);
      // rawText is what it was in 0.18.0; the parser alone splits lines at `\n` only
      for (const [variant, text] of Object.entries(variants)) {
        const raw = nodes(parse(text)).map((n) => n.rawText);
        expect({ name, variant, raw }).toEqual({ name, variant, raw: c.rawText[variant as keyof typeof variants] });
      }
    }
  });

  test('the delimiter again on the first line, back-to-back banners and a banner on the last line without a newline', () => {
    const again = reading(CASES['again']?.lf ?? '');
    expect(again.blocks).toEqual([
      { loc: { startLine: 0, endLine: 0 }, end: 'delimiter', content: 'text', delimiter: '^C', terminated: true, guessed: false, text: ' text ' },
    ]);
    expect(again.kinds).toEqual(['statement', 'statement', 'blank']);

    const back = reading(CASES['backToBack']?.lf ?? '');
    expect(back.blocks.map((b) => [b.loc, b.delimiter, b.terminated, b.text])).toEqual([
      [{ startLine: 0, endLine: 2 }, '^C', true, 'Line one'],
      [{ startLine: 3, endLine: 5 }, '^C', true, 'Line two'],
    ]);
    expect(back.kinds).toEqual(['statement', 'free-text', 'free-text', 'statement', 'free-text', 'free-text', 'statement', 'blank']);

    const last = reading(CASES['lastLine']?.lf ?? '');
    expect(last.blocks.map((b) => [b.loc, b.terminated, b.text])).toEqual([[{ startLine: 1, endLine: 1 }, true, 'Bye']]);
    expect(last.kinds).toEqual(['statement', 'statement']);

    const multi = reading(CASES['lastMulti']?.lf ?? '');
    expect(multi.blocks.map((b) => [b.loc, b.terminated, b.text])).toEqual([[{ startLine: 1, endLine: 3 }, true, 'Text']]);
    expect(multi.kinds).toEqual(['statement', 'statement', 'free-text', 'free-text']);
  });

  test('a word right after the banner keyword is one line of text, whatever letter or digit starts it', () => {
    // the ends of each range a word starts with: a digit, an upper-case and a lower-case letter
    for (const word of ['0800', '9am', 'Authorized', 'Zone', 'authorized', 'zone']) {
      const text = `banner motd ${word} maintenance window\nhostname r1\n`;
      expect({ word, delimiter: read(CiscoIOSSchema, text)?.block.delimiter }).toEqual({ word, delimiter: '' });
      expect({ word, delimiter: bannerText(`banner motd ${word} maintenance window`)?.delimiter }).toEqual({ word, delimiter: '' });
      expect({ word, statement: nodes(parse(text)).some((n) => n.id === 'hostname r1') }).toEqual({ word, statement: true });
    }
    // one character before a space is a delimiter, a letter or a digit too
    for (const delimiter of ['0', '9', 'A', 'Z', 'a', 'z']) {
      expect({ delimiter, read: read(CiscoIOSSchema, `banner motd ${delimiter} text ${delimiter}\n`)?.block.delimiter }).toEqual({ delimiter, read: delimiter });
    }
  });

  test('a banner opened on the last line of a guessed text is not guessed again', () => {
    // `banner login #` holds nothing after its delimiter and has no end: its text is guessed, up to the line
    // before `hostname`; the banner opened on its last line is read as written
    const roots = nodes(parse('banner login #\nAuthorized access only\n  BANNER EXEC ^C\nhostname r1\n'));
    expect(roots.find((n) => n.id === 'banner login #')?.block).toMatchObject({ guessed: true, terminated: false });
    expect(roots.find((n) => n.id === 'BANNER EXEC ^C')?.block).toMatchObject({ guessed: false, terminated: false });
  });
});
