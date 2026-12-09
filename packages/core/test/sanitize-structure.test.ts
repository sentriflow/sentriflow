// The config sanitiser reads free text (banners, certificate bodies) from the blocks the parser
// records on the statements that open them, through the document's line table, and never infers it
// from a node's shape. The outputs below were written with 0.18.0, before the sanitiser read the
// records, and must not change, except that the kept-text column masks the secrets written inside
// kept text.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { ConfigDocument, RuleEngine, sanitizeConfig, type IRule } from '../src/index';
import { inactiveSectionOf } from '../src/parser/SchemaAwareParser';
import { readStructure } from '../src/sanitize/structure';
import type { ConfigNode } from '../src/types/ConfigNode';
import { K1, parsedDocument } from './helpers/every-path';

/** Name, vendor, input, output without kept text, output with kept text. */
const SHAPES: ReadonlyArray<readonly [string, string, string, string, string]> = [
  [
    "delimiter again on the first line",
    "cisco-ios",
    "hostname r1\nbanner motd ^C Authorized ^C more text\nbanner login ^C\nWelcome to r1\n^C\nline vty 0 4\n password 0 S3cret-Example\n",
    "hostname sfhost-1\nbanner motd ^C sftext-1 ^C more text\nbanner login ^C\nsftext-2\n^C\nline vty 0 4\n password 0 sfsecret-1\n",
    "hostname sfhost-1\nbanner motd ^C Authorized ^C more text\nbanner login ^C\nWelcome to r1\n^C\nline vty 0 4\n password 0 sfsecret-1\n",
  ],
  [
    "two banners back to back",
    "cisco-ios",
    "banner motd ^C\nFirst banner\n^C\nbanner login ^C\nSecond banner\n^C\nhostname r1\n",
    "banner motd ^C\nsftext-1\n^C\nbanner login ^C\nsftext-2\n^C\nhostname sfhost-1\n",
    "banner motd ^C\nFirst banner\n^C\nbanner login ^C\nSecond banner\n^C\nhostname sfhost-1\n",
  ],
  [
    "a banner on the last line without a newline",
    "cisco-ios",
    "hostname r1\nbanner motd ^C\nLast words\n^C",
    "hostname sfhost-1\nbanner motd ^C\nsftext-1\n^C",
    "hostname sfhost-1\nbanner motd ^C\nLast words\n^C",
  ],
  [
    "CRLF line endings",
    "cisco-ios",
    "hostname r1\r\nbanner motd ^C\r\nAuthorized users only\r\n^C\r\nenable secret 0 S3cret-Example\r\n",
    "hostname sfhost-1\r\nbanner motd ^C\r\nsftext-1\r\n^C\r\nenable secret 0 sfsecret-1\r\n",
    "hostname sfhost-1\r\nbanner motd ^C\r\nAuthorized users only\r\n^C\r\nenable secret 0 sfsecret-1\r\n",
  ],
  [
    "bare CR line endings",
    "cisco-ios",
    "hostname r1\rbanner motd ^C\rAuthorized users only\r^C\renable secret 0 S3cret-Example\r",
    "hostname sfhost-1\rbanner motd ^C\rsftext-1\r^C\renable secret 0 sfsecret-1\r",
    "hostname sfhost-1\rbanner motd ^C\rAuthorized users only\r^C\renable secret 0 sfsecret-1\r",
  ],
  [
    "a raw Ctrl-C delimiter",
    "cisco-ios",
    "hostname r1\nbanner motd \u0003\nAuthorized users only\n\u0003\nenable secret 0 S3cret-Example\n",
    "hostname sfhost-1\nbanner motd \u0003\nsftext-1\n\u0003\nenable secret 0 sfsecret-1\n",
    "hostname sfhost-1\nbanner motd \u0003\nAuthorized users only\n\u0003\nenable secret 0 sfsecret-1\n",
  ],
  [
    "a guessed end at a line in lower case",
    "cisco-ios",
    "banner motd ^C\nAuthorized Users Only\nhostname r1\nenable secret 0 S3cret-Example\n",
    "banner motd ^C\nAuthorized Users Only\nhostname sfhost-1\nenable secret 0 sfsecret-1\n",
    "banner motd ^C\nAuthorized Users Only\nhostname sfhost-1\nenable secret 0 sfsecret-1\n",
  ],
  [
    "an NX-OS banner with a one-character delimiter",
    "cisco-nxos",
    "banner motd #\nAuthorized users only\n#\nhostname n1\n",
    "banner motd #\nsftext-1\n#\nhostname sfhost-1\n",
    "banner motd #\nAuthorized users only\n#\nhostname sfhost-1\n",
  ],
  [
    "an Arista banner ended by EOF",
    "arista-eos",
    "banner login\nAuthorized users only\nEOF\nhostname a1\n",
    "banner login\nsftext-1\nEOF\nhostname sfhost-1\n",
    "banner login\nAuthorized users only\nEOF\nhostname sfhost-1\n",
  ],
  [
    "an AOS-CX banner ended by a delimiter line",
    "aruba-aoscx",
    "banner motd !\nAuthorized users only\n!\nhostname c1\n",
    "banner motd !\nsftext-1\n!\nhostname sfhost-1\n",
    "banner motd !\nAuthorized users only\n!\nhostname sfhost-1\n",
  ],
  [
    "a certificate chain",
    "cisco-ios",
    "crypto pki certificate chain TP\n certificate ca 01\n  30820122 30820122 30820122 30820122\n  30820122 30820122 30820122 30820122\n  quit\nhostname r1\n",
    "crypto pki certificate chain TP\n certificate ca 01\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  quit\nhostname sfhost-1\n",
    "crypto pki certificate chain TP\n certificate ca 01\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  quit\nhostname sfhost-1\n",
  ],
  [
    "a raw Ctrl-C opener and a line holding the two characters ^C",
    "cisco-ios",
    "banner motd \u0003\nAuthorized users only\nSee you ^C later\n\u0003\nhostname r1\n",
    "banner motd \u0003\nsftext-1\nsftext-2\n\u0003\nhostname sfhost-1\n",
    "banner motd \u0003\nAuthorized users only\nSee you ^C later\n\u0003\nhostname sfhost-1\n",
  ],
  [
    "a certificate whose quit line holds a control character",
    "cisco-ios",
    "crypto pki certificate chain TP\n certificate ca 01\n  30820122 30820122 30820122 30820122\n  quit\u0001\nhostname r1\n",
    "crypto pki certificate chain TP\n certificate ca 01\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  SFsfuUSi4ofWyHyM\nhostname sfhost-1\n",
    "crypto pki certificate chain TP\n certificate ca 01\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  SFsfuUSi4ofWyHyM\nhostname sfhost-1\n",
  ],
  [
    "a ^C opener that never closes, closed by ^ as the parser reads it",
    "cisco-ios",
    "banner motd ^CHello\nworld ^ more words\nhostname r1",
    "banner motd ^Csftext-1\nsftext-2\nhostname sfhost-1",
    "banner motd ^CHello\nworld ^ more words\nhostname sfhost-1",
  ],
  [
    "a letter delimiter followed by an ideographic space",
    "cisco-ios",
    "banner motd A\u3000Welcome\nline two\nAccess granted here\nhostname r1",
    "banner motd sftext-1\nsftext-2\nsftext-3\nhostname sfhost-1",
    "banner motd A\u3000Welcome\nline two\nAccess granted here\nhostname sfhost-1",
  ],
  [
    "a control character before the banner type word",
    "cisco-ios",
    "hostname R1\nbanner \u0001motd ^C\nHello\u0001 world ^C plain words here\nend\n",
    "hostname sfhost-1\nbanner \u0001sftext-1\nsftext-2\nend\n",
    "hostname sfhost-1\nbanner \u0001motd ^C\nHello\u0001 world ^C plain words here\nend\n",
  ],
  [
    "an escape character before the banner type word, with a delimiter after text",
    "cisco-ios",
    "banner \u001bmotd ^C\nWelcome\nBye\u001b ^C internal note\n",
    "banner \u001bsftext-1\nsftext-2\nsftext-3\n",
    "banner \u001bmotd ^C\nWelcome\nBye\u001b ^C internal note\n",
  ],
  [
    "a control character after the Arista banner keyword",
    "arista-eos",
    "banner\u0001 motd\nsecret text\nEOF\nhostname a1\n",
    "banner\u0001 motd\nsftext-1\nsftext-2\nhostname sfhost-1\n",
    "banner\u0001 motd\nsecret sfsecret-1\nEOF\nhostname sfhost-1\n",
  ],
  [
    "a control character at the end of an Arista banner line",
    "arista-eos",
    "banner motd\u0007\nsecret text\nEOF\nhostname a1\n",
    "banner sftext-1\nsftext-2\nsftext-3\nhostname sfhost-1\n",
    "banner motd\u0007\nsecret sfsecret-1\nEOF\nhostname sfhost-1\n",
  ],
  [
    "a control character before an AOS-CX banner type word",
    "aruba-aoscx",
    "banner \u0001motd $\nsecret text\n$\nhostname c1\n",
    "banner \u0001sftext-1\nsftext-2\nsftext-3\nhostname sfhost-1\n",
    "banner \u0001motd $\nsecret sfsecret-1\n$\nhostname sfhost-1\n",
  ],
];

describe('the sanitiser reads the parser free-text records', () => {
  test('structure takes free text from the parser records', () => {
    const source = readFileSync(join(import.meta.dir, '../src/sanitize/structure.ts'), 'utf-8');
    expect(source).not.toContain('opaqueBlocks');
    expect(source).not.toContain('bannerText(');
    // no test of a leaf's line span: a statement that spans lines is not free text by its shape
    expect(source).not.toMatch(/children\.length\s*===\s*0/);
    expect(source).not.toMatch(/endLine\s*>/);
    expect(source).toContain('lineTable()');
    expect(source).toContain('.block');
  });

  for (const [name, vendorId, input, plain, kept] of SHAPES) {
    test(`${name}: sanitised as at 0.18.0, with and without kept text`, () => {
      expect(sanitizeConfig(input, { vendorId }).text).toBe(plain);
      expect(sanitizeConfig(input, { vendorId, keepText: true }).text).toBe(kept);
    });
  }

  test('a long first line opened by a raw Ctrl-C: the last line is sanitised as at 0.18.0', () => {
    const input = `${' '.repeat(12000)}banner motd \u0003 ${'B'.repeat(6000)}\nWorld\nmore ^C text \u0003\nhostname r1\n`;
    const plain = sanitizeConfig(input, { vendorId: 'cisco-ios' }).text.split('\n');
    const kept = sanitizeConfig(input, { vendorId: 'cisco-ios', keepText: true }).text.split('\n');
    // a raw Ctrl-C opens the banner: the two characters ^C do not close it on the last line
    expect(plain.slice(1)).toEqual(['sftext-1', 'sftext-2 \u0003', 'hostname sfhost-1', '']);
    expect(kept.slice(1)).toEqual(['World', 'more ^C text \u0003', 'hostname sfhost-1', '']);
  });

  test('a control character inside a certificate keyword: the body and the quit line are masked as hex', () => {
    // 0.18.0 read no definition on that line and masked the body as text, so it showed with kept text;
    // the parser's record makes it a certificate body, masked in both modes
    const input = 'crypto pki certificate chain TP\n certificate\u0001 ca 01\n  3082AB01 FFEE0102 03040506 0708090A\n  quit\nhostname r1\n';
    const masked = 'crypto pki certificate chain TP\n certificate\u0001 ca 01\n  5f5f5f5f A08FF49B 6F772632 716C4306\n  SFsfuUSi4ofWyHyM\nhostname sfhost-1\n';
    expect(sanitizeConfig(input, { vendorId: 'cisco-ios' }).text).toBe(masked);
    expect(sanitizeConfig(input, { vendorId: 'cisco-ios', keepText: true }).text).toBe(masked);
  });

  test('a document without text has no free-text lines, whatever its nodes span', () => {
    const leaf: ConfigNode = {
      id: 'banner motd ^C',
      type: 'command',
      rawText: 'banner motd ^C\nWelcome\n^C',
      params: ['banner', 'motd', '^C'],
      words: [],
      children: [],
      source: 'base',
      loc: { startLine: 0, endLine: 2 },
      indent: 0,
    };
    const structure = readStructure(ConfigDocument.of([leaf]), ['banner motd ^C', 'Welcome', '^C'], false);
    expect(structure.opaque.size).toBe(0);
    expect(structure.parents.get(0)).toEqual([]);
  });
});

describe('a statement after a banner closing delimiter on the same line', () => {
  /** Name, vendor, input, output without kept text, output with kept text. */
  const TRAILERS: ReadonlyArray<readonly [string, string, string, string, string]> = [
    [
      'the ^C delimiter',
      'cisco-ios',
      'banner motd ^C\nWelcome\n^C enable secret S3cret-Example\nhostname r1\n',
      'banner motd ^C\nsftext-1\n^C enable secret sfsecret-1\nhostname sfhost-1\n',
      'banner motd ^C\nWelcome\n^C enable secret sfsecret-1\nhostname sfhost-1\n',
    ],
    [
      'a raw Ctrl-C delimiter',
      'cisco-ios',
      'banner motd \u0003\nWelcome\n\u0003 enable secret S3cret-Example\nhostname r1\n',
      'banner motd \u0003\nsftext-1\n\u0003 enable secret sfsecret-1\nhostname sfhost-1\n',
      'banner motd \u0003\nWelcome\n\u0003 enable secret sfsecret-1\nhostname sfhost-1\n',
    ],
    [
      'a one-character delimiter',
      'cisco-ios',
      'banner login #\nhello\n# username admin password 0 S3cret-Example\n',
      'banner login #\nsftext-1\n# username admin password 0 sfsecret-1\n',
      'banner login #\nhello\n# username admin password 0 sfsecret-1\n',
    ],
    [
      'a one-character delimiter on NX-OS',
      'cisco-nxos',
      'banner motd #\nhello\n# password S3cret-Example\n',
      'banner motd #\nsftext-1\n# password sfsecret-1\n',
      'banner motd #\nhello\n# password sfsecret-1\n',
    ],
    [
      'a delimiter after text on the last line',
      'cisco-ios',
      'banner motd ^C\nWelcome\nBye ^C username admin password 0 S3cret-Example\n',
      'banner motd ^C\nsftext-1\nsftext-2 ^C username admin password 0 sfsecret-1\n',
      'banner motd ^C\nWelcome\nBye ^C username admin password 0 sfsecret-1\n',
    ],
    // the parser and the first line's own reading disagree on the delimiter: the text runs to the
    // further of the two ends, and with kept text the statement after the parser's delimiter is read
    [
      'a ^C opener closed by ^ as the parser reads it',
      'cisco-ios',
      'banner motd ^CHello\nworld^ enable secret S3cret-Example\nhostname r1',
      'banner motd ^Csftext-1\nsftext-2\nhostname sfhost-1',
      'banner motd ^CHello\nworld^ enable secret sfsecret-1\nhostname sfhost-1',
    ],
    [
      'a letter delimiter followed by an ideographic space',
      'cisco-ios',
      'banner motd A\u3000Welcome\nline two\nAccess enable secret S3cret-Example\nhostname r1',
      'banner motd sftext-1\nsftext-2\nsftext-3\nhostname sfhost-1',
      'banner motd A\u3000Welcome\nline two\nAccess enable secret sfsecret-1\nhostname sfhost-1',
    ],
  ];

  for (const [name, vendorId, input, plain, kept] of TRAILERS) {
    test(`${name}: the statement is read as one, with and without kept text`, () => {
      const without = sanitizeConfig(input, { vendorId }).text;
      const withText = sanitizeConfig(input, { vendorId, keepText: true }).text;
      expect(without).toBe(plain);
      expect(withText).toBe(kept);
      expect(without).not.toContain('S3cret-Example');
      expect(withText).not.toContain('S3cret-Example');
    });
  }
});

describe('Junos detached statements in a whole secret value', () => {
  const vendorId = 'juniper-junos';
  const echo: IRule = {
    id: 'T-ECHO-DETACHED-RENDER',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (node) => ({
      passed: false, message: node.id, ruleId: 'T-ECHO-DETACHED-RENDER', nodeId: node.id, level: 'warning', loc: node.loc,
    }),
  };
  const expectDetached = (text: string, value: string, activeLines: number[]): void => {
    const doc = parsedDocument(vendorId, text);
    const child = doc.inactive[0];
    expect(doc.inactive).toHaveLength(1);
    expect(child?.loc.startLine).toBe(2);
    expect(child?.id).toBe(`inactive: ${value}`);
    if (!child) throw new Error('Missing detached child');
    expect(inactiveSectionOf(child)).toBe(doc.roots[0]?.children[0]);
    expect(doc.parentOf(child)).toBeUndefined();
    expect(new RuleEngine().run(doc, [echo]).map(({ loc }) => loc?.startLine)).toEqual(activeLines);
  };

  for (const keepText of [false, true]) {
    test(`preserves the actual detached marker and masks its whole value (keepText=${keepText})`, () => {
      const source = ['system {', '    secret {', `        inactive: ${K1};`, '    }', '}'];
      const expected = ['system {', '    secret {', '        inactive: sfsecret-1;', '    }', '}'];
      for (const eol of ['\n', '\r\n']) {
        const input = source.join(eol);
        expectDetached(input, K1, [0, 1]);
        const result = sanitizeConfig(input, { vendorId, keepText });
        expect(result.text).toBe(expected.join(eol));
        expect(result.spans).toEqual([{ line: 2, start: 18, end: 28, category: 'secret' }]);
        expectDetached(result.text, 'sfsecret-1', [0, 1]);
        const replay = sanitizeConfig(result.text, { vendorId, keepText });
        expect(replay.text).toBe(result.text);
        expect(replay.spans).toEqual([]);
      }
    });

    test(`preserves the parsed separator and indentation of a detached marker (keepText=${keepText})`, () => {
      const wrap = (value: string): string =>
        ['system {', '    secret {', `       \u00a0inactive:\u00a0${value};`, '    }', '}'].join('\n');
      const input = wrap(K1);
      expectDetached(input, K1, [0, 1]);
      const result = sanitizeConfig(input, { vendorId, keepText });
      expect(result.text).toBe(wrap('sfsecret-1'));
      expect(result.spans).toEqual([{ line: 2, start: 18, end: 28, category: 'secret' }]);
      expectDetached(result.text, 'sfsecret-1', [0, 1]);
      const replay = sanitizeConfig(result.text, { vendorId, keepText });
      expect(replay.text).toBe(result.text);
      expect(replay.spans).toEqual([]);
    });

    test(`preserves the separator after parser-stripped controls (keepText=${keepText})`, () => {
      for (const [separator, value] of [
        ['\u0001 ', K1],
        ['\u007f\u00a0', K1],
        ['\u0001\u000b\u00a0', K1],
        ['\u000b\u00a0', K1],
        ['\u000c\u00a0', K1],
        ['\u000b\u0001\u00a0', K1],
        ['\u000b\u00a0', `\u0001${K1}`],
      ] as const) {
        const wrap = (body: string): string =>
          ['system {', '    secret {', `        inactive:${separator}${body};`, '    }', '}'].join('\n');
        const input = wrap(value);
        expectDetached(input, K1, [0, 1]);
        const result = sanitizeConfig(input, { vendorId, keepText });
        expect(result.text).toBe(wrap('sfsecret-1'));
        const start = 17 + separator.length;
        expect(result.spans).toEqual([{ line: 2, start, end: start + 10, category: 'secret' }]);
        expectDetached(result.text, 'sfsecret-1', [0, 1]);
        const replay = sanitizeConfig(result.text, { vendorId, keepText });
        expect(replay.text).toBe(result.text);
        expect(replay.spans).toEqual([]);
      }
    });

    test(`preserves only the source-owned detached marker when its value repeats (keepText=${keepText})`, () => {
      const wrap = (value: string, reference: string): string =>
        ['system {', '    secret {', `        inactive: ${value};`, '    }', `    reference ${reference};`, '}'].join('\n');
      const input = wrap(`inactive: ${K1}`, 'inactive:');
      expectDetached(input, `inactive: ${K1}`, [0, 1, 4]);
      const result = sanitizeConfig(input, { vendorId, keepText });
      expect(result.text).toBe(wrap('sfsecret-1 sfsecret-2', 'sfsecret-1'));
      expect(result.spans).toEqual([
        { line: 2, start: 18, end: 28, category: 'secret' },
        { line: 2, start: 29, end: 39, category: 'secret' },
        { line: 4, start: 14, end: 24, category: 'secret' },
      ]);
      expectDetached(result.text, 'sfsecret-1 sfsecret-2', [0, 1, 4]);
      const replay = sanitizeConfig(result.text, { vendorId, keepText });
      expect(replay.text).toBe(result.text);
      expect(replay.spans).toEqual([]);
    });
  }
});
