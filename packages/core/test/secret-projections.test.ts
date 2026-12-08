// packages/core/test/secret-projections.test.ts
//
// One reading of each line's secrets, and every masking output a projection of it. Masking is
// security behaviour: a character inside a secret span must not survive in the masked text, the
// masked words, the value offset or the pieces a message is masked by, on any line of the fixtures
// and of the planted secrets, each read with the context its tree gives it.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { RuleEngine, SchemaAwareParser, getVendor, isValidVendor, sanitizeConfig, type IRule } from '../src';
import type { SecretLineContext } from '../src';
import { EVERY_QUOTE_READING, LEXER_READING, type SecretSpan, secretSpans } from '../src/engine/secrets/spans';
import { lineSecretContexts, nestedSecretLines } from '../src/engine/secrets/contexts';
import { SECRET_MASK, maskMessage, maskPieces, maskSecretText, maskSecretWords, secretValueOffset, spanPieces } from '../src/engine/secrets/project';
import { STORAGE_WORDS, isKeyword } from '../src/engine/secrets/keywords';
import { plantedCases } from '../../../scripts/corpus/mask-cases';

const SECRETS = join(import.meta.dir, '..', 'src', 'engine', 'secrets');
const FIXTURES = join(import.meta.dir, 'fixtures');

/** The characters between the pieces of a word (as `PIECE_SPLIT` in keywords.ts). */
const SEPARATOR = /[\s"'`\\;,{}[\]()<>=]/;

interface Line {
  where: string;
  line: string;
  context: SecretLineContext;
}

/** Each line a node starts on, with the context its tree gives it. */
const linesOf = (where: string, vendor: string, text: string): Line[] => {
  const nodes = new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);
  const lines = text.split('\n').map((l) => l.replace(/\r$/, ''));
  const nested = nestedSecretLines(nodes);
  const out: Line[] = [];
  for (const [index, scope] of lineSecretContexts(nodes)) {
    const line = lines[index];
    if (line === undefined) continue;
    const context: SecretLineContext = { snmp: scope.snmp, nested: nested.has(index), ...(scope.whole ? { whole: true } : {}) };
    out.push({ where: `${where}:${index + 1}`, line, context });
  }
  return out;
};

/** Every line of the fixtures and of 2,000 planted cases. */
const LINES: readonly Line[] = (() => {
  const out: Line[] = [];
  for (const rel of [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })].sort()) {
    const vendor = rel.split('/')[0] ?? '';
    if (isValidVendor(vendor)) out.push(...linesOf(rel, vendor, readFileSync(join(FIXTURES, rel), 'utf8')));
  }
  let n = 0;
  for (const c of plantedCases(19, 2000)) out.push(...linesOf(`planted ${c.family} ${c.shape} #${n++}`, c.parseAs, c.text));
  return out;
})();

/** The runs of characters between separators in `start`..`end` of `line`. */
const runsIn = (line: string, start: number, end: number): Array<[number, number]> => {
  const runs: Array<[number, number]> = [];
  let i = start;
  while (i < end) {
    while (i < end && SEPARATOR.test(line[i] ?? '')) i++;
    let j = i;
    while (j < end && !SEPARATOR.test(line[j] ?? '')) j++;
    if (j > i) runs.push([i, j]);
    i = j;
  }
  return runs;
};

const count = (text: string, part: string): number => {
  let n = 0;
  for (let at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) n++;
  return n;
};

/**
 * Whether the text of `start`..`end` of `line` survives in `out`, a masked form of the line: `out` holds
 * it more often than the line does outside that range. A mask never makes text (a part holding `*` is
 * not asked about), so a part that is shown more often than the rest of the line holds it is shown here.
 */
const survives = (line: string, out: string, start: number, end: number): boolean => {
  const part = line.slice(start, end);
  if (part.includes('*')) return false;
  const rest = `${line.slice(0, start)}\u0000${line.slice(end)}`;
  return count(out, part) > count(rest, part);
};

/** The runs of a span the word projection hides: all of a blob, URL password or XML element; else each piece it masks messages by. */
const hiddenRuns = (line: string, span: SecretSpan, pieces: ReadonlySet<string>): Array<[number, number]> => {
  const runs = runsIn(line, span.start, span.end);
  if (span.kind !== 'value' && span.kind !== 'community') return runs;
  return runs.filter(([a, b]) => pieces.has(line.slice(a, b).toLowerCase()));
};

/** Words that are never a value, and placeholders a sanitiser leaves. */
const NEVER_SECRET: ReadonlySet<string> = new Set(['key', 'community', 'passphrase', 'auth', 'priv', 'redacted', 'removed', 'hidden', 'sanitized', 'sanitised']);

/**
 * Whether the word masker may leave a piece of a value shown, by the allowances its design states: shorter
 * than three characters, a number shorter than four digits, a keyword or a word that is never a value, a
 * placeholder (`xxx`, `***`), or a storage word (`cipher`) after the value's first word.
 */
const mayShow = (piece: string, later: boolean): boolean =>
  piece.length < 3 ||
  /^\d{1,3}$/.test(piece) ||
  isKeyword(piece) ||
  NEVER_SECRET.has(piece) ||
  /^(?:x{3,}|\*+)$/.test(piece) ||
  (later && STORAGE_WORDS.has(piece));

const isHigh = (c: number): boolean => c >= 0xd800 && c <= 0xdbff;
const isLow = (c: number): boolean => c >= 0xdc00 && c <= 0xdfff;
const splitsPair = (line: string, at: number): boolean => at > 0 && at < line.length && isHigh(line.charCodeAt(at - 1)) && isLow(line.charCodeAt(at));

describe('one span function behind every masking output', () => {
  test('one finder', () => {
    const files = [...new Glob('*.ts').scanSync({ cwd: SECRETS })].sort();
    expect(files).toContain('spans.ts');
    for (const file of files) {
      const source = readFileSync(join(SECRETS, file), 'utf8');
      // the keyword tables' finder is called in spans.ts only
      if (file !== 'spans.ts') expect([file, /\bfindValues\s*\(/.test(source)]).toEqual([file, false]);
    }
    for (const file of ['project.ts', 'secretIndex.ts']) {
      const source = readFileSync(join(SECRETS, file), 'utf8');
      // the projections take the secrets of a line from the one finder, and read no words or keywords of their own
      expect([file, /\blineSecrets\(/.test(source)]).toEqual([file, true]);
      for (const name of ['findValues', 'hasValue', 'tokenize', 'tokenizeOpeningEveryQuote', 'hasQuoteInWord', 'isKeyword', 'valueAfter', 'STORAGE_WORDS', 'AUTH_ALGORITHMS', 'PRIV_ALGORITHMS']) {
        expect([file, name, new RegExp(`\\b${name}\\b`).test(source)]).toEqual([file, name, false]);
      }
    }
  });

  test('the lines checked hold many spans of every kind', () => {
    const kinds = new Map<string, number>();
    for (const { line, context } of LINES) for (const s of secretSpans(line, context)) kinds.set(s.kind, (kinds.get(s.kind) ?? 0) + 1);
    for (const kind of ['value', 'community', 'blob', 'url-password', 'xml']) expect([kind, (kinds.get(kind) ?? 0) > 0]).toEqual([kind, true]);
    expect([...kinds.values()].reduce((a, b) => a + b, 0)).toBeGreaterThan(2000);
    expect(LINES.some(({ context }) => context.whole === true)).toBe(true);
  });

  test('no character inside a span survives in any projection', () => {
    const failures: string[] = [];
    for (const { where, line, context } of LINES) {
      const spans = secretSpans(line, context);
      const first = spans[0];
      if (!first) continue;
      const text = maskSecretText(line, context);
      const words = maskSecretWords(line, context);
      const pieces = spanPieces(line, spans);
      const held = new Set(pieces);
      const messages = maskPieces(line, held);
      const offset = secretValueOffset(line, context);
      if (offset < 0 || offset > first.start) failures.push(`${where} O`);
      for (const span of spans) {
        for (const [a, b] of runsIn(line, span.start, span.end)) if (survives(line, text, a, b)) failures.push(`${where} T`);
        for (const [a, b] of hiddenRuns(line, span, held)) {
          if (survives(line, words, a, b)) failures.push(`${where} W`);
          // a message masked by the pieces of the line's spans hides what the word projection hides
          if ((span.kind === 'value' || span.kind === 'community') && survives(line, messages, a, b)) failures.push(`${where} pieces`);
        }
        // each piece of a value is one the spans give a message to be masked by (and so one the word
        // projection masks), unless it is one the word masker lets through by design
        if (span.kind === 'value' || span.kind === 'community') {
          for (const [a, b] of runsIn(line, span.start, span.end)) {
            const piece = line.slice(a, b).toLowerCase();
            if (held.has(piece)) continue;
            if (span.word === true) failures.push(`${where} word piece`);
            else if (!mayShow(piece, span.later === true)) failures.push(`${where} piece let through`);
          }
        }
      }
      if (!text.includes(SECRET_MASK)) failures.push(`${where} T unmasked`);
    }
    expect(failures.slice(0, 20)).toEqual([]);
  });

  test('the word projection masks each value piece the pieces of a message hold, and no more of a value', () => {
    // a value word long enough to be a secret is both masked and a message piece; `RO` after a default name is neither
    const line = 'snmp-server community S3cret-Example RO 99';
    const spans = secretSpans(line);
    expect(spanPieces(line, spans)).toEqual(['s3cret-example']);
    expect(maskSecretWords(line)).toBe(`snmp-server community ${SECRET_MASK} RO 99`);
    expect(maskSecretText('snmp-server community public RO 99')).toBe(`snmp-server community public ${SECRET_MASK}`);
    expect(secretValueOffset('snmp-server community public RO 99')).toBe('snmp-server community public '.length);
  });

  test('a span never splits a surrogate pair', () => {
    let astral = 0;
    for (const { where, line, context } of LINES) {
      if (!/[\ud800-\udbff]/.test(line)) continue;
      astral++;
      for (const span of secretSpans(line, context)) {
        for (const at of [span.start, span.end, span.tail ?? span.end]) expect([where, at, splitsPair(line, at)]).toEqual([where, at, false]);
      }
    }
    expect(astral).toBeGreaterThan(0);
  });

  test('a tail reaches over the Junos marker and a closing tag a blob runs over, never into the span', () => {
    const marker = '    authentication-key "$9$abcDEFghiJKL"; ## SECRET-DATA';
    const [junos] = secretSpans(marker);
    expect(junos && marker.slice(junos.start, junos.end)).toBe('$9$abcDEFghiJKL');
    expect(junos?.tail).toBe(marker.length);
    expect(maskSecretWords(marker)).toBe(`    authentication-key "${SECRET_MASK}"; ## ${SECRET_MASK}`);
    const tag = '<phash>$1$abcdefgh$ijklmnopqrstuv</phash>';
    const [xml] = secretSpans(tag);
    expect(xml && tag.slice(xml.start, xml.end)).toBe('$1$abcdefgh$ijklmnopqrstuv');
    expect(xml?.tail).toBe(tag.length);
    expect(maskSecretWords(tag)).toBe(`<phash>${SECRET_MASK}`);
    expect(maskSecretText(tag)).toBe(`<phash>${SECRET_MASK}`);
  });
});

/** Statements whose secret was shown up to 0.17.0 when the name before it held a quote inside a word (`N`). */
const QUOTE_LINES: readonly string[] = [
  ' local-user N password simple S',
  ' local-user N password cipher S',
  'snmp-agent usm-user v3 N authentication-mode sha S',
  'username N secret 0 S',
  'username N password 0 S',
  'username N privilege 15 password 7 S',
  'snmp-server user N grp v3 auth sha S priv aes 128 T',
  'username N password 0 S role network-admin',
  'snmp-server user N network-admin auth sha S priv aes-128 T',
  'username N privilege 15 secret 0 S',
  'set system login user N authentication plain-text-password-value S',
  'set snmp v3 usm local-engine user N authentication-sha authentication-password S',
  'set protocols bgp group N authentication-key S',
  'set mgt-config users N password S',
  'set mgt-config users N phash S',
  'set network ike gateway N authentication pre-shared-key key S',
  'set system login user N authentication plaintext-password S',
  'set vpn ipsec authentication psk N secret S',
  '/user add name=N password=S group=full',
  '/configure system security user N password S',
  'nv set system aaa user N password S',
  'user N group administrators password plaintext S',
  'mgmt-user N root S',
  'create account admin N S',
  'username N level rwa password S',
];

describe('the in-word quote rule holds in the one finder', () => {
  test('secretSpans alone gives the union of both readings', () => {
    let lines = 0;
    for (const shape of QUOTE_LINES) {
      for (const name of ["l'admin", 'l"admin', '19"', "o'neil"]) {
        const line = shape.replace('N', name).replace('S', 'Example-Key-1').replace(/\bT$/, 'Example-Key-2');
        for (const context of [{}, { nested: true }, { snmp: true }]) {
          lines++;
          const both = secretSpans(line, context);
          const covered = (a: number, b: number): boolean => both.some((s) => s.start <= a && s.end >= b);
          // every span of either reading is inside a span of the one finder
          for (const reading of [LEXER_READING, EVERY_QUOTE_READING]) {
            for (const s of reading.spans(line, context)) expect([line, s.start, s.end, covered(s.start, s.end)]).toEqual([line, s.start, s.end, true]);
          }
          // and the one finder finds nothing that neither reading finds
          const readings = [...LEXER_READING.spans(line, context), ...EVERY_QUOTE_READING.spans(line, context)];
          for (const s of both) expect([line, s.start, readings.some((r) => r.start < s.end && s.start < r.end)]).toEqual([line, s.start, true]);
          const at = line.indexOf('Example-Key-1');
          expect([line, covered(at, at + 'Example-Key-1'.length)]).toEqual([line, true]);
          expect(maskSecretText(line, context)).not.toContain('Example-Key-1');
          expect(maskSecretWords(line, context)).not.toContain('Example-Key-1');
        }
      }
    }
    expect(lines).toBe(QUOTE_LINES.length * 4 * 3);
  });
});

describe('a blob that runs into another secret', () => {
  test('runs on over a URL password holding a space or a quote, and over its host', () => {
    for (const line of ['description $9$AbCdEfGh-ftp://u:a b@Sx4host.example/x', 'description $1$ab$cdEF-http://a:b"Q@Sx4host/']) {
      const spans = secretSpans(line);
      const at = line.indexOf('Sx4host');
      expect([line, spans.some((s) => s.start <= at && s.end >= at + 7)]).toEqual([line, true]);
      for (const out of [maskSecretText(line), maskSecretWords(line)]) expect([line, out.includes('Sx4host')]).toEqual([line, false]);
      expect(secretValueOffset(line)).toBeLessThanOrEqual(line.indexOf('$'));
    }
  });

  test('keeps its own end as the span end; only a closing tag is a tail', () => {
    const line = '    " key-string $9$AbCd/efgH-----BEGIN RSA PRIVATE KEY----- ascii 15 RO wpa-psk "';
    const spans = secretSpans(line, { nested: false });
    const blob = spans.find((s) => line.slice(s.start, s.end).startsWith('$9$'));
    expect(blob && line.slice(blob.start, blob.end)).toBe('$9$AbCd/efgH-----BEGIN');
    expect(blob?.tail).toBeUndefined();
    const tag = '<phash>$1$abcdefgh$ijklmnopqrstuv</phash></entry>';
    const [xml] = secretSpans(tag);
    expect(xml && tag.slice(xml.start, xml.end)).toBe('$1$abcdefgh$ijklmnopqrstuv');
    expect(xml?.tail).toBe(tag.length);
  });
});

describe('a blob that runs on over the storage word of the next blob', () => {
  test('hides neither: each pattern is read on the line as written and after the patterns before it', () => {
    const line = ' description %^%#abcdEF%^%#ENC Sx4Rt8Vb2NzAAAAAA==ENC Zq7Lm3Kp9WxAAAAAA==';
    const outputs = {
      T: maskSecretText(line),
      W: maskSecretWords(line),
      S: secretSpans(line).reduceRight((out, s) => `${out.slice(0, Math.min(s.start, out.length))}${SECRET_MASK}${out.slice(s.end)}`, line),
      M: maskMessage(line, new Set()),
    };
    for (const [path, out] of Object.entries(outputs)) {
      expect([path, out.includes('Sx4Rt8Vb2Nz'), out.includes('Zq7Lm3Kp9Wx')]).toEqual([path, false, false]);
    }
  });
});

describe('a quoted string glued to more text, before a keyword and its value', () => {
  test('the sanitiser replaces the value, a small number too: it is no key number behind another value', () => {
    // read with its quotes as blanks, `key` inside the string would take the glued text as its value
    for (const line of ['"Sx1 key";x key 5', '"Sx1 key";<![CDATA[Ab12Cd]]> key 5 ', "'Sx1 password';x password 7"]) {
      for (const keepText of [false, true]) {
        const out = sanitizeConfig(`${line}\n`, { vendorId: 'cisco-ios', keepText }).text;
        expect([line, keepText, / \d\s*$/.test(out)]).toEqual([line, keepText, false]);
      }
      // the span finder masks the value as well
      expect(secretSpans(line).some((s) => /^\d$/.test(line.slice(s.start, s.end)))).toBe(true);
    }
  });
});

describe('a line that is all part of another secret is masked on every line projection', () => {
  test('a value on its own line below a bare secret keyword, also beside a default community name', () => {
    const VALUE = 'Sx4Rt8Vb2Nz';
    for (const value of [`${VALUE};`, `"${VALUE}";`, `public ${VALUE};`, `"$9$${VALUE}"; ## SECRET-DATA`]) {
      for (const keyword of ['secret', 'encrypted-password', 'authentication-key']) {
        const text = `system {\n    radius-server {\n        192.0.2.1 {\n            ${keyword} {\n                ${value}\n            }\n        }\n    }\n}\n`;
        const lines = linesOf(keyword, 'juniper-junos', text).filter(({ line }) => line.includes(VALUE));
        expect([value, keyword, lines.map(({ context }) => context.whole)]).toEqual([value, keyword, [true]]);
        for (const { line, context } of lines) {
          const offset = secretValueOffset(line, context);
          const outputs = {
            T: maskSecretText(line, context),
            W: maskSecretWords(line, context),
            S: secretSpans(line, context).reduceRight((out, s) => `${out.slice(0, s.start)}${SECRET_MASK}${out.slice(s.end)}`, line),
            O: offset < 0 ? line : `${line.slice(0, offset)}${SECRET_MASK}`,
          };
          for (const [path, out] of Object.entries(outputs)) expect([value, keyword, path, out.includes(VALUE)]).toEqual([value, keyword, path, false]);
        }
      }
    }
  });

  test('its words count whole for a message, also as the parser reads them without their quotes', () => {
    const ECHO: IRule = {
      id: 'T-ECHO-QUOTE',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => ({ passed: false, message: `${node.id} [${node.params.join('|')}]`, ruleId: 'T-ECHO-QUOTE', nodeId: node.id, level: 'warning', loc: node.loc }),
    };
    for (const value of ['"Sx4Rt8"Vb2Nz;', 'Sx4Rt8"Vb2Nz w";', "Sx4Rt8'Vb2Nz;"]) {
      const text = `system {\n    radius-server {\n        secret {\n            ${value}\n        }\n    }\n}\n`;
      const nodes = new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(text);
      for (const r of new RuleEngine().run(nodes, [ECHO])) {
        for (const out of [r.message, r.nodeId]) expect([value, out.includes('Sx4Rt8'), out.includes('Vb2Nz')]).toEqual([value, false, false]);
      }
    }
  });

  test('also where no piece on the line is long enough to be a secret until its quotes are removed', () => {
    const ECHO: IRule = {
      id: 'T-ECHO-SHORT',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => ({ passed: false, message: `[${node.params.join('|')}]`, ruleId: 'T-ECHO-SHORT', nodeId: node.id, level: 'warning', loc: node.loc }),
    };
    for (const [value, joined, masked] of [
      ['x="y Zq"9;', 'Zq9', `[x=y ${SECRET_MASK}]`],
      ['x="y simple Qa"b;', 'Qab', `[x=y simple ${SECRET_MASK}]`],
    ] as const) {
      // no span stands on the line: the parameter's word is a piece all the same
      expect([value, secretSpans(`            ${value}`, { whole: true })]).toEqual([value, []]);
      for (const keyword of ['secret', 'encrypted-password']) {
        const text = `system {\n    radius-server {\n        ${keyword} {\n            ${value}\n        }\n    }\n}\n`;
        const nodes = new SchemaAwareParser({ vendor: getVendor('juniper-junos') }).parse(text);
        const messages = new RuleEngine().run(nodes, [ECHO]).map((r) => r.message);
        expect([value, keyword, messages.some((m) => m.includes(joined)), messages.includes(masked)]).toEqual([value, keyword, false, true]);
      }
    }
  });

  test('a blob that runs over a closing tag and on is masked to its end', () => {
    const line = '            %^%#Sx4Rt8Vb2Nz%^%#</password>sha';
    const spans = secretSpans(line, { whole: true });
    expect(spans.some((s) => s.start <= line.indexOf('%^%#') && s.end === line.length)).toBe(true);
  });

  test('without that context the line is no secret: the tree gives it', () => {
    expect(secretSpans('                Sx4Rt8Vb2Nz;')).toEqual([]);
    expect(maskSecretText('                Sx4Rt8Vb2Nz;', { whole: true })).toBe(`                ${SECRET_MASK};`);
  });
});

describe('the text of a secret XML element in a CDATA section', () => {
  test('is masked with the section around it in the masked text and the masked words; the span is the text inside', () => {
    const line = '<secret><![CDATA[Mn4bV7Ef34]]></secret> <phash><![CDATA[ Sx4Rt8Vb2Nz ]]></phash> x';
    const masked = `<secret>${SECRET_MASK}</secret> <phash>${SECRET_MASK}</phash> x`;
    expect(maskSecretText(line)).toBe(masked);
    expect(maskSecretWords(line)).toBe(masked);
    expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual(['Mn4bV7Ef34', 'Sx4Rt8Vb2Nz']);
    // before a keyword's value as well, from where the text is masked to its end
    expect(maskSecretText(`${line} password Sx4Rt8Vb2Nz`)).toBe(`${masked} password ${SECRET_MASK}`);
  });
});

describe('schema-free forms mask under any vendor', () => {
  const VALUE = 'Sx7Kq2Lm9Pw';
  const FORMS: ReadonlyArray<[string, string]> = [
    ['key=value', `/user add name=admin password=${VALUE} group=full`],
    ['URL password', `copy ftp://admin:${VALUE}@192.0.2.1/cfg flash:`],
    ['XML secret element', `<phash>${VALUE}</phash>`],
    ['$9$ blob', `description $9$${VALUE}`],
  ];
  for (const [form, text] of FORMS) {
    for (const vendor of ['juniper-junos', 'vyos', 'cisco-ios']) {
      test(`${form} read as ${vendor}`, () => {
        const lines = linesOf(form, vendor, `${text}\n`);
        expect(lines.length).toBeGreaterThan(0);
        for (const { line, context } of lines) {
          if (!line.includes(VALUE)) continue;
          expect(maskSecretText(line, context)).not.toContain(VALUE);
          expect(maskSecretWords(line, context)).not.toContain(VALUE);
          const spans = secretSpans(line, context);
          const at = line.indexOf(VALUE);
          expect(spans.some((s) => s.start <= at && s.end >= at + VALUE.length)).toBe(true);
          expect(secretValueOffset(line, context)).toBeLessThanOrEqual(at);
        }
      });
    }
  }
});
