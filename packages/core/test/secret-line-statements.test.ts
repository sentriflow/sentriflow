// packages/core/test/secret-line-statements.test.ts
//
// A line masks what each statement on it masks. Masking is security behaviour: where a statement that
// starts on a line hides a secret in its masked node id, the line's masking hides it too, on every line
// projection (the index's masked line, the masked text, words, spans and value offset in the context the
// tree gives the line) and in the config sanitiser's output.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { ConfigDocument, SchemaAwareParser, SecretIndex, getVendor, isValidVendor, sanitizeConfig } from '../src';
import type { ConfigNode, SecretLineContext } from '../src';
import { SecretLines } from '../src/engine/secrets/secretIndex';
import { lineSecretContexts, nestedSecretLines } from '../src/engine/secrets/contexts';
import { SECRET_MASK, maskPieces, maskSecretText, maskSecretWords, secretValueOffset } from '../src/engine/secrets/project';
import { secretSpans } from '../src/engine/secrets/spans';

const FIXTURES = join(import.meta.dir, 'fixtures');

const S1 = 'SxQ7m2Lk9Pw';
const S2 = 'SxR4t8Vb1Nc';
/** A value in one case, which reads as an option word where nothing says it is a value. */
const LOWER = 'sxk3j8h2g5d';
/** Localized keys as EXOS writes them after `hex`. */
const HEX1 = '9e:4f:2a:71:c3:5d:88:0b:aa:12:7f:e6:41:d9:30:5c';
const HEX2 = '1b:c8:77:2e:93:f0:4a:6d:e1:58:0c:b7:36:9a:d2:85';

interface Case {
  name: string;
  vendor: string;
  text: string;
  secrets: readonly string[];
  /**
   * The line projections that may still show the value: the line's own words read it as a word that looks
   * like a keyword, which the word projection shows as 0.18.0 did; the statement reads it as a line
   * password. The index's masked line and the sanitiser hide it.
   */
  shownBy?: readonly string[];
}

const RADIUS = (body: string): string =>
  `system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n${body}\n        }\n    }\n}\n`;

const CASES: readonly Case[] = [
  {
    name: 'a value below a bare secret keyword that opens a section on its line',
    vendor: 'juniper-junos',
    text: RADIUS(`                ${S1} { password ${S2}; }\n            }`),
    secrets: [S1, S2],
  },
  {
    name: 'a value below a bare secret keyword whose section closes on its line, before another statement',
    vendor: 'juniper-junos',
    text: RADIUS(`                public ${S1}; } port 1812;`),
    secrets: [S1],
  },
  {
    name: 'a value below a bare secret keyword on lines joined by lone carriage returns',
    vendor: 'juniper-junos',
    text: RADIUS(`                ${S1};\r            }\r            port 1812;`),
    secrets: [S1],
  },
  {
    name: 'a value below a bare secret keyword in a section of its own on the same line',
    vendor: 'juniper-junos',
    text: RADIUS(`                ${S1} { ${S2}; } }`),
    secrets: [S1, S2],
  },
  {
    name: 'an NX-OS SNMPv3 user whose privacy value follows priv with no algorithm',
    vendor: 'cisco-nxos',
    text: `snmp-server user u1 network-admin auth md5 ${S1} priv ${LOWER} localizedkey\n`,
    secrets: [S1, LOWER],
  },
  {
    name: 'a set line whose last statement reads its value as a line password',
    vendor: 'vyos',
    text: 'set interfaces ethernet eth0 vif 2 pppoe 0 password example-pppoe-secret\n',
    secrets: ['example-pppoe-secret'],
    shownBy: ['words'],
  },
  {
    name: 'an NX-OS SNMPv3 user whose values are in one case',
    vendor: 'cisco-nxos',
    text: `snmp-server user u1 network-admin auth sha ${LOWER} priv ${LOWER}x\n`,
    secrets: [LOWER, `${LOWER}x`],
  },
  {
    name: 'an EXOS SNMPv3 user whose privacy key has no algorithm',
    vendor: 'extreme-exos',
    text: `configure snmpv3 add user u1 authentication md5 ${S1} privacy ${LOWER}\n`,
    secrets: [S1, LOWER],
  },
  {
    name: 'an EXOS SNMPv3 user whose keys are written in hex',
    vendor: 'extreme-exos',
    text: `configure snmpv3 add user hex 75:31 authentication md5 hex ${HEX1} privacy hex ${HEX2}\n`,
    secrets: [HEX1, HEX2],
  },
  {
    name: 'an EXOS SNMPv3 user whose hex privacy key follows its algorithm and key size',
    vendor: 'extreme-exos',
    text: `configure snmpv3 add user u1 authentication sha ${S1} privacy aes 128 hex ${HEX2}\n`,
    secrets: [S1, HEX2],
  },
  {
    name: 'an EXOS SNMPv3 user whose hex keys both follow a marker, one after a key size',
    vendor: 'extreme-exos',
    text: `configure snmpv3 add user u1 authentication md5 hex ${HEX1} privacy aes 256 hex ${HEX2}\n`,
    secrets: [HEX1, HEX2],
  },
  {
    name: 'an SNMPv3 user whose privacy key follows its algorithm, key size and hex marker',
    vendor: 'cisco-ios',
    text: `snmp-server user u1 g v3 auth sha ${S1} priv aes 128 hex ${LOWER}\n`,
    secrets: [S1, LOWER],
  },
  {
    name: 'an IOS XR SNMPv3 user whose passwords follow a clear marker',
    vendor: 'cisco-ios',
    text: `snmp-server user u1 g v3 auth md5 clear ${LOWER} priv des56 clear ${LOWER}x\n`,
    secrets: [LOWER, `${LOWER}x`],
  },
  {
    name: 'an IOS XR SNMPv3 user whose clear privacy password follows its algorithm and key size',
    vendor: 'cisco-ios',
    text: `snmp-server user u1 g v3 auth sha clear ${S1} priv aes 128 clear ${LOWER}\n`,
    secrets: [S1, LOWER],
  },
  {
    name: 'an IOS XR SNMPv3 user whose passwords follow an encrypted marker',
    vendor: 'cisco-ios',
    text: 'snmp-server user u1 g v3 auth sha encrypted 0822455D0A16 priv aes 128 encrypted 1511021F0725\n',
    secrets: ['0822455D0A16', '1511021F0725'],
  },
  {
    name: 'an EXOS SNMPv3 user whose hex privacy key follows its algorithm',
    vendor: 'extreme-exos',
    text: `configure snmpv3 add user u1 authentication sha ${LOWER} privacy des hex ${HEX2}\n`,
    secrets: [LOWER, HEX2],
  },
];

const parse = (vendor: string, text: string): ConfigNode[] => new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);

const documentOf = (vendor: string, text: string): ConfigDocument => ConfigDocument.from({ roots: parse(vendor, text), text, vendor: getVendor(vendor) });

/** Every node of a tree but the virtual root, with the 0-based line it starts on. */
const statements = (roots: readonly ConfigNode[]): ConfigNode[] => {
  const out: ConfigNode[] = [];
  const visit = (list: readonly ConfigNode[]): void => {
    for (const node of list) {
      if (node.type !== 'virtual_root' && node.loc) out.push(node);
      visit(node.children);
    }
  };
  visit(roots);
  return out;
};

/** The source lines as the parser numbers them (split at `\n`, a `\r` before it dropped). */
const sourceLines = (text: string): string[] => text.split('\n').map((l) => l.replace(/\r$/, ''));

/** The line projections, each in the context the tree gives the line (the masking paths of a line). */
const lineProjections = (line: string, context: SecretLineContext): Record<string, string> => {
  const offset = secretValueOffset(line, context);
  let spans = '';
  let at = 0;
  for (const span of secretSpans(line, context)) {
    spans += line.slice(at, span.start) + SECRET_MASK;
    at = span.end;
  }
  return {
    text: maskSecretText(line, context),
    words: maskSecretWords(line, context),
    spans: spans + line.slice(at),
    offset: offset < 0 ? line : line.slice(0, offset) + SECRET_MASK,
  };
};

describe('a line masks what each statement on it masks', () => {
  for (const c of CASES) {
    test(c.name, () => {
      const doc = documentOf(c.vendor, c.text);
      const index = SecretIndex.of(doc);
      const lines = sourceLines(c.text);
      const contexts = lineSecretContexts(doc.roots);
      const nested = nestedSecretLines(doc.roots);
      const sanitised = [false, true].map((keepText) => sanitizeConfig(c.text, { vendorId: c.vendor, keepText }).text);
      /** Each secret some statement's masked node id hides. */
      const hidden = new Set<string>();
      for (const node of statements(doc.roots)) {
        const at = node.loc.startLine;
        const masked = index.maskedId(node);
        for (const secret of c.secrets) {
          if (!node.id.includes(secret) || masked.includes(secret)) continue;
          hidden.add(secret);
          const where = { statement: c.secrets.reduce((id, s) => id.replaceAll(s, '<secret>'), node.id), line: at + 1 };
          expect({ ...where, maskedLine: index.maskedLine(at).includes(secret) }).toEqual({ ...where, maskedLine: false });
          const scope = contexts.get(at);
          const context: SecretLineContext = { snmp: scope?.snmp === true, nested: nested.has(at), ...(scope?.whole ? { whole: true } : {}) };
          for (const [path, out] of Object.entries(lineProjections(lines[at] ?? '', context))) {
            if (c.shownBy?.includes(path)) continue;
            expect({ ...where, path, shows: out.includes(secret) }).toEqual({ ...where, path, shows: false });
          }
          for (const [mode, out] of sanitised.entries()) {
            expect({ ...where, keepText: mode === 1, shows: out.includes(secret) }).toEqual({ ...where, keepText: mode === 1, shows: false });
          }
        }
      }
      // every planted secret is hidden by the statement that holds it
      expect([...hidden].sort()).toEqual([...c.secrets].sort());
    });
  }

  test('a statement after the end of a secret section on the same line is masked with it (fail closed)', () => {
    const doc = documentOf('juniper-junos', RADIUS(`                public ${S1}; } port 1812;`));
    const at = sourceLines(doc.text ?? '').findIndex((l) => l.includes('port 1812'));
    expect(SecretIndex.of(doc).lineContext(at)).toEqual({ nested: true, whole: true });
    expect(SecretIndex.of(doc).maskedLine(at)).not.toContain('1812');
  });

  test('a privacy key with no algorithm is a value only after an authentication key', () => {
    const shown = (line: string): string[] => secretSpans(line).map((s) => line.slice(s.start, s.end));
    // a quoted `auth` counts too (fail closed)
    expect(shown(`snmp-server user u1 g "auth" md5 ${S1} priv ${LOWER}`)).toContain(LOWER);
    expect(shown(`configure snmpv3 add user u1 'authentication' md5 ${S1} privacy ${LOWER}`)).toContain(LOWER);
    // a security level, and an access entry with no key before it
    expect(shown('snmp-server group g v3 priv read v1')).toEqual([]);
    expect(shown('configure snmpv3 add access admin sec-model usm sec-level priv read-view v1')).toEqual([]);
    expect(shown(`configure snmpv3 add user u1 authentication hash md5 ${S1} privacy ${LOWER}`)).toEqual([S1, LOWER]);
  });

  test('a word after a privacy word with no algorithm that starts a value of its own is that value\'s keyword', () => {
    const lines: Array<[string, string]> = [
      ['cisco-ios', `snmp-server user u1 g v3 auth md5 ${S1} priv community ${LOWER}`],
      ['cisco-ios', `snmp-server user u1 g v3 auth md5 ${S1} priv trap-community ${LOWER}`],
      ['cisco-ios', `snmp-server user u1 g v3 auth md5 ${S1} priv priv ${LOWER}`],
      ['extreme-exos', `configure snmpv3 add user u1 authentication md5 ${S1} privacy passphrase ${LOWER}`],
      ['cisco-nxos', `snmp-server user u1 network-admin auth md5 ${S1} priv auth sha ${LOWER}`],
    ];
    for (const [vendor, line] of lines) {
      const keyword = line.split(' ').at(-2) ?? '';
      // the keyword stays a word of the line, and its value is masked as the keyword's on every path
      expect(maskSecretWords(line)).toContain(` ${keyword} ${SECRET_MASK}`);
      for (const out of [maskSecretWords(line), maskSecretText(line), ...[false, true].map((keepText) => sanitizeConfig(`${line}\n`, { vendorId: vendor, keepText }).text)]) {
        expect({ line, shows: out.includes(LOWER) || out.includes(S1) }).toEqual({ line, shows: false });
      }
      const doc = documentOf(vendor, `${line}\n`);
      expect(SecretIndex.of(doc).maskedLine(0)).not.toContain(LOWER);
    }
    // a word that starts no value of its own (`community` at the end of the line) is the privacy key, as before
    const end = `snmp-server user u1 g v3 auth md5 ${S1} priv community`;
    expect(secretSpans(end).map((s) => end.slice(s.start, s.end))).toEqual([S1, 'community']);
  });

  test('a default community stays shown where the value it opens is cut from its own line', () => {
    for (const [vendor, text] of [
      ['juniper-junos', 'set snmp community public authorization read-only\n'],
      ['juniper-junos', 'snmp {\n    community public {\n        authorization read-only;\n    }\n}\n'],
      ['cisco-ios', 'snmp-server community public RO\n'],
    ] as const) {
      const doc = documentOf(vendor, text);
      const index = SecretIndex.of(doc);
      const at = sourceLines(text).findIndex((l) => l.includes('public'));
      expect({ text, shown: index.maskedLine(at).includes('public') }).toEqual({ text, shown: true });
    }
  });
});

/** Every fixture, read as its vendor. */
const FIXTURE_FILES: ReadonlyArray<{ rel: string; vendor: string; text: string }> = [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })]
  .sort()
  .map((rel) => ({ rel, vendor: rel.split('/')[0] ?? '', text: readFileSync(join(FIXTURES, rel), 'utf8') }))
  .filter((f) => isValidVendor(f.vendor));

describe('a single statement line is unchanged', () => {
  test('the fixtures have lines of every kind', () => {
    expect(FIXTURE_FILES.length).toBeGreaterThan(20);
  });

  test('a line read in the context its statements share takes that context', () => {
    let lines = 0;
    for (const { rel, vendor, text } of FIXTURE_FILES) {
      const doc = documentOf(vendor, text);
      const walk = SecretLines.of(doc);
      const index = SecretIndex.of(doc);
      const starts = new Map<number, ConfigNode[]>();
      for (const node of statements(doc.roots)) starts.set(node.loc.startLine, [...(starts.get(node.loc.startLine) ?? []), node]);
      for (const [at, nodes] of starts) {
        const scopes = nodes.map((n) => walk.scopeOf(n));
        const first = scopes[0];
        if (!first || scopes.some((s) => s?.snmp !== first.snmp || s?.nested !== first.nested || s?.whole !== first.whole)) continue;
        lines++;
        const shared: SecretLineContext = { ...(first.snmp ? { snmp: true } : {}), nested: first.nested, ...(first.whole ? { whole: true } : {}) };
        expect({ where: `${rel}:${at + 1}`, context: index.lineContext(at) }).toEqual({ where: `${rel}:${at + 1}`, context: shared });
      }
    }
    expect(lines).toBeGreaterThan(1000);
  });

  test('a line whose words already hide what its statements hide is masked by its words only', () => {
    let covered = 0;
    let more = 0;
    for (const { rel, vendor, text } of FIXTURE_FILES) {
      const doc = documentOf(vendor, text);
      const walk = SecretLines.of(doc);
      const index = SecretIndex.of(doc);
      const source = sourceLines(text);
      const seen = new Set<number>();
      for (const node of statements(doc.roots)) {
        const at = node.loc.startLine;
        if (seen.has(at)) continue;
        seen.add(at);
        const words = maskSecretWords(source[at] ?? '', index.lineContext(at));
        // what each statement's masked id hides: its secret words that its id holds
        const hides = walk.nodesOn(at).every((n) => {
          const own = new Set([...index.pieces(n)].filter((p) => n.id.toLowerCase().includes(p)));
          return maskPieces(words, own) === words;
        });
        if (hides) {
          covered++;
          expect({ where: `${rel}:${at + 1}`, masked: index.maskedLine(at) }).toEqual({ where: `${rel}:${at + 1}`, masked: words });
        } else {
          more++;
          expect(index.maskedLine(at)).not.toBe(words);
        }
      }
    }
    expect(covered).toBeGreaterThan(1000);
    // the fixtures' set lines whose last statement is a line password spelled like a keyword (`pppoe 0 password
    // <v>-secret`) were the lines whose words showed what the statement hides; the words hide that value too now
    // (a line whose statement still hides more, a short line password, is in secret-keyword-values.test.ts)
    expect(more).toBe(0);
  });

  test('a line whose statements differ is read whole only when a value from a line above runs onto it', () => {
    for (const { rel, vendor, text } of FIXTURE_FILES) {
      const doc = documentOf(vendor, text);
      const walk = SecretLines.of(doc);
      const index = SecretIndex.of(doc);
      for (const node of statements(doc.roots)) {
        const at = node.loc.startLine;
        const on = walk.nodesOn(at);
        if (on.every((n) => walk.scopeOf(n)?.whole === true)) continue;
        // no fixture line holds the end of a value that opened on a line above, so none is read whole
        expect({ where: `${rel}:${at + 1}`, whole: index.lineContext(at).whole === true }).toEqual({ where: `${rel}:${at + 1}`, whole: false });
      }
    }
  });
});
