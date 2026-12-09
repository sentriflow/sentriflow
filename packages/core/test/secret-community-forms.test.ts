// packages/core/test/secret-community-forms.test.ts
//
// SNMP communities written after an index (EXOS `configure snmpv3 add community <index> name [hex] <v>`,
// Junos `snmp-community <index> community-name <v>`), a value after `ike-key`, an SNMPv3 key written as
// a word that is also a keyword (`auth md5 secret priv des <v>`), the word `priv` or `privacy` after an
// SNMPv3 key, and a community after the `encrypted` marker that is spelled like a keyword or holds a
// secret hint.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, getVendor, sanitizeConfig } from '../src';
import { ConfigDocument } from '../src/engine/document';
import { SecretIndex } from '../src/engine/secrets/secretIndex';
import { type CorePath, K1, K2, coreOutputs, expectHiddenEverywhere, revealsIn } from './helpers/every-path';

const PATHS: readonly CorePath[] = ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'];

const shownOn = (vendor: string, text: string, word: string): Record<CorePath, boolean> => {
  const outputs = coreOutputs(vendor, text);
  return Object.fromEntries(PATHS.map((p) => [p, outputs[p].includes(word)])) as Record<CorePath, boolean>;
};

/** The index spans of statement lines whose text the sanitised output still holds (in either mode). */
const survivingSpans = (vendor: string, text: string): string[] => {
  const schema = getVendor(vendor);
  const parser = new SchemaAwareParser({ vendor: schema });
  const doc = ConfigDocument.from({ roots: parser.parse(text), text, vendor: schema, inputFormat: parser.getInputFormat() });
  const index = SecretIndex.of(doc);
  const lines = text.split('\n');
  const found: string[] = [];
  for (const keepText of [false, true]) {
    const result = sanitizeConfig(text, { vendorId: vendor, keepText });
    const out = result.text.split('\n');
    for (const span of [...result.spans].reverse()) {
      const line = out[span.line] ?? '';
      out[span.line] = `${line.slice(0, span.start)}${'\u0000'.repeat(span.end - span.start)}${line.slice(span.end)}`;
    }
    for (const line of doc.lineTable()?.linesOf('statement') ?? []) {
      const source = lines[line] ?? '';
      for (const span of index.lineSpans(line)) {
        const part = source.slice(span.start, span.end);
        const rest = `${source.slice(0, span.start)}\u0000${source.slice(span.end)}`;
        if ((out[line] ?? '').split(part).length > rest.split(part).length) found.push(`${line + 1}:${part}:${keepText}`);
      }
    }
  }
  return found;
};

describe('communities after an index', () => {
  test('an indexed community is masked on every path', () => {
    expectHiddenEverywhere('extreme-exos', `configure snmpv3 add community 1 name ${K1} user u1`, [K1]);
    expectHiddenEverywhere('extreme-exos', `configure snmpv3 add community 2 name hex ${K1} user u1`, [K1]);
    expectHiddenEverywhere('extreme-exos', 'configure snmpv3 add community 3 name example-snmp-secret user u1', ['example-snmp-secret']);
    expectHiddenEverywhere('juniper-junos', `set snmp v3 snmp-community idx1 community-name ${K1}`, [K1]);
    expectHiddenEverywhere('juniper-junos', `snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name "${K1}";\n        }\n    }\n}`, [K1]);
  });

  test('the index, a hex index and a community without user are masked, and the sanitiser replaces every index span', () => {
    const cases: Array<[string, string, string[]]> = [
      ['extreme-exos', `configure snmpv3 add community 1 name ${K1} user u1\nconfigure snmpv3 add community 2 name ${K2}`, [K1, K2]],
      ['extreme-exos', `configure snmpv3 add community 3 name hex ${K1}\nconfigure snmpv3 add community 4 name ${K2}-secret`, [K1, K2]],
      ['extreme-exos', `configure snmpv3 add community 3 name hex ${K1} user u1\nconfigure snmpv3 add community 4 name ${K2}-secret user u1`, [K1, K2]],
      ['extreme-exos', `configure snmpv3 add community hex 05 name ${K1} user u1`, [K1]],
      ['juniper-junos', `set snmp v3 snmp-community idx1 community-name ${K1}\nset snmp v3 snmp-community idx2 community-name ${K2}`, [K1, K2]],
    ];
    for (const [vendor, text, secrets] of cases) {
      expectHiddenEverywhere(vendor, text, secrets);
      expect([text, survivingSpans(vendor, text)]).toEqual([text, []]);
    }
    // an index is never shown as a default name; only the sanitiser keeps one it reads as a community, as at 0.19.1
    expect(revealsIn(coreOutputs('extreme-exos', `configure snmpv3 add community public name ${K1} user u1`), ['public', K1])).toEqual(['Z0:public', 'Z1:public']);
    expect(revealsIn(coreOutputs('juniper-junos', `set snmp v3 snmp-community public community-name ${K1}`), ['public', K1])).toEqual(['Z0:public', 'Z1:public']);
  });

  test('a default community after an index shows where 0.19.1 shows it', () => {
    const indexed = { T: false, W: true, S: true, O: false, L: true, M: true, N: false, Z0: true, Z1: true };
    expect(shownOn('extreme-exos', 'configure snmpv3 add community 1 name public user u1', 'public')).toEqual(indexed);
    expect(shownOn('extreme-exos', 'configure snmpv3 add community 2 name hex public user u1', 'public')).toEqual(indexed);
    expect(shownOn('juniper-junos', 'set snmp v3 snmp-community idx1 community-name public', 'public')).toEqual({ ...indexed, N: true });
    const all = { T: true, W: true, S: true, O: true, L: true, M: true, N: true, Z0: true, Z1: true };
    for (const value of ['"public"', 'public']) {
      expect(shownOn('juniper-junos', `snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name ${value};\n        }\n    }\n}`, 'public')).toEqual(all);
    }
    // in another case it is shown only by the sanitiser, which keeps a default name in any case, as at 0.19.1
    for (const [vendor, text] of [
      ['extreme-exos', 'configure snmpv3 add community 1 name Public user u1'],
      ['extreme-exos', 'configure snmpv3 add community 2 name hex Public user u1'],
      ['juniper-junos', 'set snmp v3 snmp-community idx1 community-name Public'],
    ] as const) {
      expect([text, revealsIn(coreOutputs(vendor, text), ['Public'])]).toEqual([text, ['Z0:Public', 'Z1:Public']]);
    }
    // a look-alike is a community like any other
    expectHiddenEverywhere('extreme-exos', 'configure snmpv3 add community 1 name public1 user u1', ['public1']);
    expectHiddenEverywhere('juniper-junos', 'set snmp v3 snmp-community idx1 community-name public1', ['public1']);
  });

  test('a community or key named like its syntax word is masked', () => {
    const exos = coreOutputs('extreme-exos', 'configure snmpv3 add community 5 name name user u1');
    for (const path of ['W', 'L', 'Z0'] as const) expect([path, exos[path].includes('name name')]).toEqual([path, false]);
    for (const [text, pair] of [
      ['configure snmpv3 add community 6 name hex user u1', 'hex user'],
      ['configure snmpv3 add community 7 name user user u1', 'user user'],
      ['configure snmpv3 add community 8 name hex hex user u1', 'hex user'],
    ] as const) {
      const out = coreOutputs('extreme-exos', text);
      for (const path of ['W', 'L', 'Z0'] as const) expect([text, path, out[path].includes(pair)]).toEqual([text, path, false]);
    }
    const ios = coreOutputs('cisco-ios', `snmp-server user u1 g1 v3 auth md5 priv priv des ${K2}`);
    expect(ios.Z0).toBe('snmp-server user u1 g1 v3 auth md5 sfsecret-1 priv des sfsecret-2');
    expect(revealsIn(ios, [K2])).toEqual([]);
  });
});

describe('ike-key', () => {
  test('a value after ike-key is masked on every path', () => {
    expectHiddenEverywhere('juniper-junos', `security {\n    ike {\n        ike-key ${K2} {\n            pre-shared-key ascii-text ${K1};\n        }\n    }\n}`, [K1, K2]);
    expectHiddenEverywhere('nokia-sros', `configure\n    ipsec\n        ike-key ${K2}\n            pre-shared-key "${K1}"\n        exit\n    exit\nexit`, [K1, K2]);
  });
});

describe('SNMPv3 keys spelled as a listed keyword, and the privacy word', () => {
  test('an SNMPv3 key spelled as a listed keyword before a privacy word is masked', () => {
    const cases: Array<[string, string, string]> = [
      ['cisco-ios', `snmp-server user u1 g1 v3 auth md5 secret priv des ${K2}`, 'md5 secret'],
      ['cisco-nxos', `snmp-server user u1 network-admin auth sha password priv ${K2}`, 'sha password'],
      ['cisco-ios', `snmp-server user u1 g1 v3 auth md5 password priv aes 128 ${K2}`, 'md5 password'],
      ['cisco-ios', `snmp-server user u1 g1 v3 auth sha key priv des ${K2}`, 'sha key'],
    ];
    for (const [vendor, text, pair] of cases) {
      const outputs = coreOutputs(vendor, text);
      for (const path of PATHS) expect([text, path, outputs[path].includes(pair)]).toEqual([text, path, false]);
      expect(revealsIn(outputs, [K1, K2])).toEqual([]);
    }
  });

  test('a chained keyword after an algorithm keeps its value, and the keyword stays shown', () => {
    expectHiddenEverywhere('aruba-aoscx', `snmpv3 user u1 auth sha auth-pass plaintext ${K1} priv aes priv-pass plaintext ${K2}`, [K1, K2], ['auth-pass', 'priv-pass']);
  });

  test('sanitised SNMPv3 users keep the privacy word', () => {
    const ios = coreOutputs('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 example-auth-key priv des example-priv-key');
    for (const path of ['Z0', 'Z1'] as const) expect(ios[path]).toBe('snmp-server user u1 g1 v3 auth md5 sfsecret-1 priv des sfsecret-2');
    for (const path of ['W', 'L', 'M'] as const) expect([path, ios[path].includes(' priv des ')]).toEqual([path, true]);
    expect(revealsIn(ios, ['example-auth-key', 'example-priv-key'])).toEqual([]);
    const exos = coreOutputs('extreme-exos', 'configure snmpv3 add user u1 authentication md5 example-auth-key privacy example-priv-key');
    expect(exos.Z0).toContain(' privacy sfsecret-2');
    for (const path of ['W', 'L', 'M'] as const) expect([path, exos[path].includes(' privacy ')]).toEqual([path, true]);
    expect(revealsIn(exos, ['example-auth-key', 'example-priv-key'])).toEqual([]);
    // the same with a key spelled as a listed keyword, and a key literally named like the word
    expect(coreOutputs('cisco-ios', `snmp-server user u1 g1 v3 auth md5 secret priv des ${K2}`).Z0).toBe('snmp-server user u1 g1 v3 auth md5 sfsecret-1 priv des sfsecret-2');
    for (const word of ['priv', 'privacy']) {
      expectHiddenEverywhere('cisco-ios', `snmp-server user u1 g1 v3 auth md5 ${K1} priv des ${word}`, [K1]);
      const out = coreOutputs('cisco-ios', `snmp-server user u1 g1 v3 auth md5 ${K1} priv des ${word}`);
      // W and L show a privacy key literally `priv` as 0.19.1 does: the word is no message piece
      for (const path of ['S', 'Z0', 'Z1'] as const) expect([word, path, out[path].endsWith(` des ${word}`)]).toEqual([word, path, false]);
    }
    // with nothing after it, the word is read as before
    expect(coreOutputs('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 example-auth-key priv').Z0).toBe('snmp-server user u1 g1 v3 auth md5 sfsecret-1 sfsecret-2');
  });
});

describe('a community after the encrypted marker', () => {
  test('a community spelled like a keyword or with a secret hint is masked', () => {
    for (const community of ['example-my-secret', 'example-snmp-auth', 'example-priv-key']) {
      expectHiddenEverywhere('cisco-ios', `snmp-server community encrypted ${community} RO`, [community]);
    }
    // a keyword there is read as before, with its own value
    expectHiddenEverywhere('cisco-ios', `snmp-server community encrypted secret ${K2} RO`, [K2]);
  });
});

describe('the words these readings know, used as the value itself', () => {
  test('each is masked in a plain and an SNMPv3 position', () => {
    for (const word of ['ike-key', 'community-name']) {
      expectHiddenEverywhere('cisco-ios', `enable secret ${word}`, [word]);
      expectHiddenEverywhere('cisco-ios', `username admin secret ${word} privilege 15`, [word]);
      expectHiddenEverywhere('cisco-ios', `snmp-server user u g v3 auth sha ${word} priv aes 128 ${K2}`, [word, K2]);
      expectHiddenEverywhere('cisco-ios', `snmp-server user u g v3 auth sha ${K1} priv aes 128 ${word}`, [K1, word]);
    }
    expectHiddenEverywhere('cisco-ios', 'key chain k\n key 1\n  key-string ike-key', ['ike-key']);
    expectHiddenEverywhere('cisco-nxos', 'snmp-server user u1 network-admin auth md5 ike-key priv ike-key localizedkey', ['ike-key']);
    expectHiddenEverywhere('cisco-ios', 'snmp-server community encrypted ike-key RO', ['ike-key']);
    const community = coreOutputs('cisco-ios', 'snmp-server community community-name RO');
    for (const path of PATHS) expect([path, community[path].includes('community-name')]).toEqual([path, false]);
  });
});

/** The listed keywords, as `keywords.ts` writes them. */
const listedKeywords = (): string[] => {
  const source = readFileSync(join(import.meta.dir, '..', 'src', 'engine', 'secrets', 'keywords.ts'), 'utf8');
  const at = source.indexOf('const KEYWORDS');
  return [...source.slice(at, source.indexOf(']);', at)).matchAll(/^\s+'([^']+)',/gm)].map((m) => m[1] ?? '');
};

/** Where each new reading stands: at the start of its line, in the set layout, and after a word on the line. */
const POSITIONS: ReadonlyArray<readonly [string, string, (words: string) => string]> = [
  ['ike-key sros', 'nokia-sros', (w) => `configure\n    ipsec\n        ike-key ${w}\n        exit\n    exit\nexit`],
  ['ike-key junos', 'juniper-junos', (w) => `security {\n    ike {\n        ike-key ${w};\n    }\n}`],
  ['ike-key mid', 'juniper-junos', (w) => `set security ike ike-key ${w}`],
  ['community-name brace', 'juniper-junos', (w) => `snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name ${w};\n        }\n    }\n}`],
  ['community-name set', 'juniper-junos', (w) => `set snmp v3 snmp-community idx1 community-name ${w}`],
  ['name exos', 'extreme-exos', (w) => `configure snmpv3 add community 1 name ${w} user u1`],
];

const ALL_PATHS: readonly CorePath[] = PATHS;

/**
 * The paths on which 0.19.1 shows the value after `<prefix><keyword>` in a position: after `community` where no
 * SNMP section makes it a keyword, and after an `md5` with no key number before it. Recorded at 0.19.1.
 */
const shownAtRel = (position: string, prefix: string, keyword: string): readonly CorePath[] => {
  if (keyword === 'community' && position.startsWith('ike-key')) return ALL_PATHS;
  if (keyword !== 'md5' || !['', 'hex ', 'cipher ', 'md5 '].includes(prefix)) return [];
  const byPosition: Record<string, readonly CorePath[]> = {
    'ike-key mid': ['T', 'W', 'S', 'O', 'Z0', 'Z1'],
    'community-name set': ['W', 'S', 'Z0', 'Z1'],
    'name exos': ['W', 'S', 'L', 'M', 'Z0', 'Z1'],
  };
  return byPosition[position] ?? ALL_PATHS;
};

describe('a keyword written after the words these readings know', () => {
  test('keeps its value masked wherever 0.19.1 masks it', () => {
    const keywords = [...listedKeywords(), 'key', 'community', 'snmp-community', 'auth md5', 'auth sha', 'priv des', 'authentication md5', 'md5'];
    expect(keywords.length).toBeGreaterThan(50);
    const found: string[] = [];
    for (const keyword of keywords) {
      for (const prefix of ['', '7 ', 'hex ', 'cipher ', 'md5 ', 'aes 128 ', 'level 1 ']) {
        for (const [position, vendor, layout] of POSITIONS) {
          const allowed = shownAtRel(position, prefix, keyword);
          for (const shown of revealsIn(coreOutputs(vendor, layout(`${prefix}${keyword} ${K1}`)), [K1])) {
            if (!allowed.includes(shown.split(':')[0] as CorePath)) found.push(`${position} ${prefix}${keyword} ${shown}`);
          }
        }
      }
    }
    expect(found).toEqual([]);
  }, 120_000);

  test('a short value before ike-key later on its line is no key number', () => {
    for (const [vendor, text, value] of [
      ['cisco-ios', 'enable secret 12 ike-key x', '12'],
      ['cisco-ios', 'username admin password 123 RO ike-key x', '123'],
      ['cisco-ios', 'snmp-server community 7 ike-key u1', '7'],
      ['cisco-ios', 'crypto isakmp key 123 ike-key u1', '123'],
      ['juniper-junos', 'set snmp community 99 ike-key x', '99'],
    ] as const) {
      const out = coreOutputs(vendor, text);
      for (const path of ['Z0', 'Z1'] as const) expect([text, path, out[path].split(' ').includes(value)]).toEqual([text, path, false]);
    }
  });
});
