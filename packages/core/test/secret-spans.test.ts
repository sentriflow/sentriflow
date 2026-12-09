// packages/core/test/secret-spans.test.ts
//
// Secret spans: where the secrets of
// a line are, by the same tables the engine masks with, so a sanitiser can
// replace each one by a placeholder and keep everything else.

import { describe, expect, test } from 'bun:test';
import * as core from '../src';
import { maskSecretWords } from '../src';
import type { SecretLineContext } from '../src';
import { tokenize } from '../src/engine/secrets/tokens';
import { secretSpans } from '../src/engine/secrets/spans';
import { SECRET_LINES } from './helpers/secret-lines';
import { lineContextsOf, parsedDocument } from './helpers/every-path';

const cut = (line: string, ctx?: SecretLineContext) => secretSpans(line, ctx).map((s) => `${s.kind}:${line.slice(s.start, s.end)}`);

/** 0-based index of the first line that holds `needle`. */
const lineOf = (text: string, needle: string): number => text.split('\n').findIndex((l) => l.includes(needle));

const JUNOS_SNMP = 'snmp {\n    community lab-ro {\n        authorization read-only;\n    }\n}\n';

describe('secretSpans', () => {
  test('value tokens, options kept', () => {
    expect(cut('snmp-server community s3cr3t RO 99')).toEqual(['community:s3cr3t']);
    expect(cut('username bob privilege 15 password 0 Hunter2xyz')).toEqual(['value:Hunter2xyz']);
    expect(cut('tacacs-server host 10.1.1.1 key 7 0822455D0A16 timeout 5')).toEqual(['blob:0822455D0A16']);
    expect(cut('snmp-server user u g v3 auth sha AuthPw123 priv aes 128 PrivPw123')).toEqual(['value:AuthPw123', 'value:PrivPw123']);
  });

  test('quotes, semicolons and settings stay outside the span', () => {
    expect(cut('pre-shared-key ascii-text "$9$abcDEFghi"; ## SECRET-DATA')).toEqual(['blob:$9$abcDEFghi']);
    expect(cut('add name=pppoe-out1 password=Hunter2xyz user=bob')).toEqual(['value:Hunter2xyz']);
    expect(cut('set password ENC SH2abcdefghijklmnop==')).toEqual(['blob:SH2abcdefghijklmnop==']);
  });

  test('a value that looks like a keyword is still a secret', () => {
    expect(cut('set interfaces ethernet eth0 pppoe 0 password my-wifi-password')).toEqual(['value:my-wifi-password']);
  });

  test('a value of several words is one span per word, option words excluded', () => {
    expect(cut('enable password two Words')).toEqual(['value:two', 'value:Words']);
  });

  test('URL passwords and XML secret elements', () => {
    expect(cut('copy ftp://user:Pw9zzz@192.0.2.1/x running-config')).toEqual(['url-password:Pw9zzz']);
    expect(cut('<phash>$1$abcdefgh$ijklmnopqrstuv</phash>')).toEqual(['xml:$1$abcdefgh$ijklmnopqrstuv']);
  });

  test('a quoted value of several words is one span inside its quotes', () => {
    expect(cut('/interface pppoe-client add name=out1 password="two words" user=bob')).toEqual(['value:two words']);
    expect(cut('community "S3cretComm" r version both')).toEqual(['community:S3cretComm']);
  });

  test('SNMP communities by section context and by setting', () => {
    expect(cut(' community read S3cretComm', { snmp: true })).toEqual(['community:S3cretComm']);
    expect(cut('        set name "S3cretComm"', { snmp: true })).toEqual(['community:S3cretComm']);
    expect(cut('        set name "S3cretComm"')).toEqual([]);
    expect(cut('/snmp community add name=S3cretComm addresses=10.0.0.0/8')).toEqual(['community:S3cretComm']);
    expect(cut('snmp-server host 10.1.1.1 version 2c S3cretComm')).toEqual(['community:S3cretComm']);
  });

  test('blobs anywhere, PEM armour and CDATA', () => {
    expect(cut('foo $9$abcDEF.ghi bar')).toEqual(['blob:$9$abcDEF.ghi']);
    expect(cut('cipher text %^%#abc_def%^%# end')).toEqual(['blob:%^%#abc_def%^%#']);
    expect(cut('set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----')).toEqual([]);
    expect(cut('<key><![CDATA[Hunter2x]]></key>')).toEqual(['xml:Hunter2x']);
  });

  test('only the Junos `## SECRET-DATA` marker is cut from a value', () => {
    expect(cut('    authentication-key "$9$abcDEFghiJKL"; ## SECRET-DATA')).toEqual(['blob:$9$abcDEFghiJKL']);
    expect(cut('pre-shared-key ascii-text "$9$abcDEFghi"; ## secret-data')).toEqual(['blob:$9$abcDEFghi']);
    // Any other `##` text after the `;` makes the quoting ambiguous: every later word is secret, as maskSecretWords masks it
    expect(cut('username bob password 0 Hunter; ## Extra2Zz')).toEqual(['value:Hunter', 'value:##', 'value:Extra2Zz']);
    expect(cut('secret "Zx9abc"; ## SECRET-DATA password Hunter2x')).toEqual(['value:Zx9abc', 'value:##', 'value:SECRET-DATA', 'value:password', 'value:Hunter2x']);
  });

  test('a word made only of braces or `;` is structure, never a span', () => {
    // A one-line Junos brace document: the braces after the community make its quoting ambiguous, so the
    // later words are secret (as maskSecretWords masks them), but the braces are not
    const junos = 'snmp { community lab-ro { authorization read-only; } }';
    expect(cut(junos, { snmp: true })).toEqual(['community:lab-ro', 'community:authorization', 'community:read-only']);
    expect(cut(junos)).toEqual(['community:lab-ro', 'community:authorization', 'community:read-only']);
    expect(cut('secret abc }')).toEqual(['value:abc']);
    expect(cut('secret abc { ; } "" }')).toEqual(['value:abc']);
  });

  test('lines without a secret have no span', () => {
    for (const line of ['interface GigabitEthernet0/1', 'service password-encryption', 'key chain KC', 'password manager', '']) {
      expect(cut(line)).toEqual([]);
    }
  });

  test('spans are in line order and do not overlap', () => {
    for (const { line, context } of SECRET_LINES) {
      let last = 0;
      for (const span of secretSpans(line, context)) {
        expect(span.start).toBeGreaterThanOrEqual(last);
        expect(span.end).toBeGreaterThan(span.start);
        last = span.end;
      }
    }
  });

  test('replacing every span leaves nothing else that maskSecretWords masks', () => {
    const P = 'Zq7placeholder';
    const M = core.SECRET_MASK;
    /** A line that ends with the Junos `## SECRET-DATA` marker, which maskSecretWords masks as an ambiguous value. */
    const MARKER = /;\s*## SECRET-DATA$/i;
    /** Text before the marker of such a line (masked or not), so the marker is left out of the comparison. */
    const headOf = (line: string) => (text: string): string => (MARKER.test(line) ? text.slice(0, text.lastIndexOf('##')).trimEnd() : text);
    /** A span holds more than structure: a character other than braces, `;`, whitespace and quotes. */
    const STRUCTURE_ONLY = /^[{};\s"']*$/;
    /**
     * `masked` with each mask that stands where `replaced` has a placeholder
     * turned back into it: equal to `replaced` when nothing but placeholders
     * was masked (a placeholder may also be left as it is, as a blob's is).
     */
    const unmaskPlaceholders = (masked: string, replaced: string): string => {
      const parts = replaced.split(P);
      let out = '';
      let at = 0;
      for (const [i, part] of parts.entries()) {
        if (!masked.startsWith(part, at)) return masked;
        out += part;
        at += part.length;
        if (i === parts.length - 1) break;
        if (masked.startsWith(P, at)) at += P.length;
        else if (masked.startsWith(M, at)) at += M.length;
        else return masked;
        out += P;
      }
      return at === masked.length ? out : masked;
    };
    let masks = 0;
    for (const { line, context } of SECRET_LINES) {
      let replaced = line;
      for (const span of secretSpans(line, context)) {
        expect({ line, span: line.slice(span.start, span.end), structureOnly: STRUCTURE_ONLY.test(line.slice(span.start, span.end)) }).toEqual({
          line,
          span: line.slice(span.start, span.end),
          structureOnly: false,
        });
      }
      for (const span of [...secretSpans(line, context)].reverse()) {
        replaced = `${replaced.slice(0, span.start)}${P}${replaced.slice(span.end)}`;
      }
      const head = headOf(line);
      const masked = head(maskSecretWords(replaced, context));
      masks += masked.split(M).length - 1;
      expect({ line, masked: unmaskPlaceholders(masked, head(replaced)) }).toEqual({ line, masked: head(replaced) });
    }
    // The placeholders of keyword values are masked: the property is not met by masking nothing
    expect(masks).toBeGreaterThan(100);
  });
});

describe('line contexts from the secret index', () => {
  /** Whether each source line of `text` read as `vendor` sits in an SNMP section and is all part of a secret value, from the index. */
  const contextsOf = (vendor: string, text: string): Map<number, { snmp: boolean; whole: boolean }> =>
    new Map([...lineContextsOf(parsedDocument(vendor, text))].map(([line, c]) => [line, { snmp: c.snmp === true, whole: c.whole === true }]));

  test('contexts come from the AST', () => {
    // Junos brace form: `snmp { community lab-ro { authorization read-only; } }`
    expect(contextsOf('juniper-junos', JUNOS_SNMP).get(lineOf(JUNOS_SNMP, 'community lab-ro'))).toEqual({ snmp: true, whole: false });
  });

  test('a value below a bare secret keyword is a whole line', () => {
    const text = 'system {\n    radius-server {\n        10.1.1.1 {\n            secret {\n                "$9$abcdefgh";\n            }\n        }\n    }\n}\n';
    const contexts = contextsOf('juniper-junos', text);
    expect(contexts.get(lineOf(text, '"$9$abcdefgh"'))).toEqual({ snmp: false, whole: true });
    expect(contexts.get(lineOf(text, 'secret {'))).toEqual({ snmp: false, whole: false });
  });

  test('nodes sharing a line: snmp if any is, whole only if all are', () => {
    // One line: `community lab-ro` holds the value, its child cut from the same line is `whole`
    const text = 'snmp { community lab-ro { authorization read-only; } }\n';
    const contexts = contextsOf('juniper-junos', text);
    expect(contexts.get(0)).toEqual({ snmp: true, whole: false });
  });

  test('SNMP by the line\'s own words, not by its neighbours', () => {
    const text = 'hostname R1\nsnmp-server community S3cretComm RO\n';
    const contexts = contextsOf('cisco-ios', text);
    expect(contexts.get(0)).toEqual({ snmp: false, whole: false });
    expect(contexts.get(1)).toEqual({ snmp: true, whole: false });
  });
});

describe('tokenize', () => {
  test('is internal: exported from secretMask, not from the package', () => {
    expect(tokenize('set name "a b";').map((t) => t.word)).toEqual(['set', 'name', 'a b']);
    expect('tokenize' in core).toBe(false);
  });
});
