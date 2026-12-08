// packages/core/test/sanitize-index.test.ts
//
// The config sanitiser takes its secrets from the document's secret index: each line's context comes
// from the index, and every span the index finds on a statement line is replaced in the output, with
// free text kept or not. The sanitiser's own readers ask the finder through the line's context
// (`continues`, `markup`, `isSecretKeyword`), never by building a line for it to read.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { SchemaAwareParser, getVendor, isValidVendor, sanitizeConfig } from '../src';
import { ConfigDocument } from '../src/engine/document';
import { SecretIndex } from '../src/engine/secrets/secretIndex';
import { isSecretKeyword } from '../src/engine/secrets/keywords';
import { plantedCases } from '../../../scripts/corpus/mask-cases';

const SANITIZE = join(import.meta.dir, '..', 'src', 'sanitize');
const FIXTURES = join(import.meta.dir, 'fixtures');

/** The functions that find secret spans: a line built for one of them to read is a probe. */
const SPAN_CALL = /(?:#spans|secretSpans|lineSecrets|findValues|patternSpans|blobSpans|hasValue)\(\s*(?:`|[^,()]*\s\+\s)/;

interface Case {
  where: string;
  vendor: string;
  text: string;
}

/** Every fixture, and 2,000 planted cases. */
const cases = (): Case[] => {
  const out: Case[] = [];
  for (const rel of [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })].sort()) {
    const vendor = rel.split('/')[0] ?? '';
    if (isValidVendor(vendor)) out.push({ where: rel, vendor, text: readFileSync(join(FIXTURES, rel), 'utf8') });
  }
  let n = 0;
  for (const c of plantedCases(19, 2000)) out.push({ where: `planted ${c.family} ${c.shape} #${n++}`, vendor: c.parseAs, text: c.text });
  return out;
};

const count = (text: string, part: string): number => {
  let n = 0;
  for (let at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) n++;
  return n;
};

/** The Junos marker `## SECRET-DATA` is never a value: the sanitiser keeps it as written. */
const isMarker = (part: string): boolean => part === '##' || part.toLowerCase() === 'secret-data';

/**
 * Where an index span of a statement line survives a sanitised output: its text stands in the output
 * line, outside every replacement, more often than in the rest of the input line.
 */
const survivors = (c: Case, keepText: boolean, checked: { spans: number }): string[] => {
  const texts = c.text.split(/\r\n|\n|\r/);
  const joined = texts.join('\n');
  const vendor = getVendor(c.vendor);
  const parser = new SchemaAwareParser({ vendor });
  const doc = ConfigDocument.from({ roots: parser.parse(joined), text: joined, vendor, inputFormat: parser.getInputFormat() });
  const index = SecretIndex.of(doc);
  const result = sanitizeConfig(c.text, { vendorId: c.vendor, keepText });
  const out = result.text.split(/\r\n|\n|\r/);
  for (const span of [...result.spans].reverse()) {
    const line = out[span.line] ?? '';
    out[span.line] = `${line.slice(0, span.start)}${'\u0000'.repeat(span.end - span.start)}${line.slice(span.end)}`;
  }
  const found: string[] = [];
  for (const line of doc.lineTable()?.linesOf('statement') ?? []) {
    const text = texts[line] ?? '';
    for (const span of index.lineSpans(line)) {
      const part = text.slice(span.start, span.end);
      if (isMarker(part)) continue;
      checked.spans++;
      const rest = `${text.slice(0, span.start)}\u0000${text.slice(span.end)}`;
      if (count(out[line] ?? '', part) > count(rest, part)) found.push(`${c.where}:${line + 1} ${span.kind} keepText=${keepText}`);
    }
  }
  return found;
};

/** The sanitised text of `text` in both modes. */
const both = (text: string, vendorId: string): string[] => [false, true].map((keepText) => sanitizeConfig(text, { vendorId, keepText }).text);

describe('the sanitiser reads the secret index', () => {
  test('the sanitiser asks the index', () => {
    const files = [...new Glob('*.ts').scanSync({ cwd: SANITIZE })].sort();
    expect(files.length).toBeGreaterThan(10);
    const found: string[] = [];
    for (const file of files) {
      const source = readFileSync(join(SANITIZE, file), 'utf8');
      for (const name of ['lineSecretContexts', 'nestedSecretLines', 'withoutMarkup', 'Zq7']) if (source.includes(name)) found.push(`${file}: ${name}`);
      source.split('\n').forEach((line, i) => {
        if (SPAN_CALL.test(line)) found.push(`${file}:${i + 1}: a built line passed to a span function`);
      });
    }
    expect(found).toEqual([]);
    expect(readFileSync(join(SANITIZE, 'structure.ts'), 'utf8')).toContain('SecretLines.of(doc)');
  });

  test("the sanitiser's spans are the index's spans", () => {
    const found: string[] = [];
    const checked = { spans: 0 };
    for (const c of cases()) for (const keepText of [false, true]) found.push(...survivors(c, keepText, checked));
    expect(found).toEqual([]);
    // the property is not met by finding nothing
    expect(checked.spans).toBeGreaterThan(5000);
  }, 600_000);

  test('a password= value on a line below a bare secret keyword, with another span after it', () => {
    const text = 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                password=Sx1kq8Rr3Tz key Sx2kq8Rr3Tz;\n            }\n        }\n    }\n}\n';
    for (const out of both(text, 'juniper-junos')) {
      expect(out).not.toContain('Sx1kq8Rr3Tz');
      expect(out).not.toContain('Sx2kq8Rr3Tz');
    }
  });

  test('a user name replaced elsewhere is replaced on a line holding a quote inside a word', () => {
    const name = 'U2FsdGVkX1+abcdefghij==';
    for (const line of [`snmp-server contact o'neil ${name}`, `x a'b ${name} c'd`, `ip host l"admin ${name}`]) {
      for (const out of both(`username ${name} privilege 15\n${line}\n`, 'cisco-ios')) expect(out).not.toContain(name);
    }
  });

  test('a key=value secret of one platform read under another schema', () => {
    for (const vendor of ['juniper-junos', 'cisco-ios', 'vyos']) {
      for (const out of both(`/user add name=x password=Sx3kq8Rr3Tz"'\n`, vendor)) expect(out).not.toContain('Sx3kq8Rr3Tz');
    }
  });

  test('a password after a comment holding a quote inside a word', () => {
    for (const vendor of ['mikrotik-routeros', 'juniper-junos', 'cisco-ios']) {
      for (const out of both(`/user add comment=SFsfo'neil password=Sx4kq8Rr3Tz x'\n`, vendor)) expect(out).not.toContain('Sx4kq8Rr3Tz');
    }
  });

  test('a password after a user name holding quotes and =', () => {
    for (const [vendor, text] of [
      ['cisco-ios', 'username a"b="c " password 0 Sx5kq8Rr3Tz\n'],
      ['cisco-ios', "username x'y='z ' secret 0 Sx5kq8Rr3Tz\n"],
      ['huawei-vrp', 'aaa\n local-user a"b="c " password simple Sx5kq8Rr3Tz\n'],
    ] as const) {
      for (const out of both(text, vendor)) expect(out).not.toContain('Sx5kq8Rr3Tz');
    }
  });

  test('default communities beside look-alikes', () => {
    const ios = 'snmp-server community public RO\nsnmp-server community PRIVATE RW\nsnmp-server community public1 RO\nsnmp-server community private-ro RO\nsnmp-server community privateX RW\n';
    for (const out of both(ios, 'cisco-ios')) {
      expect(out).toContain('community public RO');
      expect(out).toContain('community PRIVATE RW');
      for (const name of ['public1', 'private-ro', 'privateX']) expect(out).not.toContain(name);
    }
    const junos = 'snmp {\n    community public {\n        authorization read-only;\n    }\n    community private-ro {\n        authorization read-only;\n    }\n}\n';
    for (const out of both(junos, 'juniper-junos')) {
      expect(out).toContain('community public {');
      expect(out).not.toContain('private-ro');
    }
    // below a bare secret keyword the whole line is a value, a default name too
    const below = 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                public;\n            }\n        }\n    }\n}\n';
    for (const out of both(below, 'juniper-junos')) expect(out).not.toContain('public');
  });

  test('a line that takes up a statement begun before it is read after that statement', () => {
    for (const out of both('/snmp community add comment="a\nb" name=Sx6kq8Rr3Tz\n', 'mikrotik-routeros')) expect(out).not.toContain('Sx6kq8Rr3Tz');
    for (const out of both('/user add comment="a\nb" name=bobby9 password=Sx7kq8Rr3Tz\n', 'mikrotik-routeros')) {
      expect(out).not.toContain('Sx7kq8Rr3Tz');
      expect(out).not.toContain('bobby9');
    }
  });

  test('banner text quoted over lines reads its banner keyword in the statement it takes up', () => {
    // a platform with no banner block: a quoted word on a later line closes the value early
    const texts: Array<[string, string]> = [
      ['vyos', 'set system login banner pre-login "Authorized users only.\nContact "NOC" at 555-0100 ext Sx3kq8Rr3Tz"\n'],
      ['vyos', 'set system login banner post-login "Hello\nline "two" Sx3kq8Rr3Tz done"\nset system host-name r1\n'],
      ['nokia-sros', 'banner motd "Authorized users only.\nContact "NOC" Sx3kq8Rr3Tz"\n'],
      ['extreme-voss', 'banner "Authorized users only.\nContact "NOC" Sx3kq8Rr3Tz"\n'],
      ['juniper-junos', 'banner exec "\nbye " privacy Sx3kq8Rr3Tz\n'],
    ];
    for (const [vendor, text] of texts) {
      const out = sanitizeConfig(text, { vendorId: vendor, keepText: false }).text;
      expect({ vendor, text: out.includes('Sx3kq8Rr3Tz') || out.includes('NOC') }).toEqual({ vendor, text: false });
    }
    // a statement after the close that is no banner text is still read as one
    expect(sanitizeConfig('set system login banner pre-login "A\nB" password Sx3kq8Rr3Tz\n', { vendorId: 'vyos' }).text).not.toContain('Sx3kq8Rr3Tz');
  });

  test('a Junos secret marker on the line that closes a value quoted over lines marks the value before it', () => {
    const texts = [
      `set snmp v3 usm local-engine user o'neil authentication-sha authentication-password "Sx5kq8Rr3Tz\n<![CDATA[x]]> secret "Sx4kq8Rr3Tz"; ## SECRET-DATA\n`,
      'set system login user 19" authentication plain-text-password-value "Sx5kq8Rr3Tz\n19" Sx4kq8Rr3Tz"; ## SECRET-DATA\n',
    ];
    for (const text of texts) {
      for (const out of both(text, 'juniper-junos')) {
        expect(out).not.toContain('Sx4kq8Rr3Tz');
        expect(out).toContain('## SECRET-DATA');
      }
    }
    // the same on a line a value from the line above runs on to (a `\` at its end)
    const continued: Array<[string, string]> = [
      ['arista-eos', 'username u1 secret 0 "Sx1kq8Rr3Tz\nend of text" quit secret 0 \'sxk3j8h2g5d \\\ncommunity Sx4kq8Rr3Tz ## SECRET-DATA\n'],
      ['mikrotik-routeros', 'user admin password plaintext "Sx9A4k5gt5d\nend of text" key-string \'sx47748562 \\\n</phash> name=Sx4kq8Rr3Tz; ## SECRET-DATA\n'],
    ];
    for (const [vendor, text] of continued) for (const out of both(text, vendor)) expect(out).not.toContain('Sx4kq8Rr3Tz');
  });

  test('the value of a secret setting on the next line', () => {
    for (const text of ['/user add password=\\\n    Sx8kq8Rr3Tz group=full\n', '/snmp community add name=\\\n    Sx8kq8Rr3Tz\n', '/ip ipsec peer add secret=\\\n    Sx8kq8Rr3Tz\n']) {
      for (const out of both(text, 'mikrotik-routeros')) {
        expect(out).not.toContain('Sx8kq8Rr3Tz');
        expect(out).toContain('=\\\n');
      }
    }
  });

  test('a secret element after an element named in an SNMP section', () => {
    const text = 'snmp {\n    <entry name="lab-ro"><snmp-community name="lab-ro"/><snmp-community-string>Sx9kq8Rr3Tz</snmp-community-string></entry>\n}\n';
    for (const vendor of ['paloalto-panos', 'juniper-junos']) for (const out of both(text, vendor)) expect(out).not.toContain('Sx9kq8Rr3Tz');
  });

  test('a secret element whose text runs on to the next line', () => {
    for (const text of [
      '<key>Sx1kq8Rr3Tz\nSx2kq8Rr3Tz</key>\n',
      '<snmp-community-string>Sx1kq8Rr3Tz\nSx2kq8Rr3Tz</snmp-community-string>\n',
      '<entry name="a"><phash>Sx1kq8Rr3Tz\nSx2kq8Rr3Tz</phash>\n',
      '<entry name="a"><password>Sx1kq8Rr3Tz\nSx2kq8Rr3Tz</password>\n',
      '<entry name="a"><pre-shared-key><key>Sx1kq8Rr3Tz\nSx2kq8Rr3Tz</key></pre-shared-key>\n',
    ]) {
      for (const out of both(text, 'paloalto-panos')) {
        expect(out).not.toContain('Sx1kq8Rr3Tz');
        expect(out).not.toContain('Sx2kq8Rr3Tz');
      }
    }
  });

  test('on a line that starts with markup, a value runs over the elements after it, and a value continued by `\\` is carried', () => {
    const cases: Array<[string, string, string[]]> = [
      // a value in an open quote that runs over a secret element
      ['cisco-ios', "interface x\n <b>t</b> password 'Sx1kq8Rr3Tz <key>Sx2kq8Rr3Tz</key>\n", ['Sx1kq8Rr3Tz', 'Sx2kq8Rr3Tz']],
      ['cisco-ios', 'interface x\n <b>t</b> secret "Sx1kq8Rr3Tz <phash>Sx2kq8Rr3Tz</phash><password>Sx3kq8Rr3Tz</password>\n', ['Sx1kq8Rr3Tz', 'Sx2kq8Rr3Tz', 'Sx3kq8Rr3Tz']],
      // a word after an open quote that runs over elements
      ['paloalto-panos', `<config><mgt-config><users><entry key=Sx1kq8Rr3Tz name=""quoted 'name""><phash>Sx2kq8Rr3Tz</phash></entry></users></mgt-config></config> Sx3kq8Rr3Tz\n`, ['Sx1kq8Rr3Tz', 'Sx2kq8Rr3Tz', 'Sx3kq8Rr3Tz']],
      // a RouterOS value continued after `\`, on a line that starts with an element and holds a quote inside a word
      ['mikrotik-routeros', '<snmp-community-string>Sx1kq8Rr3Tz</snmp-community-string> /user add name=19" password=\\\n    Sx2kq8Rr3Tz group=full\n', ['Sx1kq8Rr3Tz', 'Sx2kq8Rr3Tz']],
    ];
    for (const [vendor, text, secrets] of cases) {
      for (const out of both(text, vendor)) expect({ text, shown: secrets.filter((s) => out.includes(s)) }).toEqual({ text, shown: [] });
    }
    // an element the line's own reading finds stays an element of its own
    expect(both('<entry name="a"><phash>Sx2kq8Rr3Tz</phash></entry>\n', 'paloalto-panos')[0]).toMatch(/<phash>[^<]+<\/phash>/);
  });

  test('an element name attribute is not an SNMP community name', () => {
    const text = '<entry name="lab-ro"><snmp-community name="lab-ro"/><snmp-community-string>Sx9kq8Rr3Tz</snmp-community-string></entry>\n';
    for (const out of both(text, 'paloalto-panos')) {
      expect(out).toContain('name="lab-ro"');
      expect(out).not.toContain('Sx9kq8Rr3Tz');
    }
  });
});

describe('isSecretKeyword', () => {
  test('a keyword whose value follows it', () => {
    for (const word of ['password', 'secret', 'key', 'md5', 'pre-shared-key', 'encrypted', 'passphrase', 'authentication-mode', 'trap-community', 'password=', 'secret=']) {
      expect({ word, secret: isSecretKeyword(word) }).toEqual({ word, secret: true });
    }
  });

  test('a word whose value follows another word, or that holds its own value', () => {
    for (const word of ['auth', 'priv', 'authentication', 'privacy', 'psk', 'name', 'description', 'password=x', '=', 'community', 'community=', 'name=']) {
      expect({ word, secret: isSecretKeyword(word) }).toEqual({ word, secret: false });
    }
  });

  test('community and name= in an SNMP section', () => {
    for (const word of ['community', 'community=', 'name=']) expect(isSecretKeyword(word, { snmp: true })).toBe(true);
  });
});
