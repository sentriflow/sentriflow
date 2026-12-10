// packages/core/test/sanitize-every-index-span.test.ts
//
// The config sanitiser replaces every secret span the document's secret index finds on a statement
// line, also on a line that starts with markup in a file that is not XML, on a policy statement that
// holds a value besides its policy words, and on a routing-policy statement that holds a secret. It
// keeps a span only where one of its documented rules says so (a key number, a kept community, an
// option value, its own placeholder, a lone `\`, the Junos `## SECRET-DATA` marker, a policy word or list).

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Glob } from 'bun';
import { getVendor, isValidVendor, RuleEngine, sanitizeConfig, SchemaAwareParser, type IRule } from '../src';
import { SecretIndex, SecretLines } from '../src/engine/secrets/secretIndex';
import type { SanitizedSpan } from '../src/sanitize';
import { isOwnValue } from '../src/sanitize/placeholders';
import { isKeptCommunity, isOptionValue } from '../src/sanitize/statements';
import { K1, K2, parsedDocument, revealsIn, type CorePath } from './helpers/every-path';

const FIXTURES = join(import.meta.dir, 'fixtures');

const EMPTY: Record<CorePath, string> = { T: '', W: '', S: '', O: '', L: '', M: '', N: '', Z0: '', Z1: '' };

/** Lines of a text, whatever its endings. */
const linesOf = (text: string): string[] => text.split(/\r\n|\n|\r/);

/** The sanitised text of `text` without and with kept text. */
const both = (vendorId: string, text: string): { Z0: string; Z1: string } => ({
  Z0: sanitizeConfig(text, { vendorId, keepText: false }).text,
  Z1: sanitizeConfig(text, { vendorId, keepText: true }).text,
});

/** Where a secret shows in the sanitised text, in either mode. */
const shown = (vendorId: string, text: string, secrets: readonly string[]): string[] => revealsIn({ ...EMPTY, ...both(vendorId, text) }, secrets);

interface Case {
  where: string;
  vendor: string;
  text: string;
}

const MARKUP: readonly Case[] = [
  { where: 'comment markup before a keyword', vendor: 'cisco-ios', text: `interface Gi1\n <!-- x --> password ${K1}` },
  {
    where: 'a value that closes on a line starting with markup',
    vendor: 'juniper-junos',
    text: `system {\n    radius-server {\n        192.0.2.1 {\n            secret "${K2}\n<x>"; secret "${K1}";\n        }\n    }\n}`,
  },
  // a value that starts with `<` is the value's own, not a tag
  { where: 'a secret starting with <', vendor: 'cisco-ios', text: `<x> enable secret <${K1}` },
  { where: 'a community starting with <', vendor: 'cisco-ios', text: `<x> snmp-server community <${K1} RO` },
];

/** In kept-text mode, the element a line starts with keeps its text when only the index's spans find a secret. */
const KEPT_ELEMENT: Case = {
  where: 'a secret after an element',
  vendor: 'cisco-ios',
  text: `<x> enable secret ${K1}\nhostname r1\ninterface Gi1\n description uplink\nend`,
};

/** An element first, a quote inside a word, then a secret setting whose value is on the next line. */
const CARRY: Case = {
  where: 'a value after a backslash on a markup line',
  vendor: 'mikrotik-routeros',
  text: `<snmp-community-string>${K2}</snmp-community-string> /user add name=19" password=\\\n    ${K1} group=full\n`,
};

const POLICY_VALUES: readonly Case[] = [
  { where: 'a value after strength-check', vendor: 'cisco-nxos', text: `password strength-check ${K2}` },
  { where: 'a value after new-format', vendor: 'cisco-ios', text: `ip bgp-community new-format ${K2}` },
  { where: 'a value after a password expiry', vendor: 'huawei-vrp', text: `password expire 90 ${K2}` },
  { where: 'a value after a password alert', vendor: 'huawei-vrp', text: `password alert before-expire 7 ${K2}` },
  // an SNMP community written in routing policy is a community, not a BGP one
  { where: 'an SNMP community in routing policy', vendor: 'juniper-junos', text: `policy-options {\n    community ${K2} authorization read-only;\n}` },
  { where: 'an SNMP community in routing policy, set form', vendor: 'juniper-junos', text: `set policy-options community ${K2} authorization read-only` },
];

/** Inside a section, `password strength-check` sets the password: the word is its value. */
const NESTED_PASSWORD: readonly Case[] = [
  { where: 'a line password spelled like a policy word', vendor: 'cisco-ios', text: 'line vty 0 4\n password strength-check' },
  { where: 'a line password spelled like a policy word, then a word', vendor: 'cisco-nxos', text: `line vty\n password strength-check ${K2}` },
];

/** A line password spelled like a Huawei password-policy word, on another platform: the word is the password. */
const HUAWEI_WORDS_ELSEWHERE: readonly Case[] = ['expire', 'history', 'alert'].map((word) => ({
  where: `a line password spelled ${word}`,
  vendor: 'cisco-ios',
  text: `line vty 0 4\n password ${word}`,
}));

const AUTHENTICATION_ORDER: Case = { where: 'an authentication order', vendor: 'juniper-junos', text: 'system {\n    authentication-order [ password radius ];\n}' };

const ROUTING_POLICY: Case = {
  where: 'a secret below a routing-policy community',
  vendor: 'juniper-junos',
  text: `policy-options {\n    community example-c1 {\n        authentication-key ${K1};\n    }\n}`,
};

/**
 * PAN-OS XML fixtures with no element whose text stands on a line of its own, and the lines of their
 * output at 0.19.1 that differ from the input (line number from 1, text without its ending), without and
 * with kept text.
 */
const XML_AT_REL: ReadonlyArray<{ file: string; z0: ReadonlyArray<readonly [number, string]>; z1: ReadonlyArray<readonly [number, string]> }> = [
  {
    file: 'basic-config.xml',
    z0: [
      [7, '          <hostname>sfhost-1</hostname>'],
      [26, '          <login-banner>sftext-1</login-banner>'],
    ],
    z1: [[7, '          <hostname>sfhost-1</hostname>']],
  },
  {
    file: 'compact-blocks.xml',
    z0: [
      [
        2,
        '<config version="10.2.0" urldb="paloaltonetworks"><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>sfhost-1</hostname><login-banner>sftext-1</login-banner><dns-setting><servers><primary>8.8.8.8</primary></servers></dns-setting></system></deviceconfig><vsys><entry name="vsys1"><rulebase><security><rules><entry name="allow-web"><from><member>trust</member></from><to><member>untrust</member></to><application><member>web-browsing</member><member>ssl</member></application><action>allow</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>',
      ],
    ],
    z1: [
      [
        2,
        '<config version="10.2.0" urldb="paloaltonetworks"><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>sfhost-1</hostname><login-banner>Authorized { only }</login-banner><dns-setting><servers><primary>8.8.8.8</primary></servers></dns-setting></system></deviceconfig><vsys><entry name="vsys1"><rulebase><security><rules><entry name="allow-web"><from><member>trust</member></from><to><member>untrust</member></to><application><member>web-browsing</member><member>ssl</member></application><action>allow</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>',
      ],
    ],
  },
  {
    file: 'network-config.xml',
    z0: [
      [11, '                  <entry name="192.0.2.4/30"/>'],
      [15, '              <comment>sftext-1</comment>'],
      [24, '              <comment>sftext-2</comment>'],
      [32, '              <comment>sftext-3</comment>'],
      [43, '              <comment>sftext-4</comment>'],
      [51, '              <comment>sftext-5</comment>'],
      [63, '                      <ip-address>192.0.2.5</ip-address>'],
      [84, '                        <peer-address>192.0.2.5</peer-address>'],
    ],
    z1: [
      [11, '                  <entry name="192.0.2.4/30"/>'],
      [63, '                      <ip-address>192.0.2.5</ip-address>'],
      [84, '                        <peer-address>192.0.2.5</peer-address>'],
    ],
  },
  {
    file: 'panorama-config.xml',
    z0: [
      [8, '          <description>sftext-1</description>'],
      [17, '                  <description>sftext-2</description>'],
      [36, '                  <description>sftext-3</description>'],
      [59, '          <description>sftext-4</description>'],
      [64, '          <description>sftext-5</description>'],
      [108, '        <description>sftext-6</description>'],
      [112, '        <description>sftext-7</description>'],
      [116, '        <description>sftext-8</description>'],
      [126, '        <description>sftext-9</description>'],
      [136, '        <description>sftext-10</description>'],
      [144, '        <description>sftext-11</description>'],
    ],
    z1: [],
  },
  {
    file: 'profiles.xml',
    z0: [
      [37, '                    <ipv4-address>192.0.2.111</ipv4-address>'],
      [38, '                    <ipv6-address>2001:db8:1::1</ipv6-address>'],
    ],
    z1: [
      [37, '                    <ipv4-address>192.0.2.111</ipv4-address>'],
      [38, '                    <ipv6-address>2001:db8:1::1</ipv6-address>'],
    ],
  },
  {
    file: 'security-policy.xml',
    z0: [
      [11, '                  <description>sftext-1</description>'],
      [28, '                  <description>sftext-2</description>'],
      [39, '                  <description>sftext-3</description>'],
      [60, '                  <description>sftext-4</description>'],
      [71, '                  <description>sftext-5</description>'],
      [86, '                  <description>sftext-6</description>'],
      [104, '                  <destination><member>192.0.2.4</member></destination>'],
    ],
    z1: [[104, '                  <destination><member>192.0.2.4</member></destination>']],
  },
];

/** The lines of `out` that differ from `input`: line number from 1, and the output line. */
const changedLines = (input: string, out: string): Array<[number, string]> => {
  const before = linesOf(input);
  const changed: Array<[number, string]> = [];
  linesOf(out).forEach((line, i) => {
    if (line !== before[i]) changed.push([i + 1, line]);
  });
  return changed;
};

/** Every fixture file of a known platform. */
const fixtures = (): Case[] => {
  const out: Case[] = [];
  for (const rel of [...new Glob('*/*').scanSync({ cwd: FIXTURES, onlyFiles: true })].sort()) {
    const vendor = rel.split('/')[0] ?? '';
    if (isValidVendor(vendor)) out.push({ where: rel, vendor, text: readFileSync(join(FIXTURES, rel), 'utf8') });
  }
  return out;
};

const count = (text: string, part: string): number => {
  let n = 0;
  for (let at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) n++;
  return n;
};

/** The words of a line with their offsets. */
const wordsOf = (line: string): Array<{ word: string; start: number; end: number }> => [...line.matchAll(/\S+/g)].map((m) => ({ word: m[0], start: m.index, end: m.index + m[0].length }));

/** The word that ends before `start`, lower case; '' when none. */
const wordBefore = (line: string, start: number): string => {
  const before = wordsOf(line.slice(0, start)).pop()?.word ?? '';
  return before.toLowerCase();
};

/** The words that name a list of methods or permissions, not secrets (`authentication-order [ password radius ]`). */
const LIST_WORDS: ReadonlySet<string> = new Set(['authentication-order', 'permissions']);

/**
 * Why the sanitiser keeps the index span `part` at `start` of `line` (kind `kind`, with `others` more
 * spans on the line, in a configuration of `vendor`), or undefined when no documented rule of it keeps the span.
 */
const keptBecause = (line: string, part: string, start: number, kind: string, others: number, vendor: string): string | undefined => {
  const before = wordBefore(line, start);
  const words = wordsOf(line);
  if (/^\d{1,3}$/.test(part) && (others > 0 || before === 'trusted-key' || before === 'key-id')) return 'key number';
  if (/^\d{1,10}$/.test(part) && before === 'key' && /(?:^|\s)ntp\s/i.test(line)) return 'key number';
  if ((kind === 'community' || kind === 'xml') && isKeptCommunity(part)) return 'kept community';
  if (isOptionValue(part, before, words[0]?.word.toLowerCase() ?? '', words[1]?.word.toLowerCase() ?? '')) return 'option value';
  if (isOwnValue(part)) return 'own placeholder';
  if (part === '\\') return 'lone backslash';
  if (part === '##' || part.toUpperCase() === 'SECRET-DATA') return 'Junos marker';
  // the list after a word that names methods or permissions
  const list = words.findIndex((w) => LIST_WORDS.has(w.word.toLowerCase()));
  const listStart = words[list]?.end ?? Infinity;
  const close = words[list + 1]?.word.startsWith('[') ? line.indexOf(']', listStart) : -1;
  if (list >= 0 && start >= listStart && (close < 0 ? words[list + 1]?.end === start + part.length : start < close + 1)) return 'method list';
  // a password-policy word that the finder reads as the password (`password expire 90`)
  if (vendor === 'huawei-vrp' && before === 'password' && ['expire', 'history', 'alert'].includes(part.toLowerCase())) return 'password policy word';
  return undefined;
};

/**
 * The index spans of the statement lines of `c` that the sanitised output (`keepText`) shows outside
 * its replacements, more often than the rest of the input line holds them, and no documented rule keeps.
 */
const survivors = (c: Case, keepText: boolean, checked: { spans: number; kept: Map<string, number> }): string[] => {
  const texts = linesOf(c.text);
  const joined = texts.join('\n');
  const doc = parsedDocument(c.vendor, joined);
  const index = SecretIndex.of(doc);
  const result = sanitizeConfig(c.text, { vendorId: c.vendor, keepText });
  const out = linesOf(result.text);
  for (const span of [...result.spans].reverse()) {
    const line = out[span.line] ?? '';
    out[span.line] = `${line.slice(0, span.start)}${'\u0000'.repeat(span.end - span.start)}${line.slice(span.end)}`;
  }
  const found: string[] = [];
  for (const line of doc.lineTable()?.linesOf('statement') ?? []) {
    const text = texts[line] ?? '';
    const spans = index.lineSpans(line);
    for (const span of spans) {
      const part = text.slice(span.start, span.end);
      checked.spans++;
      const rest = `${text.slice(0, span.start)}\u0000${text.slice(span.end)}`;
      if (count(out[line] ?? '', part) <= count(rest, part)) continue;
      const why = keptBecause(text, part, span.start, span.kind, spans.length - 1, c.vendor);
      if (why) checked.kept.set(why, (checked.kept.get(why) ?? 0) + 1);
      else found.push(`${c.where}:${line + 1} ${span.kind} keepText=${keepText}`);
    }
  }
  return found;
};

describe('the sanitiser takes every index span on markup and policy lines', () => {
  test('a line that starts with markup outside an XML document gives up every index span', () => {
    for (const c of MARKUP) expect([c.where, shown(c.vendor, c.text, [K1])]).toEqual([c.where, []]);
  });

  test('automatic selection keeps the existing fallback for the PAN-OS command after a closed comment', () => {
    const input = '<!-- note --> set mgt-config users admin password example-q7v2m9x\nset deviceconfig system hostname sample\n';
    for (const keepText of [false, true]) {
      const out = sanitizeConfig(input, { vendorId: 'auto', keepText });
      expect(out.report.vendor).toBeNull();
      expect(out.report.notices).toEqual(['vendor-unknown']);
      expect(out.text).toBe('<!-- note --> set mgt-config users admin password sfsecret-1\nset deviceconfig system hostname sfhost-1\n');
      expect(out.spans).toEqual([
        { line: 0, start: 50, end: 60, category: 'secret' },
        { line: 1, start: 33, end: 41, category: 'name' },
      ]);
    }
  });

  test('explicit PAN-OS masks the command credential after a closed leading comment', () => {
    const input = '<!-- note --> set mgt-config users admin password example-q7v2m9x\nset deviceconfig system hostname sample\n';
    for (const keepText of [false, true]) {
      const options = { vendorId: 'paloalto-panos', keepText };
      const out = sanitizeConfig(input, options);
      expect(out.report.vendor?.id).toBe('paloalto-panos');
      expect(out.report.notices).toEqual([]);
      expect(out.text).toBe('<!-- note --> set mgt-config users admin password sfsecret-1\nset deviceconfig system hostname sfhost-1\n');
      expect(out.spans).toEqual([
        { line: 0, start: 50, end: 60, category: 'secret' },
        { line: 1, start: 33, end: 41, category: 'name' },
      ]);
      const replay = sanitizeConfig(out.text, options);
      expect(replay.text).toBe(out.text);
      expect(replay.spans).toEqual([]);
    }
  });

  test('closed PAN-OS comments keep their bytes and the following credential keeps its exact range', () => {
    const first = '\uFEFF <!-- first > -->\t<!-- second -->  set mgt-config users admin password "';
    const second = '    --> set mgt-config users admin password ';
    const text = first + 'example two words"\r\n<!-- third <config/>\r\n' + second + "example-q7v2'm9x\r\n";
    const expected = first + 'sfsecret-1"\r\n<!-- third <config/>\r\n' + second + 'sfsecret-2\r\n';
    for (const keepText of [false, true]) {
      const options = { vendorId: 'paloalto-panos', keepText };
      const out = sanitizeConfig(text, options);
      expect(out.text).toBe(expected);
      expect(out.spans).toEqual([
        { line: 0, start: first.length, end: first.length + 10, category: 'secret' },
        { line: 2, start: second.length, end: second.length + 10, category: 'secret' },
      ]);
      const replay = sanitizeConfig(out.text, options);
      expect(replay.text).toBe(expected);
      expect(replay.spans).toEqual([]);
    }
  });

  test('a quoted angle in an ordinary PAN-OS password cannot delay masking a neighboring command until replay', () => {
    const input = '<!-- note --> set mgt-config users admin password example-q7v2m9x\nset mgt-config users admin password "example<literal"\n';
    const expected = '<!-- note --> set mgt-config users admin password sfsecret-1\nset mgt-config users admin password "sfsecret-2"\n';
    for (const vendorId of ['paloalto-panos', 'auto']) {
      for (const keepText of [false, true]) {
        const options = { vendorId, keepText };
        const out = sanitizeConfig(input, options);
        expect(out.report.vendor?.id ?? null).toBe(vendorId === 'auto' ? null : vendorId);
        expect(out.report.notices).toEqual(vendorId === 'auto' ? ['vendor-unknown'] : []);
        expect(out.text).toBe(expected);
        expect(out.spans).toEqual([
          { line: 0, start: 50, end: 60, category: 'secret' },
          { line: 1, start: 37, end: 47, category: 'secret' },
        ]);
        const replay = sanitizeConfig(out.text, options);
        expect(replay.text).toBe(expected);
        expect(replay.spans).toEqual([]);
      }
    }
  });

  test('a quoted angle in the command after the PAN-OS comment is part of the proved password', () => {
    const prefix = '<!-- note --> set mgt-config users admin password ';
    const expected = prefix + '"sfsecret-1"\n';
    for (const password of ['example<literal', 'example<config/>']) {
      for (const keepText of [false, true]) {
        const options = { vendorId: 'paloalto-panos', keepText };
        const out = sanitizeConfig(prefix + `"${password}"\n`, options);
        expect(out.text).toBe(expected);
        expect(out.spans).toEqual([{ line: 0, start: 51, end: 61, category: 'secret' }]);
        const replay = sanitizeConfig(out.text, options);
        expect(replay.text).toBe(expected);
        expect(replay.spans).toEqual([]);
      }
    }
  });

  test('actual XML outside a proved PAN-OS password quote keeps the existing mixed result', () => {
    const first = '<!-- note --> set mgt-config users admin password example-q7v2m9x\n';
    const second = 'set mgt-config users admin password ';
    const cases = [
      { rest: '"example<literal"\n<config/>\n', masked: '"sfsecret-1"\n<config/>\n' },
      { rest: '"example<literal" <config/>\n', masked: '"sfsecret-1" <sf-secret-2>\n' },
    ];
    for (const { rest, masked } of cases) {
      const output = first + second + masked;
      expect(both('paloalto-panos', first + second + rest)).toEqual({ Z0: output, Z1: output });
      expect(both('paloalto-panos', output)).toEqual({ Z0: output, Z1: output });
    }
  });

  test('ordinary PAN-OS password and account masking cannot defer the preceding password until replay', () => {
    const first = '<!-- note --> set mgt-config users admin password example-q7v2m9x\n';
    const masked = '<!-- note --> set mgt-config users admin password sfsecret-1\n';
    const cases: Array<{ sibling: string; out: string; spans: SanitizedSpan[] }> = [
      {
        sibling: 'set mgt-config users admin password example<literal\n',
        out: masked + 'set mgt-config users admin password sfsecret-2\n',
        spans: [
          { line: 0, start: 50, end: 60, category: 'secret' },
          { line: 1, start: 36, end: 46, category: 'secret' },
        ],
      },
      {
        sibling: 'set mgt-config users admin password "example<literal\n',
        out: first + 'set mgt-config users admin password "sfsecret-1\n',
        spans: [{ line: 1, start: 37, end: 47, category: 'secret' }],
      },
      {
        sibling: 'set mgt-config users "example<operator" password "sample-neutral"\n',
        out: masked + 'set mgt-config users "sfuser-1" password "sfsecret-2"\n',
        spans: [
          { line: 0, start: 50, end: 60, category: 'secret' },
          { line: 1, start: 22, end: 30, category: 'account' },
          { line: 1, start: 42, end: 52, category: 'secret' },
        ],
      },
    ];
    for (const { sibling, out, spans } of cases) {
      for (const keepText of [false, true]) {
        const options = { vendorId: 'paloalto-panos', keepText };
        const result = sanitizeConfig(first + sibling, options);
        expect(result.text, sibling).toBe(out);
        expect(result.spans).toEqual(spans);
        const replay = sanitizeConfig(result.text, options);
        expect(replay.text, sibling).toBe(out);
        expect(replay.spans).toEqual([]);
      }
    }
  });

  test('a row that could continue an XML attribute is never a PAN-OS set line', () => {
    const first = '<!-- note --> set mgt-config users admin password example-q7v2m9x\n';
    const continuation = 'set = "sample"/>\n';
    const input = first + 'set mgt-config users admin password example<literal\n' + continuation;
    const output = first + 'set mgt-config users admin password sfsecret-1\n' + continuation;
    expect(both('paloalto-panos', input)).toEqual({ Z0: output, Z1: output });
    expect(both('paloalto-panos', output)).toEqual({ Z0: output, Z1: output });
  });

  test('PAN-OS keeps the parser format and warnings for a closed comment followed by set', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    parser.parse('<!-- note --> set mgt-config users admin password example-q7v2m9x\nset deviceconfig system hostname sample\n');
    expect(parser.getInputFormat()).toBe('xml');
    expect(parser.getWarnings().map(({ code, lines }) => [code, lines])).toEqual([['XML_MALFORMED', [0]]]);
  });

  test('ordinary PAN-OS set still masks on the line after a comment and with automatic layout detection', () => {
    const command = 'set mgt-config users admin password example-q7v2m9x\n';
    const expected = 'set mgt-config users admin password sfsecret-1\n';
    expect(both('paloalto-panos', '<!-- note -->\n' + command)).toEqual({ Z0: '<!-- note -->\n' + expected, Z1: '<!-- note -->\n' + expected });
    const auto = sanitizeConfig('set deviceconfig system hostname sample\n' + command);
    expect(auto.text).toBe('set deviceconfig system hostname sfhost-1\n' + expected);
    expect(auto.report.vendor?.id).toBe('paloalto-panos');
    expect(auto.report.notices).toEqual([]);
  });

  test('PAN-OS preserves XML and unproved comment and set boundaries', () => {
    const command = 'set mgt-config users admin password example-q7v2m9x\n';
    const tail = '<!-- note --> ' + command;
    for (const input of [
      tail + '<config/>\n',
      '<!-- note --> <config/>\n' + tail,
      tail + '<config><deviceconfig/></config>\n',
      '<?xml version="1.0"?>\n' + tail,
      tail + '<![CDATA[body]]>\n',
      '<!-- unclosed > ' + command,
      '<!-- invalid -- interior --> ' + command,
      tail + 'unrecognised line\n',
      tail.replace('mgt-config', 'unknown'),
      tail.replace('password', '"password"'),
      '<!-- note --> set mgt-config users admin password "example-unclosed\n',
    ]) expect(both('paloalto-panos', input)).toEqual({ Z0: input, Z1: input });

    const inside = '<!-- set mgt-config users admin password example-q7v2m9x -->\n';
    const comment = '<!-- set mgt-config users admin password sfsecret-1 sfsecret-2>\n';
    expect(both('paloalto-panos', inside)).toEqual({ Z0: comment, Z1: comment });
    const cdata = '<!-- note --> <![CDATA[' + command.trimEnd() + ']]>\n';
    const cdataOut = '<!-- note --> <![CDATA[set mgt-config users admin password sfsecret-1>\n';
    expect(both('paloalto-panos', cdata)).toEqual({ Z0: cdataOut, Z1: cdataOut });

    const xml = '<!-- note --> <config><mgt-config><users><entry name="sample"><phash>example-xml-value</phash></entry></users></mgt-config></config>\n';
    const xmlOut = '<!-- note --> <config><mgt-config><users><entry name="sfuser-1"><phash>sfsecret-1</phash></entry></users></mgt-config></config>\n';
    expect(both('paloalto-panos', xml)).toEqual({ Z0: xmlOut, Z1: xmlOut });
  });

  test('PAN-OS leaves a command-shaped line inside an open banner to the existing text reader', () => {
    const input = [
      '<!-- heading -->',
      'set deviceconfig system login-banner "Welcome',
      '<!-- note --> set mgt-config users admin password example-q7v2m9x',
      'set end of banner"',
    ].join('\n');
    expect(both('paloalto-panos', input)).toEqual({
      Z0: '<!-- heading -->\nset deviceconfig system login-banner "sftext-1\nsftext-2\nsftext-3"',
      Z1: input,
    });
  });

  test('PAN-OS preserves the existing result when a putative management account is empty', () => {
    const input = '<!-- comment --> set mgt-config users "" password example-q7v2m9x\n';
    expect(both('paloalto-panos', input)).toEqual({ Z0: '<!-- comment sftext-1\n', Z1: input });
  });

  test('the extra PAN-OS claim preserves existing masks for a credential spelled password', () => {
    const input = [
      '<!-- note --> set mgt-config users admin password example-q7v2m9x',
      'set sample key password',
      'set sample option password',
    ].join('\n');
    const expected = [
      '<!-- note --> set mgt-config users admin sfsecret-1 sfsecret-2',
      'set sample key sfsecret-1',
      'set sample option sfsecret-1',
    ].join('\n');
    expect(both('paloalto-panos', input)).toEqual({ Z0: expected, Z1: expected });
    expect(both('paloalto-panos', expected)).toEqual({ Z0: expected, Z1: expected });
  });

  test('a supplemental PAN-OS password preserves typed host and account aliases', () => {
    const prefix = '<!-- note --> set mgt-config users admin password ';
    const cases = [
      {
        input: prefix + 'example-router\nset deviceconfig system hostname example-router\nset sample option EXAMPLE-ROUTER',
        output: prefix + 'sfhost-1\nset deviceconfig system hostname sfhost-1\nset sample option sfhost-1',
      },
      {
        input: prefix + 'example-router.origin.lan\nset deviceconfig system hostname example-router.origin.lan\nset sample option EXAMPLE-ROUTER.ORIGIN.LAN',
        output: prefix + 'sfsecret-1\nset deviceconfig system hostname sfhost-1.d1.example.net\nset sample option sfhost-1.d1.example.net',
      },
      {
        input: prefix + 'example-user\nset mgt-config users example-user phash example-primary\nset sample option example-user',
        output: prefix + 'sfuser-1\nset mgt-config users sfuser-1 phash sfsecret-1\nset sample option sfuser-1',
      },
    ];
    for (const { input, output } of cases) {
      expect(both('paloalto-panos', input)).toEqual({ Z0: output, Z1: output });
      expect(both('paloalto-panos', output)).toEqual({ Z0: output, Z1: output });
    }
  });

  test('a URL in the PAN-OS password slot is replaced whole and its previous credential aliases stay masked', () => {
    const prefix = '<!-- note --> set mgt-config users admin password ';
    const url = 'https://example-user:example-pass@host.example.test/file?q=example-query';
    const echo = '\nset sample option example-user example-pass';
    const expectedEcho = '\nset sample option sfuser-1 sfsecret-2';
    for (const quote of ['', '"']) {
      for (const keepText of [false, true]) {
        const options = { vendorId: 'paloalto-panos', keepText };
        const input = prefix + quote + url + quote + echo;
        const expected = prefix + quote + 'sfsecret-1' + quote + expectedEcho;
        const out = sanitizeConfig(input, options);
        expect(out.text).toBe(expected);
        const start = 50 + quote.length;
        expect(out.spans.filter(({ line }) => line === 0)).toEqual([{ line: 0, start, end: start + 10, category: 'secret' }]);
        const replay = sanitizeConfig(out.text, options);
        expect(replay.text).toBe(out.text);
        expect(replay.spans).toEqual([]);
      }
    }
  });

  test('with kept text, an element a secret follows keeps its text as at 0.19.1', () => {
    expect(shown(KEPT_ELEMENT.vendor, KEPT_ELEMENT.text, [K1])).toEqual([]);
    const kept = linesOf(both(KEPT_ELEMENT.vendor, KEPT_ELEMENT.text).Z1);
    expect(kept.slice(2)).toEqual(['interface Gi1', ' description uplink', 'end']);
  });

  test('the sanitiser keeps carrying a value after a backslash on a markup line', () => {
    expect(shown(CARRY.vendor, CARRY.text, [K1, K2])).toEqual([]);
    // the `\` that continues the line stays
    for (const out of Object.values(both(CARRY.vendor, CARRY.text))) expect(out).toContain('\\\n    sf');
  });

  test('XML documents sanitise as at 0.19.1', () => {
    for (const { file, z0, z1 } of XML_AT_REL) {
      const text = readFileSync(join(FIXTURES, 'paloalto-panos', file), 'utf8');
      const out = both('paloalto-panos', text);
      expect([file, 'Z0', changedLines(text, out.Z0)]).toEqual([file, 'Z0', z0.map(([n, line]) => [n, line])]);
      expect([file, 'Z1', changedLines(text, out.Z1)]).toEqual([file, 'Z1', z1.map(([n, line]) => [n, line])]);
    }
  });

  test('a policy statement keeps its policy words and gives up any other secret', () => {
    for (const c of POLICY_VALUES) expect([c.where, shown(c.vendor, c.text, [K2])]).toEqual([c.where, []]);
    // the policy word stays, the value after it is replaced
    const [strength, newFormat] = POLICY_VALUES;
    if (!strength || !newFormat) throw new Error('the policy cases are missing');
    expect(both(strength.vendor, strength.text)).toEqual({ Z0: 'password strength-check sfsecret-1', Z1: 'password strength-check sfsecret-1' });
    expect(both(newFormat.vendor, newFormat.text)).toEqual({ Z0: 'ip bgp-community new-format sfcommunity-1', Z1: 'ip bgp-community new-format sfcommunity-1' });
    const order = both(AUTHENTICATION_ORDER.vendor, AUTHENTICATION_ORDER.text);
    expect(order).toEqual({ Z0: AUTHENTICATION_ORDER.text, Z1: AUTHENTICATION_ORDER.text });
    expect(shown(ROUTING_POLICY.vendor, ROUTING_POLICY.text, [K1])).toEqual([]);
    // a community section with a secret below it is an SNMP community: its name is replaced too
    const routing = 'policy-options {\n    community sfcommunity-1 {\n        authentication-key sfsecret-1;\n    }\n}';
    expect(both(ROUTING_POLICY.vendor, ROUTING_POLICY.text)).toEqual({ Z0: routing, Z1: routing });
  });

  test('a policy word is policy only at the top level', () => {
    for (const c of NESTED_PASSWORD) expect([c.where, shown(c.vendor, c.text, ['strength-check', K2])]).toEqual([c.where, []]);
    // at the top level it stays, also after a `line` section
    const top = 'line vty\n  exec-timeout 5\npassword strength-check\nno password strength-check\n';
    for (const out of Object.values(both('cisco-nxos', top))) expect(out.split('\n').slice(2)).toEqual(['password strength-check', 'no password strength-check', '']);
  });

  test('a Huawei password-policy word is policy on Huawei only', () => {
    for (const c of HUAWEI_WORDS_ELSEWHERE) {
      const word = c.text.slice(c.text.lastIndexOf(' ') + 1);
      expect([c.where, shown(c.vendor, c.text, [word])]).toEqual([c.where, []]);
    }
    const huawei = 'aaa\n local-aaa-user password policy administrator\n  password expire 0\n  password history record number 0\n  undo password alert original';
    expect(both('huawei-vrp', huawei)).toEqual({ Z0: huawei, Z1: huawei });
  });

  test("the sanitiser's spans are the index's spans on markup and policy lines", () => {
    const cases = [...MARKUP, KEPT_ELEMENT, CARRY, ...POLICY_VALUES, ...NESTED_PASSWORD, ...HUAWEI_WORDS_ELSEWHERE, AUTHENTICATION_ORDER, ROUTING_POLICY, ...fixtures()];
    expect(cases.every((c) => getVendor(c.vendor) !== undefined)).toBe(true);
    const found: string[] = [];
    const checked = { spans: 0, kept: new Map<string, number>() };
    for (const c of cases) for (const keepText of [false, true]) found.push(...survivors(c, keepText, checked));
    expect(found).toEqual([]);
    // the property is not met by finding nothing
    expect(checked.spans).toBeGreaterThan(150);
  }, 120_000);
});

describe('the proved classic SR OS authentication operand', () => {
  const vendorId = 'nokia-sros';
  const header = ['configure', ' system', '  security', '   user "u1"', '    snmp'];
  const echo: IRule = {
    id: 'T-SROS-AUTH-RENDER',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (node) => ({
      passed: false, message: node.id, ruleId: 'T-SROS-AUTH-RENDER', nodeId: node.id, level: 'warning', loc: node.loc,
    }),
  };

  test('masks the source operand, retains the algorithm and propagates known values normally', () => {
    const maskedHeader = [...header.slice(0, 3), '   user "sfuser-1"', '    snmp'];
    for (const { value, ordinary, maskedOrdinary } of [
      { value: 'secret', ordinary: '     reference secret', maskedOrdinary: '     reference sfsecret-1' },
      { value: 'md5', ordinary: '     password md5', maskedOrdinary: '     password sfsecret-1' },
      { value: '7', ordinary: '     reference 7', maskedOrdinary: '     reference 7' },
    ]) {
      const raw = `     authentication hash md5 ${value} privacy des-key Example-Privacy-Q9m2`;
      for (const eol of ['\n', '\r\n']) {
        const input = [...header, raw, ordinary].join(eol);
        const doc = parsedDocument(vendorId, input);
        const slot = SecretLines.of(doc).classicSrosAuthAt(5);
        expect(slot?.source).toBe(raw);
        expect(slot?.start).toBe(29);
        expect(slot?.end).toBe(29 + value.length);
        expect(SecretIndex.of(doc).maskedLine(5)).toBe('     authentication hash md5 **** **** des-key ****');
        const lines = new RuleEngine().run(doc, [echo]).map(({ loc }) => loc?.startLine);
        expect(lines).toEqual([0, 1, 2, 3, 4, 5, 6]);
        for (const keepText of [false, true]) {
          const result = sanitizeConfig(input, { vendorId, keepText });
          expect(result.text).toBe([
            ...maskedHeader, '     authentication hash md5 sfsecret-1 sfsecret-2 des-key sfsecret-3', maskedOrdinary,
          ].join(eol));
          expect(result.spans.filter(({ line }) => line === 5)).toEqual([
            { line: 5, start: 29, end: 39, category: 'secret' },
            { line: 5, start: 40, end: 50, category: 'secret' },
            { line: 5, start: 59, end: 69, category: 'secret' },
          ]);
          const outputDoc = parsedDocument(vendorId, result.text);
          expect(new RuleEngine().run(outputDoc, [echo]).map(({ loc }) => loc?.startLine)).toEqual(lines);
          const replay = sanitizeConfig(result.text, { vendorId, keepText });
          expect(replay.text).toBe(result.text);
          expect(replay.spans).toEqual([]);
        }
      }
    }
  });

  test('uses the prior rendering when an earlier line changes the meaning of a proved source row', () => {
    const raw = '     authentication hash md5 secret privacy des-key Example-Privacy-Q9m2';
    const inheritedChild = '     authentication hash md5 secret sfsecret-1 des-key sfsecret-2';
    const cases = [
      {
        before: '     /* sample notes', after: '     */',
        plain: ['     /* sftext-1', '     sftext-2', '     */'],
        kept: ['     /* sample notes', inheritedChild, '     */'],
      },
      {
        before: '     description "sample notes', after: '     end of notes"',
        plain: ['     description "sftext-1', '     sftext-2', '     sftext-3"'],
        kept: ['     description "sample notes', inheritedChild, '     end of notes"'],
      },
      {
        before: '     password \\', after: undefined,
        plain: ['     password \\', '     sfsecret-1 sfsecret-2 md5 secret sfsecret-3 des-key sfsecret-4'],
        kept: ['     password \\', '     sfsecret-1 sfsecret-2 md5 secret sfsecret-3 des-key sfsecret-4'],
      },
    ];
    for (const { before, after, plain, kept } of cases) {
      const input = [...header, before, raw, ...(after ? [after] : [])].join('\n');
      expect(SecretLines.of(parsedDocument(vendorId, input)).classicSrosAuthAt(6)?.source).toBe(raw);
      const { Z0, Z1 } = both(vendorId, input);
      expect(Z0.split('\n').slice(5)).toEqual(plain);
      expect(Z1.split('\n').slice(5)).toEqual(kept);
    }
  });
});
