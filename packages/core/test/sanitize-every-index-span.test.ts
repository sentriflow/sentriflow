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
import { getVendor, isValidVendor, sanitizeConfig } from '../src';
import { SecretIndex } from '../src/engine/secrets/secretIndex';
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
