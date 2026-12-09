// packages/core/test/sanitize-work.test.ts
//
// How much the config sanitiser reads, counted and never timed. A quote inside a word (`o'neil`) can be
// read two ways, and the sanitiser replaces what either reading finds: only the lines such a quote can
// change are read a second time, not the file. The words of a section's name are split once, not again
// for every line of the section.

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { sanitizeConfig } from '../src';
import { hasQuoteInWord } from '../src/engine/secrets/tokens';
import { samePolicy } from '../src/sanitize/analyse';
import { K1 } from './helpers/every-path';
import { countBuiltinWork } from './helpers/work-counter';

const FIXTURES = join(import.meta.dir, 'fixtures');

/** The lines of the named fixtures of `vendor`, file after file, without the lines that hold a quote inside a word. */
const fixtureLines = (vendor: string, names: readonly string[]): string[] =>
  names.flatMap((name) => readFileSync(join(FIXTURES, vendor, `${name}.txt`), 'utf8').split(/\r?\n/)).filter((line) => !hasQuoteInWord(line));

/** `lines` taken round and round until there are `count`. */
const repeated = (lines: readonly string[], count: number): string[] => Array.from({ length: count }, (_, i) => lines[i % lines.length] ?? '');

const sanitise = (vendorId: string, text: string, keepText = false): { lines: string[]; work: number } => {
  const { result, work } = countBuiltinWork(() => sanitizeConfig(text, { vendorId, keepText }));
  return { lines: result.text.split('\n'), work };
};

describe('a quote inside a word', () => {
  const IOS = ['comprehensive-router', 'comprehensive-switch', 'edge-cases', 'routing-protocols', 'security-hardening', 'bgp-config', 'basic-interface'];
  // a quoted string is no quote inside a word: its line is read once like any other
  const ios = [...repeated(fixtureLines('cisco-ios', IOS), 1998), 'snmp-server location "DC1 row 4"', 'snmp-server contact "noc team"'];
  const quoted = `username o'neil password 0 ${K1}`;

  test('the text is 2,000 lines of the fixtures and none of them holds such a quote', () => {
    expect(ios).toHaveLength(2000);
    expect(new Set(ios).size).toBeGreaterThan(300);
    expect(ios.filter((line) => line.includes('"'))).toHaveLength(2);
    expect(ios.some(hasQuoteInWord)).toBe(false);
    expect(hasQuoteInWord(quoted)).toBe(true);
  });

  for (const keepText of [false, true]) {
    for (const at of [0, 1000, 2000]) {
      test(`one quote inside a word costs little more than none (after line ${at}${keepText ? ', text kept' : ''})`, () => {
        const without = sanitise('cisco-ios', ios.join('\n'), keepText);
        const withOne = sanitise('cisco-ios', [...ios.slice(0, at), quoted, ...ios.slice(at)].join('\n'), keepText);
        expect(without.work).toBeGreaterThan(0);
        expect(withOne.work, `work with the line (${withOne.work}) over work without it (${without.work})`).toBeLessThanOrEqual(1.15 * without.work);
        // the line is read both ways: the name and the key are replaced
        const line = withOne.lines[at] ?? '';
        expect(line).toStartWith('username ');
        expect(line).not.toContain('neil');
        expect(line).not.toContain(K1);
        // at the end of the file it changes no other line
        if (at === ios.length) expect(withOne.lines.slice(0, at)).toEqual(without.lines);
      });
    }
  }

  test('a quoted value such a line leaves open is read a second way to where it closes, and no further', () => {
    // Junos: a quoted value may run over lines. The description opens on the line with the quote inside a
    // word and closes two lines on; both readings leave it open, so they stand apart until it closes
    const junos = repeated(fixtureLines('juniper-junos', ['basic-interface', 'bgp-config', 'compact-blocks', 'firewall-filter']), 1030);
    expect(junos.some(hasQuoteInWord)).toBe(false);
    const open = ['interfaces {', '    ge-0/0/7 {', `        description "o'neil's uplink`, 'runs to the core', 'and back";', '        mtu 9192;', '    }', '}'];
    const without = sanitise('juniper-junos', junos.join('\n'));
    const withOpen = sanitise('juniper-junos', [...junos, ...open].join('\n'));
    expect(withOpen.work, `work with the value (${withOpen.work}) over work without it (${without.work})`).toBeLessThanOrEqual(1.15 * without.work);
    const out = withOpen.lines.slice(-open.length);
    for (const word of ['neil', 'uplink', 'runs', 'core', 'back']) expect(out.join('\n')).not.toContain(word);
    expect(out[5]).toBe('        mtu 9192;');
    expect(withOpen.lines.slice(0, junos.length)).toEqual(without.lines);
  });
});

describe('where the two readings of a quote part', () => {
  // Each output is what reading every line of the file both ways gives. A second reading that left a line
  // out where it reads it otherwise, or went on from where the first reading stood when it stood elsewhere
  // itself, would give another.
  const cases: ReadonlyArray<{ pins: string; vendor: string; keepText?: boolean; lines: string[]; out: string[] }> = [
    {
      pins: 'a value one reading continues on the next line: the next line is read both ways too',
      vendor: 'extreme-exos',
      lines: ['configure snmp sysname "exos-edge-1"', ` add name=19" password=${K1} \\`, '# Create VLANs for EAPS'],
      out: ['configure snmp sysname "sfhost-1"', ' add name=sfcommunity-1\\', 'sfcommunity-2 sftext-1'],
    },
    {
      pins: 'a value continued from a line read once: the second reading takes it up where the first stands',
      vendor: 'fortinet-fortigate',
      lines: ['key=\\', ` a"b 0 all ${K1} it's description`],
      out: ['key=\\', ' sfsecret-1 sfsecret-2'],
    },
    {
      pins: 'a comment opened on a line read once: the second reading is inside it too',
      vendor: 'huawei-vrp',
      keepText: true,
      lines: ['/* open example-zt4rw8kp', `password o'neil "abc def`, '    */ password example-zt4rw8kp'],
      out: ['/* open sfsecret-1', 'password sfsecret-2', '    */ password sfsecret-1'],
    },
    {
      pins: 'a value opened on a line read once: the second reading is inside it too',
      vendor: 'huawei-vrp',
      lines: ['description "plain open', ` pa'ss strength-check name ${K1} 7`, `authentication-key "${K1}`],
      out: ['description "sftext-1', ' sftext-2', 'sftext-3 "sftext-4'],
    },
    {
      pins: 'a value both readings leave open, a secret in one of them only: they stand apart until it closes',
      vendor: 'extreme-exos',
      lines: [' authentication-key a"b hostname motd "abc', 'create vlan "Native" tag 100'],
      out: [' authentication-key sfsecret-1', 'sfsecret-2 "Native" tag 100'],
    },
    {
      pins: 'a word that names a value in one reading only is no configuration word: it is replaced where it stands again',
      vendor: 'juniper-junos',
      lines: ['system {', `key ftp://u:example-p'q@h <a> k='v w' "`, ' encrypted-password "$6$example";', `authentication-order ftp://u:example-p'q@h a"b`],
      out: ['system {', 'key sfsecret-1 "', ' sftext-1 "$6$SFsfoAh";', 'authentication-order sfsecret-2 sfsecret-3'],
    },
    {
      pins: 'a configuration word of a line read once is one in both readings: it stays where it stands again',
      vendor: 'huawei-vrp',
      lines: [` add name=19" password=${K1} \\`, ' network 192.0.2.1 0.0.0.0', ' network 198.51.100.0 0.0.0.3'],
      out: [' add name=19" password=sfsecret-1 \\', ' sfsecret-2 sfsecret-3 sfsecret-4', ' network 198.51.100.0 0.0.0.3'],
    },
    {
      pins: 'a line of markup is read both ways: without its markup a closing quote stands inside a word',
      vendor: 'cisco-ios',
      lines: [`username o'neil privilege 15`, `<a>"</a>key abc" ${K1} tail`],
      out: ['username sfuser-1', '<a>"</a>key sfsecret-1'],
    },
    {
      pins: 'a statement after the end of a comment is read where the first reading stands, inside a section or not',
      vendor: 'juniper-junos',
      lines: ['system {', `    ip address 192.0.2.1 255.255.255.0 o'k;`, '    /* a', `b */password all x'y z;`, '}'],
      out: ['system {', `    ip address 192.0.2.1 255.255.255.0 o'k;`, '    /* sftext-1', 'sftext-2 */password all sfsecret-1;', '}'],
    },
    // armour that opens on a line read both ways and closes on lines read once: the second reading has left
    // it too, so the next line it reads is a statement, not the end of a body
    ...[false, true].map((keepText) => ({
      pins: `armour closed on a line read once is closed in both readings${keepText ? ' (text kept)' : ''}`,
      vendor: 'cisco-ios',
      keepText,
      lines: [`o'neil -----BEGIN CERTIFICATE-----`, 'MIIBkTCB+wIJAKHBfpEgcMFvMA0GCSqGSIb3DQEBCwUA', '-----END CERTIFICATE-----', `x'y tail -----END CERTIFICATE-----`],
      out: [`o'neil -----BEGIN CERTIFICATE-----`, 'SFsfoAh+9Rnub/dfIZPJfEZxSMCblzSNqiwMudx/PwJU', '-----END CERTIFICATE-----', `x'y tail -----END CERTIFICATE-----`],
    })),
    // only the second reading takes the value up to the `\\` and continues it: the readings stand apart, so it
    // reads the next line itself and the first word there is replaced, though that line holds no quote
    ...[false, true].map((keepText) => ({
      pins: `a value only one reading continues on the next line keeps the readings apart${keepText ? ' (text kept)' : ''}`,
      vendor: 'auto',
      keepText,
      lines: ['example"k4 tail" password example"k4 \\', 'password motd'],
      out: ['example"k4 tail" password sfsecret-1\\', 'sfsecret-2 sfsecret-3'],
    })),
  ];

  for (const { pins, vendor, keepText, lines, out } of cases) {
    test(pins, () => {
      expect(lines.some(hasQuoteInWord)).toBe(true);
      expect(sanitizeConfig(lines.join('\n'), { vendorId: vendor, keepText: keepText === true }).text.split('\n')).toEqual(out);
    });
  }
});

describe('the name of a section', () => {
  /** `count` statements below one section whose name is `words` words long. */
  const section = (words: number, count: number): string =>
    [`ip access-list extended ${Array.from({ length: words }, (_, i) => `PART${i}`).join('-and-')}`, ...Array.from({ length: count }, (_, i) => ` permit tcp any any eq ${1000 + (i % 50)}`)].join('\n');

  test('a long name costs the lines below it little more than a short one', () => {
    const short = sanitise('cisco-ios', section(1, 1000));
    const long = sanitise('cisco-ios', section(30, 1000));
    expect(short.work).toBeGreaterThan(0);
    // what is left is reading the name for the words that mark a section (no splitting into words)
    expect(long.work, `work below a long name (${long.work}) over work below a short one (${short.work})`).toBeLessThanOrEqual(1.3 * short.work);
  });
});

describe('the two readings agree again after a policy statement', () => {
  // SHA-256 of the entire quoted outcome at 0.20.0, including every span and the report in both modes.
  const rows = [
    ['snmp', 'snmp {', '    community labread authorization read-only;', 'labread', '}', '399ba84b5cfabe7543fc5d0894ca722842d92c5e6d63ba56ca46ee6824686f8f'],
    ['routing', 'policy-options {', '    community GOLD members target:65000:100;', 'GOLD', '}', '3ba9dbe0f9f0529148d9014f059ec3cad51115a9649c30d7dd9275c29b49572a'],
    ['password', 'system {\n    login {\n        password {', '            minimum-length 12;', '12', '        }\n    }\n}', '3fcfe6ef647ecc79776d3da280a08b8c7124f0e34f361fa6870b3a65a0da6d90'],
    ['set', '', 'set policy-options community GOLD members target:65000:100', 'GOLD', '', 'f99679169bbb3c8cd0c0ac58919cc2b6db50c0cc82cee09105c710e508a050f0'],
    ['filtered', 'snmp {\n    policy-options {', '        community labread authorization read-only;', 'labread', '    }\n}', '0e2f925689657739ae8cee50b468156b65ac68dc710ac08c2a65dd0912c94170'],
  ] as const;

  for (const [name, header, statement, word, close, digest] of rows) {
    for (const keepText of [false, true]) {
      test(`${name} reads the remaining statements once (keepText=${keepText})`, () => {
        const measure = (value: string) => {
          const text = [header, statement.replace(word, value), ...Array<string>(100).fill(statement), close].join('\n');
          return countBuiltinWork(() => sanitizeConfig(text, { vendorId: 'juniper-junos', keepText }));
        };
        const control = measure('oneill');
        const quoted = measure("o'neil");
        expect(Bun.SHA256.hash(JSON.stringify(quoted.result), 'hex')).toBe(digest);
        expect(control.work).toBeGreaterThan(0);
        expect(quoted.work, `quoted ${quoted.work}, control ${control.work}`).toBeLessThanOrEqual(1.15 * control.work);
      });
    }
  }
});

describe('the policy ranges two readers carry forward', () => {
  const route = { start: 0, end: 45, routing: true };
  const word = { start: 0, end: 19 };

  test('distinct lists can agree on zero, one or two ranges in order', () => {
    expect(samePolicy([], [])).toBe(true);
    expect(samePolicy([route], [{ ...route }])).toBe(true);
    expect(samePolicy([route, word], [{ ...route }, { ...word }])).toBe(true);
  });

  test('length, order, offsets and routing must all agree', () => {
    expect(samePolicy([route], [])).toBe(false);
    expect(samePolicy([route], [route, word])).toBe(false);
    expect(samePolicy([route, word], [word, route])).toBe(false);
    expect(samePolicy([route], [{ ...route, routing: false }])).toBe(false);
    for (const change of [{ start: 1 }, { end: 20 }, { routing: false }, { routing: true }]) {
      expect(samePolicy([route, word], [route, { ...word, ...change }])).toBe(false);
    }
  });

  test('only the same list can agree beyond two ranges', () => {
    const many = [route, word, { start: 50, end: 61 }];
    expect(samePolicy(many, many)).toBe(true);
    expect(samePolicy(many, [...many])).toBe(false);
  });
});
