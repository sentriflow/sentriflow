// packages/core/test/quote-in-word.test.ts
// A quote right after a letter or digit (`l'admin`, `19"`) is a character of its
// word. Up to 0.17.0 it opened a quoted string that ran to the end of the line,
// so a secret after a user name with an apostrophe was shown and not judged.
// Masking is security behaviour: such a quote is read both ways when looking
// for secrets, so no line is masked less than when it opened a string.

import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { allRules } from '@sentriflow/rules-default';
import { maskSecretText, maskSecretWords, secretSpans, secretValueOffset, tokenize } from '../src/engine/secretMask';
import { scanWordsOpeningEveryQuote } from '../src/parser/lexLine';
import { RuleEngine, SchemaAwareParser, getVendor, sanitizeConfig, type IRule } from '../src/index';
import type { ConfigNode } from '../src/types/ConfigNode';
import * as old from './helpers/scanners-0.16.0';

const SECRET = 'Example-Key-1';
const SECOND = 'Example-Key-2';

/** Statements whose secret was shown when the name before it held an apostrophe (`N` is the name). */
const LINES: readonly [vendor: string, line: string][] = [
  ['huawei-vrp', ' local-user N password simple S'],
  ['huawei-vrp', ' local-user N password cipher S'],
  ['huawei-vrp', 'snmp-agent usm-user v3 N authentication-mode sha S'],
  ['cisco-ios', 'username N secret 0 S'],
  ['cisco-ios', 'username N password 0 S'],
  ['cisco-ios', 'username N privilege 15 password 7 S'],
  ['cisco-ios', 'snmp-server user N grp v3 auth sha S priv aes 128 T'],
  ['cisco-nxos', 'username N password 0 S role network-admin'],
  ['cisco-nxos', 'snmp-server user N network-admin auth sha S priv aes-128 T'],
  ['arista-eos', 'username N privilege 15 secret 0 S'],
  ['arista-eos', 'snmp-server user N grp v3 auth sha S priv aes T'],
  ['juniper-junos', 'set system login user N authentication plain-text-password-value S'],
  ['juniper-junos', 'set snmp v3 usm local-engine user N authentication-sha authentication-password S'],
  ['juniper-junos', 'set protocols bgp group N authentication-key S'],
  ['paloalto-panos', 'set mgt-config users N password S'],
  ['paloalto-panos', 'set mgt-config users N phash S'],
  ['paloalto-panos', 'set network ike gateway N authentication pre-shared-key key S'],
  ['vyos', 'set system login user N authentication plaintext-password S'],
  ['vyos', 'set system login user N authentication encrypted-password S'],
  ['vyos', 'set vpn ipsec authentication psk N secret S'],
  ['mikrotik-routeros', '/user add name=N password=S group=full'],
  ['nokia-sros', '/configure system security user N password S'],
  ['nokia-sros', '/configure system security user-params local-user user N password S'],
  ['cumulus-linux', 'nv set system aaa user N password S'],
  ['aruba-aoscx', 'user N group administrators password plaintext S'],
  ['aruba-wlc', 'mgmt-user N root S'],
  ['extreme-exos', 'create account admin N S'],
  ['extreme-voss', 'username N level rwa password S'],
];

/** Names with a quote inside a word: an apostrophe, a `"` after a letter, an inch mark. */
const NAMES = ["l'admin", 'l"admin', '19"'];

const documentOf = (vendor: string, line: string): string => (vendor === 'huawei-vrp' && line.startsWith(' ') ? `aaa\n${line}\n` : `${line}\n`);

/** Every rule of `vendor` (and the rules for every vendor), with a rule that repeats each node's id. */
const rulesOf = (vendor: string): IRule[] => [
  ...allRules.filter((r) => r.vendor === undefined || r.vendor === 'common' || r.vendor === vendor || (Array.isArray(r.vendor) && ((r.vendor as readonly string[]).includes(vendor) || (r.vendor as readonly string[]).includes('common')))),
  {
    id: 'T-ECHO-001',
    metadata: { level: 'warning', obu: 'test', owner: 'test' },
    check: (node) => ({ passed: false, message: `${node.id} [${node.params.join('|')}]`, ruleId: 'T-ECHO-001', nodeId: node.id, level: 'warning', loc: node.loc }),
  },
];

const nodesOf = (vendor: string, text: string): ConfigNode[] => new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(text);

describe('a secret after a name with a quote inside a word is masked', () => {
  for (const [vendor, shape] of LINES) {
    for (const name of NAMES) {
      const line = shape.replace('N', name).replace('S', SECRET).replace(/\bT$/, SECOND);
      test(`${vendor}: ${line.trim()}`, () => {
        for (const context of [{}, { nested: true }]) {
          expect(maskSecretText(line, context)).not.toContain(SECRET);
          expect(maskSecretWords(line, context)).not.toContain(SECRET);
          const at = line.indexOf(SECRET);
          expect(secretSpans(line, context).some((s) => s.start <= at && s.end >= at + SECRET.length)).toBe(true);
          expect(secretValueOffset(line, context)).toBeGreaterThanOrEqual(0);
          expect(secretValueOffset(line, context)).toBeLessThanOrEqual(at);
        }
        const text = documentOf(vendor, line);
        const results = new RuleEngine().run(nodesOf(vendor, text), rulesOf(vendor));
        expect(results.some((r) => r.ruleId === 'T-ECHO-001')).toBe(true);
        for (const r of results) {
          expect(r.message).not.toContain(SECRET);
          expect(r.nodeId).not.toContain(SECRET);
          expect(r.remediation ?? '').not.toContain(SECRET);
        }
        for (const keepText of [false, true]) {
          const out = sanitizeConfig(text, { vendorId: vendor, keepText }).text;
          expect(out).not.toContain(SECRET);
          expect(out).not.toContain(SECOND);
        }
      });
    }
  }

  test('the masked id keeps the name and masks from the value on', () => {
    expect(maskSecretText(`username l'admin secret 0 ${SECRET}`)).toBe("username l'admin secret 0 ****");
    expect(maskSecretText(` local-user l'admin password simple ${SECRET}`)).toBe(" local-user l'admin password simple ****");
    expect(maskSecretText(`set system login user 19" authentication plain-text-password-value ${SECRET}`)).toBe(
      'set system login user 19" authentication plain-text-password-value ****'
    );
  });
});

describe('the Huawei rules judge the line', () => {
  const run = (id: string, text: string) => {
    const rule = allRules.find((r) => r.id === id);
    if (!rule) throw new Error(`missing rule ${id}`);
    return new RuleEngine().run(nodesOf('huawei-vrp', text), [rule]);
  };

  test('HUAWEI-SEC-001 warns on a reversible cipher password, masked', () => {
    const results = run('HUAWEI-SEC-001', `aaa\n local-user l'admin password cipher ${SECRET}\n`);
    expect(results.map((r) => [r.passed, r.level])).toEqual([[false, 'warning']]);
    expect(results[0]?.message).toContain('reversible "cipher" form');
    expect(JSON.stringify(results)).not.toContain(SECRET);
  });

  test('HUAWEI-AAA-001 reports a plain-text password, masked (HUAWEI-SEC-001 leaves "password simple" to it)', () => {
    const text = `aaa\n local-user l'admin password simple ${SECRET}\n`;
    const results = run('HUAWEI-AAA-001', text);
    expect(results.map((r) => [r.passed, r.nodeId])).toEqual([[false, "local-user l'admin password simple ****"]]);
    expect(run('HUAWEI-SEC-001', text).map((r) => r.passed)).toEqual([true]);
  });
});

describe('the statement id collapses spacing after a quote inside a word', () => {
  test('a respaced Huawei local-user line', () => {
    const [aaa] = nodesOf('huawei-vrp', `aaa\n local-user l'admin password  cipher ${SECRET}\n`);
    const user = aaa?.children[0];
    expect(user?.id).toBe(`local-user l'admin password cipher ${SECRET}`);
    expect(user?.params).toEqual(['local-user', "l'admin", 'password', 'cipher', SECRET]);
    expect(user?.id.toLowerCase().includes('password cipher')).toBe(true);
  });

  test('a quoted string that starts a word keeps its spacing', () => {
    const node = nodesOf('cisco-ios', "description  'it''s  a  link'  x\n").flatMap((n) => [n, ...n.children]).find((n) => n.rawText.includes('link'));
    expect(node?.id).toBe("description 'it''s  a  link' x");
  });
});

describe('the other reading of a quote inside a word is the 0.16.0 reading', () => {
  const FIXTURES = join(import.meta.dir, 'fixtures');
  const filesUnder = (dir: string): string[] =>
    readdirSync(dir).flatMap((name) => {
      const path = join(dir, name);
      return statSync(path).isDirectory() ? filesUnder(path) : [path];
    });
  /** The words of `scanWordsOpeningEveryQuote` in the masker's comparison form, as the masker builds them. */
  const everyQuote = (line: string): old.Token[] => {
    const words = scanWordsOpeningEveryQuote(line);
    return words.map((w) => {
      // a word with quotes removed is lowered as written, as `tokenize` does
      let word = (w.text.length === w.end - w.start ? w.text : line.slice(w.start, w.end)).toLowerCase().replace(/["']/g, '');
      let cut = word.length;
      while (cut > 0 && (word.charCodeAt(cut - 1) === 59 || word.charCodeAt(cut - 1) === 123)) cut--;
      word = word.slice(0, cut);
      return { start: w.start, end: w.end, word, quoted: w.quoted };
    });
  };

  test('on every fixture line and on lines with quotes inside words', () => {
    const lines = filesUnder(FIXTURES).flatMap((path) => readFileSync(path, 'utf8').split('\n'));
    for (const [, shape] of LINES) for (const name of NAMES) lines.push(shape.replace('N', name).replace('S', SECRET));
    lines.push(`a"b c"d e`, `l''admin x 'y z`, `x\\"a b" c`, `"a"'b c'`, `\uD801"\uDC00"`, `\u0391\u03A3"\u0392 \u0393"`);
    const differ = lines.filter((l) => JSON.stringify(everyQuote(l)) !== JSON.stringify(old.tokenize(l)));
    expect(differ.slice(0, 5)).toEqual([]);
    // and the lexer's own reading differs on the lines with a quote inside a word
    expect(lines.filter((l) => JSON.stringify(tokenize(l)) !== JSON.stringify(old.tokenize(l))).length).toBeGreaterThan(LINES.length);
  });
});

describe('masking reads a quote inside a word both ways', () => {
  test('a later quote that now opens a string still has its secret masked', () => {
    // `pr\"` no longer closes a string opened by `o"`: the password is masked in both readings
    const line = `username l"admin pr\\"ivilege 15 password 7 ${SECRET}`;
    expect(maskSecretText(line)).toBe('username l"admin pr\\"ivilege 15 password 7 ****');
    // `'y ospf name=admin` opens a string at the quote after a lone surrogate; read as before, `name=` is a community
    const snmp = `id x'\uDBFF'y ospf name=${SECRET} priv set`;
    expect(maskSecretText(snmp, { snmp: true })).not.toContain(SECRET);
    expect(secretSpans(snmp, { snmp: true }).length).toBeGreaterThan(0);
  });

  test('the words that joined the value when the quote opened a string stay masked', () => {
    // a community holding an apostrophe: as one string it ran to the end of the line (pieces under three characters show, as before)
    expect(maskSecretText(`snmp-server community ex'ample RO`)).toBe('snmp-server community ****');
    expect(maskSecretWords(`snmp-server community ex'ample RO`)).toBe(`snmp-server community ex'**** RO`);
    // a value with an apostrophe and a quoted word after it: `remark` and the quoted words were part of the value
    expect(maskSecretText(`secret Ex'ample-1 remark 'single quoted'`)).toBe('secret ****');
    expect(maskSecretWords(`secret Ex'ample-1 remark 'single quoted'`)).toBe(`secret Ex'**** **** '**** ****'`);
  });

  test('a message quoting a value from a line below reads quotes as the lexer does', () => {
    const text = `line vty 0 4\n password ${SECRET}\n`;
    const rule: IRule = {
      id: 'T-QUOTE-001',
      selector: 'line vty',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      // an apostrophe before the quoted value and after it: as quotes they would pair with each other
      check: (node) => ({ passed: false, message: `l'admin set "${SECRET}" it's`, ruleId: 'T-QUOTE-001', nodeId: node.id, level: 'warning', loc: node.loc }),
    };
    const [result] = new RuleEngine().run(nodesOf('cisco-ios', text), [rule]);
    expect(result?.message).toBe(`l'admin set "****" it's`);
  });
});
