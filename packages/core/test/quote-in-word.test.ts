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
import { tokenize } from '../src/engine/secrets/tokens';
import { secretSpans } from '../src/engine/secrets/spans';
import { maskSecretText, maskSecretWords, secretValueOffset } from '../src/engine/secrets/project';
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

describe('each reading counts on its own', () => {
  test('W and S: a keyword only the reading with every quote opening a string finds', () => {
    // read as characters, the `'` before `c` opens a string that hides `secret`
    const line = `user a'b 'c secret ${SECRET}`;
    expect(maskSecretWords(line)).toBe(`user a'b 'c secret ****`);
    expect(secretSpans(line).map((s) => line.slice(s.start, s.end))).toEqual([SECRET]);
  });

  test('T: when both readings find a value, masking starts at the earlier one', () => {
    // as characters: the first value is the last word; with every quote opening a string: the word after `password`
    expect(maskSecretText(`user a'b 'c password ${SECRET} secret ${SECOND}' secret Example-Key-3`)).toBe(`user a'b 'c password ****`);
    expect(secretValueOffset(`user a'b 'c password ${SECRET} secret ${SECOND}' secret Example-Key-3`)).toBe(21);
  });

  test('a later quote of a word that holds a quote inside it is a character too', () => {
    const flat = (ns: readonly ConfigNode[]): ConfigNode[] => ns.flatMap((n) => [n, ...flat(n.children)]);
    const gateway = flat(nodesOf('juniper-junos', `set security ike gateway a'=gw='p pre-shared-key ascii-text ${SECRET}\n`)).find((n) => n.id.startsWith('gateway'));
    // `'` after `=` would open a string after punctuation; in a word that already holds a quote it does not
    expect(gateway?.params).toEqual(['gateway', "a'=gw='p"]);
    const rule = allRules.find((r) => r.id === 'JUN-SEC-002');
    if (!rule) throw new Error('missing rule JUN-SEC-002');
    const results = new RuleEngine().run(nodesOf('juniper-junos', `set security ike gateway a'=gw='p pre-shared-key ascii-text ${SECRET}\n`), [rule]);
    expect(results.map((r) => r.passed)).toEqual([false]);
    expect(JSON.stringify(results)).not.toContain(SECRET);
  });

  test('a letter outside the Basic Multilingual Plane glues a quote to its word', () => {
    expect(maskSecretText(`username \u{20BB7}'neil secret 0 ${SECRET}`)).toBe(`username \u{20BB7}'neil secret 0 ****`);
  });
});

describe('result messages', () => {
  const messages = (vendor: string, text: string, message: (node: ConfigNode) => string, selector?: string): string[] => {
    const rule: IRule = {
      id: 'T-MSG-001',
      ...(selector ? { selector } : {}),
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => ({ passed: false, message: message(node), ruleId: 'T-MSG-001', nodeId: node.id, level: 'warning', loc: node.loc }),
    };
    return new RuleEngine().run(nodesOf(vendor, text), [rule]).map((r) => r.message);
  };

  test('an inch mark in a parameter does not unpair the quotes of a section message', () => {
    const text = 'interface Gi0/1\n description rack 19"\n snmp-server community S3cretComm RO\n';
    const out = messages('cisco-ios', text, (n) => `port "${n.children[0]?.params[2] ?? ''}" uses community "${n.children[1]?.params[2] ?? ''}"`, 'interface');
    expect(out).toEqual(['port "19"" uses community "****"']);
  });

  test('a foot mark in a parameter does not unpair the single quotes of a section message', () => {
    const text = "interface Gi0/1\n description cable 5'\n snmp-server community S3cretComm RO\n";
    const out = messages('cisco-ios', text, (n) => `length '${n.children[0]?.params[2] ?? ''}' uses community '${n.children[1]?.params[2] ?? ''}'`, 'interface');
    expect(out).toEqual(["length '5'' uses community '****'"]);
  });

  test('a secret of a line below is masked inside a longer quoted string of a section message', () => {
    const text = `line vty 0 4\n password ${SECRET}\n`;
    const out = messages('cisco-ios', text, () => `children: "${SECRET} (vty)" 'x'`, 'line vty');
    expect(out).toEqual(['children: "**** (vty)" \'x\'']);
  });

  test('a quoted string over two lines of a section message', () => {
    const text = `line vty 0 4\n password ${SECRET}\n`;
    const out = messages('cisco-ios', text, () => `a "${SECRET}\n" b`, 'line vty');
    expect(out).toEqual(['a "****" b']);
  });

  test('a parameter printed without the quotes of its value', () => {
    // `C-"x"` is the parameter `C-x`; the secret is masked in it
    const each = (n: ConfigNode): string => n.params.map((p, i) => `word ${i} is '${p}'`).join('; ');
    const out = messages('huawei-vrp', 'local-user ladmin password cipher SE\' C-"Xq7w7z"\n', each);
    for (const m of out) expect(m).not.toContain('Xq7w7z');
  });

  test('a value in a list joined with |', () => {
    const out = messages('cisco-ios', `username ladmin secret 0 Ex$ample-1 x\n`, (n) => `params=[${n.params.join('|')}]`);
    expect(out).toContain('params=[username|ladmin|secret|0|****|x]');
  });

  test('part of a secret XML element printed apart from its tags', () => {
    const each = (n: ConfigNode): string => n.params.map((p, i) => `word ${i} is '${p}' / ${p}`).join('; ');
    const out = messages('cisco-nxos', `secret {\nx6n't0Zx <phash>$1$abcde "fgh$ijklmnopqrstuv</phash>\nend\n`, each);
    expect(out.some((m) => m.includes('<phash>'))).toBe(true);
    for (const m of out) expect(m).not.toMatch(/ijklmnopqrstuv/);
  });

  test('a blob printed apart from its storage word', () => {
    const each = (n: ConfigNode): string => n.params.map((p, i) => `word ${i} is '${p}'`).join('; ');
    for (const [vendor, text, blob] of [
      ['cisco-ios', "neighbor l'admin remote 7 0822455D0A16\n", '0822455D0A16'],
      ['cisco-ios', "interface Gi1\n description l'admin's old key was 7 0822455D0A16\n", '0822455D0A16'],
      ['fortinet-fortigate', "config system admin\n edit 1\n  set l'admin ENC SH2abcdefghijklmnop==\n next\nend\n", 'SH2abcdefghijklmnop'],
    ] as const) {
      const out = messages(vendor, text, each);
      expect(out.some((m) => m.includes('****'))).toBe(true);
      for (const m of out) expect(m).not.toContain(blob);
    }
  });
});

describe('W leaves a blob or XML secret to its own pattern', () => {
  test('a piece inside an element does not break the element', () => {
    expect(maskSecretWords(`<entry x'Kp name="admin"><phash>Hunter="2x</phash></entry>'`, { snmp: true })).not.toMatch(/2x/);
    expect(maskSecretWords("\tw'pa-psk ascii 0 $9$SEC26{Ue'Uq")).not.toMatch(/Ue/);
  });
});

describe('sanitizeConfig reads a quote inside a word both ways', () => {
  const both = (vendor: string, text: string): string[] => [false, true].map((keepText) => sanitizeConfig(text, { vendorId: vendor, keepText }).text);

  test('a line that is all secret: a word holding a keyword and its value is replaced', () => {
    for (const vendor of ['juniper-junos', 'vyos']) {
      for (const out of both(vendor, `secret {\n 19"-" auth sha "${SECRET}" Fw\n}\n`)) expect(out).not.toContain(SECRET);
    }
    // the same without a quote: `password=<v>` names nothing, it holds the secret
    for (const out of both('juniper-junos', `secret {\n/user add name=x password=${SECRET} group=fu\\"ll\n}\n`)) expect(out).not.toContain(SECRET);
  });

  test('the rest of a line after a value quoted over two lines keeps its secret', () => {
    const fortigate = `config vpn ipsec phase1-interface\n edit "x"\n  set psksecret e'.' "abc\ndef" ${SECOND}\n next\nend\n`;
    for (const out of both('fortinet-fortigate', fortigate)) expect(out).not.toContain(SECOND);
    for (const out of both('juniper-junos', `set psk e'.' "\n"${SECOND}\n`)) expect(out).not.toContain(SECOND);
  });

  test('a user name claim still covers what the reading with every quote opening a string took for it', () => {
    for (const out of both('cisco-ios', `username l'admin "x secret 0 ${SECRET}\n`)) expect(out).toBe('username sfuser-1\n');
  });

  test('a claim both readings make is one placeholder, as with every quote opening a string', () => {
    // read as a character the quote gives a user and a secret; read as a string start, one user name to the end
    for (const [vendor, text, expected] of [
      ['cisco-ios', `username l'admin secret 0 ${SECRET}\n`, 'username sfuser-1\n'],
      ['cisco-nxos', `username rack19" password 0 "${SECRET}" role network-admin\n`, 'username sfuser-1\n'],
      ['mikrotik-routeros', `/user add name=l'admin password=${SECRET} group=full\n`, '/user add name=sfuser-1\n'],
    ] as const) {
      for (const out of both(vendor, text)) {
        expect(out).toBe(expected);
        // a second run changes nothing
        expect(sanitizeConfig(out, { vendorId: vendor }).text).toBe(out);
      }
    }
  });

  test('a secret claim of the reading with every quote opening a string is kept in the join', () => {
    // the quoted value after `sha` is a secret only in that reading
    const text = `snmp-server u\\'ser x]' network-admin auth sha '${SECRET} ${SECOND}' priv aes-128 Example-Key-3\n`;
    for (const out of both('paloalto-panos', text)) {
      expect(out).not.toContain(SECRET);
      expect(out).not.toContain(SECOND);
    }
  });

  test('a secret only the reading with every quote opening a string finds is replaced', () => {
    for (const out of both('cisco-ios', `user a'b 'c secret ${SECRET}\n`)) expect(out).not.toContain(SECRET);
  });

  test('a value only the reading with every quote opening a string finds is replaced on other lines too', () => {
    const text = `user a'b 'c secret ${SECRET}\ninterface Gi1\n description see ${SECRET}\n`;
    const out = sanitizeConfig(text, { vendorId: 'cisco-ios', keepText: true }).text;
    expect(out).not.toContain(SECRET);
    expect(out).toContain('description see sfsecret-1');
  });

  test('a secret in one reading is spread to the other lines', () => {
    const text = `glbp 1 authentication md5 key-string9"g x9'yN/"'z Hunter2x\nend\nset authpwd Hunter2x\n`;
    for (const out of both('cisco-ios', text)) expect(out).not.toContain('Hunter2x');
  });

  // How the two readings' claims join (joinAnalyses); each input is the smallest a fuzz found for its step.
  test('a claim of the other reading that a claim of the lexer reading runs past grows to cover it', () => {
    // the lexer reading claims `o' 'd t` as one value, the other reading a shorter part of it
    expect(both('mikrotik-routeros', "snmp community o' 'd t\n")).toEqual(['snmp community sfcommunity-1\n', 'snmp community sfcommunity-1\n']);
  });

  test('a grown claim is replaced as plain text, not in the form of the shorter claim', () => {
    expect(both('cisco-ios', "ip domain-name ' o'n'eil x'\n")).toEqual(["ip domain-name sfhost-1'\n", "ip domain-name sfhost-1'\n"]);
  });

  test('a joined claim takes the category of the other reading', () => {
    // the lexer reading takes `'$9$F123` for text, the other reading `$9$F123` for a secret
    const out = sanitizeConfig("rem\"ark '$9$F123\n", { vendorId: 'huawei-vrp' });
    expect(out.text).toBe('rem"ark sfsecret-1\n');
    expect(out.spans.map((s) => s.category)).toEqual(['secret']);
  });

  test('a joined range that holds a secret claim is a secret, even when a claim joined after it is not one', () => {
    // the lexer reading claims `://r:w@` as text; the other reading `r` as an account and `w` as a secret
    const out = sanitizeConfig("e' comment ://r:w@\n", { vendorId: 'extreme-voss' });
    expect(out.text).toBe("e' comment sfsecret-1\n");
    expect(out.spans.map((s) => s.category)).toEqual(['secret']);
  });

  test('a joined range that starts with the sanitiser marker is replaced, secret and all', () => {
    // a value starting with the marker (SFsf, 5f5f5f5f) is kept only when it is one word: a joined range
    // runs on past the marked word into the secret
    for (const marked of ["SFsfo'neil", "5f5f5f5fo'neil"]) {
      const text = `/ip address add comment=${marked} password=Hunter2 x'\n`;
      expect(sanitizeConfig(text, { vendorId: 'mikrotik-routeros' }).text).toBe('/ip address add comment=sfsecret-1\n');
      for (const out of both('mikrotik-routeros', text)) expect(out).not.toContain('Hunter2');
    }
  });

  test('a joined user name range that starts with the marker is replaced, secret and all', () => {
    expect(both('mikrotik-routeros', "/user add name=SFsfo'neil password=Hunter2 comment='x'\n")).toEqual([
      '/user add name=sfsecret-1\n',
      '/user add name=sfsecret-1\n',
    ]);
  });

  test('a joined account range that starts with the marker is replaced, secret and all', () => {
    expect(both('paloalto-panos', "mgt-config users SFsfl' secret 'd t\n")).toEqual(['mgt-config users sfsecret-1\n', 'mgt-config users sfsecret-1\n']);
  });

  test('a claim joined after a secret it meets keeps the range a secret', () => {
    // a user name claim of the other reading meets a secret claim already joined: the range stays a secret
    const out = sanitizeConfig("mgt-config users l' secret 'd t\n", { vendorId: 'paloalto-panos' });
    expect(out.text).toBe('mgt-config users sfsecret-1\n');
    expect(out.spans.map((s) => s.category)).toEqual(['secret']);
  });
});
