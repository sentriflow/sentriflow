// packages/core/test/secret-glued-listing.test.ts
//
// A rule that lists the ids of the lines below a section with nothing between them: two glued ids can read
// as one secret form (`exec-timeout 7 0` before `40917738215` reads `7 040917738215`, a type 7 value). The
// masks of the listed lines must not cut that reading, so the value stays masked as the glued text reads it.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleEngine, SecretIndex, lexLine, type ConfigNode, type IRule, type RuleResult } from '../src';
import { D1, K2, parsedDocument } from './helpers/every-path';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';

/** A rule that lists the ids of a section's children, joined by `separator`. */
const listing = (separator: string): IRule => ({
  id: 'T-LIST-CHILDREN',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) =>
    node.children.length > 0
      ? { passed: false, message: node.children.map((c) => c.id).join(separator), ruleId: 'T-LIST-CHILDREN', nodeId: node.id, level: 'warning', loc: node.loc }
      : [],
});

/** The listing message of the section `section` (as `vendor`) made of `children`, joined by `separator`. */
const listedIn = (vendor: string, section: string, children: readonly string[], separator: string): string => {
  const doc = parsedDocument(vendor, `${section}\n${children.map((c) => ` ${c}`).join('\n')}\n`);
  const results = new RuleEngine().run(doc, [listing(separator)]).filter((r) => r.nodeId === section);
  expect(results).toHaveLength(1);
  return (results[0] as RuleResult).message;
};

/** The listing message of the `line vty 0 4` section made of `children`, joined by `separator`. */
const listed = (children: readonly string[], separator: string): string => listedIn('cisco-ios', 'line vty 0 4', children, separator);

const permutations = <T>(items: readonly T[]): T[][] =>
  items.length <= 1 ? [[...items]] : items.flatMap((item, i) => permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [item, ...rest]));

/** A section's line built by hand. */
const line = (id: string, at: number, children: ConfigNode[] = []): ConfigNode => ({
  id,
  type: children.length > 0 ? 'section' : 'command',
  rawText: id,
  params: lexLine(id).words.map((w) => w.text),
  words: lexLine(id).words,
  children,
  source: 'base',
  loc: { startLine: at, endLine: at },
  indent: 0,
});

describe('a listing glued without separators', () => {
  test('a listing glued without separators keeps a value read across two ids masked', () => {
    const children = [`password ${K2}`, `password ${K2} extra`, 'exec-timeout 7 0', D1];
    const glued = listed(children, '');
    expect({ glued, shown: [D1, K2].filter((s) => glued.includes(s)) }).toEqual({ glued, shown: [] });
    // with a separator the ids read on their own: the plain line stays shown
    expect(listed(children, ' ')).toContain('exec-timeout 7 0');
  });

  test('every order of the four lines keeps the key masked, and the value read across two ids', () => {
    for (const order of permutations([`password ${K2}`, 'exec-timeout 7 0', D1, `password ${K2} extra`])) {
      for (const separator of ['', ' ', '; ']) {
        const message = listed(order, separator);
        expect({ order, separator, shown: message.includes(K2) }).toEqual({ order, separator, shown: false });
        // the raw listing reads `7 0<digits>` as one type 7 value where nothing follows the digits
        const raw = order.join(separator);
        if (new RegExp(`7 0${D1}(?![0-9A-Za-z_])`).test(raw)) expect({ order, separator, shown: message.includes(D1) }).toEqual({ order, separator, shown: false });
      }
    }
  });

  test('a value read across a masked id and the id after it stays masked', () => {
    // the first id is masked up to its end, the junction inside the reading: `1052exec-timeout 7 0` and `40917738215`
    const glued = listed(['password 1052', 'exec-timeout 7 0', D1], '');
    expect({ glued, shown: glued.includes(D1) }).toEqual({ glued, shown: false });
    expect(listed(['password 1052', 'exec-timeout 7 0', D1], ' ')).toContain('exec-timeout 7 0');
    // a masked id that ends in the type number, a space, then the digits: `password 7` and `40917738215`
    const spaced = listed(['password 7', D1], ' ');
    expect({ spaced, shown: spaced.includes(D1) }).toEqual({ spaced, shown: false });
  });

  test('a listing with separators keeps the rest of its ids as before', () => {
    const children = ['password 7 0822455D0A16', 'exec-timeout 7 0', 'transport input ssh'];
    expect(listed(children, '; ')).toBe('password 7 ****; exec-timeout 7 0; transport input ssh');
    expect(listed(children, ' ')).toBe('password 7 **** exec-timeout 7 0 transport input ssh');
    // a blob inside one id is masked by that id alone: the words after it stay
    expect(listed(['description 7 0822455D0A16 lab', 'exec-timeout 7 0'], '; ')).toBe('description 7 **** lab; exec-timeout 7 0');
  });

  test('a masked id that ends in the type number keeps the digits after any white space masked', () => {
    for (const separator of [' ', '  ', '\t', '\n', '\n  ', ' \n', '\r\n']) {
      const message = listed(['password 7', D1, 'exec-timeout 7 0'], separator);
      expect({ separator, message, shown: message.includes(D1) }).toEqual({ separator, message, shown: false });
      expect(message.endsWith(`${separator}exec-timeout 7 0`)).toBe(true);
    }
  });

  test('a blob that runs on over the separator after an id leaves the listing as before', () => {
    // a Huawei cipher and a crypt hash read on over `;`, `,`, `|`, `:`, `(` and `=`: no id is glued to the next
    const huawei = [
      'local-user admin password irreversible-cipher %^%#example-Kx9mQ2pLr7Vw%^%#',
      'local-user admin service-type ssh terminal',
      'local-user admin privilege level 15',
      'local-user ops password irreversible-cipher %^%#example-Hd8Fk2Lm9QpW%^%#',
      'local-user ops service-type ssh',
    ];
    const masked = ['local-user admin password irreversible-cipher ****', huawei[1], huawei[2], 'local-user ops password irreversible-cipher ****', huawei[4]];
    for (const separator of ['; ', ',', '\n', ' | ']) expect(listedIn('huawei-vrp', 'aaa', huawei, separator)).toBe(masked.join(separator));
    const crypt = ['username u1 secret 5 $1$Sx3K$example-Hd8Fk2Lm', 'username u1 privilege 15', 'username u2 secret 5 $1$Ab9Q$example-Zt4Rw8Kp'];
    const hashed = ['username u1 secret 5 ****', crypt[1], 'username u2 secret 5 ****'];
    for (const separator of ['; ', ',', '(', '=', '\n']) expect(listedIn('cisco-ios', 'aaa', crypt, separator)).toBe(hashed.join(separator));
    // a blob with no storage word after an id that ends in `7`: the words after it in its own id stay
    for (const separator of [' ', '\n', '\r\n']) expect(listed(['password 7', '$9$example-Ab4Cd tail'], separator)).toBe(`password ****${separator}**** tail`);
  });

  test('digits glued to the word after them read as no type 7 value, as at every earlier version', () => {
    // `7 040917738215password` is no pattern: the digits run on into a word
    const glued = listed(['exec-timeout 7 0', D1, `password ${K2}`], '');
    expect(glued).toBe(`exec-timeout 7 0${D1}password ****`);
  });

  test('masking a glued listing is linear in the listing', () => {
    const run = (n: number) => {
      const lines = Array.from({ length: n }, (_, i) =>
        line(i % 3 === 0 ? `password Sx${String(i).padStart(9, '0')}` : i % 3 === 1 ? 'exec-timeout 7 0' : `4${String(i).padStart(10, '0')} 0`, i + 1)
      );
      const section = line('line vty 0 4', 0, lines);
      const index = SecretIndex.of(ConfigDocument.of([section]));
      const result: RuleResult = { passed: false, message: lines.map((l) => l.id).join(''), ruleId: 'T-LIST-CHILDREN', nodeId: section.id, level: 'warning', loc: section.loc };
      return { index, section, result };
    };
    const big = run(600);
    const masked = big.index.maskResult(big.result, big.section).message;
    // every value read across `exec-timeout 7 0` and the digits after it is masked
    expect({ key: masked.includes('Sx'), value: /4\d{10}/.test(masked) }).toEqual({ key: false, value: false });
    expectLinearWork((n) => {
      const one = run(n);
      return countBuiltinWork(() => one.index.maskResult(one.result, one.section)).work;
    }, 300);
  });
});
