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
  check: (node) => {
    if (node.children.length === 0) return [];
    const message = node.children.map((c) => c.id).join(separator);
    return { passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN', nodeId: node.id, level: 'warning', loc: node.loc };
  },
});

/** The rule's finding for the section `section` (as `vendor`) made of `children`, joined by `separator`. */
const listingResult = (vendor: string, section: string, children: readonly string[], separator: string): RuleResult => {
  const doc = parsedDocument(vendor, `${section}\n${children.map((c) => ` ${c}`).join('\n')}\n`);
  const results = new RuleEngine().run(doc, [listing(separator)]).filter((r) => r.nodeId === section);
  expect(results).toHaveLength(1);
  return results[0] as RuleResult;
};

const listedIn = (vendor: string, section: string, children: readonly string[], separator: string): string =>
  listingResult(vendor, section, children, separator).message;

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

  test('a matched id boundary ends a type 7 value before the following command', () => {
    const result = listingResult('cisco-ios', 'line vty 0 4', ['exec-timeout 7 0', D1, `password ${K2}`], '');
    expect(result.message).toBe('exec-timeout 7 ****password ****');
    expect(result.remediation).toBe('Review exec-timeout 7 ****password ****');
    expect(listed(['exec-timeout 7 0', D1, 'description example'], '')).toBe('exec-timeout 7 ****description example');
  });

  test('glued digits require a complete type 7 value and matching child ids', () => {
    expect(listed(['exec-timeout 7 0', '417', `password ${K2}`], '')).toBe('exec-timeout 7 0417password ****');
    expect(listed(['exec-timeout 5 0', D1, `password ${K2}`], '')).toBe(`exec-timeout 5 0${D1}password ****`);
    const overlap = `description exec-timeout 7 0${D1}description report`;
    for (const [message, ids] of [
      [`exec-timeout 7 0${D1}password transport input ssh`, ['transport input ssh']],
      [overlap, [overlap, 'exec-timeout 7 0', D1, 'description report']],
    ] as const) {
      const section = line('line vty 0 4', 0, ids.map((id, at) => line(id, at + 1)));
      const index = SecretIndex.of(ConfigDocument.of([section]));
      const result = index.maskResult({
        passed: false, message, ruleId: 'T-LIST-CHILDREN', nodeId: section.id, level: 'warning', loc: section.loc,
      }, section);
      expect(result.message).toBe(message);
    }
  });

  test('a node mask cannot leave the prefix of a URL password across glued ids', () => {
    const children = ['remote ftp://admin:example', '-secret password example-pw9@192.0.2.1', '; transport input ssh'];
    const result = listingResult('cisco-ios', 'line vty 0 4', children, '');
    expect(result.message).toBe('remote ftp://admin:****; transport input ssh');
    expect(result.remediation).toBe('Review remote ftp://admin:****; transport input ssh');
    expect(listed([...children, '; description "example note"'], ''))
      .toBe('remote ftp://admin:****; transport input ssh; description "example note"');
    expect(listed([...children, '; description <phash>example-config-value</phash>'], ''))
      .toBe('remote ftp://admin:****; transport input ssh; description <phash>****</phash>');
  });

  test('a URL password across unchanged ids keeps its host and neighboring text', () => {
    expect(listed(['remote ftp://admin:example', '-url-key@192.0.2.1 tail'], ''))
      .toBe('remote ftp://admin:****@192.0.2.1 tail');
  });

  test('a partial child mask keeps the URL host and following text', () => {
    expect(listed(['remote ftp://admin:example', '-suffix $9$example-cipher next@192.0.2.1 tail'], ''))
      .toBe('remote ftp://admin:****@192.0.2.1 tail');
  });

  test('a quote in a split URL can still delimit an independently masked value', () => {
    const prefix = "remote ftp://admin:example'";
    const suffix = '-secret password example-pw9@192.0.2.1';
    const key = 'example-follow-key';
    const section = line('line vty 0 4', 0, [line(prefix, 1), line(suffix, 2), line(`password ${key}`, 3)]);
    const index = SecretIndex.of(ConfigDocument.of([section]));
    const message = `${prefix}${suffix}; ${key}'`;
    const result = index.maskResult({
      passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN',
      nodeId: section.id, level: 'warning', loc: section.loc,
    }, section);
    expect(result.message).toBe("remote ftp://admin:example'-secret password ****; ****'");
    expect(result.remediation).toBe("Review remote ftp://admin:example'-secret password ****; ****'");
  });

  test('an opening tag in a split URL keeps a separate XML value masked', () => {
    const doc = parsedDocument('cisco-ios', [
      'line vty 0 4',
      ' remote ftp://admin:example',
      ' -suffix <phash> password example-other@',
      ' label example-config-value</phash>',
    ].join('\n'));
    const rule: IRule = {
      ...listing(''),
      check: (node) => {
        const [first, second, third] = node.children;
        if (!first || !second || !third) return [];
        const message = `${first.id}${second.id} ${third.id}`;
        return { passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN', nodeId: node.id, level: 'warning', loc: node.loc };
      },
    };
    const results = new RuleEngine().run(doc, [rule]);
    expect(results).toHaveLength(1);
    expect(results[0]?.message).toBe('remote ftp://admin:example-suffix <phash>****</phash>');
    expect(results[0]?.remediation).toBe('Review remote ftp://admin:example-suffix <phash>****</phash>');
  });

  test('an independent XML value stays masked when a blob was masking an inner tag first', () => {
    const first = 'remote ftp://admin:example';
    const second = '-suffix <phash> password example-other@';
    const section = line('line vty 0 4', 0, [line(first, 1), line(second, 2)]);
    const index = SecretIndex.of(ConfigDocument.of([section]));
    const message = first + second + ' label $9$example-cipher<child> example-guard-value</phash>';
    const result = index.maskResult({
      passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN',
      nodeId: section.id, level: 'warning', loc: section.loc,
    }, section);
    expect(result.message).toBe('remote ftp://admin:example-suffix <phash>****</phash>');
    expect(result.remediation).toBe('Review remote ftp://admin:example-suffix <phash>****</phash>');
  });

  const xmlAfterQuotes = [
    {
      name: 'a split URL keeps an opening tag needed after the quoted child is masked',
      suffix: '-suffix <phash> password example-other@',
      expected: 'remote ftp://admin:example-suffix <phash>****</phash>',
    },
    {
      name: 'overlapping edits cannot widen a URL mask past an independent opening tag',
      suffix: '-suffix $9$example-cipher next@192.0.2.1 <phash> $9$example-follow',
      expected: 'remote ftp://admin:****@192.0.2.1 <phash>****</phash>',
    },
    {
      name: 'a guarded opening tag leaves an independent URL repair in place',
      suffix: '-suffix <phash> password example-other@',
      independent: true,
      expected: 'remote ftp://admin:example-suffix <phash>****</phash>; remote ftp://guest:****',
    },
  ];
  for (const { name, suffix, expected, independent } of xmlAfterQuotes) {
    test(name, () => {
      const prefix = 'remote ftp://admin:example';
      const children = [line(prefix, 1), line(suffix, 2), line('password example-child-marker', 3)];
      const otherPrefix = 'remote ftp://guest:example';
      const otherSuffix = '-suffix password example-second@198.51.100.4';
      if (independent) children.push(line(otherPrefix, 4), line(otherSuffix, 5));
      const section = line('line vty 0 4', 0, children);
      const index = SecretIndex.of(ConfigDocument.of([section]));
      const message = prefix + suffix + ' label "<example-child-marker>" example-guard-value</phash>' +
        (independent ? `; ${otherPrefix}${otherSuffix}` : '');
      const result = index.maskResult({
        passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN',
        nodeId: section.id, level: 'warning', loc: section.loc,
      }, section);
      expect(result.message).toBe(expected);
      expect(result.remediation).toBe(`Review ${expected}`);
    });
  }

  test.each([
    {
      name: 'a repair inside an XML value keeps the blob that masks an inner tag',
      leading: '<phash>',
      between: ' $9$example-cipher',
      trailing: '<child> label example-guard-value</phash>',
      expected: '<phash>****</phash>',
    },
    {
      name: 'the XML reader accepts a slash after whitespace and leaves a later URL independent',
      leading: '<phash />',
      between: ' $9$example-cipher',
      trailing: '<child> label example-guard-value</phash>',
      outsideUrl: true,
      expected: '<phash />****</phash>; remote ftp://guest:****',
    },
    {
      name: 'a slash directly after the tag name leaves the following URL independent',
      leading: '<phash/>',
      between: ' ',
      trailing: ' label</phash>',
      expected: '<phash/>remote ftp://admin:**** label</phash>',
    },
    {
      name: 'a repair keeps the blob that masks an interruption in an XML opening tag',
      leading: '',
      between: ' <phash junk=$9$example-cipher',
      trailing: '<child> > label example-guard-value</phash>',
      expected: 'remote ftp://admin:example-suffix <phash junk=**** >****</phash>',
    },
    {
      name: 'a closing tag can still reach an earlier XML opening after a blob masks the nearer one',
      leading: '<phash>example-guard-prefix ',
      between: ' $9$example-cipher',
      trailing: '<phash> label example-guard-value</phash>',
      expected: '<phash>****</phash>',
    },
    {
      name: 'a later closing tag still protects an XML value after a blob masks the earlier close',
      leading: '<phash>example-guard-prefix $9$example-initial</phash> ',
      between: ' $9$example-cipher',
      trailing: '<child> label example-guard-value</phash>',
      expected: '<phash>****</phash>',
    },
    {
      name: 'the last XML close stays reachable across multiple earlier closes and a same-name opener',
      leading: '<phash>example-guard-prefix $9$example-first</phash> $9$example-second</phash> ',
      between: ' $9$example-cipher',
      trailing: '<phash> label example-guard-value</phash>',
      expected: '<phash>****</phash>',
    },
    {
      name: 'the XML range ends before a separate URL repair',
      leading: '<phash>example-guard-prefix $9$example-initial</phash> ',
      between: ' $9$example-cipher',
      trailing: '<child> label example-guard-value</phash>',
      outsideUrl: true,
      expected: '<phash>****</phash>; remote ftp://guest:****',
    },
  ])('$name', ({ leading, between, trailing, outsideUrl, expected }) => {
    const first = 'remote ftp://admin:example';
    const second = '-suffix';
    const third = 'password=example-other@';
    const children = [line(first, 1), line(second, 2), line(third, 3)];
    const otherPrefix = 'remote ftp://guest:example';
    const otherSuffix = '-suffix password example-second@198.51.100.4';
    if (outsideUrl) children.push(line(otherPrefix, 4), line(otherSuffix, 5));
    const section = line('line vty 0 4', 0, children);
    const index = SecretIndex.of(ConfigDocument.of([section]));
    const message = leading + first + second + between + third + trailing +
      (outsideUrl ? `; ${otherPrefix}${otherSuffix}` : '');
    const result = index.maskResult({
      passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN',
      nodeId: section.id, level: 'warning', loc: section.loc,
    }, section);
    expect({ message: result.message, remediation: result.remediation }).toEqual({
      message: expected, remediation: `Review ${expected}`,
    });
  });

  test('guarding an XML value keeps a type 7 mask within the same URL edit group', () => {
    const prefix = 'remote ftp://admin:example';
    const suffix = '-suffix';
    const type7Prefix = 'exec-timeout 7 0';
    const afterType7 = 'description example';
    const password = 'password=example-other@';
    const ids = [prefix, suffix, type7Prefix, D1, afterType7, password];
    const section = line('line vty 0 4', 0, ids.map((id, at) => line(id, at + 1)));
    const index = SecretIndex.of(ConfigDocument.of([section]));
    const message = `${prefix}${suffix} ${type7Prefix}${D1}${afterType7} <phash> ${password} label $9$example-cipher<child> example-guard-value</phash>`;
    const result = index.maskResult({
      passed: false, message, remediation: `Review ${message}`, ruleId: 'T-LIST-CHILDREN',
      nodeId: section.id, level: 'warning', loc: section.loc,
    }, section);
    const expected = 'remote ftp://admin:example-suffix exec-timeout 7 ****description example <phash>****</phash>';
    expect({ message: result.message, remediation: result.remediation }).toEqual({
      message: expected, remediation: `Review ${expected}`,
    });
  });

  test('an ENC value starting with base64 punctuation stays masked after its storage id is masked', () => {
    for (const prefix of ['+', '/']) {
      const value = `${prefix}QWxwaGExMjM0NTY3OA==`;
      for (const separator of [' ', '\t', '\r\n']) {
        const result = listingResult('cisco-ios', 'line vty 0 4', ['password ENC', `${value} tail`, 'transport input ssh'], separator);
        const expected = `password ****${separator}**** tail${separator}transport input ssh`;
        expect(result.message).toBe(expected);
        expect(result.remediation).toBe(`Review ${expected}`);
      }
      expect(listed(['description example', `${value} tail`], ' ')).toBe(`description example ${value} tail`);
    }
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

  test('a split URL followed by independent blobs is masked with linear work', () => {
    const run = (count: number, repeated: string) => {
      const prefix = 'remote ftp://admin:example';
      const suffix = '-suffix two@192.0.2.1 tail';
      const section = line('line vty 0 4', 0, [line(prefix, 1), line(suffix, 2)]);
      const index = SecretIndex.of(ConfigDocument.of([section]));
      const result: RuleResult = {
        passed: false, message: prefix + suffix + repeated.repeat(count),
        ruleId: 'T-LIST-CHILDREN', nodeId: section.id, level: 'warning', loc: section.loc,
      };
      const mask = () => index.maskResult(result, section);
      mask();
      return mask;
    };
    const inputs = [
      { repeated: ' $9$example-variant-key', masked: ' ****', count: 1024 },
      {
        repeated: ' ftp://admin:example value@198.51.100.4 $9$example-variant-key <phash>example-xml-value</phash>',
        masked: ' ftp://admin:****@198.51.100.4 **** <phash>****</phash>',
        count: 512,
      },
    ];
    for (const { repeated, masked, count } of inputs) {
      expect(run(3, repeated)().message).toBe('remote ftp://admin:****@192.0.2.1 tail' + masked.repeat(3));
      expectLinearWork((n) => countBuiltinWork(run(n, repeated)).work, count);
    }
  });
});
