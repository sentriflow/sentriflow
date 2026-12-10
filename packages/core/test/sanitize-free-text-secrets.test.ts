// Free text that the sanitiser keeps (`keepText`) is still read for secrets: a secret written inside
// a banner is replaced and the rest of the text stays. A VyOS banner in the brace layout, with a quote
// inside its text, is replaced as one text in the default mode.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/index';
import { parseXml } from '../src/parser/xmlFormat';
import { K1, revealsIn, type CorePath } from './helpers/every-path';

const sanitised = (vendorId: string, text: string, keepText: boolean): string => sanitizeConfig(text, { vendorId, keepText }).text;

const EMPTY: Record<CorePath, string> = { T: '', W: '', S: '', O: '', L: '', M: '', N: '', Z0: '', Z1: '' };

/** Banners holding a secret-shaped line, the words the kept text keeps, and the default mode's output. */
const BANNERS: ReadonlyArray<{ vendor: string; text: string; kept: string; z0: string }> = [
  {
    vendor: 'cisco-ios',
    text: `banner motd ^C\nWelcome to example.net\n enable password ${K1}\n^C`,
    kept: 'Welcome to example.net',
    z0: 'banner motd ^C\nsftext-1\n sftext-2\n^C',
  },
  {
    vendor: 'cisco-ios',
    text: `banner login ^C\nWelcome to example.net\nusername admin password 0 ${K1}\n^C\nhostname r1`,
    kept: 'Welcome to example.net',
    z0: 'banner login ^C\nsftext-1\nsftext-2\n^C\nhostname sfhost-1',
  },
  {
    vendor: 'cisco-nxos',
    text: `banner motd #\nWelcome to example.net\npassword ${K1}\n#`,
    kept: 'Welcome to example.net',
    z0: 'banner motd #\nsftext-1\nsftext-2\n#',
  },
  {
    vendor: 'arista-eos',
    text: `banner login\nWelcome to example.net\nsecret ${K1}\nEOF`,
    kept: 'Welcome to example.net',
    z0: 'banner login\nsftext-1\nsftext-2\nEOF',
  },
  {
    vendor: 'cisco-ios',
    text: `banner motd ^C\nWelcome\n^C enable secret ${K1}`,
    kept: 'Welcome',
    z0: 'banner motd ^C\nsftext-1\n^C enable secret sfsecret-1',
  },
];

const BRACE_BANNER = (type: string): string =>
  `system {\n    login {\n        banner {\n            ${type} "Hello "NOC" example-banner-word"\n        }\n    }\n}`;

describe('secrets inside kept free text', () => {
  test('kept banner text keeps its words and loses its secrets', () => {
    for (const { vendor, text, kept } of BANNERS) {
      const out = sanitised(vendor, text, true);
      expect([vendor, text, revealsIn({ ...EMPTY, Z1: out }, [K1])]).toEqual([vendor, text, []]);
      expect([text, out.includes(kept)]).toEqual([text, true]);
      expect([text, out.split('\n')[0]]).toEqual([text, text.split('\n')[0]]);
    }
  });

  test('the default mode still replaces all banner text', () => {
    for (const { vendor, text, z0 } of BANNERS) expect([text, sanitised(vendor, text, false)]).toEqual([text, z0]);
  });
});

describe('VyOS banners', () => {
  test('a VyOS brace-form banner with an inner quote is replaced as one text', () => {
    for (const type of ['pre-login', 'post-login']) {
      const line = sanitised('vyos', BRACE_BANNER(type), false).split('\n')[3] ?? '';
      expect([type, line.includes(`${type} "`), line.includes('NOC'), line.includes('example-banner-word')]).toEqual([type, true, false, false]);
    }
  });

  test('the set form reads as at 0.19.1', () => {
    expect(sanitised('vyos', 'set system login banner pre-login "Hello "NOC" example-banner-word"', false)).toBe(
      'set system login banner pre-login "sftext-1 "NOC" example-banner-word"'
    );
  });
});

/** One-line quoted banners: the text is kept, the secret inside it is not. */
const ONE_LINE_BANNERS: ReadonlyArray<{ vendor: string; text: string }> = [
  { vendor: 'juniper-junos', text: `set system login message "Welcome password ${K1} bye"` },
  { vendor: 'juniper-junos', text: `system {\n    login {\n        message "Welcome\\npassword ${K1}\\n";\n    }\n}` },
  { vendor: 'juniper-junos', text: `system {\n    login {\n        announcement "Welcome secret ${K1}";\n    }\n}` },
  { vendor: 'vyos', text: `set system login banner pre-login "Welcome password ${K1}"` },
  { vendor: 'vyos', text: `system {\n    login {\n        banner {\n            post-login "Welcome password ${K1}"\n        }\n    }\n}` },
  { vendor: 'paloalto-panos', text: `<config>\n  <deviceconfig>\n    <system>\n      <login-banner>Welcome password ${K1}</login-banner>\n    </system>\n  </deviceconfig>\n</config>` },
  { vendor: 'paloalto-panos', text: `set deviceconfig system login-banner "Welcome password ${K1}"` },
  { vendor: 'fortinet-fortigate', text: `config system replacemsg admin "pre_admin-disclaimer-text"\n    set buffer "Welcome password ${K1}"\nend` },
  { vendor: 'huawei-vrp', text: `header login information "Welcome password ${K1}"` },
  { vendor: 'nokia-sros', text: `configure\n    system\n        login-control\n            motd text "Welcome password ${K1}"\n        exit\n    exit\nexit` },
];

describe('secrets inside kept one-line banners', () => {
  ONE_LINE_BANNERS.forEach(({ vendor, text }, i) => {
    test(`${vendor} (${i + 1}): a one-line quoted banner keeps its words and loses its secret`, () => {
      const out = sanitised(vendor, text, true);
      expect([text, revealsIn({ ...EMPTY, Z1: out }, [K1]), out.includes('Welcome')]).toEqual([text, [], true]);
    });
  });

  test('a one-line FortiOS message buffer is replaced as text in the default mode', () => {
    const text = `config system replacemsg admin "pre_admin-disclaimer-text"\n    set buffer "Welcome password ${K1}"\nend`;
    const out = sanitised('fortinet-fortigate', text, false);
    expect([revealsIn({ ...EMPTY, Z0: out }, [K1]), out.includes('Welcome'), out.split('\n')[1]?.startsWith('    set buffer "')]).toEqual([[], false, true]);
  });
});

describe('the line that closes a block comment', () => {
  const CLOSES: readonly string[] = [
    `/* a\n b */ secret ${K1}`,
    `system {\n    /* a\n       b */ authentication-key ${K1};\n}`,
  ];
  for (const keepText of [false, true]) {
    test(`a statement after the close is read, keepText ${keepText}`, () => {
      for (const text of CLOSES) {
        const out = sanitised('juniper-junos', text, keepText);
        expect([text, revealsIn({ ...EMPTY, Z1: out }, [K1])]).toEqual([text, []]);
      }
    });
  }
});

describe('bounded kept configuration text', () => {
  const check = (vendorId: string, text: string, keepText: boolean, expected: string) => {
    const options = { vendorId, keepText };
    const result = sanitizeConfig(text, options);
    expect(result.text).toBe(expected);
    const again = sanitizeConfig(result.text, options);
    expect(again.text).toBe(result.text);
    expect(again.spans).toEqual([]);
    return result.spans;
  };

  test('a bounded Junos comment masks its opening IKE key and separate active sibling', () => {
    const first = 'example-Q9m2t4c';
    const key = 'example-z8w5r4k';
    for (const eol of ['\n', '\r\n']) {
      const config = (opening: string, body: string, active: string) => [
        '/* ' + opening,
        ' ' + body,
        '*/ authentication-key ' + active + ';',
      ].join(eol);
      const input = config('ike-key ' + first, 'ordinary note', key);
      expect(check('juniper-junos', input, false, config('sftext-1', 'sftext-2', 'sfsecret-1'))).toEqual([
        { line: 0, start: 3, end: 11, category: 'text' },
        { line: 1, start: 1, end: 9, category: 'text' },
        { line: 2, start: 22, end: 32, category: 'secret' },
      ]);
      expect(check('juniper-junos', input, true, config('ike-key sfsecret-1', 'ordinary note', 'sfsecret-2'))).toEqual([
        { line: 0, start: 11, end: 21, category: 'secret' },
        { line: 2, start: 22, end: 32, category: 'secret' },
      ]);
    }
  });

  test('later-body and unclosed Junos comments retain their existing coverage', () => {
    const key = 'example-z8w5r4k';
    const later = `/* example note\n ike-key ${K1}\n*/ authentication-key ${key};`;
    check('juniper-junos', later, false, '/* sftext-1\n sftext-2\n*/ authentication-key sfsecret-1;');
    check('juniper-junos', later, true, '/* example note\n ike-key sfsecret-1\n*/ authentication-key sfsecret-2;');
    const unclosed = `/* ike-key ${K1}\n ordinary note`;
    check('juniper-junos', unclosed, false, '/* sftext-1\n ordinary note');
    check('juniper-junos', unclosed, true, unclosed);
  });

  test('a bounded Junos comment opener masks a named community and keeps the default', () => {
    const config = (body: string, active: string) => `/* ${body}\n ordinary note\n*/ authentication-key ${active};`;
    for (const community of [K1, 'public']) {
      const input = config('community-name ' + community, 'example-z8w5r4k');
      const named = community !== 'public';
      check('juniper-junos', input, false, '/* sftext-1\n sftext-2\n*/ authentication-key sfsecret-1;');
      const kept = check('juniper-junos', input, true, config('community-name ' + (named ? 'sfcommunity-1' : community), 'sfsecret-1'));
      const sibling = { line: 2, start: 22, end: 32, category: 'secret' as const };
      expect(kept).toEqual(named ? [
        { line: 0, start: 18, end: 31, category: 'snmp-community' }, sibling,
      ] : [sibling]);
    }
  });

  test('a Junos comment opener requires a complete quoted IKE key', () => {
    const config = (operand: string, key: string) =>
      `/* ike-key ${operand}\n operator's ordinary note\n*/ authentication-key ${key};`;
    const key = 'example-z8w5r4k';
    const complete = config('"example north door";', key);
    expect(check('juniper-junos', complete, true, config('"sfsecret-1";', 'sfsecret-2'))).toEqual([
      { line: 0, start: 12, end: 22, category: 'secret' },
      { line: 2, start: 22, end: 32, category: 'secret' },
    ]);
    const unfinished = `"${K1}`;
    check('juniper-junos', config(unfinished, key), true, config(unfinished, 'sfsecret-1'));
  });

  test('armour on the same line keeps the clipped comment opener on its existing path', () => {
    const armour = ' -----BEGIN CERTIFICATE-----\n';
    const tail = '\n-----END CERTIFICATE-----\n ordinary note\n*/ authentication-key ';
    const input = `/* ike-key ${K1}` + armour + 'QkNERUZHSEk=' + tail + 'example-z8w5r4k;';
    const expected = `/* ike-key ${K1}` + armour + 'SFsfoAh+9Rn=' + tail + 'sfsecret-1;';
    check('juniper-junos', input, true, expected);
  });

  test('a compact Junos login message ends before the next system setting', () => {
    const config = (body: string, host: string) => `system { login { message "${body}"; } host-name ${host}; }\n`;
    for (const keepText of [false, true]) {
      const after = config(keepText ? 'Hi password sfsecret-1' : 'sftext-1', 'sfhost-1');
      const spans = check('juniper-junos', config(`Hi password ${K1}`, 'example-router'), keepText, after);
      expect(spans.map(({ start, end, category }) => [after.slice(start, end), category])).toEqual([
        keepText ? ['sfsecret-1', 'secret'] : ['sftext-1', 'text'],
        ['sfhost-1', 'name'],
      ]);
    }
  });

  test('a compact banner credential preserves the established hostname and case-insensitive reference', () => {
    const config = (vendor: string, body: string, host: string, reference: string) => {
      const banner = vendor === 'vyos' ? `banner { pre-login "${body}"; }` : `message "${body}";`;
      return `system { login { ${banner} } host-name ${host}; }\ndescription "${reference}";`;
    };
    for (const vendor of ['juniper-junos', 'vyos']) {
      const input = config(vendor, 'Hi password example-router', 'example-router', 'Reference EXAMPLE-ROUTER');
      const masked = 'sfhost-1';
      check(vendor, input, false, config(vendor, 'sftext-1', masked, 'sftext-2'));
      const kept = check(vendor, input, true, config(vendor, 'Hi password ' + masked, masked, 'Reference ' + masked));
      expect(kept.map(({ category }) => category)).toEqual(['name', 'name', 'name']);
    }
  });

  test('a URL used as the whole compact banner password has one stable replacement', () => {
    const password = 'https://sample-user:example-Q9m2t4c@example.test';
    const ordinary = 'description "Visit https://sample-user:example-z8w5r4k@example.test/path";';
    const compact = (vendor: string, text: string) => vendor === 'vyos'
      ? `system { login { banner { pre-login "${text}"; } } }`
      : `system { login { message "${text}"; } }`;
    for (const vendor of ['vyos', 'juniper-junos']) {
      const input = compact(vendor, 'Hi password ' + password);
      check(vendor, input, false, compact(vendor, 'sftext-1'));
      const kept = check(vendor, input, true, compact(vendor, 'Hi password sfsecret-1'));
      const start = vendor === 'vyos' ? 49 : 38;
      expect(kept).toEqual([{ line: 0, start, end: start + 10, category: 'secret' }]);
      const adjacent = input + '\n' + ordinary;
      check(vendor, adjacent, false, compact(vendor, 'sftext-1') + '\ndescription "sftext-2";');
      check(vendor, adjacent, true, compact(vendor, 'Hi password sfsecret-1') +
        '\ndescription "Visit https://sfuser-1:sfsecret-2@example.test/path";');
    }
  });

  test('compact VyOS pre-login and post-login stay within their distinct quoted values', () => {
    const key = 'example-z8w5r4k';
    const config = (first: string, last: string, host: string) =>
      `system { login { banner { pre-login "${first}"; post-login "${last}"; } } host-name ${host}; }\r\n`;
    const greeting = 'Hi \\"NOC\\"; { } password ';
    for (const keepText of [false, true]) {
      const after = config(keepText ? greeting + 'sfsecret-1' : 'sftext-1', keepText ? 'Bye secret sfsecret-2' : 'sftext-2', 'sfhost-1');
      const spans = check('vyos', config(greeting + K1, 'Bye secret ' + key, 'example-router'), keepText, after);
      expect(spans.map(({ start, end, category }) => [after.slice(start, end), category])).toEqual([
        keepText ? ['sfsecret-1', 'secret'] : ['sftext-1', 'text'],
        keepText ? ['sfsecret-2', 'secret'] : ['sftext-2', 'text'],
        ['sfhost-1', 'name'],
      ]);
    }
  });

  test('a compact VyOS banner retains inner quotes without consuming its later sibling', () => {
    const config = (body: string, host: string) => `system { login { banner { pre-login "${body}" } } host-name ${host}; }\n`;
    const before = config(`Greeting "NOC" password ${K1}`, 'example-router');
    check('vyos', before, false, config('sftext-1', 'sfhost-1'));
    check('vyos', before, true, config('Greeting "NOC" password sfsecret-1', 'sfhost-1'));
  });

  test('a compact VyOS line keeps tightly adjacent keywords and masks their operands', () => {
    const config = (first: string, last: string, host: string) =>
      `system {login {banner {pre-login "${first}";post-login "${last}";}}host-name ${host};}\n`;
    const before = config(`Greeting "NOC" password ${K1}`, 'Bye', 'example-router');
    check('vyos', before, false, config('sftext-1', 'sftext-2', 'sfhost-1'));
    check('vyos', before, true, config('Greeting "NOC" password sfsecret-1', 'Bye', 'sfhost-1'));
  });

  test('a compact non-banner neighbor still masks its authentication key', () => {
    const key = 'example-z8w5r4k';
    const statement = (secret: string) => `protocols { bgp { group sample { authentication-key "${secret}"; } } }\n`;
    const banner = `system { login { banner { pre-login "Hi password ${K1}"; } } }\n`;
    for (const keepText of [false, true]) {
      const result = keepText ? 'Hi password sfsecret-1' : 'sftext-1';
      const expectedBanner = `system { login { banner { pre-login "${result}"; } } }\n`;
      check('vyos', banner + statement(key), keepText, expectedBanner + statement(keepText ? 'sfsecret-2' : 'sfsecret-1'));
      check('vyos', statement(key), keepText, statement('sfsecret-1'));
    }
  });

  test('a mixed same-line suffix keeps existing masking of a user-supplied name', () => {
    const first = `system { login { banner { pre-login "Greeting "NOC" password ${K1}"; } } host-name example-router; } `;
    const suffix = 'protocols { bgp { group sample { authentication-key "example-z8w5r4k"; } } }';
    const expected = 'system { login { banner { pre-login "Greeting "NOC" password sfsecret-1"; } } sfsecret-2 sfsecret-3; } sfsecret-4 { sfsecret-5 { sfsecret-6 sfsecret-7 { sfsecret-8 "sfsecret-9"; } } }';
    for (const keepText of [false, true]) expect(sanitised('vyos', first + suffix, keepText)).toBe(expected);
  });

  test('a compact banner retains the established coverage of ambiguous hostname values', () => {
    const banner = `system { login { banner { pre-login "Greeting "NOC" password ${K1}"; } } `;
    const expected = 'system { login { banner { pre-login "Greeting "NOC" password sfsecret-1"; } } sfsecret-2 sfsecret-3; }';
    for (const host of ['localhost', 'd1.example.net', 'example-router.lab']) {
      for (const keepText of [false, true]) expect(sanitised('vyos', banner + `host-name ${host}; }`, keepText)).toBe(expected);
    }
  });

  test('a hostname-shaped brace block retains the existing masking of its values', () => {
    const config = `system { login { banner { pre-login "Greeting "NOC" password ${K1}"; } } host-name example-router { description "example user data"; } }`;
    const legacy = 'system { login { banner { pre-login "Greeting "NOC" password sfsecret-1"; } } sfsecret-2 sfsecret-3 { sfsecret-4 ';
    expect(sanitised('vyos', config, false)).toBe(legacy + '"sftext-1"; } }');
    expect(sanitised('vyos', config, true)).toBe(legacy + '"sfsecret-5"; } }');
  });

  test('comments omitted by the brace parser retain their existing masking around a compact banner', () => {
    const hash = 'system { login { banner { pre-login "Greeting "NOC" password example-Q9m2t4c"; } } } # operator-context';
    const maskedHash = 'system { login { banner { pre-login "Greeting "NOC" password sfsecret-1"; } } } sfsecret-2 sfsecret-3';
    const head = `system { login { banner { pre-login "Greeting "NOC" password ${K1}"; `;
    const maskedHead = 'system { login { banner { pre-login "Greeting "NOC" password sfsecret-1"; ';
    const cases = [
      ['} } host-name example-router; } # sample-private-comment', '} } sfsecret-2 sfsecret-3; } sfsecret-4 sfsecret-5'],
      ['/* sample-private-comment */ post-login "Bye"; } } host-name example-router; }',
        'sfsecret-2 sfsecret-3 sfsecret-4 sfsecret-5 "sfsecret-6"; } } sfsecret-7 sfsecret-8; }'],
      ['} } /* sample-private-comment */ host-name example-router; }', '} } sfsecret-2 sfsecret-3 sfsecret-4 sfsecret-5 sfsecret-6; }'],
      ['} } host-name example-router; } /* sample-private-comment */', '} } sfsecret-2 sfsecret-3; } sfsecret-4 sfsecret-5 sfsecret-6'],
      ['} } host-name example-router; } # authentication-key example-z8w5r4k', '} } sfsecret-2 sfsecret-3; } sfsecret-4 sfsecret-5 sfsecret-6'],
      ['} } host-name example-router; }; sample-private-setting', '} } sfsecret-2 sfsecret-3; }; sfsecret-4'],
    ] as const;
    for (const keepText of [false, true]) {
      expect(check('vyos', hash, keepText, maskedHash)).toEqual([
        { line: 0, start: 61, end: 71, category: 'secret' },
        { line: 0, start: 80, end: 90, category: 'secret' },
        { line: 0, start: 91, end: 101, category: 'secret' },
      ]);
      for (const [tail, masked] of cases) expect(sanitised('vyos', head + tail, keepText)).toBe(maskedHead + masked);
    }
  });

  test('compact message words outside the login banner scope are ordinary text', () => {
    const junos = 'interfaces { ge-0/0/0 { message "Operator display example"; } }';
    const vyos = 'interfaces { ethernet eth0 { banner { pre-login "Operator display example"; } } }';
    for (const keepText of [false, true]) {
      check('juniper-junos', junos, keepText, junos);
      check('vyos', vyos, keepText, vyos);
    }
  });

  test('an earlier partial VyOS banner retains its whole-line masking before a valid sibling', () => {
    const config = (row: string) => ['system {', ' login {', '  banner {', '   ' + row, '  }', ' }', '}', ''].join('\n');
    const partial = 'pre-login "private display words" extra; post-login "Hi password ';
    const input = config(partial + 'example-Q9m2t4c";');
    expect(check('vyos', input, false, config('pre-login "sftext-1";'))).toEqual([
      { line: 3, start: 14, end: 22, category: 'text' },
    ]);
    expect(check('vyos', input, true, config(partial + 'sfsecret-1";'))).toEqual([
      { line: 3, start: 68, end: 78, category: 'secret' },
    ]);
  });

  test('an unproved prefix before a compact VyOS banner retains its prior masking', () => {
    const config = (prefix: string, rest: string) => `system { login { banner { ${prefix} pre-login "Greeting "NOC" password ${rest}`;
    const first = `${K1}"; } } host-name example-router; }`;
    const prior = 'sfsecret-1"; } } sfsecret-2 sfsecret-3; }';
    for (const prefix of ['/* operator-prefix */', 'arbitrary "device payload";']) {
      for (const keepText of [false, true]) expect(sanitised('vyos', config(prefix, first), keepText)).toBe(config(prefix, prior));
    }
  });

  test('a multiline VyOS banner covers the default-mode text after an inner quote', () => {
    const config = (first: string, last: string, host: string, newline: string) => [
      'system {', ' login {', '  banner {', `   pre-login "${first}`,
      `   ${last}";`, '  }', ' }', ` host-name ${host};`, '}', '',
    ].join(newline);
    for (const newline of ['\n', '\r\n']) {
      const before = config('Hello', `Greeting "x" password ${K1}`, 'example-router', newline);
      const full = check('vyos', before, false, config('sftext-1', 'sftext-2', 'sfhost-1', newline));
      expect(full).toEqual([
        { line: 3, start: 14, end: 22, category: 'text' },
        { line: 4, start: 3, end: 11, category: 'text' },
        { line: 7, start: 11, end: 19, category: 'name' },
      ]);
      const keep = check('vyos', before, true, config('Hello', 'Greeting "x" password sfsecret-1', 'sfhost-1', newline));
      expect(keep).toEqual([
        { line: 4, start: 25, end: 35, category: 'secret' },
        { line: 7, start: 11, end: 19, category: 'name' },
      ]);
    }
  });

  test('RouterOS scopes a kept login note to its setting', () => {
    const config = (body: string, prefix: string) => `${prefix}note="${body}" show-at-login=yes`;
    for (const prefix of ['/system note set ', '/system note\r\nset ', '/system note\r\nset show-at-cli-login=no \\\r\n    ']) {
      for (const keepText of [false, true]) {
        const before = config(`Welcome password ${K1}`, prefix);
        const after = config(keepText ? 'Welcome password sfsecret-1' : 'sftext-1', prefix);
        const spans = check('mikrotik-routeros', before, keepText, after);
        const line = prefix.split('\r\n').length - 1;
        const mark = keepText ? 'sfsecret-1' : 'sftext-1';
        const start = (after.split('\r\n')[line] ?? '').indexOf(mark);
        expect(spans).toEqual([{ line, start, end: start + mark.length, category: keepText ? 'secret' : 'text' }]);
      }
    }
  });

  test('RouterOS uses the actual end of a complete escaped note value', () => {
    const body = String.raw`Welcome \"visitor\"\npassword `;
    const setting = (menu: string, value: string) => `${menu} set note="${value}" show-at-login=yes`;
    const note = setting('/system note', `${body}${K1}`);
    check('mikrotik-routeros', note, true, setting('/system note', `${body}sfsecret-1`));
    expect(sanitised('mikrotik-routeros', note, false)).toBe('/system note set note=sftext-1" show-at-login=yes');
    const other = setting('/system identity', `${body}${K1}`);
    check('mikrotik-routeros', other, true, other);

    const physicalWrap = (first: string, last: string) => `/system note set note="${first}\\\n    ${last}" show-at-login=yes`;
    const open = physicalWrap(`Welcome password ${K1}`, 'visitor');
    check('mikrotik-routeros', open, true, open);
    check('mikrotik-routeros', open, false, physicalWrap('sftext-1', 'sftext-2'));
  });

  test('a RouterOS login-note setting cannot cross an adjacent command separator', () => {
    const other = `note="Welcome password ${K1}" show-at-login=yes`;
    for (const tail of [`set ${other}`, `set show-at-cli-login=no \\\n    ${other}`]) {
      const input = `/system note set show-at-login=yes;/system identity ${tail}`;
      check('mikrotik-routeros', input, true, input);
    }
  });

  test('a kept quoted description still masks an embedded credential', () => {
    const config = (body: string) => `interfaces { ge-0/0/0 { description "${body}"; mtu 1500; } }`;
    for (const keepText of [false, true]) {
      const before = config(`Welcome password ${K1}`);
      const mark = keepText ? 'sfsecret-1' : 'sftext-1';
      const after = config(keepText ? `Welcome password ${mark}` : mark);
      const spans = check('juniper-junos', before, keepText, after);
      const start = after.indexOf(mark);
      expect(spans).toEqual([{ line: 0, start, end: start + mark.length, category: keepText ? 'secret' : 'text' }]);
    }
  });

  test('a quoted description and a keyword after its close are read independently', () => {
    const key = 'example-z8w5r4k';
    const config = (body: string, secret: string) => `description "${body}"; authentication-key ${secret};`;
    const before = config(`Welcome password ${K1}`, key);
    check('juniper-junos', before, false, config('sftext-1', 'sfsecret-1'));
    check('juniper-junos', before, true, config('Welcome password sfsecret-1', 'sfsecret-2'));
  });

  test('a word in a kept description does not prevent masking a matching configured key', () => {
    const config = (key: string, description: string, echo: string) => [
      'interfaces {',
      '    ge-0/0/0 {',
      `        authentication-key "${key}";`,
      `        description "Welcome ${description}";`,
      `        description "Reference ${echo}";`,
      '    }',
      '}',
    ].join('\n');
    const before = config('password', `password ${K1}`, 'password');
    check('juniper-junos', before, true, config('sfsecret-1', 'sfsecret-1 sfsecret-2', 'sfsecret-1'));
  });

  test('a kept description preserves the hostname’s canonical category and case-insensitive references', () => {
    const host = 'example-device';
    const setting = (value: string) => `set system host-name ${value}`;
    const prose = (value: string) => `set interfaces ge-0/0/0 description "Operator's password ${value}"`;
    const reference = (value: string) => `set interfaces ge-0/0/1 description "Reference ${value}"`;
    const mark = 'sfhost-1';
    for (const hostnameFirst of [false, true]) {
      for (const spelling of [host, host.toUpperCase()]) {
        const arrange = (a: string, b: string, c: string): string[] => hostnameFirst ? [b, a, c] : [a, b, c];
        const before = arrange(prose(spelling), setting(host), reference('Example-Device'));
        const after = arrange(prose(mark), setting(mark), reference(mark));
        const spans = check('juniper-junos', before.join('\n'), true, after.join('\n'));
        expect(spans).toEqual(after.map((text, line) => {
          const start = text.indexOf(mark);
          return { line, start, end: start + mark.length, category: 'name' };
        }));
      }
    }
  });

  test('a kept description does not split a configured key from its unpadded echo', () => {
    const config = (prose: string, key: string) => [
      `description "Operator password ${prose}";`,
      `authentication-key "${key}";`,
      `description "Reference ${prose}";`,
    ].join('\n');
    const spans = check('juniper-junos', config(K1, `${K1}==`), true, config('sfsecret-1', 'sfsecret-1'));
    expect(spans).toEqual([
      { line: 0, start: 31, end: 41, category: 'secret' },
      { line: 1, start: 20, end: 30, category: 'secret' },
      { line: 2, start: 23, end: 33, category: 'secret' },
    ]);
  });

  test('a kept credential preserves the domain label in a typed hostname and its reference', () => {
    const config = (credential: string, host: string, reference: string) => [
      `set interfaces ge-0/0/0 description "Operator's password ${credential}"`,
      `set system host-name ${host}`,
      `set interfaces ge-0/0/1 description "Reference ${reference}"`,
      `set interfaces ge-0/0/2 description "Credential reference ${credential}"`,
    ].join('\n');
    const before = config('edge-label', 'edge-label.origin.lan', 'EDGE-LABEL.ORIGIN.LAN');
    const host = 'sfhost-1.d1.example.net';
    const spans = check('juniper-junos', before, true, config('sfsecret-1', host, host));
    expect(spans).toEqual([
      { line: 0, start: 57, end: 67, category: 'secret' },
      { line: 1, start: 21, end: 44, category: 'name' },
      { line: 2, start: 47, end: 70, category: 'name' },
      { line: 3, start: 58, end: 68, category: 'secret' },
    ]);
  });

  test('a kept credential preserves the structured rendering of an equal email address', () => {
    const config = (credential: string, account: string) => [
      `set interfaces ge-0/0/0 description "Operator's password ${credential}"`,
      `set interfaces ge-0/0/1 description "Contact ${account}"`,
    ].join('\n');
    const address = 'operator@origin.lan';
    const spans = check('juniper-junos', config(address, address), true, config('sfsecret-1', 'sfuser-1@example.net'));
    expect(spans).toEqual([
      { line: 0, start: 57, end: 67, category: 'secret' },
      { line: 1, start: 45, end: 65, category: 'account' },
    ]);
  });

  test('kept credentials use a stable secret placeholder alongside domain placeholders', () => {
    const description = (value: string) => `description "Operator password ${value}";`;
    const hostname = (value: string) => `host-name ${value};`;
    const authenticationKey = (value: string) => `authentication-key "${value}";`;
    const reference = (value: string) => `description "Reference ${value}";`;
    const original = 'origin-example.lan';
    const generated = 'd1.example.net';
    const input = [description(original), hostname(original), authenticationKey(K1), reference(original.toUpperCase()), description(original)].join('\n');
    const expected = [description('sfsecret-1'), hostname(generated), authenticationKey('sfsecret-2'), reference(generated), description('sfsecret-1')].join('\n');
    const first = check('juniper-junos', input, true, expected);
    expect(first).toEqual([
      { line: 0, start: 31, end: 41, category: 'secret' },
      { line: 1, start: 10, end: 24, category: 'name' },
      { line: 2, start: 20, end: 30, category: 'secret' },
      { line: 3, start: 23, end: 37, category: 'name' },
      { line: 4, start: 31, end: 41, category: 'secret' },
    ]);
    const raw = [description(generated), hostname(generated), authenticationKey(K1)].join('\n');
    const masked = [description('sfsecret-1'), hostname('sfsecret-1'), authenticationKey('sfsecret-2')].join('\n');
    const spans = check('juniper-junos', raw, true, masked);
    expect(spans).toEqual([
      { line: 0, start: 31, end: 41, category: 'secret' },
      { line: 1, start: 10, end: 20, category: 'secret' },
      { line: 2, start: 20, end: 30, category: 'secret' },
    ]);
    check('juniper-junos', description(generated), true, description('sfsecret-1'));

    const keyFirst = [hostname(generated), authenticationKey(generated), description(generated)].join('\n');
    const keyExpected = [hostname('sfsecret-1'), authenticationKey('sfsecret-1'), description('sfsecret-1')].join('\n');
    const keySpans = check('juniper-junos', keyFirst, true, keyExpected);
    expect(keySpans).toEqual([
      { line: 0, start: 10, end: 20, category: 'secret' },
      { line: 1, start: 20, end: 30, category: 'secret' },
      { line: 2, start: 31, end: 41, category: 'secret' },
    ]);
  });

  test('a kept SNMP location uses its opener’s scope through the quote close', () => {
    const config = (first: string, last: string) => `snmp {\r\n    location "${first}\r\n    ${last}";\r\n}`;
    const before = config('rack', `community ${K1}`);
    check('juniper-junos', before, false, config('sftext-1', 'sftext-2'));
    const spans = check('juniper-junos', before, true, config('rack', 'community sfcommunity-1'));
    expect(spans).toEqual([{ line: 2, start: 14, end: 27, category: 'snmp-community' }]);
    const defaults = config('rack', 'community public');
    check('juniper-junos', defaults, true, defaults);
    const privateDefault = config('rack', 'community private');
    check('juniper-junos', privateDefault, true, privateDefault);
    const other = before.replace('snmp {', 'system {');
    check('juniper-junos', other, true, other);

    const tail = (last: string, secret: string) => config('rack', last).replace('";', `"; authentication-key ${secret};`);
    const key = 'example-z8w5r4k';
    const tailSpans = check('juniper-junos', tail(`community ${K1}`, key), true, tail('community sfcommunity-1', 'sfsecret-1'));
    expect(tailSpans).toEqual([
      { line: 2, start: 14, end: 27, category: 'snmp-community' },
      { line: 2, start: 49, end: 59, category: 'secret' },
    ]);
  });

  test('a kept SNMP closing slice preserves the category of its matching statement tail', () => {
    const config = (value: string) => `snmp {\n    location "rack\n    community ${value}"; authentication-key ${value};\n}`;
    const spans = check('juniper-junos', config(K1), true, config('sfsecret-1'));
    expect(spans).toEqual([
      { line: 2, start: 14, end: 24, category: 'secret' },
      { line: 2, start: 46, end: 56, category: 'secret' },
    ]);
  });
});

describe('scoped management login banners', () => {
  const message = `Welcome &amp; monitoring password ${K1}`;
  const header = 'Notice secret example-z8w5r4k';
  const xmlStart = '<config><devices><entry name="localhost.localdomain"><deviceconfig><system>';
  const xmlEnd = '<message>Maintenance</message><banner-header>Unrelated notice</banner-header></system></deviceconfig></entry></devices></config>';
  const panos = (body: string, title: string, newline: string): string =>
    [
      xmlStart,
      '<motd-and-banner>',
      `<message>${body}</message>`,
      `<banner-header>${title}</banner-header>`,
      '</motd-and-banner>',
      xmlEnd,
    ].join(newline);

  const check = (vendorId: string, text: string, keepText: boolean, expected: string): void => {
    const options = { vendorId, keepText };
    const outcome = sanitizeConfig(text, options);
    expect(outcome.text).toBe(expected);
    const again = sanitizeConfig(outcome.text, options);
    expect(again.text).toBe(expected);
    expect(again.spans).toEqual([]);
  };

  for (const keepText of [false, true]) {
    test(`PAN-OS scopes message and header text to the banner element with keepText ${keepText}`, () => {
      const body = keepText ? 'Welcome &amp; monitoring password sfsecret-1' : 'sftext-1';
      const title = keepText ? 'Notice secret sfsecret-2' : 'sftext-2';
      for (const newline of ['', '\r\n']) {
        check('auto', panos(message, header, newline), keepText, panos(body, title, newline));
      }
    });

    test(`PAN-OS recognises a banner fragment under the explicit vendor with keepText ${keepText}`, () => {
      const xml = (s: string) =>
        `<motd-and-banner><message>${s}</message><unrelated><message>Nested notice</message></unrelated></motd-and-banner>`;
      check('paloalto-panos', xml(message), keepText, xml(keepText ? 'Welcome &amp; monitoring password sfsecret-1' : 'sftext-1'));
    });
  }

  test('PAN-OS skips apparent banner tags in an XML comment', () => {
    const text =
      '<config><!-- <sample><motd-and-banner><message>Quoted markup</message></motd-and-banner></sample> --><message>Unrelated notice</message></config>';
    for (const keepText of [false, true]) check('paloalto-panos', text, keepText, text);
  });

  test('PAN-OS scopes a banner following a close tag on the same line', () => {
    const xml = (s: string) =>
      `<config>\n<motd-and-banner>\n<block>\n<other>Visitors</other>\n</block><message>${s}</message>\n</motd-and-banner>\n</config>`;
    check('paloalto-panos', xml(message), false, xml('sftext-1'));
    check('paloalto-panos', xml(message), true, xml('Welcome &amp; monitoring password sfsecret-1'));
  });

  const xmlConfig = (body: string): string => xmlStart + body + xmlEnd;
  const xmlBanner = (body: string): string => `<motd-and-banner><message>${body}</message></motd-and-banner>`;

  for (const [label, start, end] of [
    ['comment', '<!--', '-->'],
    ['CDATA', '<literal><![CDATA[', ']]></literal>'],
    ['processing instruction', '<?sample', '?>'],
  ]) {
    test(`PAN-OS skips literal banner markup in a multiline XML ${label}`, () => {
      const literal = xmlBanner(`password ${K1}`);
      const duplicate = `<ordinary>${K1}</ordinary>`;
      const maskedBody = 'Welcome &amp; monitoring password sfsecret-1';
      for (const newline of ['\n', '\r\n']) {
        for (const keepText of [false, true]) {
          const masked = xmlBanner(keepText ? maskedBody : 'sftext-1');
          const inside = xmlConfig(`${start}${newline}${literal}${newline}${end}${duplicate}`);
          const mixed = (banner: string) => xmlConfig(`${start}${newline}${literal}${end}${banner}${duplicate}`);
          // The real banner's secret differs from the literal one, so the duplicate must stay.
          const actual = xmlBanner(message.replace(K1, 'example-z8w5r4k'));
          expect(parseXml(inside).problems).toEqual([]);
          expect(parseXml(mixed(masked)).problems).toEqual([]);
          check('auto', inside, keepText, inside);
          check('auto', mixed(actual), keepText, mixed(masked));
        }
      }
    });
  }

  test('PAN-OS scopes real banner text after a quoted greater-than sign in a self-closing sibling', () => {
    const config = (body: string) => xmlConfig(`<motd-and-banner><banner-footer origin="left > right"/><message>${body}</message \t ></motd-and-banner>`);
    for (const keepText of [false, true]) {
      const expected = config(keepText ? 'Welcome &amp; monitoring password sfsecret-1' : 'sftext-1');
      expect(parseXml(config(message)).problems).toEqual([]);
      expect(parseXml(expected).problems).toEqual([]);
      check('auto', config(message), keepText, expected);
    }
  });

  test('PAN-OS records raw banner columns from XML tags and skips attributed or nested fields', () => {
    const body = `<motd-and-banner><banner-footer origin="left > right"/><message>${message}</message><banner-header origin="local">${header}</banner-header><other><message>${header}</message></other></motd-and-banner>`;
    const input = [xmlStart, body, xmlEnd].join('\r\n');
    const ranges: number[][] = [];
    const document = parseXml(input, {
      parent: 'motd-and-banner',
      elements: new Set(['message', 'banner-header']),
      add: (line, start, end) => ranges.push([line, start, end]),
    });
    expect(document).toEqual(parseXml(input));
    expect(document.problems).toEqual([]);
    expect(ranges).toEqual([[1, body.indexOf(message), body.indexOf(message) + message.length]]);
    for (const keepText of [false, true]) {
      check('paloalto-panos', input, keepText, input.replace(message, keepText ? 'Welcome &amp; monitoring password sfsecret-1' : 'sftext-1'));
    }
  });

  test('PAN-OS skips banner text followed by a malformed closing tag', () => {
    const malformed = xmlConfig(`<motd-and-banner><message>${message}</message junk></motd-and-banner>`);
    expect(parseXml(malformed).problems).toHaveLength(2);
    for (const keepText of [false, true]) check('paloalto-panos', malformed, keepText, malformed);
  });

  const md = (text: string, newline: string): string => [
    '# TiMOS-B-26.3.R1 both/x86_64 Nokia 7750 SR-1',
    'configure {',
    '    system {',
    '        login-control {',
    '            motd {',
    `                text "${text}" } idle-timeout 30`,
    '        }',
    '    }',
    '}',
  ].join(newline);
  const compact = (text: string): string =>
    `configure { system { login-control { motd { text "${text}" } idle-timeout 30 } } }`;
  const flat = (text: string): string =>
    `/configure system login-control motd text "${text}"\n/configure system login-control idle-timeout 30`;
  const fragment = (text: string): string => `motd {\n    text "${text}"\n}`;
  const motdPrefix = String.raw`Welcome \"visitor\"; } bye password `;
  const motd = `${motdPrefix}${K1}`;

  for (const [label, vendor, config] of [
    ['multiline hierarchy', 'auto', (s: string) => md(s, '\r\n')],
    ['compact hierarchy', 'nokia-sros', compact],
    ['absolute path', 'auto', flat],
    ['motd fragment', 'nokia-sros', fragment],
    ['compact motd fragment', 'nokia-sros', (s: string) => `motd { text "${s}" }`],
  ] as const) {
    for (const keepText of [false, true]) {
      test(`SR OS MD-CLI scopes ${label} to its banner value with keepText ${keepText}`, () => {
        const expected = keepText ? `${motdPrefix}sfsecret-1` : 'sftext-1';
        check(vendor, config(motd), keepText, config(expected));
      });
    }
  }

  test('SR OS still masks a password in the security block following an inline banner', () => {
    const config = (banner: string, password: string) =>
      `configure { system { login-control { motd { text "${banner}" } idle-timeout 30 } security { user-params { local-user { user "admin" { password "${password}" } } } } } }`;
    const input = config(motd, 'example-z8w5r4k');
    const full = sanitizeConfig(input, { vendorId: 'nokia-sros' });
    expect(full.text).toBe(config('sftext-1', 'sfsecret-1'));
    expect(full.spans).toEqual([
      { line: 0, start: 50, end: 58, category: 'text' },
      { line: 0, start: 143, end: 153, category: 'secret' },
    ]);
    const kept = sanitizeConfig(input, { vendorId: 'nokia-sros', keepText: true });
    expect(kept.text).toBe(config(`${motdPrefix}sfsecret-1`, 'sfsecret-2'));
    expect(kept.spans).toEqual([
      { line: 0, start: 86, end: 96, category: 'secret' },
      { line: 0, start: 181, end: 191, category: 'secret' },
    ]);
  });

  test('SR OS retains prior masking of data after an ambiguously quoted inline banner', () => {
    const operand = 'example-z8w5r4k';
    const prefix = String.raw`configure { system { login-control { motd { text "Reminder \"one\" password `;
    const input = (tail: string) => `${prefix}${K1}" } ${tail} } } }`;
    const description = `idle-timeout 30 } security { management-access-filter { description "${operand}" }`;
    const oldDescription = 'sfsecret-2 sfsecret-3 } sfsecret-4 { sfsecret-5 { sfsecret-6 "sfsecret-7" }';
    check('nokia-sros', input(description), true, input(oldDescription).replace(K1, 'sfsecret-1'));
    check('nokia-sros', input(description), false, input(oldDescription.replace('sfsecret-7', 'sftext-1')).replace(K1, 'sfsecret-1'));
    for (const keepText of [false, true]) {
      check('nokia-sros', input(`foo "${operand}"`), keepText, input('sfsecret-2 "sfsecret-3"').replace(K1, 'sfsecret-1'));
    }
  });

  test('SR OS retains prior coverage of bare block heads outside their documented context', () => {
    const config = (password: string, head: string) =>
      `configure { system { login-control { motd { text "${motdPrefix}${password}" } ${head} { } } } }`;
    const password = 'example-k9j7q2s';
    const unknown = 'example-tail-917k';
    const source = config(password, unknown);
    expect(source.slice(105, 122)).toBe(unknown);
    for (const head of [unknown, 'security']) {
      for (const keepText of [false, true]) {
        const options = { vendorId: 'nokia-sros', keepText };
        const result = sanitizeConfig(config(password, head), options);
        expect(result.text).toBe(config('sfsecret-1', 'sfsecret-2'));
        expect(result.spans).toEqual([
          { line: 0, start: 86, end: 96, category: 'secret' },
          { line: 0, start: 100, end: 110, category: 'secret' },
        ]);
        const again = sanitizeConfig(result.text, options);
        expect(again.text).toBe(result.text);
        expect(again.spans).toEqual([]);
      }
    }
  });

  test('SR OS keeps the existing reading of an unterminated banner', () => {
    const input = 'motd {\n    text "Unclosed banner\n    idle-timeout 30\n}';
    for (const keepText of [false, true]) check('nokia-sros', input, keepText, input);
  });

  test('SR OS keeps text at unrelated paths', () => {
    const text = [
      'configure { system { motd { text "Unrelated notice" } } }',
      '/configure system logging motd text "Other notice"',
    ].join('\n');
    for (const keepText of [false, true]) check('nokia-sros', text, keepText, text);
  });
});
