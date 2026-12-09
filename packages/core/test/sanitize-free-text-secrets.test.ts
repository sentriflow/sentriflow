// Free text that the sanitiser keeps (`keepText`) is still read for secrets: a secret written inside
// a banner is replaced and the rest of the text stays. A VyOS banner in the brace layout, with a quote
// inside its text, is replaced as one text in the default mode.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/index';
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
