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
