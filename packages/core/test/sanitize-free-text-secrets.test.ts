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
