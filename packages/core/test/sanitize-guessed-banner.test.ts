// The lines of a guessed banner (an unterminated banner whose first line holds
// only its delimiter) are also parsed as statements, so the sanitiser treats
// them as statements: their secrets are masked whether or not text is kept,
// exactly as when the banner's text was not guessed.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/index';

const IOS =
  'hostname R1\nbanner login ^C\nAuthorized only\nUsername admin password 0 S3cret-Example\n' +
  'Snmp-server community Example-Key-1 RW\nENABLE SECRET 5 $1$abcd$efghijklmnopqrstuvwxyz\n!\n';

const NXOS =
  'banner motd #\nNX-OS switch\nUsername admin password 0 S3cret-Example\n' +
  'Snmp-server community Example-Key-1 group network-admin\n';

const lines = (text: string, vendorId: string, keepText: boolean): string[] =>
  sanitizeConfig(text, { vendorId, keepText }).text.split('\n');

describe('sanitising the lines of a guessed banner', () => {
  for (const keepText of [false, true]) {
    test(`IOS, keepText ${keepText}: capitalised statements after the banner text keep their statement and lose their secrets`, () => {
      const out = lines(IOS, 'cisco-ios', keepText);
      expect(out).toEqual([
        'hostname sfhost-1',
        'banner login ^C',
        'Authorized only',
        'Username admin password 0 sfsecret-1',
        'Snmp-server community sfcommunity-1 RW',
        'ENABLE SECRET 5 $1$SFsf$uUSi4ofWyHyMb1lJrX.C6D',
        '!',
        '',
      ]);
      const text = out.join('\n');
      for (const secret of ['S3cret-Example', 'Example-Key-1', '$1$abcd$efghijklmnopqrstuvwxyz']) {
        expect(text).not.toContain(secret);
      }
    });

    test(`NX-OS, keepText ${keepText}: the statements are masked as statements`, () => {
      expect(lines(NXOS, 'cisco-nxos', keepText)).toEqual([
        'banner motd #',
        'NX-OS switch',
        'Username admin password 0 sfsecret-1',
        'Snmp-server community sfcommunity-1 group network-admin',
        '',
      ]);
    });
  }

  test('a terminated banner is still sanitised as banner text', () => {
    const text = 'banner login ^C\nAuthorized only\nUsername admin password 0 S3cret-Example\n^C\nhostname R1\n';
    expect(lines(text, 'cisco-ios', false).slice(0, 4)).toEqual(['banner login ^C', 'sftext-1', 'sftext-2', '^C']);
    expect(lines(text, 'cisco-ios', true).slice(0, 4)).toEqual([
      'banner login ^C',
      'Authorized only',
      'Username admin password 0 S3cret-Example',
      '^C',
    ]);
  });
});
