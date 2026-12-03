// The sanitiser's placeholders must not match the rules' PLACEHOLDERS list (a rule skips such a value),
// and the sanitiser's own copy of that list must agree with the rules' exported isPlaceholderSecret.
// The sanitiser lives in core, which cannot import rules-default, so the check lives here (gecko#60).

import { expect, test } from 'bun:test';
import { Placeholders } from '../../core/src/sanitize/placeholders';
import { SANITIZE_CATEGORIES } from '../../core/src/sanitize/types';
import type { SanitizeCategory } from '../../core/src/sanitize/types';
import { isPlaceholderSecret } from '../src/common/secret-storage';

type Plain = Exclude<SanitizeCategory, 'ipv4' | 'ipv6' | 'mac'>;
const plainCategories = SANITIZE_CATEGORIES.filter((c): c is Plain => c !== 'ipv4' && c !== 'ipv6' && c !== 'mac');

test('no generated placeholder is a placeholder to the rules', () => {
  const p = new Placeholders('');
  for (const category of plainCategories) {
    for (let i = 0; i < 12; i++) {
      const out = p.plain(category, `Value-${category}-${i}`);
      expect(isPlaceholderSecret(out)).toBe(false);
    }
  }
  const blobs = [
    '$1$abcdefgh$ijklmnopqrstuvwxyzABCD',
    '$5$saltsalt$' + 'a'.repeat(43),
    '$6$rounds=5000$saltsalt$' + 'a'.repeat(86),
    '$8$' + 's'.repeat(14) + '$' + 'h'.repeat(43),
    '$9$abcDEFghiJKL',
    '$2y$10$' + 'b'.repeat(53),
    'ENC aGVsbG8gd29ybGQ=',
    '%^%#abcdefghijklmnopqrstuvwxyz%^%#',
    '%$%$abcdefghijklmnopqrstuvwxyz%$%$',
    '@%@%abcdefghijklmnopqrstuvwxyz@%@%',
    '-AQ==abcdefghijkl==',
    '0x' + 'ab'.repeat(8),
    '7 0822455D0A16',
    '0822455D0A16',
    '5f4dcc3b5aa765d61d8327deb882cf99',
  ];
  for (const v of blobs) expect(isPlaceholderSecret(p.blob(v))).toBe(false);
});

test('the sanitiser keeps exactly the values the rules treat as placeholders', () => {
  const p = new Placeholders('');
  const placeholders = ['<removed>', '<RADIUS_SECRET>', '{{ secret }}', '{% x %}', '${VAR}', '$VAR', '******', 'xxxx', 'XXX', 'redacted', 'Removed', 'hidden', 'sanitized', 'sanitised', '%CENSORED%', ''];
  const real = ['hunter2', '<a<b>', 'xx', '$1$abc', '$9$qwerty', 'redacted1', '%x%', '${A}B', 'sfsecret-x'];
  for (const v of placeholders) {
    expect(isPlaceholderSecret(v)).toBe(true);
    expect(p.plain('secret', v)).toBe(v);
  }
  for (const v of real) {
    expect(isPlaceholderSecret(v)).toBe(false);
    expect(p.plain('secret', v)).not.toBe(v);
  }
});
