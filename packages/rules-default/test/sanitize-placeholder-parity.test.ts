// The sanitiser's placeholders must not be placeholders to the rules (a rule skips such a value), and
// the rules' isPlaceholderSecret must be the one list the sanitiser keeps (core's isPlaceholderValue).
// The sanitiser lives in core and is not exported until the sanitizeConfig task (gecko#60).

import { expect, test } from 'bun:test';
import { isPlaceholderValue } from '@sentriflow/core';
import { Placeholders } from '../../core/src/sanitize/placeholders';
import { SANITIZE_CATEGORIES } from '../../core/src/sanitize/types';
import type { SanitizeCategory } from '../../core/src/sanitize/types';
import { isPlaceholderSecret } from '../src/common/secret-storage';

type Plain = Exclude<SanitizeCategory, 'ipv4' | 'ipv6' | 'mac'>;
const plainCategories = SANITIZE_CATEGORIES.filter((c): c is Plain => c !== 'ipv4' && c !== 'ipv6' && c !== 'mac');

test('no generated placeholder is a placeholder to the rules', () => {
  const p = new Placeholders('');
  for (const category of plainCategories) {
    for (let i = 0; i < 12; i++) expect(isPlaceholderSecret(p.plain(category, `Value-${category}-${i}`))).toBe(false);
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

test('a secret that was shaped like a placeholder stays one to the rules', () => {
  const p = new Placeholders('');
  for (const v of ['<removed>', '{{ secret }}', '${VAR}', '$WINTER_2024', '******', 'xxxx', 'redacted', '%CENSORED%']) {
    expect(isPlaceholderSecret(v)).toBe(true);
    const out = p.shaped('secret', v);
    expect(out).not.toBe(v);
    expect(isPlaceholderSecret(out)).toBe(true);
  }
});

test('the rules and the sanitiser share one placeholder list', () => {
  const p = new Placeholders('');
  const samples = ['<removed>', '{{ secret }}', '{%}', '{% x %}', '${VAR}', '$VAR', '******', 'xxxx', 'redacted', '%CENSORED%', '', ' ', 'hunter2', 'xx', '$1$abc', '${A}B', '<a<b>'];
  for (const v of samples) {
    expect(isPlaceholderSecret(v)).toBe(isPlaceholderValue(v));
    if (isPlaceholderValue(v)) expect(p.plain('secret', v)).toBe(v);
    else expect(p.plain('secret', v)).not.toBe(v);
  }
});
