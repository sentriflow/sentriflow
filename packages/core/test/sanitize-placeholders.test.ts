import { describe, expect, test } from 'bun:test';
import { Placeholders, isOwnPlaceholder } from '../src/sanitize/placeholders';
import { SANITIZE_CATEGORIES, SanitizeError } from '../src/sanitize/types';

describe('Placeholders', () => {
  test('plain placeholders are stable, distinct and numbered from 1', () => {
    const p = new Placeholders('');
    expect(p.plain('secret', 'Hunter2xyz')).toBe('sfsecret-1');
    expect(p.plain('secret', 'Other9abc')).toBe('sfsecret-2');
    expect(p.plain('secret', 'Hunter2xyz')).toBe('sfsecret-1');
    expect(p.plain('account', 'bob')).toBe('sfuser-1');
    expect(p.plain('serial', '9ABCDEF1234')).toBe('SFSERIAL-1');
    expect(p.plain('snmp-community', 'c0mm')).toBe('sfcommunity-1');
    expect(p.plain('name', 'core-sw1')).toBe('sfhost-1');
    expect(p.plain('text', 'Rack 4')).toBe('sftext-1');
    expect(p.plain('token', 'Ab1'.repeat(10))).toBe('sftoken-1');
  });

  test('existing placeholders are kept and their numbers reserved', () => {
    const p = new Placeholders('password sfsecret-4');
    expect(p.plain('secret', 'sfsecret-4')).toBe('sfsecret-4');
    expect(p.plain('secret', 'New1value')).toBe('sfsecret-5');
    expect(p.plain('secret', '<removed>')).toBe('<removed>');
    expect(p.counts().secret).toBe(1);
  });

  test('a secret shaped like a placeholder gets a fixed form of that shape, numbered with the secrets', () => {
    const p = new Placeholders('password sfsecret-4 key $SF_SECRET_6 other <sf-secret-2>');
    expect(p.shaped('secret', '$WINTER_2024')).toBe('$SF_SECRET_7');
    expect(p.shaped('secret', '<anything at all>')).toBe('<sf-secret-8>');
    expect(p.shaped('secret', 'xxxx')).toBe('$SF_SECRET_9');
    expect(p.shaped('snmp-community', 'removed')).toBe('$SF_SECRET_10');
    expect(p.shaped('secret', '****************')).toBe('$SF_SECRET_11');
    expect(p.plain('secret', 'New1value')).toBe('sfsecret-12');
    // stable, and its own output is kept
    expect(p.shaped('secret', '$WINTER_2024')).toBe('$SF_SECRET_7');
    expect(p.shaped('secret', '$SF_SECRET_7')).toBe('$SF_SECRET_7');
    expect(p.shaped('secret', '<sf-secret-8>')).toBe('<sf-secret-8>');
    for (const own of ['$SF_SECRET_7', '<sf-secret-8>', '$SF_SECRET_123456789']) expect(isOwnPlaceholder(own)).toBe(true);
    for (const other of ['$SF_SECRET_', '$SF_SECRET_1x', '<sf-secret-1', '<sf-secret->', '$SF_SECRET_1234567890', '$sf_secret_1']) expect(isOwnPlaceholder(other)).toBe(false);
    expect(p.counts().secret).toBe(5);
    expect(p.counts()['snmp-community']).toBe(1);
  });

  test('a value that is the same in two categories is two values', () => {
    const p = new Placeholders('');
    expect(p.plain('account', 'bob')).toBe('sfuser-1');
    expect(p.plain('name', 'bob')).toBe('sfhost-1');
  });

  test('counts cover every category and count distinct values only', () => {
    const p = new Placeholders('');
    p.plain('account', 'a');
    p.plain('account', 'a');
    p.plain('account', 'b');
    const counts = p.counts();
    expect(Object.keys(counts)).toEqual([...SANITIZE_CATEGORIES]);
    expect(counts.account).toBe(2);
    expect(counts.ipv4).toBe(0);
  });

  test('address categories have no plain form', () => {
    const p = new Placeholders('');
    // @ts-expect-error the type already refuses an address category
    expect(() => p.plain('ipv4', '1.2.3.4')).toThrow(SanitizeError);
    // @ts-expect-error see above
    expect(() => p.plain('mac', '00:11:22:33:44:55')).toThrow(/addresses have no plain placeholder/);
  });

  test('blobs keep their scheme and no input character', () => {
    const p = new Placeholders('');
    expect(p.blob('$1$abcdefgh$ijklmnopqrstuvwxyzABCD')).toMatch(/^\$1\$SFsf[./A-Za-z0-9]{4}\$[./A-Za-z0-9]{22}$/);
    expect(p.blob('$9$abcDEFghiJKL')).toMatch(/^\$9\$SFsf[A-Za-z0-9./-]{12}$/);
    expect(p.blob('0822455D0A16')).toMatch(/^5f5f5f5f[0-9A-F]{8}$/i);
    expect(p.blob(p.blob('0822455D0A16'))).toBe(p.blob('0822455D0A16'));
    expect(isOwnPlaceholder('sftoken-12')).toBe(true);
    expect(isOwnPlaceholder(p.blob('$1$abcdefgh$ijklmnopqrstuvwxyzABCD'))).toBe(true);
    expect(isOwnPlaceholder('hunter2')).toBe(false);
  });

  test('blobs of the other schemes', () => {
    const p = new Placeholders('');
    const sha512 = `$6$rounds=5000$saltsalt$${'a'.repeat(86)}`;
    const six = p.blob(sha512);
    expect(six.startsWith('$6$rounds=5000$SFsf')).toBe(true);
    expect(six.length).toBe(sha512.length);
    expect(p.blob('$2y$10$' + 'b'.repeat(53))).toMatch(/^\$2y\$10\$SFsf[./A-Za-z0-9]{49}$/);
    expect(p.blob('ENC aGVsbG8gd29ybGQ=')).toMatch(/^ENC SFsf[A-Za-z0-9+/]{12}$/);
    expect(p.blob('%^%#abcdefghijklmnopqrstuvwxyz%^%#')).toMatch(/^%\^%#SFsf[A-Za-z0-9+/]{12}%\^%#$/);
    expect(p.blob('7 0822455D0A16')).toMatch(/^7 5f5f5f5f[0-9A-F]{8}$/);
    expect(p.blob('0x' + 'ab'.repeat(8))).toMatch(/^0x5f5f5f5f[0-9A-F]{8}$/);
    expect(p.blob('5f4dcc3b5aa765d61d8327deb882cf99')).toMatch(/^5f5f5f5f[0-9A-F]{24}$/);
    for (const v of [sha512, 'ENC aGVsbG8gd29ybGQ=']) expect(p.blob(p.blob(v))).toBe(p.blob(v));
  });

  test('blobs are stable and distinct, and never echo the input', () => {
    const p = new Placeholders('');
    const a = p.blob('$1$aaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb');
    const b = p.blob('$1$cccccccc$dddddddddddddddddddddd');
    expect(a).not.toBe(b);
    expect(p.blob('$1$aaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb')).toBe(a);
    expect(p.counts().secret).toBe(2);
    expect(a).not.toContain('bbbbbbbb');
    expect(p.blob('<removed>')).toBe('<removed>');
  });

  test('a blob of an unknown shape falls back to a plain secret', () => {
    const p = new Placeholders('');
    expect(p.blob('not a scheme!')).toBe('sfsecret-1');
  });

  test('every blob is recognised as a placeholder again, including short bodies', () => {
    const p = new Placeholders('');
    const values = [
      `$5$abcd$${'h'.repeat(43)}`,
      '$1$ab$cdef',
      '$1$ab$cd',
      '-AQ==abcd',
      '-AQ==ab',
      '$1$abcdefgh$ijklmnopqrstuvwxyzABCD',
      `$6$rounds=5000$saltsalt$${'a'.repeat(86)}`,
      `$2y$10$${'b'.repeat(53)}`,
      '$9$abcDEFghiJKL',
      'ENC aGVsbG8gd29ybGQ=',
      '%^%#abcdefghijklmnopqrstuvwxyz%^%#',
      '7 0822455D0A16',
      '0x' + 'ab'.repeat(8),
      '0x' + 'ab',
      '0822455D0A16',
      '5f4dcc3b5aa765d61d8327deb882cf99',
    ];
    for (const v of values) {
      const out = p.blob(v);
      expect(isOwnPlaceholder(out)).toBe(true);
      expect(p.blob(out)).toBe(out);
    }
  });

  test('only known scheme ids are kept; any other text between dollars is replaced', () => {
    const p = new Placeholders('');
    const out = p.blob('$word$1$abcdefgh');
    expect(out).not.toContain('word');
    expect(out).toBe('sfsecret-1');
    expect(p.blob('$hunter$abcdefgh')).not.toContain('hunter');
    expect(p.blob('$sha512$saltsalt$hashhashhashhash')).toMatch(/^\$sha512\$SFsf/);
  });

  test('storage words are kept and reversible encodings get a fixed body', () => {
    const p = new Placeholders('');
    expect(p.blob('7 0822455D0A16')).toMatch(/^7 5f5f5f5f[0-9A-F]{8}$/);
    expect(p.blob('7 ' + 'AB'.repeat(16))).toMatch(/^7 5f5f5f5f[0-9A-F]{8}$/); // 32 hex is not a hash here
    expect(p.blob('7 ' + 'AB'.repeat(32))).toMatch(/^7 5f5f5f5f[0-9A-F]{8}$/);
    expect(p.blob('7\t0822455D0A16')).toMatch(/^7\t5f5f5f5f[0-9A-F]{8}$/);
    expect(p.blob('ENC aGVsbG8gd29ybGQ=')).toMatch(/^ENC SFsf[A-Za-z0-9+/]{12}$/);
    expect(p.blob('ENC ' + 'Ab1+'.repeat(20))).toMatch(/^ENC SFsf[A-Za-z0-9+/]{12}$/);
  });

  test('a collision that cannot be resolved falls back to a plain secret, never loops', () => {
    const p = new Placeholders('');
    expect(p.blob('-AQ==abcd')).toBe('-AQ==SFsf'); // the whole output space is one value
    expect(p.blob('-AQ==wxyz')).toBe('sfsecret-1');
  });
});
