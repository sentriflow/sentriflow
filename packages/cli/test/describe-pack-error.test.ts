import { describe, expect, test } from 'bun:test';
import { describePackError } from '../src/config';

describe('describePackError', () => {
  test('keeps legitimate messages containing " at "', () => {
    expect(describePackError(new Error('Invalid rule at index 3: missing id'))).toBe(
      'Invalid rule at index 3: missing id'
    );
    expect(describePackError(new Error('Unexpected token at position 12'))).toBe(
      'Unexpected token at position 12'
    );
  });

  test('strips stack frames', () => {
    const msg = 'boom\n    at load (/a/b/pack.js:1:2)\n    at /a/b/c.js:3:4';
    expect(describePackError(new Error(msg))).toBe('boom');
  });

  test('strips inline frames and absolute paths', () => {
    expect(describePackError(new Error('failed at /home/u/x/pack.js:10:5'))).toBe('failed');
    expect(describePackError(new Error('cannot read /home/u/x/pack.js'))).toBe(
      'cannot read pack.js'
    );
  });

  test('non-errors and empty messages fall back', () => {
    expect(describePackError('x')).toBe('Pack load failed');
    expect(describePackError(new Error(''))).toBe('Pack load failed');
  });
});
