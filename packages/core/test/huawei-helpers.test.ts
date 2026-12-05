// packages/core/test/huawei-helpers.test.ts

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, HuaweiVRPSchema } from '../src';
import { getIdleTimeout, getIdleTimeoutParts } from '../src/helpers/huawei';

const ui = (...lines: string[]) => {
  const ast = new SchemaAwareParser({ vendor: HuaweiVRPSchema }).parse(
    `user-interface vty 0 4\n${lines.map((l) => ` ${l}\n`).join('')}`
  );
  const node = ast[0];
  if (!node) throw new Error('no node');
  return node;
};

describe('getIdleTimeoutParts', () => {
  test('reads minutes and seconds', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 10 30'))).toEqual({ minutes: 10, seconds: 30 });
    expect(getIdleTimeoutParts(ui('idle-timeout 0 30'))).toEqual({ minutes: 0, seconds: 30 });
    expect(getIdleTimeoutParts(ui('idle-timeout 0 0'))).toEqual({ minutes: 0, seconds: 0 });
  });
  test('seconds default to 0', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 15'))).toEqual({ minutes: 15, seconds: 0 });
  });
  test('the last line counts', () => {
    expect(getIdleTimeoutParts(ui('idle-timeout 0 0', 'idle-timeout 5 0'))).toEqual({ minutes: 5, seconds: 0 });
  });
  test('none or not a number is undefined', () => {
    expect(getIdleTimeoutParts(ui('authentication-mode aaa'))).toBeUndefined();
    expect(getIdleTimeoutParts(ui('idle-timeout abc'))).toBeUndefined();
  });
  test('getIdleTimeout keeps returning the minutes of the first line', () => {
    expect(getIdleTimeout(ui('idle-timeout 7 20', 'idle-timeout 9 0'))).toBe(7);
    expect(getIdleTimeout(ui('authentication-mode aaa'))).toBeUndefined();
  });
});
