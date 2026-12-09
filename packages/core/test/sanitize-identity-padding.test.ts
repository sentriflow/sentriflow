// packages/core/test/sanitize-identity-padding.test.ts
//
// A user name that ends in base64 padding (`==`) is an identity value like any other: wherever it stands
// as another setting's value, the sanitiser replaces it, in both modes.

import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src';

describe('sanitizeConfig: names ending in base64 padding', () => {
  test('a RouterOS user name ending in base64 padding is replaced wherever it stands', () => {
    const input = '/user add name=exampleadminq== group=full\n/system logging action add name=x remote=exampleadminq==\n';
    for (const keepText of [false, true]) {
      const lines = sanitizeConfig(input, { vendorId: 'mikrotik-routeros', keepText }).text.split('\n');
      const first = lines[0] ?? '';
      const second = lines[1] ?? '';
      // line 1 names the placeholder, line 2 holds the same one and nothing of the name
      const placeholder = /name=(\S+) group=full/.exec(first)?.[1];
      expect({ keepText, line: first, placeholder: placeholder !== undefined && !placeholder.includes('exampleadminq') }).toEqual({
        keepText,
        line: first,
        placeholder: true,
      });
      expect({ keepText, shows: second.includes('exampleadminq') }).toEqual({ keepText, shows: false });
      expect({ keepText, holds: second.includes(placeholder ?? '\u0000') }).toEqual({ keepText, holds: true });
    }
  });
});
