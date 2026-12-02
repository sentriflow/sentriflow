// packages/vscode/test/format-selectors.test.ts

import { describe, expect, test } from 'bun:test';
import { formatSelectors } from '../src/utils/helpers';

describe('formatSelectors', () => {
  test('joins selector and selectors', () => {
    expect(formatSelectors({ selector: 'service', selectors: ['ip finger', 'boot network'] })).toBe(
      'service, ip finger, boot network'
    );
    expect(formatSelectors({ selectors: ['service', 'ip finger'] })).toBe('service, ip finger');
    expect(formatSelectors({ selector: 'interface' })).toBe('interface');
  });

  test('says (none) for a rule that runs on every node', () => {
    expect(formatSelectors({})).toBe('(none)');
    expect(formatSelectors({ selectors: [] })).toBe('(none)');
  });
});
