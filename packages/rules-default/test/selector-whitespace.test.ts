// packages/rules-default/test/selector-whitespace.test.ts
// Rules match statements written with repeated spaces between the words of
// their selector.

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema } from '@sentriflow/core';
import { SnmpNoDefaultCommunity, CiscoSnmpv3AuthPriv } from '../src/cisco/ios-rules';
import { failures } from './helpers/rule-test';

describe('selectors ignore repeated whitespace', () => {
  test('NET-SNMP-002 reads a community line with a double space', () => {
    const found = failures(SnmpNoDefaultCommunity, 'snmp-server  community public RO\n', CiscoIOSSchema);
    expect({ fail: found.length, level: found[0]?.level }).toEqual({ fail: 1, level: 'error' });
  });

  test('CISCO-SNMP-003 reads a group line with a double space', () => {
    const found = failures(CiscoSnmpv3AuthPriv, 'snmp-server  group G v3 noauth\n', CiscoIOSSchema);
    expect(found.map((r) => r.level)).toEqual(['warning']);
  });
});
