// packages/rules-default/test/selector-whitespace.test.ts
// Rules match statements written with repeated spaces between the words of
// their selector.

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema } from '@sentriflow/core';
import {
  SnmpNoDefaultCommunity,
  CiscoSnmpv3AuthPriv,
  BgpRouterId,
  CiscoBgpLogNeighborChanges,
  VtyNoTelnet,
} from '../src/cisco/ios-rules';
import { InterfaceDescriptionRequired } from '../src/common/network-rules';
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

describe('rules read respaced child statements', () => {
  const asWritten = 'router bgp 65000\n bgp router-id 192.0.2.1\n bgp log-neighbor-changes\n';
  const respaced = 'router  bgp 65000\n bgp  router-id 192.0.2.1\n bgp  log-neighbor-changes\n';

  test('NET-ROUTE-006 sees a respaced bgp router-id', () => {
    expect(failures(BgpRouterId, asWritten, CiscoIOSSchema)).toHaveLength(0);
    expect(failures(BgpRouterId, respaced, CiscoIOSSchema)).toHaveLength(0);
    expect(failures(BgpRouterId, respaced.replace(/ {2}/g, '\t'), CiscoIOSSchema)).toHaveLength(0);
  });

  test('CISCO-BGP-005 sees a respaced bgp log-neighbor-changes', () => {
    expect(failures(CiscoBgpLogNeighborChanges, asWritten, CiscoIOSSchema)).toHaveLength(0);
    expect(failures(CiscoBgpLogNeighborChanges, respaced, CiscoIOSSchema)).toHaveLength(0);
  });

  test('NET-MGMT-001 sees a respaced transport input', () => {
    expect(failures(VtyNoTelnet, 'line vty 0 4\n transport input ssh\n', CiscoIOSSchema)).toHaveLength(0);
    expect(failures(VtyNoTelnet, 'line\tvty 0 4\n transport\tinput ssh\n', CiscoIOSSchema)).toHaveLength(0);
    expect(failures(VtyNoTelnet, 'line vty 0 4\n transport  input ssh\n', CiscoIOSSchema)).toHaveLength(0);
  });

  test('NET-DOC-001 judges an interface whose header holds a tab', () => {
    expect(failures(InterfaceDescriptionRequired, 'interface\tGi1\n ip address 192.0.2.1 255.255.255.0\n', CiscoIOSSchema)).toHaveLength(1);
    expect(failures(InterfaceDescriptionRequired, 'interface\tGi1\n description Uplink\n', CiscoIOSSchema)).toHaveLength(0);
  });
});
