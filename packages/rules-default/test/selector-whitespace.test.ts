// packages/rules-default/test/selector-whitespace.test.ts
// Rules match statements written with repeated spaces between the words of
// their selector.

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema, RuleEngine, SchemaAwareParser, getVendor } from '@sentriflow/core';
import type { IRule, VendorSchema } from '@sentriflow/core';
import {
  SnmpNoDefaultCommunity,
  CiscoSnmpv3AuthPriv,
  BgpRouterId,
  CiscoBgpLogNeighborChanges,
  VtyNoTelnet,
  NoHttpServer,
  EnableSecretStrong,
  CiscoSecretStorage,
} from '../src/cisco/ios-rules';
import { CumulusBgpRouterId, CumulusBgpNeighbors } from '../src/cumulus/cumulus-rules';
import { AntivirusProfileRequired } from '../src/fortinet/fortigate-rules';
import { VtyAaaRequired } from '../src/huawei/vrp-rules';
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
  const asWritten = 'router bgp 65000\n bgp router-id 192.0.2.1\n bgp log-neighbor-changes\nlogging host 192.0.2.10\n';
  const respaced = 'router  bgp 65000\n bgp  router-id 192.0.2.1\n bgp  log-neighbor-changes\nlogging  host  192.0.2.10\n';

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

describe('respaced text gets the results of the text as written', () => {
  /** Every inner space of each line replaced by `sep`; indentation is kept. */
  const respace = (text: string, sep: string): string =>
    text
      .split('\n')
      .map((line) => {
        const indent = /^\s*/.exec(line)?.[0] ?? '';
        return indent + line.slice(indent.length).replace(/ /g, sep);
      })
      .join('\n');
  const results = (rule: IRule, text: string, vendor: VendorSchema): string =>
    JSON.stringify(new RuleEngine().run(new SchemaAwareParser({ vendor }).parse(text), [rule]));
  const cases: Array<[string, IRule, string, VendorSchema]> = [
    ['NET-MGMT-005', NoHttpServer, 'ip http server\nip http secure-server\n', CiscoIOSSchema],
    ['NET-AAA-003', EnableSecretStrong, 'enable password 0 S3cret-Example\n', CiscoIOSSchema],
    ['CISCO-SEC-001', CiscoSecretStorage, 'crypto keyring KR1\n pre-shared-key address 192.0.2.9 key S3cret-Example\n', CiscoIOSSchema],
    ['CUM-BGP-001', CumulusBgpRouterId, 'router bgp 65000 vrf VRF1\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 65001\n', getVendor('cumulus-linux')],
    ['CUM-BGP-002', CumulusBgpNeighbors, 'router bgp 65000\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 65001\n', getVendor('cumulus-linux')],
    ['HUAWEI-VTY-001', VtyAaaRequired, 'user-interface vty 0 4\n authentication-mode aaa\n protocol inbound ssh\n', getVendor('huawei-vrp')],
    ['FGT-PROF-001', AntivirusProfileRequired, 'config antivirus profile\n    edit "default"\n        set comment "Scan files"\n    next\nend\n', getVendor('fortinet-fortigate')],
  ];
  for (const [id, rule, text, vendor] of cases) {
    test(`${id} on ${JSON.stringify(text.split('\n')[1] ?? text)}`, () => {
      const asWritten = results(rule, text, vendor);
      expect(JSON.parse(asWritten)).not.toEqual([]);
      for (const sep of ['  ', '\t', ' \t ']) expect(results(rule, respace(text, sep), vendor)).toBe(asWritten);
    });
  }
});
