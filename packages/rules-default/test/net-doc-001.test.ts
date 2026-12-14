import { describe, expect, test } from 'bun:test';
import {
  SchemaAwareParser,
  RuleEngine,
  CiscoIOSSchema,
  JuniperJunOSSchema,
  NokiaSROSSchema,
  VyOSSchema,
} from '@sentriflow/core';
import type { VendorSchema } from '@sentriflow/core';
import { InterfaceDescriptionRequired } from '../src/common/network-rules';
import { InterfaceDescriptionRequired as NokiaInterfaceDescriptionRequired } from '../src/nokia/sros-rules';

const engine = new RuleEngine();

/** Node ids NET-DOC-001 fails on. */
const flagged = (vendor: VendorSchema, config: string): string[] =>
  engine
    .run(new SchemaAwareParser({ vendor }).parse(config), [InterfaceDescriptionRequired])
    .filter((r) => !r.passed)
    .map((r) => r.nodeId);

describe('NET-DOC-001 judges interface definitions only', () => {
  test('only the front-panel port needs a description alongside app-hosting ports', () => {
    const config = [
      'interface AppGigabitEthernet1/0/1',
      ' no shutdown',
      'interface appgigabitethernet2/0/1',
      ' no shutdown',
      'interface GigabitEthernet1/0/1',
      ' no shutdown',
    ].join('\n');
    expect(flagged(CiscoIOSSchema, config)).toEqual(['interface GigabitEthernet1/0/1']);
  });

  test('VyOS: interface references in VRRP and OSPF are not definitions', () => {
    const config = `interfaces {
    ethernet eth0 {
        vif 11 {
            address 192.0.68.2/27
        }
    }
}
high-availability {
    vrrp {
        group 11-4 {
            interface eth0.11
            priority 200
            virtual-address 192.0.68.1/27
            vrid 4
        }
    }
}
protocols {
    ospf {
        interface eth0.11 {
            network point-to-point
            cost 10
        }
    }
}
`;
    expect(flagged(VyOSSchema, config)).toEqual([]);
  });

  test('Junos: interface references under protocols and system services', () => {
    const config = `set system host-name as1border1
set system services web-management http interface fe-0/0/0.0
set interfaces fe-0/0/0 unit 0 family inet address 1.0.1.1/24
set protocols ospf area 0.0.0.1 interface lo0.0
set protocols ospf area 0.0.0.1 interface fe-0/0/0.0
set protocols lldp interface fe-0/0/0
`;
    expect(flagged(JuniperJunOSSchema, config)).toEqual([]);
  });

  test('Nokia: no interface is judged; NOKIA-IF-001 owns router and service interfaces', () => {
    const config = `configure
    router
        interface "system"
            address 10.255.0.1/32
        exit
        interface "to-core"
            address 10.0.0.1/31
            port 1/1/1
        exit
        ospf
            area 0.0.0.0
                interface "to-core"
                    interface-type point-to-point
                    hello-interval 1
                    dead-interval 3
                    mtu 1978
                    metric 100
                    bfd-enable remain-down-on-failure
                    no shutdown
                exit
            exit
        exit
        pim
            interface "to-core"
            exit
        exit
        ldp
            interface-parameters
                interface "to-core" dual-stack
                    ipv4
                        local-lsr-id interface
                    exit
                exit
            exit
        exit
    exit
    service
        vprn 100 customer 1 create
            interface "cust-a" create
                address 10.1.0.1/24
            exit
        exit
    exit
exit
`;
    expect(flagged(NokiaSROSSchema, config)).toEqual([]);
    // One finding per undocumented interface, from NOKIA-IF-001; none on `system`
    const findings = engine
      .run(new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(config), [
        InterfaceDescriptionRequired,
        NokiaInterfaceDescriptionRequired,
      ])
      .filter((r) => !r.passed)
      .map((r) => `${r.ruleId} ${r.nodeId}`);
    expect(findings).toEqual(['NOKIA-IF-001 interface "to-core"', 'NOKIA-IF-001 interface "cust-a" create']);
  });

  test('Cisco: top-level interfaces are judged, IOS XR protocol references are not', () => {
    const config = `interface GigabitEthernet0/0/0/0
 ipv4 address 10.0.0.1 255.255.255.252
!
router ospf 1
 area 0
  interface GigabitEthernet0/0/0/0
   network point-to-point
   cost 10
  !
 !
!
router isis CORE
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
  !
 !
!
`;
    expect(flagged(CiscoIOSSchema, config)).toEqual(['interface GigabitEthernet0/0/0/0']);
  });
});
