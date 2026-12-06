// Regression tests for false positives found by hand-reviewing the rules that
// decision 0002 point 4 flagged on the real-world corpus: newly
// exported rules firing on more than 20% of their vendor's device files.
// Each case is reduced from a corpus file.

import { describe, expect, test } from 'bun:test';
import {
    AristaEOSSchema,
    JuniperJunOSSchema,
    RuleEngine,
    SchemaAwareParser,
    VyOSSchema,
} from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { OspfNetworkBestPractice, VtyExecTimeout, VtyNoTelnet } from '../src/cisco/ios-rules';
import {
    EvpnConfigured,
    L3InterfaceIpAddress,
    LoggingRequired,
    ManagementApiHttps,
    NtpRequired as AristaNtpRequired,
    VxlanVniMappings,
} from '../src/arista/eos-rules';
import { JunosInterfaceDescription, JunosPolicyAction } from '../src/juniper/junos-rules';
import { VyosInterfaceAddress, VyosNtpRequired } from '../src/vyos/vyos-rules';
import { countingTree, expectLinearWork } from '../../core/test/helpers/work-counter';

const run = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] => {
    const nodes = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
    return new RuleEngine().run(nodes, [rule]).filter((r) => r.ruleId === rule.id);
};
const failures = (rule: IRule, config: string, vendor?: VendorSchema) =>
    run(rule, config, vendor).filter((r) => !r.passed);

describe('Cisco IOS', () => {
    test('NET-MGMT-003: no exec-timeout line means the IOS default of 10 minutes', () => {
        expect(failures(VtyExecTimeout, 'line vty 0 4\n login local\n')).toEqual([]);
        expect(failures(VtyExecTimeout, 'line vty 0 4\n exec-timeout 0 0\n')).toHaveLength(1);
        expect(failures(VtyExecTimeout, 'line vty 0 4\n exec-timeout 60 0\n')).toHaveLength(1);
    });

    test('NET-MGMT-001: a missing transport input is a warning; explicit Telnet stays an error', () => {
        const missing = failures(VtyNoTelnet, 'line vty 0 4\n login local\n');
        expect(missing.map((r) => r.level)).toEqual(['warning']);
        const telnet = failures(VtyNoTelnet, 'line vty 0 4\n transport input telnet ssh\n');
        expect(telnet.map((r) => r.level)).toEqual(['error']);
    });

    test('NET-OSPF-001: a network statement covering an interface subnet is not reported', () => {
        const config = `interface GigabitEthernet0/0
 ip address 1.0.1.1 255.255.255.0
router ospf 1
 network 1.0.0.0 0.255.255.255 area 0
`;
        expect(failures(OspfNetworkBestPractice, config)).toEqual([]);
        const dead = config.replace('network 1.0.0.0 0.255.255.255', 'network 9.0.0.0 0.255.255.255');
        expect(failures(OspfNetworkBestPractice, dead)).toHaveLength(1);
    });
});

describe('Arista EOS', () => {
    test('ARI-SYS-002: other ntp lines do not hide a configured server; missing server reported once', () => {
        const ok = 'ntp local-interface vrf MGMT Management1\nntp server vrf MGMT 10.0.0.1 prefer\n';
        expect(failures(AristaNtpRequired, ok, AristaEOSSchema)).toEqual([]);
        const missing = 'hostname sw1\nntp local-interface vrf MGMT Management1\nntp authenticate\n';
        expect(failures(AristaNtpRequired, missing, AristaEOSSchema)).toHaveLength(1);
    });

    test('ARI-SYS-003: other logging lines do not hide a configured host; missing host reported once', () => {
        const ok = 'logging buffered 10000\nlogging host 10.0.0.9\nlogging format timestamp high-resolution\n';
        expect(failures(LoggingRequired, ok, AristaEOSSchema)).toEqual([]);
        const missing = 'hostname sw1\nlogging buffered 10000\nlogging console errors\n';
        expect(failures(LoggingRequired, missing, AristaEOSSchema)).toHaveLength(1);
    });

    // Each matching line scanned every top-level line: 2.1 s for 10,000 lines.
    test('ARI-SYS-002, ARI-SYS-003: linear in the number of ntp and logging lines', () => {
        const cases: [IRule, string, string, string][] = [
            [AristaNtpRequired, 'ntp trusted-key', 'ntp server 10.0.0.1', 'ntp authenticate'],
            [LoggingRequired, 'logging level', 'logging host 10.0.0.9', 'logging buffered 10000'],
        ];
        for (const [rule, line, present, other] of cases) {
            for (const [last, failed] of [[present, 0], [other, 1]] as const) {
                // Tree reads at 2,500 and 10,000 lines; results at 10,000.
                let results: RuleResult[] = [];
                expectLinearWork((n) => {
                    const config = ['hostname sw1', ...Array.from({ length: n }, (_, i) => `${line} ${i}`), last].join('\n');
                    const counted = countingTree(new SchemaAwareParser({ vendor: AristaEOSSchema }).parse(config));
                    results = new RuleEngine().run(counted.nodes, [rule]);
                    return counted.reads();
                }, 2_500);
                expect(results.filter((r) => !r.passed)).toHaveLength(failed);
                // Judged once for the whole configuration.
                expect(results).toHaveLength(1);
            }
        }
    }, 30_000);

    test('ARI-BGP-002: BGP without VXLAN does not need EVPN', () => {
        expect(failures(EvpnConfigured, 'router bgp 65001\n   neighbor 10.0.0.1 remote-as 65000\n', AristaEOSSchema)).toEqual([]);
        const vxlan = 'interface Vxlan1\n   vxlan source-interface Loopback1\n!\nrouter bgp 65001\n   router-id 10.0.0.1\n';
        expect(failures(EvpnConfigured, vxlan, AristaEOSSchema)).toHaveLength(1);
    });

    test('ARI-BGP-002: EVPN found even when the parser does not nest it under router bgp', () => {
        // AVD output: "vlan 150" inside vlan-aware-bundle is parsed as a top-level section.
        const config = `interface Vxlan1
   vxlan source-interface Loopback1
!
router bgp 65104
   router-id 192.168.255.8
   vlan-aware-bundle Tenant_A
      rd 192.168.255.8:15005
      redistribute learned
      vlan 150
   !
   address-family evpn
      neighbor EVPN-OVERLAY-PEERS activate
`;
        expect(failures(EvpnConfigured, config, AristaEOSSchema)).toEqual([]);
    });

    test('ARI-VXLAN-002: "vxlan vlan <id> vni <vni>" and "vxlan vrf <name> vni <vni>" are mappings', () => {
        const config = `interface Vxlan1
   vxlan source-interface Loopback1
   vxlan vlan 150 vni 10150
   vxlan vrf Tenant_A vni 15005
`;
        expect(failures(VxlanVniMappings, config, AristaEOSSchema)).toEqual([]);
    });

    test('ARI-INT-002: "ip address virtual" and IPv6 addresses count as an address', () => {
        const config = 'interface Vlan150\n   vrf Tenant_A\n   ip address virtual 10.1.40.1/24\n';
        expect(failures(L3InterfaceIpAddress, config, AristaEOSSchema)).toEqual([]);
        const ipv6 = 'interface Loopback0\n   ipv6 address 2001:db8:1:1::1/64\n';
        expect(failures(L3InterfaceIpAddress, ipv6, AristaEOSSchema)).toEqual([]);
        expect(failures(L3InterfaceIpAddress, 'interface Vlan151\n   vrf Tenant_A\n', AristaEOSSchema)).toHaveLength(1);
    });

    test('ARI-API-001: no protocol line means the HTTPS default', () => {
        const config = 'management api http-commands\n   no shutdown\n';
        expect(failures(ManagementApiHttps, config, AristaEOSSchema)).toEqual([]);
    });
});

describe('Juniper Junos', () => {
    test('JUN-IF-001: interface references inside security zones are not interface definitions', () => {
        const config = `security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
            }
        }
    }
}
interfaces {
    ge-0/0/1 {
        description "LAN";
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}`;
        expect(failures(JunosInterfaceDescription, config, JuniperJunOSSchema)).toEqual([]);
    });

    test('JUN-POL-001: "then accept" without terms is an explicit action', () => {
        const config = `set policy-options policy-statement EXPORT-DIRECT from protocol direct
set policy-options policy-statement EXPORT-DIRECT then accept
`;
        expect(failures(JunosPolicyAction, config, JuniperJunOSSchema)).toEqual([]);
        const none = 'set policy-options policy-statement EMPTY from protocol direct\n';
        expect(failures(JunosPolicyAction, none, JuniperJunOSSchema)).toHaveLength(1);
    });
});

describe('VyOS', () => {
    test('VYOS-SYS-002: VyOS 1.4+ "service ntp" counts as NTP', () => {
        const config = `system {
    host-name vyos
}
service {
    ntp {
        server time1.vyos.net {
        }
    }
}`;
        expect(failures(VyosNtpRequired, config, VyOSSchema)).toEqual([]);
    });

    test('VYOS-IF-002: VLAN parents and bond/bridge members need no address of their own', () => {
        const config = `interfaces {
    bonding bond0 {
        address "10.0.0.1/24"
        member {
            interface eth2
        }
    }
    bridge br0 {
        address "10.0.1.1/24"
        member {
            interface eth3 {
            }
        }
    }
    ethernet eth0 {
        vif 203 {
            address "172.18.203.10/24"
        }
    }
    ethernet eth1 {
        bond-group bond0
    }
    ethernet eth2 {
    }
    ethernet eth3 {
    }
    ethernet eth4 {
        description "unaddressed"
    }
}`;
        const messages = failures(VyosInterfaceAddress, config, VyOSSchema).map((r) => r.message);
        expect(messages).toEqual(['Interface "eth4" has no address configured.']);
    });
});
