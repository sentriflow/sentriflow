// packages/rules-default/test/nokia-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import { SchemaAwareParser, NokiaSROSSchema, RuleEngine, MAX_LINE_LENGTH } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import {
  allNokiaRules,
  SystemNameRequired,
  SnmpConfigured,
  NtpRequired,
  PortDescriptionRequired,
  PortAdminStateRequired,
  InterfaceDescriptionRequired,
  InterfaceAddressRequired,
  BgpRouterIdRequired,
  BgpAdminStateRequired,
  BgpGroupDescriptionRequired,
  OspfAdminStateRequired,
  OspfAreaInterfaceRequired,
  ServiceCustomerRequired,
  VprnCustomerRequired,
  ServiceAdminStateRequired,
  ServiceSapRequired,
  SshEnabled,
  TelnetDisabled,
  LagDescriptionRequired,
  LagAdminStateRequired,
  LogConfigured,
  AaaWithTacacsRequired,
  SshV2Required,
  SnmpV3Required,
  NtpAuthenticationRequired,
  ManagementAccessFilterRequired,
  OspfAuthenticationRequired,
  IsisAuthenticationRequired,
  LdpAuthenticationRequired,
  RsvpAuthenticationRequired,
  BgpGracefulRestartRecommended,
  BgpAuthenticationRequired,
  BgpTtlSecurityRequired,
  BgpPrefixFilteringRequired,
  BgpMaxPrefixRequired,
  CpmFilterRequired,
  ProtocolProtectionRecommended,
  CpmFilterDefaultDrop,
  IpFilterRequired,
  UrpfRequired,
  VprnIsolationRequired,
  VprnGrtLeakingWarning,
  McLagAuthenticationRequired,
  BfdRecommended,
  SnmpTrapRequired,
  EventControlRequired,
  AccountingRequired,
  LagLacpRequired,
} from '../src/nokia/sros-rules';
import { countBuiltinWork, countingTree, expectLinearWork } from '../../core/test/helpers/work-counter';

const parseNokia = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: NokiaSROSSchema });
  return parser.parse(config);
};

/**
 * Runs `rule` on `build(n)` and `build(4 * n)` behind a counting tree, asserts
 * the tree reads grow linearly, and returns the results at `4 * n`.
 */
const linearRun = (rule: typeof SystemNameRequired, build: (n: number) => string, n: number): RuleResult[] => {
  let results: RuleResult[] = [];
  expectLinearWork((size) => {
    const counted = countingTree(parseNokia(build(size)));
    results = new RuleEngine().run(counted.nodes, [rule]);
    return counted.reads();
  }, n);
  return results;
};

const runRule = (rule: typeof SystemNameRequired, config: string) => {
  const ast = parseNokia(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

/** A configuration from the core parser's Nokia SR OS fixtures. */
const nokiaFixture = (name: string): string =>
  readFileSync(join(import.meta.dir, '../../core/test/fixtures/nokia-sros', name), 'utf8');
const MD_CLI_INFO = nokiaFixture('md-cli-info.txt');
const CLASSIC_DISPLAY = nokiaFixture('classic-display-config.txt');

/** Zero-based line numbers of the lines of `config` that start with `text` (after indentation). */
const linesStartingWith = (config: string, text: string): number[] =>
  config
    .split(/\r?\n/)
    .flatMap((line, i) => (line.trim().startsWith(text) ? [i] : []));

// ============================================================================
// System Rules Tests
// ============================================================================

describe('Nokia System Rules', () => {
  describe('NOKIA-SYS-001: System Name Required', () => {
    test('should process system name configuration', () => {
      const config = `configure {
    system {
        name "CORE-RTR-01"
    }
}`;
      const results = runRule(SystemNameRequired, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });

    test('does not judge the service-wide system context (MD-CLI)', () => {
      const config = `configure {
    service {
        system {
            bgp-auto-rd-range 192.0.2.1 comm-val 1 to 100
        }
    }
    system {
        name "PE1"
    }
}`;
      const results = runRule(SystemNameRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => r.message.startsWith('System name is configured')).map((r) => r.loc?.startLine)).toEqual([6]);
    });
  });

  describe('NOKIA-SYS-002: SNMP Enabled', () => {
    test('should pass when SNMP is enabled', () => {
      const config = `configure {
    snmp {
        admin-state enable
    }
}`;
      const results = runRule(SnmpConfigured, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should process SNMP disabled configuration', () => {
      const config = `configure {
    snmp {
        admin-state disable
    }
}`;
      const results = runRule(SnmpConfigured, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });

    test('does not judge SNMP security, user or VPRN settings (MD-CLI)', () => {
      const config = `configure {
    service {
        vprn "CUST-A" {
            snmp {
                access true
            }
        }
    }
    system {
        management-interface {
            snmp {
                admin-state enable
            }
        }
        security {
            snmp {
                community "monitor" {
                    access-permissions r
                }
            }
            user-params {
                local-user {
                    user "nms" {
                        snmp {
                            authentication {
                                protocol hmac-sha1
                            }
                        }
                    }
                }
            }
        }
    }
}`;
      const results = runRule(SnmpConfigured, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => r.message === 'SNMP is enabled.').map((r) => r.loc?.startLine)).toEqual([10]);
    });
  });

  describe('NOKIA-SYS-003: NTP Enabled', () => {
    test('should pass when NTP is enabled with server', () => {
      const config = `configure {
    system {
        time {
            ntp {
                admin-state enable
                server 10.0.1.10 {
                }
            }
        }
    }
}`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should fail when NTP is administratively disabled', () => {
      const config = `configure {
    system {
        time {
            ntp {
                admin-state disable
            }
        }
    }
}`;
      const results = runRule(NtpRequired, config);
      // NTP administratively disabled is not time synchronisation
      expect(results.filter((r) => !r.passed).map((r) => r.level)).toEqual(['warning']);
    });
  });
});

// ============================================================================
// Port Rules Tests
// ============================================================================

describe('Nokia Port Rules', () => {
  describe('NOKIA-PORT-001: Port Description', () => {
    test('should fail when active port has no description', () => {
      const config = `configure {
    port 1/1/1 {
        admin-state enable
    }
}`;
      const results = runRule(PortDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when port has description', () => {
      const config = `configure {
    port 1/1/1 {
        admin-state enable
        description "UPLINK:SPINE-01:1/1/1"
    }
}`;
      const results = runRule(PortDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should skip disabled ports', () => {
      const config = `configure {
    port 1/1/1 {
        admin-state disable
    }
}`;
      const results = runRule(PortDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not check port references under a router interface or LAG', () => {
      const config = `configure
    router "Base"
        interface "to-peer-1"
            port 1/1/1
            description "Link to PE-2"
        exit
    exit
    lag 1
        port 1/1/5
    exit
`;
      const results = runRule(PortDescriptionRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('does not check MD-CLI LAG member port blocks', () => {
      const config = `configure {
    lag "lag-1" {
        admin-state enable
        port 1/1/1 {
        }
    }
    port 1/1/1 {
        admin-state enable
        description "lag-1 member"
    }
}`;
      const results = runRule(PortDescriptionRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => r.message.startsWith('Port 1/1/1 has')).map((r) => r.loc?.startLine)).toEqual([6]);
    });
  });

  describe('NOKIA-PORT-002: Port Admin-State', () => {
    test('should pass when admin-state is explicit', () => {
      const config = `configure {
    port 1/1/1 {
        admin-state enable
    }
}`;
      const results = runRule(PortAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge port references under a router interface or LAG', () => {
      // Every port block sets admin-state; the interfaces and LAGs reference them
      for (const name of ['basic-config.txt', 'lag-config.txt']) {
        expect(runRule(PortAdminStateRequired, nokiaFixture(name)).filter((r) => !r.passed)).toEqual([]);
      }

      const mdCli = `configure {
    lag "lag-1" {
        admin-state enable
        port 1/1/1 {
        }
    }
    port 1/1/1 {
        admin-state enable
    }
    router "Base" {
        interface "to-P1" {
            port 1/1/1
        }
    }
}`;
      const results = runRule(PortAdminStateRequired, mdCli);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => r.message.startsWith('Port 1/1/1 has')).map((r) => r.loc?.startLine)).toEqual([6]);
    });
  });
});

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('Nokia Interface Rules', () => {
  // Interfaces under a protocol only enable it on a router interface
  const protocolReferences = `configure
    router Base
        interface "to-P1"
            address 10.0.0.1/31
            port 1/1/1
            no shutdown
        exit
        ospf 0
            area 0.0.0.0
                interface "to-P1"
                    interface-type point-to-point
                    no shutdown
                exit
            exit
        exit
        mpls
            interface "to-P1"
                no shutdown
            exit
        exit
        rsvp
            interface "to-P1"
                no shutdown
            exit
        exit
        ldp
            interface-parameters
                interface "to-P1" dual-stack
                    no shutdown
                exit
            exit
        exit
        isis 0
            interface "to-P1"
                no shutdown
            exit
        exit
    exit
    service
        vprn 100 customer 1 create
            interface "to-CE1" create
                address 172.16.0.1/30
            exit
        exit
    exit
exit`;

  describe('NOKIA-IF-001: Interface Description', () => {
    test('should fail when interface has no description', () => {
      const config = `configure {
    router "Base" {
        interface "to-CORE-01" {
            port 1/1/1
            ipv4 {
                primary {
                    address 10.0.0.1
                    prefix-length 30
                }
            }
        }
    }
}`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when interface has description', () => {
      const config = `configure {
    router "Base" {
        interface "to-CORE-01" {
            description "Link to Core Router 01"
            port 1/1/1
            ipv4 {
                primary {
                    address 10.0.0.1
                    prefix-length 30
                }
            }
        }
    }
}`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
    test('judges router and service interfaces, not OSPF/MPLS/RSVP/LDP/IS-IS references (classic CLI)', () => {
      const failures = runRule(InterfaceDescriptionRequired, protocolReferences).filter((r) => !r.passed);
      expect(failures.map((f) => f.loc?.startLine)).toEqual([2, 40]);
    });

    test('judges router interfaces, not OSPF/RSVP references (MD-CLI)', () => {
      const config = `configure {
    router "Base" {
        interface "to-P1" {
            port 1/1/1
        }
        ospf 0 {
            area 0.0.0.0 {
                interface "to-P1" {
                    interface-type point-to-point
                }
            }
        }
        rsvp {
            interface "to-P1" { }
        }
    }
}`;
      const failures = runRule(InterfaceDescriptionRequired, config).filter((r) => !r.passed);
      expect(failures.map((f) => f.loc?.startLine)).toEqual([2]);
    });
  });

  describe('NOKIA-IF-002: Interface IP Address', () => {
    test('does not judge OSPF/MPLS/RSVP/LDP/IS-IS interface references', () => {
      const failures = runRule(InterfaceAddressRequired, protocolReferences).filter((r) => !r.passed);
      expect(failures).toEqual([]);
    });

    test('should fail when interface has no IP address', () => {
      const config = `configure {
    router "Base" {
        interface "to-CORE-01" {
            port 1/1/1
        }
    }
}`;
      const results = runRule(InterfaceAddressRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('IP address');
    });

    test('finds the MD-CLI ipv4 primary address', () => {
      const config = `configure {
    router "Base" {
        interface "to-CORE-01" {
            ipv4 {
                primary {
                    address 10.0.0.1
                    prefix-length 30
                }
            }
        }
    }
}`;
      const results = runRule(InterfaceAddressRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results[0]?.message).toContain('10.0.0.1/30');
    });

    test('accepts an MD-CLI unnumbered interface with a configured source', () => {
      const config = `configure {
    router "Base" {
        interface "loopback" {
            loopback true
            ipv4 {
                primary {
                    address 192.0.2.1
                    prefix-length 32
                }
            }
        }
        interface "uplink" {
            admin-state enable
            ipv4 {
                unnumbered {
                    ip-int-name "loopback"
                }
            }
        }
        interface "system-source" {
            ipv4 {
                unnumbered {
                    system
                }
            }
        }
        interface "address-source" {
            ipv4 {
                unnumbered {
                    ip-address 192.0.2.1
                }
            }
        }
        interface "unknown-leaf" {
            ipv4 {
                unnumbered {
                    interface-name "loopback"
                }
            }
        }
        interface "without-source" {
            admin-state enable
            ipv4 {
                unnumbered {
                }
            }
        }
    }
}`;
      const results = runRule(InterfaceAddressRequired, config);
      expect(results.map((r) => r.passed)).toEqual([true, true, true, true, false, false]);
      expect(results[1]?.message).toContain('unnumbered and uses "loopback"');
      expect(results[2]?.message).toContain('unnumbered and uses "system"');
      expect(results[3]?.message).toContain('unnumbered and uses "192.0.2.1"');
    });

    test('accepts a classic unnumbered command and still reports an unaddressed port', () => {
      const config = `configure
    router Base
        interface "loop back"
            address 192.0.2.1/32
            loopback
        exit
        interface "uplink"
            unnumbered "loop back"
            no shutdown
        exit
        interface "without-source"
            no unnumbered
            no shutdown
        exit
    exit
exit`;
      const results = runRule(InterfaceAddressRequired, config);
      expect(results.map((r) => r.passed)).toEqual([true, true, false]);
      expect(results[1]?.message).toContain('unnumbered and uses "loop back"');
    });

    test('finds an MD-CLI ipv6 address', () => {
      const config = `configure {
    service {
        vprn "CUST-A" {
            interface "to-CE" {
                ipv6 {
                    address 2001:db8::1 {
                        prefix-length 64
                    }
                }
            }
        }
    }
}`;
      const results = runRule(InterfaceAddressRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results[0]?.message).toContain('2001:db8::1/64');
    });

    test('finds a classic CLI ipv6 address', () => {
      const config = `configure
    router Base
        interface "to-P1"
            port 1/1/1
            ipv6
                address 2001:db8::1/64
            exit
            no shutdown
        exit
    exit
exit`;
      const results = runRule(InterfaceAddressRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results[0]?.message).toContain('2001:db8::1/64');
    });

    test('fails an MD-CLI interface whose ipv4 block has no address', () => {
      const config = `configure {
    router "Base" {
        interface "to-CORE-01" {
            ipv4 {
                icmp {
                    redirects {
                        admin-state disable
                    }
                }
            }
        }
    }
}`;
      const failures = runRule(InterfaceAddressRequired, config).filter((r) => !r.passed);
      expect(failures.map((f) => f.loc?.startLine)).toEqual([2]);
    });

    test('passes every addressed interface in the MD-CLI and classic fixtures', () => {
      for (const config of [MD_CLI_INFO, CLASSIC_DISPLAY]) {
        const results = runRule(InterfaceAddressRequired, config);
        expect(results.filter((r) => !r.passed)).toEqual([]);
      }
      const messages = runRule(InterfaceAddressRequired, MD_CLI_INFO).map((r) => r.message);
      expect(messages).toContain('Interface "to-P1" has IP address: 10.0.0.1/31');
      expect(messages).toContain('Interface "system" has IP address: 10.255.0.1/32');
    });
  });
});

// ============================================================================
// BGP Rules Tests
// ============================================================================

describe('Nokia BGP Rules', () => {
  describe('NOKIA-BGP-001: BGP Router-ID Required', () => {
    test('should fail when BGP has no router-id', () => {
      const config = `configure {
    router "Base" {
        bgp {
            admin-state enable
            group "EBGP-PEERS" {
                peer-as 65001
            }
        }
    }
}`;
      const results = runRule(BgpRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('router-id');
    });

    test('should pass when BGP has router-id', () => {
      const config = `configure {
    router "Base" {
        bgp {
            admin-state enable
            router-id 10.255.0.1
        }
    }
}`;
      const results = runRule(BgpRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('accepts the router-id of the router or VPRN that holds BGP', () => {
      const config = `configure {
    service {
        vprn "CUST-A" {
            router-id 10.1.1.1
            bgp {
                admin-state enable
            }
        }
    }
}`;
      const results = runRule(BgpRouterIdRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results[0]?.message).toContain('10.1.1.1');

      for (const fixture of [MD_CLI_INFO, CLASSIC_DISPLAY]) {
        const fixtureResults = runRule(BgpRouterIdRequired, fixture);
        expect(fixtureResults.filter((r) => !r.passed)).toEqual([]);
        expect(fixtureResults[0]?.message).toContain('10.255.0.1');
      }
    });

    test('accepts the router-id of the base router for a VPRN, which inherits it', () => {
      const classic = [
        'configure',
        '    router Base',
        '        router-id 10.255.0.1',
        '    exit',
        '    service',
        '        vprn 100 name "cust-a" customer 1 create',
        '            bgp',
        '                no shutdown',
        '            exit',
        '        exit',
        '    exit',
        'exit',
      ].join('\n');
      const md = `configure {
    router "Base" {
        router-id 10.255.0.1
    }
    service {
        vprn "CUST-A" {
            bgp {
                admin-state enable
            }
        }
    }
}`;
      for (const config of [classic, md]) {
        const results = runRule(BgpRouterIdRequired, config);
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results[0]?.message).toContain('10.255.0.1');
      }
    });

    test('a VPRN without a router-id still fails when the base router has none', () => {
      const config = `configure {
    router "Base" {
        autonomous-system 65000
    }
    service {
        vprn "CUST-A" {
            bgp {
                admin-state enable
            }
        }
    }
}`;
      expect(runRule(BgpRouterIdRequired, config).filter((r) => !r.passed)).toHaveLength(1);
    });

    test('does not judge the BGP context of a VPLS', () => {
      const config = `configure {
    service {
        vpls "VPLS-1" {
            bgp 1 {
                route-distinguisher "65000:1"
            }
        }
    }
}`;
      expect(runRule(BgpRouterIdRequired, config).filter((r) => !r.passed)).toEqual([]);
    });
  });

  describe('NOKIA-BGP-002: BGP Admin-State', () => {
    test('should pass when BGP is enabled', () => {
      const config = `configure {
    router "Base" {
        bgp {
            admin-state enable
        }
    }
}`;
      const results = runRule(BgpAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should fail when BGP is disabled', () => {
      const config = `configure {
    router "Base" {
        bgp {
            admin-state disable
        }
    }
}`;
      const results = runRule(BgpAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('does not judge the BGP context of a VPLS', () => {
      const config = `configure {
    service {
        vpls "VPLS-1" {
            bgp 1 {
                route-distinguisher "65000:1"
            }
        }
    }
}`;
      expect(runRule(BgpAdminStateRequired, config).filter((r) => !r.passed)).toEqual([]);
    });
  });

  describe('NOKIA-BGP-003: BGP Group Description', () => {
    test('should report when BGP group has no description', () => {
      const config = `configure {
    router "Base" {
        bgp {
            group "EBGP-ISP1" {
                peer-as 65001
            }
        }
    }
}`;
      const results = runRule(BgpGroupDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when BGP group has description', () => {
      const config = `configure {
    router "Base" {
        bgp {
            group "EBGP-ISP1" {
                description "Primary ISP Peering"
                peer-as 65001
            }
        }
    }
}`;
      const results = runRule(BgpGroupDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge the group reference under an MD-CLI neighbor', () => {
      const config = `configure {
    router "Base" {
        bgp {
            group "EBGP" {
                description "Transit"
            }
            neighbor "192.0.2.1" {
                group "EBGP"
            }
        }
        rip {
            group "RIP-1" {
            }
        }
    }
}`;
      expect(runRule(BgpGroupDescriptionRequired, config).filter((r) => !r.passed)).toEqual([]);
    });

    test('judges only BGP group definitions in the MD-CLI and classic fixtures', () => {
      const mdFailures = runRule(BgpGroupDescriptionRequired, MD_CLI_INFO).filter((r) => !r.passed);
      expect(mdFailures.map((f) => f.loc?.startLine)).toEqual(linesStartingWith(MD_CLI_INFO, 'group "EBGP" {'));

      const classicFailures = runRule(BgpGroupDescriptionRequired, CLASSIC_DISPLAY).filter((r) => !r.passed);
      expect(classicFailures.map((f) => f.nodeId)).toEqual(['group "EBGP"', 'group "IBGP"']);

      // Groups with descriptions; neighbors only reference them
      const referencing = nokiaFixture('bgp-config.txt');
      expect(runRule(BgpGroupDescriptionRequired, referencing).filter((r) => !r.passed)).toEqual([]);
    });
  });
});

// ============================================================================
// OSPF Rules Tests
// ============================================================================

describe('Nokia OSPF Rules', () => {
  describe('NOKIA-OSPF-001: OSPF Admin-State', () => {
    test('should pass when OSPF is enabled', () => {
      const config = `configure {
    router "Base" {
        ospf 0 {
            admin-state enable
        }
    }
}`;
      const results = runRule(OspfAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('NOKIA-OSPF-002: OSPF Area Interfaces', () => {
    test('should fail when OSPF area has no interfaces', () => {
      const config = `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
            }
        }
    }
}`;
      const results = runRule(OspfAreaInterfaceRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no interfaces');
    });

    test('should process OSPF area with interfaces', () => {
      const config = `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
                interface "system" {
                }
                interface "to-CORE-01" {
                }
            }
        }
    }
}`;
      const results = runRule(OspfAreaInterfaceRequired, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });
  });
});

// ============================================================================
// Service Rules Tests
// ============================================================================

describe('Nokia Service Rules', () => {
  // A routed VPLS is bound to a VPRN interface with `vpls "<name>"`, which
  // only references the VPLS defined under service
  const routedVpls = `configure {
    service {
        vpls "RVPLS-1" {
            admin-state enable
            customer "1"
            service-id 10
            sap 1/1/1:10 {
            }
        }
        vprn "CUST-A" {
            admin-state enable
            customer "1"
            interface "irb" {
                vpls "RVPLS-1" {
                }
            }
        }
    }
}`;
  const routedVplsClassic = `configure
    service
        vpls 10 customer 1 name "RVPLS-1" create
            sap 1/1/1:10 create
            exit
            admin-state enable
        exit
        vprn 20 customer 1 create
            interface "irb" create
                vpls "RVPLS-1"
                exit
            exit
            no shutdown
        exit
    exit
exit`;
  /** Results of `rule` for routed-VPLS configurations: one VPLS definition each, on line 2. */
  const vplsDefinitionsJudged = (rule: typeof SystemNameRequired) => {
    for (const config of [routedVpls, routedVplsClassic]) {
      const results = runRule(rule, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => !r.message.includes('reference')).map((r) => r.loc?.startLine)).toEqual([2]);
    }
  };

  describe('NOKIA-SVC-001: VPLS Customer', () => {
    test('should fail when VPLS has no customer', () => {
      const config = `configure {
    service {
        vpls "100" {
            admin-state enable
            sap 1/1/1:100 {
            }
        }
    }
}`;
      const results = runRule(ServiceCustomerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('customer');
    });

    test('should pass when VPLS has customer', () => {
      const config = `configure {
    service {
        vpls "100" {
            customer "1"
            admin-state enable
        }
    }
}`;
      const results = runRule(ServiceCustomerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('accepts the customer in a classic CLI service header', () => {
      const results = runRule(ServiceCustomerRequired, nokiaFixture('vpls-service.txt'));
      expect(results.map((r) => [r.nodeId, r.passed])).toEqual([['vpls 1000 customer 100 create', true]]);
    });

    test('does not judge a routed VPLS binding under a VPRN interface', () => {
      vplsDefinitionsJudged(ServiceCustomerRequired);
    });
  });

  describe('NOKIA-SVC-002: VPRN Customer', () => {
    test('should fail when VPRN has no customer', () => {
      const config = `configure {
    service {
        vprn "200" {
            admin-state enable
        }
    }
}`;
      const results = runRule(VprnCustomerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('customer');
    });

    test('should pass when VPRN has customer', () => {
      const config = `configure {
    service {
        vprn "200" {
            customer "1"
            admin-state enable
        }
    }
}`;
      const results = runRule(VprnCustomerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('accepts the customer in a classic CLI service header', () => {
      for (const config of [CLASSIC_DISPLAY, nokiaFixture('vpls-service.txt')]) {
        const results = runRule(VprnCustomerRequired, config);
        expect(results.length).toBe(1);
        expect(results.filter((r) => !r.passed)).toEqual([]);
      }
    });
  });

  describe('NOKIA-SVC-001/002: classic header with name before customer', () => {
    const config = [
      'configure',
      '    service',
      '        vprn 100 name "cust-a" customer 1 create',
      '        exit',
      '        vpls 200 name "l2-a" customer 1 create',
      '        exit',
      '    exit',
      'exit',
    ].join('\n');

    test('NOKIA-SVC-002 passes a VPRN whose header names it first', () => {
      const results = runRule(VprnCustomerRequired, config);
      expect(results.length).toBe(1);
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('NOKIA-SVC-001 passes a VPLS whose header names it first', () => {
      const results = runRule(ServiceCustomerRequired, config);
      expect(results.length).toBe(1);
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });
  });

  describe('NOKIA-SVC-003: Service Admin-State', () => {
    test('should pass when service is enabled', () => {
      const config = `configure {
    service {
        vpls "100" {
            admin-state enable
        }
    }
}`;
      const results = runRule(ServiceAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge a routed VPLS binding under a VPRN interface', () => {
      vplsDefinitionsJudged(ServiceAdminStateRequired);
    });
  });

  describe('NOKIA-SVC-004: VPLS SAPs', () => {
    test('should fail when VPLS has no SAPs', () => {
      const config = `configure {
    service {
        vpls "100" {
            customer "1"
            admin-state enable
        }
    }
}`;
      const results = runRule(ServiceSapRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('SAPs');
    });

    test('should process VPLS with SAPs', () => {
      const config = `configure {
    service {
        vpls "100" {
            customer "1"
            admin-state enable
            sap 1/1/1:100 {
            }
        }
    }
}`;
      const results = runRule(ServiceSapRequired, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });

    test('does not judge a routed VPLS binding under a VPRN interface', () => {
      vplsDefinitionsJudged(ServiceSapRequired);
    });
  });

  test('names MD-CLI services in messages', () => {
    const config = `configure {
    service {
        vpls "CUST-A-L2" {
        }
        vprn "CUST-A-L3" {
        }
    }
}`;
    const messages = [ServiceCustomerRequired, VprnCustomerRequired, ServiceAdminStateRequired, ServiceSapRequired]
      .flatMap((rule) => runRule(rule, config))
      .map((r) => r.message);
    expect(messages).toEqual([
      'VPLS "CUST-A-L2" does not have a customer assigned.',
      'VPRN "CUST-A-L3" does not have a customer assigned.',
      'VPLS "CUST-A-L2" is not enabled.',
      'VPLS "CUST-A-L2" has no SAPs configured.',
    ]);
  });
});

// ============================================================================
// Security Rules Tests
// ============================================================================

describe('Nokia Security Rules', () => {
  describe('NOKIA-SEC-001: SSH Enabled', () => {
    test('should pass when SSH is enabled', () => {
      const config = `configure {
    system {
        security {
            ssh {
                server-admin-state enable
            }
        }
    }
}`;
      const results = runRule(SshEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('NOKIA-SEC-002: Telnet Disabled', () => {
    test('should process Telnet disabled configuration', () => {
      const config = `configure {
    system {
        security {
            telnet-server false
        }
    }
}`;
      const results = runRule(TelnetDisabled, config);
      // Rule runs - check it executes without error
      expect(results).toBeDefined();
    });

    test('should fail when Telnet is enabled', () => {
      const config = `configure {
    system {
        security {
            telnet-server true
        }
    }
}`;
      const results = runRule(TelnetDisabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('Telnet');
    });
  });
});

// ============================================================================
// LAG Rules Tests
// ============================================================================

describe('Nokia LAG Rules', () => {
  // MC-LAG peers reference LAGs; the LAGs themselves are defined under configure
  const mcLagMdCli = `configure {
    lag "lag-1" {
        admin-state enable
        description "to CE"
    }
    redundancy {
        multi-chassis {
            peer 10.0.0.2 {
                mc-lag {
                    lag "lag-1" {
                        lacp-key 1
                        system-id 00:00:00:00:00:01
                        system-priority 100
                    }
                }
            }
        }
    }
}`;
  const mcLagClassic = `configure
    lag 1
        description "to CE"
        admin-state enable
    exit
    redundancy
        multi-chassis
            peer 10.0.0.2 create
                mc-lag
                    lag 1 lacp-key 1 system-id 00:00:00:00:00:01 system-priority 100
                    no shutdown
                exit
                no shutdown
            exit
        exit
    exit
exit`;

  describe('NOKIA-LAG-001: LAG Description', () => {
    test('should fail when LAG has no description', () => {
      const config = `configure {
    lag 1 {
        admin-state enable
        port 1/1/1
        port 1/1/2
    }
}`;
      const results = runRule(LagDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when LAG has description', () => {
      const config = `configure {
    lag 1 {
        admin-state enable
        description "MLAG to CORE-01"
        port 1/1/1
        port 1/1/2
    }
}`;
      const results = runRule(LagDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge LAG references under an MC-LAG peer', () => {
      for (const config of [mcLagMdCli, mcLagClassic]) {
        const results = runRule(LagDescriptionRequired, config);
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results.filter((r) => r.message.endsWith('has description.')).map((r) => r.loc?.startLine)).toEqual([1]);
      }
    });
  });

  describe('NOKIA-LAG-002: LAG Admin-State', () => {
    test('should pass when LAG is enabled', () => {
      const config = `configure {
    lag 1 {
        admin-state enable
    }
}`;
      const results = runRule(LagAdminStateRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge LAG references under an MC-LAG peer', () => {
      for (const config of [mcLagMdCli, mcLagClassic]) {
        const results = runRule(LagAdminStateRequired, config);
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results.filter((r) => r.message.endsWith('is enabled.')).map((r) => r.loc?.startLine)).toEqual([1]);
      }
    });
  });
});

// ============================================================================
// Logging Rules Tests
// ============================================================================

describe('Nokia Logging Rules', () => {
  describe('NOKIA-LOG-001: Logging Destination', () => {
    test('should pass when logging destination is configured', () => {
      const config = `configure {
    log {
        log-id "10" {
            admin-state enable
            destination {
                syslog "1"
            }
        }
        syslog "1" {
            address 10.0.1.100
        }
    }
}`;
      const results = runRule(LogConfigured, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('does not judge the log of a filter entry', () => {
      const mdCli = `configure {
    filter {
        ip-filter "PROTECT" {
            entry 10 {
                log 101
                action {
                    drop
                }
            }
        }
    }
}`;
      const classic = `configure
    filter
        ip-filter 10 create
            entry 10 create
                log 101
                action drop
            exit
        exit
    exit
exit`;
      for (const config of [mdCli, classic]) {
        expect(runRule(LogConfigured, config).filter((r) => !r.passed)).toEqual([]);
      }
    });
  });
});

// ============================================================================
// Rules Export Tests
// ============================================================================

// ============================================================================
// Ported rules
// ============================================================================

describe('Nokia ported rules', () => {
  const failuresOf = (rule: typeof SystemNameRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id && !r.passed);
  const resultsOf = (rule: typeof SystemNameRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id);

  describe('NOKIA-MGMT-002: SSH', () => {
    test('no server cipher list: the default list (with 3des-cbc) is a warning', () => {
      const config = `configure {
    system {
        security {
            ssh {
                preserve-key true
            }
        }
    }
}`;
      const failures = failuresOf(SshV2Required, config);
      expect(failures.map((f) => [f.level, f.absent])).toEqual([['warning', true]]);
    });

    test('classic CLI: SSHv1 and a weak cipher are errors', () => {
      const config = `configure
    system
        security
            ssh
                version 1-2
                server-cipher-list
                    cipher 190 name aes256-ctr
                    cipher 205 name 3des-cbc
                exit
            exit
        exit
    exit
exit`;
      const failures = failuresOf(SshV2Required, config);
      expect(failures.map((f) => f.level)).toEqual(['error', 'error']);
    });
  });

  describe('NOKIA-MGMT-004: NTP', () => {
    test('classic CLI: "server <ip> key <id>" is authenticated; NTP shut down is not judged', () => {
      const config = `configure
    system
        time
            ntp
                authentication-key 1 key "x" hash2 type message-digest
                server 10.0.0.1 key 1
                server 10.0.0.2
                no shutdown
            exit
        exit
    exit
exit`;
      expect(failuresOf(NtpAuthenticationRequired, config).map((f) => f.message)).toEqual([
        expect.stringContaining('10.0.0.2'),
      ]);
      expect(failuresOf(NtpAuthenticationRequired, config.replace('no shutdown', 'shutdown'))).toEqual([]);
    });

    test('MD-CLI: NTP without admin-state enable is disabled (the default)', () => {
      const config = `configure {
    system {
        time {
            ntp {
                server 10.0.0.2 router-instance "Base" {
                }
            }
        }
    }
}`;
      expect(failuresOf(NtpAuthenticationRequired, config)).toEqual([]);
    });
  });

  describe('NOKIA-MGMT-003: SNMP communities', () => {
    test('a community is judged only under an snmp block, and not while SNMP is disabled', () => {
      const disabled = `configure
    system
        snmp
            shutdown
        exit
        security
            snmp
                community "public" r version both
            exit
        exit
    exit
exit`;
      expect(failuresOf(SnmpV3Required, disabled)).toEqual([]);
      expect(failuresOf(SnmpV3Required, disabled.replace('            shutdown', '            no shutdown')).map((f) => f.level)).toEqual(['error']);
    });

    test('every community gets the verdict of the whole configuration (disabled, default name, privacy)', () => {
      const config = (state: string, privacy: boolean): string => `configure
    system
        snmp
            ${state}
        exit
        security
            snmp
                community "public" r version both
                community "c1" r version both
                community "private" rw version both
                community "c2" r version v2c
            exit
        exit
    exit
${privacy ? '    system\n        security\n            snmp\n                access group "g" security-model usm security-level privacy\n            exit\n        exit\n    exit\n' : ''}exit`;
      const verdicts = (state: string, privacy: boolean): string[] =>
        resultsOf(SnmpV3Required, config(state, privacy)).map((r) => `${r.passed ? 'pass' : r.level} ${r.message.slice(0, 20)}`);
      expect(verdicts('no shutdown', false)).toEqual([
        'error Default SNMP communi',
        'warning SNMPv1/v2c community',
        'error Default SNMP communi',
        'warning SNMPv1/v2c community',
      ]);
      expect(verdicts('no shutdown', true)).toEqual([
        'error Default SNMP communi',
        'pass SNMP is configured w',
        'error Default SNMP communi',
        'pass SNMP is configured w',
      ]);
      expect(verdicts('shutdown', false)).toEqual(Array(4).fill('pass SNMP agent is disabl'));
    });
  });

  describe('NOKIA-CTRL-001..004: IGP and LDP authentication', () => {
    test('OSPF without admin-state enable is disabled in MD-CLI and not judged', () => {
      const config = `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
                interface "to-r2" {
                }
            }
        }
    }
}`;
      expect(failuresOf(OspfAuthenticationRequired, config)).toEqual([]);
    });

    test('classic CLI: OSPF interfaces inside the area are found', () => {
      const config = `configure
    router
        ospf 0
            area 0.0.0.0
                interface "system"
                    no shutdown
                exit
                interface "to-r2"
                    interface-type point-to-point
                    no shutdown
                exit
            exit
            no shutdown
        exit
    exit
exit`;
      const failures = failuresOf(OspfAuthenticationRequired, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('to-r2');
    });

    test('LDP with no interfaces or targeted sessions has nothing to authenticate', () => {
      expect(failuresOf(LdpAuthenticationRequired, 'configure {\n    router "Base" {\n        ldp {\n            admin-state enable\n        }\n    }\n}')).toEqual([]);
    });

    test('IS-IS "hello-authentication true" alone is not a key', () => {
      const config = `configure {
    router "Base" {
        isis 0 {
            admin-state enable
            hello-authentication true
        }
    }
}`;
      expect(failuresOf(IsisAuthenticationRequired, config)).toHaveLength(1);
    });
  });

  describe('NOKIA-BGP-006..009: BGP neighbors', () => {
    test('without an import policy, the default reject (19.5.R1+) makes it an info hint', () => {
      const config = `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            neighbor "192.0.2.1" {
                peer-as 65001
            }
        }
    }
}`;
      expect(failuresOf(BgpPrefixFilteringRequired, config).map((f) => [f.level, f.absent])).toEqual([['info', true]]);
    });

    test('an internal neighbor without authentication is info, not warning', () => {
      const config = `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            neighbor "10.255.0.2" {
                peer-as 65000
            }
        }
    }
}`;
      expect(failuresOf(BgpAuthenticationRequired, config).map((f) => f.level)).toEqual(['info']);
      expect(failuresOf(BgpMaxPrefixRequired, config)).toEqual([]);
      expect(failuresOf(BgpTtlSecurityRequired, config)).toEqual([]);
    });

    test('shut-down neighbors and groups are not judged', () => {
      const classic = [
        'configure',
        '    router Base',
        '        autonomous-system 65000',
        '        bgp',
        '            group "EXT"',
        '                type external',
        '                neighbor 192.0.2.1',
        '                    peer-as 65001',
        '                    shutdown',
        '                exit',
        '                neighbor 192.0.2.5',
        '                    peer-as 65002',
        '                exit',
        '            exit',
        '            group "EXT-OFF"',
        '                type external',
        '                shutdown',
        '                neighbor 192.0.2.9',
        '                    peer-as 65003',
        '                exit',
        '            exit',
        '            no shutdown',
        '        exit',
        '    exit',
        'exit',
      ].join('\n');
      const md = `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            group "EXT" {
                type external
            }
            neighbor "192.0.2.1" {
                group "EXT"
                peer-as 65001
                admin-state disable
            }
            neighbor "192.0.2.5" {
                group "EXT"
                peer-as 65002
            }
        }
    }
}`;
      for (const config of [classic, md]) {
        for (const rule of [BgpTtlSecurityRequired, BgpPrefixFilteringRequired, BgpMaxPrefixRequired, BgpAuthenticationRequired]) {
          const failures = failuresOf(rule, config);
          expect({ rule: rule.id, failures: failures.map((f) => f.message.includes('192.0.2.5')) }).toEqual({ rule: rule.id, failures: [true] });
        }
      }
    });

    test('a BGP instance explicitly disabled is not judged', () => {
      const config = `configure {
    router "Base" {
        autonomous-system 65000
        bgp {
            admin-state disable
            neighbor "192.0.2.1" {
                peer-as 65001
            }
        }
    }
}`;
      expect(failuresOf(BgpTtlSecurityRequired, config)).toEqual([]);
    });
  });

  describe('Interfaces, services, logging', () => {
    test('loopback and disabled router interfaces are not judged', () => {
      const config = `configure {
    router "Base" {
        interface "lo1" {
            loopback true
        }
        interface "spare" {
            admin-state disable
            port 1/1/9
        }
    }
}`;
      for (const rule of [UrpfRequired, IpFilterRequired, ProtocolProtectionRecommended]) {
        expect(resultsOf(rule, config)).toEqual([]);
      }
    });

    test('a filter entry "log 101" is not the log block', () => {
      const config = `configure {
    filter {
        ip-filter "10" {
            entry 10 {
                log 101
            }
        }
    }
}`;
      for (const rule of [SnmpTrapRequired, EventControlRequired, AccountingRequired]) {
        expect(resultsOf(rule, config)).toEqual([]);
      }
    });

    test('classic CLI: VPRN with route-distinguisher and vrf-target passes', () => {
      const config = `configure
    service
        vprn 100 name "CUST-A" customer 1 create
            route-distinguisher 65000:100
            vrf-target target:65000:100
            no shutdown
        exit
    exit
exit`;
      const results = resultsOf(VprnIsolationRequired, config);
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
    });

    test('an MC-LAG "lag" reference is not a LAG', () => {
      const config = `configure {
    redundancy {
        multi-chassis {
            peer 10.0.0.2 {
                mc-lag {
                    lag "lag-1" {
                        lacp-key 1
                    }
                }
            }
        }
    }
}`;
      expect(resultsOf(LagLacpRequired, config)).toEqual([]);
    });
  });
});

describe('Nokia classic CLI administrative state', () => {
  const failures = (rule: typeof SystemNameRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id && !r.passed);

  test('admin display-config: no shutdown enables SNMP, OSPF, BGP and ports', () => {
    for (const rule of [SnmpConfigured, OspfAdminStateRequired, BgpAdminStateRequired, PortAdminStateRequired]) {
      expect({ rule: rule.id, failures: failures(rule, CLASSIC_DISPLAY) }).toEqual({ rule: rule.id, failures: [] });
    }
  });

  test('NOKIA-PORT-001: a classic shutdown port is disabled', () => {
    const results = runRule(PortDescriptionRequired, CLASSIC_DISPLAY).filter((r) => r.nodeId === 'port 1/1/2');
    expect(results.map((r) => [r.passed, r.message])).toEqual([[true, 'Port is disabled, description optional.']]);
  });

  test('NOKIA-PORT-001: a port without an administrative state is disabled', () => {
    const mdCli = `configure {
    port 1/1/3 {
        ethernet {
            mode access
        }
    }
}`;
    const results = runRule(PortDescriptionRequired, mdCli);
    expect(results.map((r) => [r.passed, r.message])).toEqual([
      [true, 'Port is disabled (no admin-state: ports are disabled until enabled), description optional.'],
    ]);
  });

  test('classic shutdown fails SNMP, OSPF and BGP', () => {
    const config = `configure
    system
        snmp
            shutdown
        exit
    exit
    router Base
        ospf 0
            shutdown
        exit
        bgp
            shutdown
        exit
    exit
exit`;
    for (const rule of [SnmpConfigured, OspfAdminStateRequired, BgpAdminStateRequired]) {
      expect({ rule: rule.id, failures: failures(rule, config).length }).toEqual({ rule: rule.id, failures: 1 });
    }
  });

  test('NOKIA-SYS-002: the SNMP agent is enabled by default (classic no shutdown, MD-CLI enable)', () => {
    const mdCli = `configure {
    system {
        management-interface {
            snmp {
                packet-size 9216
            }
        }
    }
}`;
    expect(failures(SnmpConfigured, mdCli)).toEqual([]);
    expect(runRule(SnmpConfigured, mdCli)[0]?.message).toBe('SNMP is enabled (default admin-state enable).');
  });

  test('NOKIA-OSPF-001: OSPF is disabled by default', () => {
    const mdCli = `configure {
    router "Base" {
        ospf 0 {
            area 0.0.0.0 {
            }
        }
    }
}`;
    expect(failures(OspfAdminStateRequired, mdCli).length).toBe(1);
  });
});

describe('Nokia classic CLI repeated system blocks', () => {
  // `admin display-config` writes one `system` section per topic
  const REPEATED = `configure
    system
        name "PE1"
        security
            per-peer-queuing
        exit
    exit
    system
        security
            ssh
                preserve-key
            exit
        exit
    exit
    system
        time
            zone UTC
        exit
    exit
exit`;

  test('NOKIA-SYS-001: the name in any system block counts, reported once', () => {
    for (const config of [CLASSIC_DISPLAY, REPEATED]) {
      const results = runRule(SystemNameRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.filter((r) => r.level !== 'info' || r.message.startsWith('System name')).map((r) => r.message)).toEqual([
        'System name is configured: PE1',
      ]);
    }
  });

  test('NOKIA-SYS-001: no name in any system block fails once, at the first block', () => {
    const config = REPEATED.replace('        name "PE1"\n', '');
    const failures = runRule(SystemNameRequired, config).filter((r) => !r.passed);
    expect(failures.map((r) => r.loc?.startLine)).toEqual([1]);
  });

  test('NOKIA-SEC-001: the security blocks of every system block are judged together, once', () => {
    const results = runRule(SshEnabled, REPEATED);
    expect(results.filter((r) => !r.passed)).toEqual([]);
    expect(results.filter((r) => r.message.startsWith('SSH is enabled')).map((r) => r.loc?.startLine)).toEqual([3]);
  });
});

describe('Nokia connector and breakout ports', () => {
  test('NOKIA-PORT-001/002 judge breakout ports (MD-CLI fixture)', () => {
    const notReference = (r: { message: string }) => !r.message.startsWith('Port reference');
    const description = runRule(PortDescriptionRequired, MD_CLI_INFO).filter(notReference);
    expect(description.filter((r) => !r.passed)).toEqual([]);
    expect(description.map((r) => r.message)).toEqual([
      'Port 1/1/c1 is a breakout connector; its breakout ports carry the descriptions.',
      'Port 1/1/c1/1 has description: to-P1',
    ]);
    const adminState = runRule(PortAdminStateRequired, MD_CLI_INFO).filter(notReference);
    expect(adminState.filter((r) => !r.passed)).toEqual([]);
    expect(adminState.map((r) => r.message)).toEqual([
      'Port 1/1/c1 has admin-state configured.',
      'Port 1/1/c1/1 has admin-state configured.',
    ]);
  });

  test('NOKIA-PORT-001: an enabled breakout port without a description fails', () => {
    const config = `configure {
    port 1/1/c2/1 {
        admin-state enable
    }
    port esat-1/1/u4 {
        admin-state enable
    }
}`;
    const failures = runRule(PortDescriptionRequired, config).filter((r) => !r.passed);
    expect(failures.map((r) => r.nodeId)).toEqual(['port 1/1/c2/1', 'port esat-1/1/u4']);
  });
});

describe('Nokia documented defaults: BGP and SSH', () => {
  test('NOKIA-BGP-002: BGP without admin-state is enabled (MD-CLI default enable)', () => {
    const results = runRule(BgpAdminStateRequired, MD_CLI_INFO);
    expect(results.map((r) => [r.passed, r.message])).toEqual([[true, 'BGP is enabled (default admin-state enable).']]);
  });

  test('NOKIA-SEC-001: SSH is on unless the SSH server is disabled', () => {
    const mdCli = (ssh: string) => `configure {
    system {
        security {
${ssh}            telnet-server false
        }
    }
}`;
    const absent = runRule(SshEnabled, mdCli(''));
    expect(absent.map((r) => [r.passed, r.message])).toEqual([[true, 'SSH is enabled (default server-admin-state enable).']]);
    expect(runRule(SshEnabled, mdCli('            ssh {\n                preserve-key true\n            }\n')).filter((r) => !r.passed)).toEqual([]);

    const disabled = runRule(SshEnabled, mdCli('            ssh {\n                server-admin-state disable\n            }\n'));
    expect(disabled.filter((r) => !r.passed).length).toBe(1);

    const classic = `configure
    system
        security
            ssh
                server-shutdown
            exit
        exit
    exit
exit`;
    expect(runRule(SshEnabled, classic).filter((r) => !r.passed).length).toBe(1);
    expect(runRule(SshEnabled, CLASSIC_DISPLAY).filter((r) => !r.passed)).toEqual([]);
  });

  test('NOKIA-SEC-001: a disabled SSH server in any system block fails, once', () => {
    const classic = `configure
    system
        security
            per-peer-queuing
        exit
    exit
    system
        security
            ssh
                server-shutdown
            exit
        exit
    exit
exit`;
    const failures = runRule(SshEnabled, classic).filter((r) => !r.passed);
    expect(failures.map((r) => r.loc?.startLine)).toEqual([2]);
  });
});

describe('Nokia MD-CLI flat format', () => {
  test('`info full-context` output gets the same findings as `info` output', () => {
    const findings = (name: string): string[] =>
      new RuleEngine()
        .run(parseNokia(nokiaFixture(name)), allNokiaRules)
        .filter((r) => !r.passed)
        .map((r) => `${r.ruleId} ${r.nodeId}: ${r.message}`);
    const brace = findings('md-cli-info.txt');
    expect(brace.length).toBeGreaterThan(5);
    expect(findings('md-cli-full-context.txt')).toEqual(brace);
  });

  test('`/configure ...` lines are judged like the brace display', () => {
    const ast = parseNokia(nokiaFixture('md-cli-flat.txt'));
    const failed = new RuleEngine()
      .run(ast, allNokiaRules)
      .filter((r) => !r.passed)
      .map((r) => `${r.ruleId} ${r.nodeId} ${r.loc?.startLine}`);
    // `to-pe2` has no description; the `system` interface needs none
    expect(failed).toContain('NOKIA-IF-001 interface "to-pe2" 9');
    expect(failed.some((f) => f.includes('interface "system"'))).toBe(false);
    // The system name is read from `/configure system name "pe1"`
    expect(failed.some((f) => f.startsWith('NOKIA-SYS-001'))).toBe(false);
  });
});

// Lines up to MAX_LINE_LENGTH reach the rules. A regex that backtracks over a
// whitespace run (`/\s*\{\s*$/` in the line-key helper) made NOKIA-MGMT-004,
// NOKIA-CPM-002, NOKIA-DATA-001 and NOKIA-URPF-001 quadratic in that run:
// about 4 s each for the 40 padded lines below.
describe('Nokia rules on lines of MAX_LINE_LENGTH', () => {
  // `<indent><words><spaces>b`, MAX_LINE_LENGTH long
  const pad = (indent: string, words = 'a'): string =>
    `${indent}${words}${' '.repeat(MAX_LINE_LENGTH - indent.length - words.length - 1)}b`;
  const config = [
    'configure',
    '    system',
    '        time',
    '            ntp',
    ...Array.from({ length: 20 }, (_, i) => pad('                ', `server 10.0.0.${i + 1} a`)),
    '                no shutdown',
    '            exit',
    '        exit',
    '    exit',
    '    router',
    '        interface "to-pe2"',
    ...Array.from({ length: 20 }, () => pad('            ')),
    '        exit',
    '    exit',
    'exit',
  ].join('\n');
  const ast = new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(config);

  // The time each rule takes in a whitespace run is checked in
  // nokia-rules.timing.test.ts (the serial timing job).

  test('the four rules that read every child line still judge the padded configuration', () => {
    const ids = new RuleEngine()
      .run(ast, allNokiaRules)
      .filter((r) => !r.passed)
      .map((r) => r.ruleId);
    expect(ids).toEqual(expect.arrayContaining(['NOKIA-MGMT-004', 'NOKIA-CPM-002', 'NOKIA-DATA-001', 'NOKIA-URPF-001']));
  });
});

// The indentation tree the ported rules read copied a parent's child list for
// every child it added: quadratic in the number of siblings, about 1.8 s for
// 40,000 lines under one section and minutes for a 10 MB file.
describe('Nokia rules on a section with many lines', () => {
  // Those copies are of the rules' own arrays, not tree reads: the count adds
  // the elements the array built-ins and iterators visit (a spread copy is
  // one iterator step per element). nokia-rules.timing.test.ts times it too.
  test('the indentation tree is built in linear time', () => {
    const build = (n: number) => {
      const routes = Array.from(
        { length: n },
        (_, i) => `        static-route 10.${(i >> 8) & 255}.${i & 255}.0/24 next-hop 192.0.2.1`
      );
      return ['configure', '    router', ...routes, '        interface "to-pe2"', '        exit', '    exit', 'exit'].join('\n');
    };
    // Tree reads and built-in work at 5,000 and 20,000 lines; results at 20,000.
    let results: RuleResult[] = [];
    expectLinearWork((size) => {
      const counted = countingTree(parseNokia(build(size)));
      const run = countBuiltinWork(() => new RuleEngine().run(counted.nodes, [UrpfRequired]));
      results = run.result;
      return counted.reads() + run.work;
    }, 5_000);
    expect(results.filter((r) => !r.passed).map((r) => r.ruleId)).toEqual(['NOKIA-URPF-001']);
  }, 30_000);

  // NOKIA-MGMT-003 scanned every line twice for each SNMP community: 48 s for
  // 10,000 communities.
  test('NOKIA-MGMT-003 is linear in the number of SNMP communities', () => {
    const build = (n: number) => {
      const communities = Array.from({ length: n }, (_, i) => `                community "c${i}" r version both`);
      return ['configure', '    system', '        security', '            snmp', ...communities, '            exit', '        exit', '    exit', 'exit'].join('\n');
    };
    // Tree reads at 2,500 and 10,000 communities; results at 10,000.
    const results = linearRun(SnmpV3Required, build, 2_500);
    expect(results.filter((r) => !r.passed && r.level === 'warning')).toHaveLength(10_000);
  }, 30_000);

  // NOKIA-SEC-001 collected every security block of the system context again
  // for each of them: 3 s for 10,000 blocks.
  test('NOKIA-SEC-001 is linear in the number of security blocks', () => {
    const blocks = (n: number) => Array.from({ length: n }, (_, i) => `        security\n            ftp-server ${i % 2 === 0 ? 'true' : 'false'}\n        exit`);
    for (const [ssh, failed] of [['', 0], ['        security\n            ssh\n                server-shutdown\n            exit\n        exit', 1]] as const) {
      const build = (n: number) => ['configure', '    system', ...blocks(n), ssh, '    exit', 'exit'].join('\n');
      // Tree reads at 2,500 and 10,000 blocks; results at 10,000.
      const results = linearRun(SshEnabled, build, 2_500);
      expect(results).toHaveLength(ssh ? 10_001 : 10_000);
      expect(results.filter((r) => !r.passed)).toHaveLength(failed);
    }
  }, 30_000);
});

describe('Nokia Rules Export', () => {
  test('should export all Nokia rules', () => {
    expect(allNokiaRules.length).toBeGreaterThan(0);
    expect(allNokiaRules.length).toBe(49);
  });

  test('should have unique rule IDs', () => {
    const ids = allNokiaRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allNokiaRules) {
      expect(rule.id).toMatch(/^NOKIA-/);
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
      expect(rule.vendor).toBe('nokia-sros');
    }
  });
});
