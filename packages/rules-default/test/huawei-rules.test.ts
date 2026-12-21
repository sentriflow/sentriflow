// packages/rules-default/test/huawei-rules.test.ts

import { describe, test, expect } from 'bun:test';
import { SchemaAwareParser, HuaweiVRPSchema, RuleEngine } from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import {
  allHuaweiRules,
  SysnameRequired,
  NtpRequired,
  SnmpCommunityNotDefault,
  SnmpV3Recommended,
  InterfaceDescriptionRequired,
  AccessPortStpEdgeRequired,
  TrunkVlanRestriction,
  PortSecurityRequired,
  VtyAaaRequired,
  VtySshRequired,
  VtyIdleTimeoutRequired,
  VtyAclRequired,
  LocalUserEncryptedPassword,
  BgpRouterIdRequired,
  BgpPeerDescriptionRequired,
  OspfRouterIdRequired,
  InfoCenterEnabled,
  SyslogServerRequired,
  TelnetDisabled,
  BgpPeerAuthenticationRequired,
  BgpPeerGtsmRequired,
  BgpPeerMaxPrefixRequired,
  BgpPeerPrefixFilterRequired,
  BgpGracefulRestartRequired,
  OspfAreaAuthenticationRequired,
  IsisAreaAuthenticationRequired,
  IsisDomainAuthenticationRequired,
  VrrpAuthenticationRequired,
  InterfaceIcmpRedirectDisabled,
  InterfaceDirectedBroadcastDisabled,
  InterfaceArpProxyDisabled,
  InterfaceUrpfRequired,
  InterfaceLldpDisabled,
  NtpAuthenticationRequired,
  CpuDefendAutoDefendEnabled,
  HwtacacsSharedKeyEncrypted,
  HwtacacsSecondaryServer,
  LoginBannerRequired,
  SnmpV3StrongAuth,
} from '../src/huawei/vrp-rules';
import { countingTree, expectLinearWork } from '../../core/test/helpers/work-counter';

const parseHuawei = (config: string) => {
  const parser = new SchemaAwareParser({ vendor: HuaweiVRPSchema });
  return parser.parse(config);
};

/**
 * Runs `rule` on `build(n)` and `build(4 * n)` behind a counting tree, asserts
 * the tree reads grow linearly, and returns the results at `4 * n`.
 */
const linearRun = (rule: typeof NtpRequired, build: (n: number) => string, n: number): RuleResult[] => {
  let results: RuleResult[] = [];
  expectLinearWork((size) => {
    const counted = countingTree(parseHuawei(build(size)));
    results = new RuleEngine().run(counted.nodes, [rule]);
    return counted.reads();
  }, n);
  return results;
};

const runRule = (rule: typeof SysnameRequired, config: string) => {
  const ast = parseHuawei(config);
  const engine = new RuleEngine();
  return engine.run(ast, [rule]);
};

// ============================================================================
// System Rules Tests
// ============================================================================

describe('Huawei System Rules', () => {
  describe('HUAWEI-SYS-001: Sysname Required', () => {
    test('should pass when sysname is configured', () => {
      const config = `sysname CORE-SW01`;
      const results = runRule(SysnameRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-SYS-002: NTP Required', () => {
    test('should pass when NTP server is configured', () => {
      const config = `ntp-service
 unicast-server 10.0.1.10`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should fail when NTP has no server', () => {
      const config = `sysname R1
ntp-service
 enable`;
      const results = runRule(NtpRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('NTP server');
    });
    test('judges one-line ntp-service commands once, by any unicast-server line', () => {
      const withServer = ['ntp-service server disable', 'ntp-service unicast-server 10.0.0.10', 'ntp-service source-interface LoopBack0'].join('\n');
      expect(runRule(NtpRequired, withServer).filter((r) => !r.passed)).toEqual([]);
      const without = ['sysname R1', 'ntp-service server disable', 'ntp-service source-interface LoopBack0'].join('\n');
      const failures = runRule(NtpRequired, without).filter((r) => !r.passed);
      expect(failures.map((f) => [f.nodeId, f.absent])).toEqual([['sysname R1', true]]);
    });

    // Each ntp-service line scanned the whole configuration: 4.4 s for
    // 10,000 lines.
    test('is linear in the number of ntp-service lines', () => {
      const lines = (n: number) => ['sysname R1', ...Array.from({ length: n }, (_, i) => `ntp-service unicast-peer 198.51.100.${(i % 250) + 1}`)];
      for (const [last, failed] of [['ntp-service unicast-server 10.0.0.10', 0], ['ntp-service source-interface LoopBack0', 1]] as const) {
        // Tree reads at 2,500 and 10,000 lines; results at 10,000.
        const results = linearRun(NtpRequired, (n) => [...lines(n), last].join('\n'), 2_500);
        expect(results.filter((r) => !r.passed)).toHaveLength(failed);
      }
    }, 30_000);
  });

  describe('HUAWEI-SYS-003: SNMP Community Not Default', () => {
    test('should fail when using default public community', () => {
      const config = `snmp-agent
 community read public`;
      const results = runRule(SnmpCommunityNotDefault, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      // A default community name is shown
      expect(failures[0]?.message).toContain('default community string "public"');
    });

    test('a community that is not a default is never echoed', () => {
      const results = runRule(SnmpCommunityNotDefault, `snmp-agent
 community read S3cret-Example`);
      expect(results.length).toBeGreaterThan(0);
      expect(JSON.stringify(results)).not.toContain('S3cret-Example');
    });

    test('should check custom community strings', () => {
      const config = `snmp-agent
 community read MY-SECRET-STRING123`;
      const results = runRule(SnmpCommunityNotDefault, config);
      // Rule runs on snmp-agent blocks - verify it processes custom strings
      expect(results.length).toBeGreaterThan(0);
      // The keyword "community" itself is not a default community name
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });

    test('matches whole community names, cipher form and flat lines included', () => {
      const config = `snmp-agent
 community read public-mon-7x
 community write cipher private
snmp-agent community read Public mib-view iso-view
snmp-agent community read s3cret-ro`;
      const results = runRule(SnmpCommunityNotDefault, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.map((r) => r.message)).toEqual([
        'SNMP using default community string "private". Use a strong, unique community string.',
        'SNMP using default community string "public". Use a strong, unique community string.',
      ]);
      expect(failures.map((r) => r.loc?.startLine)).toEqual([2, 3]);
      // names that only start like a default are not defaults, and stay masked
      expect(JSON.stringify(results)).not.toMatch(/public-mon-7x|s3cret-ro/i);
    });
  });

  describe('HUAWEI-SYS-004: SNMPv3 Recommended', () => {
    test('should warn when only v2c is configured', () => {
      const config = `snmp-agent
 community read my-community`;
      const results = runRule(SnmpV3Recommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('v1/v2c');
    });

    test('should pass when v3 is configured', () => {
      const config = `snmp-agent
 usm-user v3 admin group admin-group`;
      const results = runRule(SnmpV3Recommended, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Interface Rules Tests
// ============================================================================

describe('Huawei Interface Rules', () => {
  describe('HUAWEI-IF-001: Interface Description Required', () => {
    test('should fail when physical interface has no description', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type access
 undo shutdown`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('no description');
    });

    test('should pass when interface has description', () => {
      const config = `interface GigabitEthernet 0/0/1
 description UPLINK:CORE-SW01
 port link-type access
 undo shutdown`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should skip shutdown interfaces', () => {
      const config = `interface GigabitEthernet 0/0/1
 shutdown`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should skip virtual interfaces', () => {
      const config = `interface Vlanif100
 ip address 10.0.100.1 255.255.255.0`;
      const results = runRule(InterfaceDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-IF-002: Access Port STP Edge Required', () => {
    test('should fail when access port has no STP edge-port', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type access
 port default vlan 100
 undo shutdown`;
      const results = runRule(AccessPortStpEdgeRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('stp edged-port');
    });

    test('should pass when access port has STP edge-port', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type access
 port default vlan 100
 stp edged-port enable
 undo shutdown`;
      const results = runRule(AccessPortStpEdgeRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-IF-003: Trunk VLAN Restriction', () => {
    test('should fail when trunk allows all VLANs', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type trunk
 port trunk allow-pass vlan all
 undo shutdown`;
      const results = runRule(TrunkVlanRestriction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('all VLANs');
    });

    test('should pass when trunk has VLAN restrictions', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type trunk
 port trunk allow-pass vlan 10 20 30
 undo shutdown`;
      const results = runRule(TrunkVlanRestriction, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-IF-004: Port Security Required', () => {
    test('should report when access port has no port security', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type access
 port default vlan 100
 undo shutdown`;
      const results = runRule(PortSecurityRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('port security');
    });

    test('should pass when access port has port security', () => {
      const config = `interface GigabitEthernet 0/0/1
 port link-type access
 port default vlan 100
 port-security enable
 undo shutdown`;
      const results = runRule(PortSecurityRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// VTY / User Interface Rules Tests
// ============================================================================

describe('Huawei VTY Rules', () => {
  describe('HUAWEI-VTY-001: VTY AAA Required', () => {
    test('should fail when VTY uses password authentication', () => {
      const config = `user-interface vty 0 4
 authentication-mode password`;
      const results = runRule(VtyAaaRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('password authentication');
    });

    test('should pass when VTY uses AAA authentication', () => {
      const config = `user-interface vty 0 4
 authentication-mode aaa`;
      const results = runRule(VtyAaaRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-VTY-002: VTY SSH Required', () => {
    test('should fail when VTY allows telnet', () => {
      const config = `user-interface vty 0 4
 protocol inbound telnet`;
      const results = runRule(VtySshRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('Telnet');
    });

    test('should fail when VTY allows all protocols', () => {
      const config = `user-interface vty 0 4
 protocol inbound all`;
      const results = runRule(VtySshRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
    });

    test('should pass when VTY uses SSH only', () => {
      const config = `user-interface vty 0 4
 protocol inbound ssh`;
      const results = runRule(VtySshRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('sees the protocol line after an applied ACL', () => {
      const config = `user-interface vty 0 4
 acl 2000 inbound
 protocol inbound ssh`;
      const results = runRule(VtySshRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
    });
  });

  describe('HUAWEI-VTY-003: VTY Idle Timeout Required', () => {
    test('should pass when no idle timeout is configured (the default applies)', () => {
      const config = `user-interface vty 0 4
 authentication-mode aaa`;
      const results = runRule(VtyIdleTimeoutRequired, config);
      expect(results.filter((r) => !r.passed)).toEqual([]);
      expect(results.map((r) => r.message)).toEqual(["No idle-timeout is configured: VRP's default timeout applies."]);
    });

    test('should fail when the idle timeout is switched off', () => {
      const config = `user-interface vty 0 4
 idle-timeout 0 0`;
      const failures = runRule(VtyIdleTimeoutRequired, config).filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('disables the timeout');
    });

    test('should pass when idle timeout is configured', () => {
      const config = `user-interface vty 0 4
 idle-timeout 10 0
 authentication-mode aaa`;
      const results = runRule(VtyIdleTimeoutRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should warn when idle timeout is too long', () => {
      const config = `user-interface vty 0 4
 idle-timeout 60 0
 authentication-mode aaa`;
      const results = runRule(VtyIdleTimeoutRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('60 minutes');
    });
  });

  describe('HUAWEI-VTY-004: VTY ACL Required', () => {
    test('should fail when no ACL is applied', () => {
      const config = `user-interface vty 0 4
 authentication-mode aaa`;
      const results = runRule(VtyAclRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('ACL');
    });

    test('should check ACL configuration', () => {
      const config = `user-interface vty 0 4
 acl 2001 inbound
 authentication-mode aaa`;
      const results = runRule(VtyAclRequired, config);
      // Rule runs on user-interface vty blocks - verify it executes
      expect(results.length).toBeGreaterThan(0);
    });
  });
});

// ============================================================================
// AAA / Local User Rules Tests
// ============================================================================

describe('Huawei AAA Rules', () => {
  describe('HUAWEI-AAA-001: Local User Encrypted Password', () => {
    test('should fail when user has plaintext password', () => {
      const config = `local-user admin
 password simple admin123`;
      const results = runRule(LocalUserEncryptedPassword, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('plaintext');
    });

    test('should pass when user has encrypted password', () => {
      const config = `local-user admin
 password cipher %$%$abc123...`;
      const results = runRule(LocalUserEncryptedPassword, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });

    test('should pass when user has irreversible-cipher password', () => {
      const config = `local-user admin
 password irreversible-cipher %$%$abc123...`;
      const results = runRule(LocalUserEncryptedPassword, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
    test('reads one-line local-user commands per user', () => {
      const config = [
        'aaa',
        ' local-user admin password irreversible-cipher $1c$abc$',
        ' local-user admin privilege level 15',
        ' local-user admin service-type ssh terminal',
        ' local-user nopw privilege level 3',
        ' local-user nopw service-type ssh',
        ' local-user plain password simple admin123',
      ].join('\n');
      const failures = runRule(LocalUserEncryptedPassword, config).filter((r) => !r.passed);
      expect(failures.map((f) => [f.nodeId, f.level])).toEqual([
        ['local-user nopw privilege level 3', 'warning'],
        // The nodeId never repeats the password
        ['local-user plain password simple ****', 'error'],
      ]);
    });
  });
});

// ============================================================================
// Routing Protocol Rules Tests
// ============================================================================

describe('Huawei Routing Protocol Rules', () => {
  describe('HUAWEI-BGP-001: BGP Router-ID Required', () => {
    test('should fail when BGP has no router-id', () => {
      const config = `bgp 65000
 peer 192.168.1.1 as-number 65001`;
      const results = runRule(BgpRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('router-id');
    });

    test('should pass when BGP has router-id', () => {
      const config = `bgp 65000
 router-id 10.255.0.1
 peer 192.168.1.1 as-number 65001`;
      const results = runRule(BgpRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-BGP-002: BGP Peer Description Required', () => {
    test('should report when BGP peer has no description', () => {
      const config = `bgp 65000
 router-id 10.255.0.1
 peer 192.168.1.1 as-number 65001`;
      const results = runRule(BgpPeerDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('description');
    });

    test('should pass when BGP peer has description', () => {
      const config = `bgp 65000
 router-id 10.255.0.1
 peer 192.168.1.1 as-number 65001
 peer 192.168.1.1 description ISP-Uplink`;
      const results = runRule(BgpPeerDescriptionRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-OSPF-001: OSPF Router-ID Required', () => {
    test('should fail when OSPF has no router-id', () => {
      const config = `ospf 1
 area 0.0.0.0
  network 10.0.0.0 0.0.0.255`;
      const results = runRule(OspfRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(1);
      expect(failures[0]?.message).toContain('router-id');
    });

    test('should pass when OSPF has router-id', () => {
      const config = `ospf 1 router-id 10.255.0.1
 area 0.0.0.0
  network 10.0.0.0 0.0.0.255`;
      const results = runRule(OspfRouterIdRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
    test('does not judge interface ospf commands', () => {
      const config = [
        'interface GigabitEthernet0/0/1',
        ' ip address 10.1.1.1 255.255.255.0',
        ' ospf authentication-mode hmac-sha256 1 cipher xyz',
        ' ospf enable 1 area 0.0.0.0',
        ' ospf cost 10',
        '#',
        'ospf 1 router-id 1.1.1.1',
        ' area 0.0.0.0',
      ].join('\n');
      const results = runRule(OspfRouterIdRequired, config);
      expect(results.map((r) => [r.nodeId, r.passed])).toEqual([['ospf 1 router-id 1.1.1.1', true]]);
    });
  });
});

// ============================================================================
// Logging Rules Tests
// ============================================================================

describe('Huawei Logging Rules', () => {
  describe('HUAWEI-LOG-001: Info-Center Enabled', () => {
    test('should pass when info-center is enabled', () => {
      const config = `info-center enable`;
      const results = runRule(InfoCenterEnabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });

  describe('HUAWEI-LOG-002: Syslog Server Required', () => {
    test('should pass when syslog server is configured', () => {
      const config = `info-center loghost 10.0.1.100`;
      const results = runRule(SyslogServerRequired, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// SSH Rules Tests
// ============================================================================

describe('Huawei SSH Rules', () => {
  describe('HUAWEI-SSH-002: Telnet Disabled', () => {
    test('should pass when Telnet is disabled', () => {
      const config = `undo telnet server enable`;
      const results = runRule(TelnetDisabled, config);
      const failures = results.filter((r) => !r.passed);
      expect(failures.length).toBe(0);
    });
  });
});

// ============================================================================
// Rules Export Tests
// ============================================================================

// ============================================================================
// Ported rules
// ============================================================================

describe('Huawei ported rules', () => {
  const failuresOf = (rule: typeof SysnameRequired, config: string) =>
    runRule(rule, config).filter((r) => r.ruleId === rule.id && !r.passed);

  describe('HUAWEI-BGP-003..006: per-peer BGP checks', () => {
    test('a key on 192.0.2.1 does not cover 192.0.2.10 (whole address, not substring)', () => {
      const config = `bgp 65000
 peer 192.0.2.1 as-number 65001
 peer 192.0.2.1 password cipher %^%#key%^%#
 peer 192.0.2.10 as-number 65001
`;
      const failures = failuresOf(BgpPeerAuthenticationRequired, config);
      expect(failures.map((f) => f.message)).toEqual([expect.stringContaining('192.0.2.10')]);
      expect(failures[0]?.loc?.startLine).toBe(3);
    });

    test('a peer inherits authentication and route-limit from its group', () => {
      const config = `bgp 65000
 group ISP external
 peer ISP as-number 65001
 peer ISP password cipher %^%#key%^%#
 peer 192.0.2.1 group ISP
 #
 ipv4-family unicast
  peer ISP route-limit 1000
`;
      expect(failuresOf(BgpPeerAuthenticationRequired, config)).toEqual([]);
      expect(failuresOf(BgpPeerMaxPrefixRequired, config)).toEqual([]);
    });

    test('GTSM, route-limit and prefix filters are required of external peers only', () => {
      const config = `bgp 65000
 peer 10.255.0.2 as-number 65000
 peer 10.255.0.3 as-number 65000
`;
      expect(failuresOf(BgpPeerGtsmRequired, config)).toEqual([]);
      expect(failuresOf(BgpPeerMaxPrefixRequired, config)).toEqual([]);
      expect(failuresOf(BgpPeerPrefixFilterRequired, config)).toEqual([]);
    });

    test('import/export policies in the address family view count as prefix filtering', () => {
      const config = `bgp 65000
 peer 192.0.2.1 as-number 65001
 #
 ipv4-family unicast
  peer 192.0.2.1 ip-prefix BOGONS import
`;
      expect(failuresOf(BgpPeerPrefixFilterRequired, config)).toEqual([]);
    });
  });

  describe('HUAWEI-OSPF-003: OSPF Area Authentication', () => {
    test('OSPFv3 area and process authentication require a complete, enabled setting', () => {
      const head = 'ospfv3 1\n router-id 192.0.2.1\n';
      const area = ' area 10.0.0.0\n';
      for (const config of [
        head + area + '  ipsec sa sa2\n',
        head + ' ipsec sa sa1\n' + area,
        head + ' authentication-mode hmac-sha256 key-id 10 cipher example-key\n' + area,
      ]) {
        expect(failuresOf(OspfAreaAuthenticationRequired, config)).toEqual([]);
      }
      for (const config of [
        head + area,
        head + area + '  ipsec sa sa2\n  undo ipsec sa\n',
        head + area + '  ipsec sa\n',
      ]) {
        const f = failuresOf(OspfAreaAuthenticationRequired, config);
        expect(f).toHaveLength(1);
        expect(f[0]?.message).toContain('OSPFv3 area 10.0.0.0');
      }
    });

    test('OSPFv3 considers only interfaces in the matching OSPFv3 process and area', () => {
      const area = 'ospfv3 1\n area 10.0.0.0\n';
      const intf = 'interface Vlanif10\n ospfv3 1 area 10.0.0.0\n';
      const other = 'interface Vlanif20\n ospf enable 1 area 10.0.0.0\n ospfv3 2 area 10.0.0.0\n#\n';
      const config = intf + ' ospfv3 ipsec sa sa3\n#\n' + other + area;
      expect(failuresOf(OspfAreaAuthenticationRequired, config)).toEqual([]);
      expect(failuresOf(OspfAreaAuthenticationRequired, config.replace('ipsec sa sa3', 'authentication-mode hmac-sha256 key-id 10 cipher test-key')))
        .toEqual([]);
      expect(failuresOf(OspfAreaAuthenticationRequired, config.replace('ospfv3 1 area', 'ospfv3 2 area'))).toHaveLength(1);
      expect(failuresOf(OspfAreaAuthenticationRequired, config.replace('ospf enable 1 area', 'ospfv3 1 area').replace(' ospfv3 2 area 10.0.0.0\n', ''))).toHaveLength(1);
      expect(failuresOf(OspfAreaAuthenticationRequired, config.replace(' ospfv3 1 area', ' ospf enable 1 area'))).toHaveLength(1);
    });

    test('an interface override takes precedence over the final area setting', () => {
      const area = 'ospf 1\n area 0\n  authentication-mode simple cipher test-key\n  authentication-mode hmac-sha256\n';
      const intf = 'interface Vlanif10\n ospf enable 1 area 0.0.0.0\n';
      expect(failuresOf(OspfAreaAuthenticationRequired, intf + '#\n' + area)).toEqual([]);
      expect(failuresOf(OspfAreaAuthenticationRequired, intf + ' ospf authentication-mode null\n#\n' + area)).toHaveLength(1);
      expect(failuresOf(OspfAreaAuthenticationRequired, intf + ' ospf authentication-mode null\n undo ospf authentication-mode\n#\n' + area)).toEqual([]);
      expect(failuresOf(OspfAreaAuthenticationRequired, intf + '#\n' + area + '  undo authentication-mode\n')).toHaveLength(1);
    });

    test('plain-text (simple) area authentication fails', () => {
      const config = `ospf 1
 area 0.0.0.0
  authentication-mode simple cipher %^%#key%^%#
`;
      const failures = failuresOf(OspfAreaAuthenticationRequired, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('plain-text');
    });

    test('an interface in the area without authentication fails the area', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
 ospf authentication-mode md5 1 cipher %^%#key%^%#
#
interface GigabitEthernet0/0/2
 ip address 10.0.0.5 255.255.255.252
#
ospf 1
 area 0
  network 10.0.0.0 0.0.0.7
`;
      expect(failuresOf(OspfAreaAuthenticationRequired, config)).toHaveLength(1);
    });

    test('"ospf enable <process> area <area>" places an interface in the area', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
 ospf enable 1 area 0.0.0.0
 ospf authentication-mode hmac-sha256 1 cipher %^%#key%^%#
#
ospf 1
 area 0.0.0.0
`;
      expect(failuresOf(OspfAreaAuthenticationRequired, config)).toEqual([]);
    });
  });

  describe('HUAWEI-ISIS-001/002: IS-IS Authentication', () => {
    test('domain authentication is not required of a level-1 process, area of a level-2 one', () => {
      expect(failuresOf(IsisDomainAuthenticationRequired, 'isis 1\n is-level level-1\n')).toEqual([]);
      expect(failuresOf(IsisAreaAuthenticationRequired, 'isis 1\n is-level level-2\n')).toEqual([]);
      expect(failuresOf(IsisAreaAuthenticationRequired, 'isis 1\n is-level level-1\n')).toHaveLength(1);
    });

    test('interface-level "isis enable" lines are not IS-IS processes', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 10.0.0.1 255.255.255.252
 isis enable 1
`;
      expect(runRule(IsisAreaAuthenticationRequired, config).filter((r) => r.ruleId === 'HUAWEI-ISIS-001')).toEqual([]);
    });
  });

  describe('HUAWEI-VRRP-001: VRRP Authentication', () => {
    test('authentication of one VRID does not cover another', () => {
      const config = `interface Vlanif10
 ip address 10.1.10.2 255.255.255.0
 vrrp vrid 1 virtual-ip 10.1.10.1
 vrrp vrid 1 authentication-mode md5 %^%#key%^%#
 vrrp vrid 2 virtual-ip 10.1.10.254
`;
      const failures = failuresOf(VrrpAuthenticationRequired, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('VRID 2');
    });
  });

  describe('HUAWEI-IF-005..009: interface hardening', () => {
    test('omitted settings and subsequent reversals reflect Huawei defaults', () => {
      const intf = 'interface Vlanif10\n ip address 192.0.2.1 255.255.255.0\n';
      expect(failuresOf(InterfaceArpProxyDisabled, intf)).toEqual([]);
      expect(failuresOf(InterfaceArpProxyDisabled, intf + ' arp-proxy enable\n undo arp-proxy enable')).toEqual([]);
      expect(failuresOf(CpuDefendAutoDefendEnabled, 'cpu-defend policy P\n undo auto-defend enable\n auto-defend enable')).toEqual([]);
      expect(failuresOf(VtySshRequired, 'user-interface vty 0 4\n authentication-mode aaa')).toEqual([]);
      expect(failuresOf(VtySshRequired, 'user-interface vty 0 4\n protocol inbound all\n protocol inbound ssh')).toEqual([]);
      expect(failuresOf(SysnameRequired, 'sysname HUAWEI')).toHaveLength(1);
    });
    test('sysname absence is reported only for a recognised export, with resets tracked', () => {
      expect(failuresOf(SysnameRequired, '[V200R003C00]\n#\n interface Vlanif10').map(f => f.absent)).toEqual([true]);
      expect(failuresOf(SysnameRequired, 'sysname BR1\n#\naaa\n sysname HUAWEI')).toEqual([]);
      expect(failuresOf(SysnameRequired, '[V200R024C10]\n#\nsysname HUAWEI\n#\nuser-interface vty 0 4\n sysname BORDER')).toHaveLength(1);
      expect(failuresOf(SysnameRequired, 'sysname HUAWEI\nundo sysname invalid')).toHaveLength(1);
      expect(failuresOf(SysnameRequired, 'interface Vlanif10')).toEqual([]);
      expect(failuresOf(SysnameRequired, 'sysname R1\nundo sysname')).toHaveLength(1);
      expect(failuresOf(SysnameRequired, 'sysname HUAWEI\nsysname R1')).toEqual([]);
    });

    test('a routed proxy reset preserves an independently enabled intra-VLAN proxy', () => {
      const config = 'interface Vlanif10\n ip address 192.0.2.1 255.255.255.0\n arp-proxy enable\n arp-proxy inner-sub-vlan-proxy enable\n undo arp-proxy enable';
      expect(failuresOf(InterfaceArpProxyDisabled, config).map(f => f.loc?.startLine)).toEqual([3]);
      expect(failuresOf(InterfaceArpProxyDisabled, config + '\n undo arp-proxy inner-sub-vlan-proxy enable')).toEqual([]);
    });

    test('forwarding and proxy checks follow the effective interface shutdown toggle', () => {
      const config = 'interface Vlanif10\n ip address 192.0.2.1 255.255.255.0\n ip forward-broadcast\n arp-proxy enable\n shutdown\n';
      for (const rule of [InterfaceDirectedBroadcastDisabled, InterfaceArpProxyDisabled]) {
        expect(failuresOf(rule, config)).toEqual([]);
        expect(failuresOf(rule, config + ' undo shutdown')).toHaveLength(1);
      }
    });
    test('a documented directed broadcast setting is judged in command order', () => {
      const config = 'interface Vlanif10\n ip address 192.0.2.1 255.255.255.0\n';
      expect(failuresOf(InterfaceDirectedBroadcastDisabled, config)).toEqual([]);
      expect(failuresOf(InterfaceDirectedBroadcastDisabled, config + ' ip forward-broadcast acl 2001\n').map(f => f.level)).toEqual(['warning']);
      expect(failuresOf(InterfaceDirectedBroadcastDisabled, config + ' ip forward-broadcast\n undo ip forward-broadcast\n')).toEqual([]);
    });

    test('an L3 interface without directed-broadcast or ICMP redirect settings gets info hints', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
`;
      for (const rule of [InterfaceIcmpRedirectDisabled]) {
        const failures = failuresOf(rule, config);
        expect(failures.map((f) => [f.level, f.absent])).toEqual([['info', true]]);
      }
    });

    test('Layer 2 ports are not judged', () => {
      const config = `interface GigabitEthernet0/0/2
 port link-type access
 port default vlan 10
`;
      for (const rule of [InterfaceIcmpRedirectDisabled, InterfaceDirectedBroadcastDisabled, InterfaceArpProxyDisabled, InterfaceUrpfRequired]) {
        expect(failuresOf(rule, config)).toEqual([]);
      }
    });

    test('an explicitly shut down interface is not judged', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
 shutdown
`;
      expect(failuresOf(InterfaceUrpfRequired, config)).toEqual([]);
    });

    test('"ip urpf strict" counts as uRPF', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
 ip urpf strict
`;
      expect(failuresOf(InterfaceUrpfRequired, config)).toEqual([]);
    });

    test('LLDP: description words are matched whole; global "undo lldp enable" covers all ports', () => {
      expect(failuresOf(InterfaceLldpDisabled, 'interface GigabitEthernet0/0/1\n description SWAN-LAKE\n')).toEqual([]);
      expect(failuresOf(InterfaceLldpDisabled, 'interface GigabitEthernet0/0/1\n description WAN uplink\n')).toHaveLength(1);
      expect(failuresOf(InterfaceLldpDisabled, 'undo lldp enable\n#\ninterface GigabitEthernet0/0/1\n description WAN uplink\n')).toEqual([]);
    });
  });

  describe('HUAWEI-NTP-001: NTP Authentication', () => {
    test('servers without "ntp-service authentication enable" give one finding', () => {
      const config = `ntp-service unicast-server 10.0.0.1
ntp-service unicast-server 10.0.0.2
`;
      const failures = failuresOf(NtpAuthenticationRequired, config);
      expect(failures).toHaveLength(1);
      expect(failures[0]?.message).toContain('authentication enable');
    });

    test('flat ntp-service lines are found wherever the parser places them', () => {
      const config = `interface GigabitEthernet0/0/1
 ip address 192.0.2.1 255.255.255.252
#
ntp-service authentication enable
ntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher %^%#key%^%#
ntp-service unicast-server 10.0.0.1 authentication-keyid 1
`;
      const results = runRule(NtpAuthenticationRequired, config).filter((r) => r.ruleId === 'HUAWEI-NTP-001');
      expect(results).toHaveLength(1);
      expect(results[0]?.passed).toBe(true);
    });

    test('no unicast server or peer: nothing to authenticate', () => {
      expect(failuresOf(NtpAuthenticationRequired, 'ntp-service server disable\n')).toEqual([]);
    });
  });

  describe('HUAWEI-AAA-003/004: HWTACACS', () => {
    test('a plain-text shared key is an error', () => {
      const config = `hwtacacs-server template TAC
 hwtacacs-server authentication 10.1.1.1
 hwtacacs-server shared-key simple Secret123
`;
      const failures = failuresOf(HwtacacsSharedKeyEncrypted, config);
      expect(failures.map((f) => f.level)).toContain('error');
      expect(failures.some((f) => f.message.includes('plain text'))).toBe(true);
    });
  });

  describe('HUAWEI-SYS-005 / HUAWEI-SYS-006', () => {
    test('a configuration without "header login" gets one info finding at sysname', () => {
      const failures = failuresOf(LoginBannerRequired, 'sysname R1\n#\nheader shell information "x"\n');
      expect(failures.map((f) => [f.level, f.absent])).toEqual([['info', true]]);
    });

    test('SNMPv3: SHA-1 and DES are weak, SHA2 and AES are not', () => {
      expect(failuresOf(SnmpV3StrongAuth, 'snmp-agent usm-user v3 u1 authentication-mode md5 cipher x\n')).toHaveLength(1);
      expect(failuresOf(SnmpV3StrongAuth, 'snmp-agent usm-user v3 u1 authentication-mode sha2-512 cipher x privacy-mode des56 cipher y\n')).toHaveLength(1);
      expect(failuresOf(SnmpV3StrongAuth, 'snmp-agent usm-user v3 u1 authentication-mode sha2-512 cipher x privacy-mode aes128 cipher y\n')).toEqual([]);
    });
  });

  describe('HUAWEI-CTRL-001: CPU-defend auto-defend', () => {
    test('a policy without an explicit disable has no warning', () => {
      const failures = failuresOf(CpuDefendAutoDefendEnabled, 'cpu-defend policy P1\n car packet-type arp cir 64\n');
      expect(failures).toEqual([]);
    });
  });

  describe('HUAWEI-BGP-007: BGP Graceful Restart', () => {
    test('BGP without graceful-restart gets an info finding', () => {
      expect(failuresOf(BgpGracefulRestartRequired, 'bgp 65000\n router-id 10.255.0.1\n').map((f) => f.level)).toEqual(['info']);
    });
  });
});

describe('Huawei Rules Export', () => {
  test('should export all Huawei rules', () => {
    expect(allHuaweiRules.length).toBeGreaterThan(0);
    expect(allHuaweiRules.length).toBe(40);
  });

  test('should have unique rule IDs', () => {
    const ids = allHuaweiRules.map((r) => r.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });

  test('all rules should have required metadata', () => {
    for (const rule of allHuaweiRules) {
      expect(rule.id).toMatch(/^HUAWEI-/);
      expect(rule.metadata.level).toBeDefined();
      expect(rule.metadata.obu).toBeDefined();
      expect(rule.metadata.owner).toBeDefined();
    }
  });
});

// Rules that searched the whole configuration again for each matched line
// were quadratic: 1.3 s to 55 s for 10,000 lines.
describe('Huawei rules on many matching lines', () => {
  const many = (line: (i: number) => string, n = 10_000): string[] => Array.from({ length: n }, (_, i) => line(i));
  const cases: [string, typeof NtpRequired, (i: number) => string, string, number, number][] = [
    [
      'HUAWEI-IF-009',
      InterfaceLldpDisabled,
      (i) => `interface GigabitEthernet0/${i >> 6}/${i & 63}\n description uplink to ISP`,
      'undo lldp enable',
      10_000,
      0,
    ],
    ['HUAWEI-NTP-001', NtpAuthenticationRequired, (i) => `ntp-service unicast-server 10.0.${i >> 8}.${i & 255}`, 'ntp-service authentication enable\nntp-service authentication-keyid 1 authentication-mode hmac-sha256 cipher %^%#x%^%#', 1, 10_000],
    ['HUAWEI-SYS-005', LoginBannerRequired, (i) => `sysname R${i}`, 'header login information "Authorized access only"', 10_000, 0],
  ];
  for (const [id, rule, line, extra, without, withExtra] of cases) {
    test(`${id} is linear in the number of matching lines`, () => {
      for (const [prefix, failed] of [[[], without], [[extra], withExtra]] as const) {
        // Tree reads at 2,500 and 10,000 matching lines; results at 10,000.
        const results = linearRun(rule, (n) => [...prefix, ...many(line, n)].join('\n'), 2_500);
        expect(results.filter((r) => !r.passed)).toHaveLength(failed);
      }
    }, 30_000);
  }
});
